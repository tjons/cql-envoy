// The two caches of PLAN.md §4.2: statement text -> analysis for unprepared QUERYs, and
// prepared-statement id -> analysis (plus PREPARED metadata) for EXECUTE.
//
// Threading model. Both are meant to be created once per upstream Cassandra cluster and
// shared by all Envoy worker threads: a statement is typically prepared on one connection
// and executed on others, which land on other workers, so per-worker maps would miss.
//   * Values are immutable and handed out as std::shared_ptr<const T>. A reader keeps its
//     entry alive for as long as it holds the pointer, whatever other threads evict.
//   * The map is split into shards, each with its own mutex. Every operation takes exactly
//     one shard mutex, holds it for a hash lookup and a list splice, never calls out and
//     never blocks while holding it. Parsing happens outside the lock.
//   * Sizes are bounded per shard (entries and bytes), so the totals are bounded too.
// The same classes work as per-worker caches (one instance per thread, mutexes
// uncontended) if a deployment prefers Envoy's thread-local pattern.
#pragma once

#include <atomic>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "cql_analyzer/analysis.h"
#include "cql_analyzer/partition_key.h"
#include "cql_codec/messages.h"

namespace cql::analyzer {

struct CacheStats {
  uint64_t hits = 0;
  uint64_t misses = 0;
  uint64_t insertions = 0;
  uint64_t evictions = 0;
  size_t entries = 0;
  size_t bytes = 0;
};

// Bounded LRU map from a byte-string key to shared immutable values.
template <class V> class SharedLruCache {
public:
  // `max_entries` and `max_bytes` bound the whole cache; each of the `shards` gets an equal
  // share. An entry's size is its key length plus the cost passed to put().
  SharedLruCache(size_t max_entries, size_t max_bytes, size_t shards = 16)
      : shards_(shards == 0 ? 1 : shards) {
    const size_t n = shards_.size();
    per_shard_entries_ = max_entries / n > 0 ? max_entries / n : 1;
    per_shard_bytes_ = max_bytes / n > 0 ? max_bytes / n : 1;
  }

  // The value for `key`, marking it most recently used; nullptr if absent.
  std::shared_ptr<const V> get(std::string_view key) {
    Shard& s = shardFor(key);
    std::lock_guard<std::mutex> lock(s.mu);
    const auto it = s.index.find(key);
    if (it == s.index.end()) {
      s.misses++;
      return nullptr;
    }
    s.hits++;
    s.lru.splice(s.lru.begin(), s.lru, it->second);
    return it->second->value;
  }

  // Inserts or replaces. Returns false (and stores nothing) if the entry alone exceeds a
  // shard's byte budget.
  bool put(std::string_view key, std::shared_ptr<const V> value, size_t cost) {
    const size_t size = key.size() + cost;
    if (size > per_shard_bytes_) {
      erase(key);
      return false;
    }
    Shard& s = shardFor(key);
    // Entries dropped here are destroyed after the lock is released.
    std::list<Entry> dropped;
    {
      std::lock_guard<std::mutex> lock(s.mu);
      if (const auto it = s.index.find(key); it != s.index.end()) {
        s.remove(it, dropped);
      }
      s.lru.push_front(Entry{std::string(key), std::move(value), size});
      s.index.emplace(std::string_view(s.lru.front().key), s.lru.begin());
      s.bytes += size;
      s.insertions++;
      while (s.lru.size() > per_shard_entries_ || s.bytes > per_shard_bytes_) {
        const auto last = std::prev(s.lru.end());
        s.remove(s.index.find(std::string_view(last->key)), dropped);
        s.evictions++;
      }
    }
    return true;
  }

  bool erase(std::string_view key) {
    Shard& s = shardFor(key);
    std::list<Entry> dropped;
    std::lock_guard<std::mutex> lock(s.mu);
    const auto it = s.index.find(key);
    if (it == s.index.end()) {
      return false;
    }
    s.remove(it, dropped);
    return true;
  }

  void clear() {
    for (Shard& s : shards_) {
      std::list<Entry> dropped;
      std::lock_guard<std::mutex> lock(s.mu);
      s.index.clear();
      dropped.swap(s.lru);
      s.bytes = 0;
    }
  }

  CacheStats stats() const {
    CacheStats out;
    for (const Shard& s : shards_) {
      std::lock_guard<std::mutex> lock(s.mu);
      out.hits += s.hits;
      out.misses += s.misses;
      out.insertions += s.insertions;
      out.evictions += s.evictions;
      out.entries += s.lru.size();
      out.bytes += s.bytes;
    }
    return out;
  }

private:
  struct Entry {
    std::string key;
    std::shared_ptr<const V> value;
    size_t size;
  };
  struct Shard {
    mutable std::mutex mu;
    std::list<Entry> lru; // most recently used first
    // Keys are views of the strings owned by `lru` nodes, which never move.
    std::unordered_map<std::string_view, typename std::list<Entry>::iterator> index;
    size_t bytes = 0;
    uint64_t hits = 0, misses = 0, insertions = 0, evictions = 0;

    void remove(typename decltype(index)::iterator it, std::list<Entry>& dropped) {
      const auto node = it->second;
      bytes -= node->size;
      index.erase(it);
      dropped.splice(dropped.begin(), lru, node);
    }
  };

  Shard& shardFor(std::string_view key) {
    // A different mix than the one unordered_map uses for its buckets.
    const size_t h = std::hash<std::string_view>{}(key);
    return shards_[(((h ^ (h >> 17)) * 0x9E3779B97F4A7C15ull) >> 32) % shards_.size()];
  }

  std::vector<Shard> shards_;
  size_t per_shard_entries_;
  size_t per_shard_bytes_;
};

// ---- unprepared QUERY strings ----

struct StatementCacheConfig {
  size_t max_entries = 4096;
  size_t max_bytes = 8 << 20;
  // Longer statements are analyzed every time and never cached (they are usually one-off
  // statements with large literals).
  size_t max_cached_statement_bytes = 16 << 10;
  size_t shards = 16;
  Limits limits;
};

class StatementCache {
public:
  explicit StatementCache(const StatementCacheConfig& config = {})
      : config_(config), cache_(config.max_entries, config.max_bytes, config.shards) {}

  // The analysis of `statement`, from the cache or freshly parsed. Never null. Unparseable
  // results are cached too.
  std::shared_ptr<const Analysis> analyze(std::string_view statement) {
    const bool cacheable = statement.size() <= config_.max_cached_statement_bytes;
    if (cacheable) {
      if (auto hit = cache_.get(statement)) {
        return hit;
      }
    }
    auto fresh = std::make_shared<const Analysis>(cql::analyzer::analyze(statement, config_.limits));
    if (cacheable) {
      cache_.put(statement, fresh, fresh->memoryUsage());
    }
    return fresh;
  }

  CacheStats stats() const { return cache_.stats(); }
  void clear() { cache_.clear(); }

private:
  const StatementCacheConfig config_;
  SharedLruCache<Analysis> cache_;
};

// ---- prepared statements ----

// What the proxy remembers about a prepared statement: built from the PREPARE request it
// forwarded and the PREPARED result the server sent back. Owns all its data.
struct PreparedStatement {
  std::shared_ptr<const Analysis> analysis;
  // Keyspace and table of the bind variables as the server reported them (empty when the
  // statement has no bind variables or they span tables).
  std::string keyspace;
  std::string table;
  // One per bind marker: the receiving column's name and type.
  std::vector<KeyColumn> bind_columns;
  // The table's partition-key columns, when the PREPARED result reveals them (see
  // partitionKeyFromPrepared); otherwise empty, and the schema cache has to supply them.
  // Also a passive source for the schema cache itself.
  std::vector<KeyColumn> partition_key;
  // restrictPartitionKey(analysis->statement, partition_key), computed once. Not
  // restricted when partition_key is empty, or for a batch prepared as one string.
  KeyRestriction key;

  size_t memoryUsage() const;
};

std::shared_ptr<const PreparedStatement> makePreparedStatement(std::shared_ptr<const Analysis> analysis,
                                                              const Prepared& prepared);

struct PreparedCacheConfig {
  size_t max_entries = 16384;
  size_t max_bytes = 32 << 20;
  size_t shards = 16;
};

// Prepared id -> PreparedStatement. An id is only meaningful for the cluster that issued
// it: use one instance per upstream cluster. A missing id is not an error: the proxy
// answers UNPREPARED and the driver prepares again (PLAN.md §5.2).
class PreparedCache {
public:
  explicit PreparedCache(const PreparedCacheConfig& config = {})
      : cache_(config.max_entries, config.max_bytes, config.shards) {}

  // Call for every PREPARED result, also for ids already present: after a schema change
  // the same id comes back with different metadata.
  void put(Bytes id, std::shared_ptr<const PreparedStatement> statement) {
    const size_t cost = statement->memoryUsage();
    cache_.put(asStringView(id), std::move(statement), cost);
  }
  std::shared_ptr<const PreparedStatement> get(Bytes id) { return cache_.get(asStringView(id)); }
  bool erase(Bytes id) { return cache_.erase(asStringView(id)); }
  void clear() { cache_.clear(); }
  CacheStats stats() const { return cache_.stats(); }

private:
  SharedLruCache<PreparedStatement> cache_;
};

} // namespace cql::analyzer
