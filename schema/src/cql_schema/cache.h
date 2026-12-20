// The schema cache of one upstream cluster, shared by every connection and worker thread.
//
// Threading model. Readers never see mutable state. Everything a lookup touches is an
// immutable SchemaSnapshot (a map of immutable per-keyspace maps of immutable TableInfo),
// published as shared_ptr<const>. A writer changes the private master copy under one
// mutex, rebuilds only the keyspaces it changed, and swaps the snapshot pointer.
//   - SchemaReader (one per connection or worker thread, not shared) keeps the snapshot it
//     last saw and re-fetches it only when the atomic generation counter moved, so the hot
//     path (one lookup per unprepared QUERY) is one atomic load and two hash lookups.
//   - SchemaCache::find() takes the pointer mutex for the time of a shared_ptr copy; use it
//     where a reader object is not at hand.
//   - Writers (results being learned, invalidations) are serialized by the master mutex.
//     They are rare: schema reads by drivers and schema changes.
//
// Ordering model. Results and invalidations race: a result computed before a DROP can
// reach the proxy after the DROP's event. Every learning request therefore takes a ticket
// (ticket()) when the request is forwarded, every invalidation takes the next number of
// the same sequence when it is seen, and knowledge is only accepted for a table that has
// not been invalidated since the ticket was issued, and never replaces knowledge from a
// later ticket.
#pragma once

#include <atomic>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

#include "cql_schema/schema.h"

namespace cql::schema {

struct CacheLimits {
  // Keyspaces remembered. Past the bound the cache stops accepting new keyspaces; their
  // tables read as Unknown.
  size_t max_keyspaces = 1024;
  // Tables, views and invalidation markers per keyspace. A keyspace that would exceed the
  // bound is forgotten as a whole (Unknown).
  size_t max_tables_per_keyspace = 16384;
  size_t max_key_columns = 128;       // partition key + clustering columns of one table
  size_t max_indexes_per_table = 128;
  size_t max_name_bytes = 1024;       // any single name or type string
};

// Which schema table a result came from.
enum class Source : uint8_t { None, Columns, Tables, Views, Indexes };
const char* sourceName(Source s);

// What a schema read covered: everything, one keyspace, or one table / view of a keyspace.
struct Scope {
  std::optional<std::string> keyspace;
  std::optional<std::string> name; // only with keyspace
  bool operator==(const Scope&) const = default;
};

// One complete read of a schema table: every row of every page, reduced to what the cache
// keeps. Built by ConnectionTracker; tests and an active refresher can build it directly.
struct Scan {
  Source source = Source::None;
  bool is_virtual = false; // system_virtual_schema
  Scope scope;
  uint64_t ticket = 0; // SchemaCache::ticket() taken when the (first page's) request was sent

  struct ColumnRow { // Columns: rows of kind partition_key and clustering only
    std::string keyspace, table, column, type;
    bool partition_key = false;
    int32_t position = 0;
    bool descending = false;
  };
  struct NameRow { // Tables, Views
    std::string keyspace, name;
    std::string base_table; // Views
  };
  struct IndexRow { // Indexes
    std::string keyspace, table;
    IndexInfo index;
  };
  std::vector<ColumnRow> columns;
  std::vector<NameRow> names;
  std::vector<IndexRow> indexes;
};

// Partition key of a table as a PREPARED result reveals it.
struct PreparedKey {
  std::string keyspace, table;
  std::vector<KeyColumn> partition_key;
  // Set by the caller when the prepared statement is an INSERT, UPDATE or DELETE. Cassandra
  // refuses to prepare a write to a materialized view, so the target is then a table, which
  // the cache records (RelationKind::Table). Without it a PREPARED result cannot tell a
  // table from a view, and the relation's kind stays Unknown.
  bool written = false;
};
// Extracts it from PREPARED metadata. `names` gives, for each entry of pk_indexes in order,
// the name of the column that bind marker is compared with or assigned to. It must come
// from the statement analysis: the bind spec carries the marker's name, which is the
// column name only for `?`, not for `:named` markers. nullopt when pk_indexes is absent
// (protocol v3; a key column bound to a literal or to `IN ?`), malformed, or `names` does
// not fit it.
std::optional<PreparedKey> keyFromPrepared(const PreparedMetadata& metadata,
                                           std::span<const std::string_view> names);

struct CacheStats {
  uint64_t scans_applied = 0;
  uint64_t scans_stale = 0;        // whole scan older than an invalidation covering it
  uint64_t tables_skipped_stale = 0; // one table of a scan skipped for the same reason
  uint64_t keys_rejected = 0;      // key rows that do not form a valid key (gaps, bad type)
  uint64_t key_changes = 0;        // a key replaced by a different one with no invalidation
                                   // seen in between: a schema change the proxy missed
  uint64_t prepared_learned = 0;
  uint64_t prepared_conflicts = 0; // PREPARED disagreed with the schema; table forgotten
  uint64_t invalidations = 0;
  uint64_t ignored_changes = 0;    // TYPE / FUNCTION / AGGREGATE / UPDATED KEYSPACE
  uint64_t overflows = 0;          // knowledge dropped because a bound was reached
};

class SchemaSnapshot final : public SchemaLookup {
public:
  Lookup find(std::string_view keyspace, std::string_view name) const override;
  IndexLookup findIndex(std::string_view keyspace, std::string_view index_name) const override;
  // Every table and view with at least one known fact, for tests and diagnostics.
  std::vector<std::shared_ptr<const TableInfo>> tables() const;
  // Views known to be built on `keyspace.table`.
  std::vector<std::shared_ptr<const TableInfo>> viewsOf(std::string_view keyspace,
                                                        std::string_view table) const;

private:
  friend class SchemaCache;
  struct StringHash {
    using is_transparent = void;
    size_t operator()(std::string_view s) const { return std::hash<std::string_view>{}(s); }
  };
  struct Slot {
    std::shared_ptr<const TableInfo> info; // null: invalidated (Unknown) or dropped (Absent)
    bool dropped = false;
  };
  struct Keyspace {
    std::unordered_map<std::string, Slot, StringHash, std::equal_to<>> slots;
    std::unordered_map<std::string, std::pair<std::string, IndexInfo>, StringHash, std::equal_to<>>
        indexes;
    bool complete = false; // every table and view of the keyspace has a slot
    bool dropped = false;
  };
  std::unordered_map<std::string, std::shared_ptr<const Keyspace>, StringHash, std::equal_to<>>
      keyspaces_;
  bool complete_ = false; // every keyspace that has tables is present
};

class SchemaCache final : public SchemaLookup {
public:
  explicit SchemaCache(CacheLimits limits = {});

  // ---- readers (any thread) ----
  std::shared_ptr<const SchemaSnapshot> snapshot() const;
  // Changes whenever a new snapshot is published.
  uint64_t generation() const { return generation_.load(std::memory_order_acquire); }
  Lookup find(std::string_view keyspace, std::string_view name) const override;
  IndexLookup findIndex(std::string_view keyspace, std::string_view index_name) const override;

  // ---- writers (any thread) ----
  // A fresh position in the ordering sequence. Take it when a request whose result will be
  // learned from is sent upstream.
  uint64_t ticket() { return sequence_.fetch_add(1, std::memory_order_acq_rel) + 1; }
  // A complete read (all pages) of one schema table.
  void apply(const Scan& scan);
  // The partition key seen in a PREPARED result. `ticket` as for scans: taken when the
  // PREPARE was sent.
  void learnPrepared(const PreparedKey& key, uint64_t ticket);
  // A SCHEMA_CHANGE event or Schema_change result. Idempotent in effect; the same change
  // normally arrives several times (once as a result, once per registered connection).
  void onSchemaChange(const SchemaChange& change);
  // Forgets everything (for example when the upstream cluster is replaced).
  void invalidateAll();

  CacheStats stats() const;

private:
  struct Entry {
    uint64_t invalidated = 0; // sequence number of the last invalidation
    bool dropped = false;     // that invalidation was a DROP and nothing was learned since
    // Facts, each with the ticket of the read it came from.
    KeySource key_source = KeySource::None;
    std::vector<KeyColumn> partition_key, clustering;
    uint64_t key_ticket = 0;
    bool is_table = false;
    uint64_t table_ticket = 0;
    bool is_view = false;
    std::string base_table;
    uint64_t view_ticket = 0;
    std::vector<IndexInfo> indexes;
    uint64_t index_ticket = 0;

    bool empty() const {
      return key_source == KeySource::None && !is_table && !is_view && indexes.empty();
    }
    void forget();
    std::shared_ptr<const TableInfo> published;
  };
  struct Keyspace {
    std::unordered_map<std::string, Entry> entries;
    uint64_t floor = 0; // nothing with a ticket at or below this may be learned here
    // Ticket of the latest read of all the keyspace's columns: a name with no entry did
    // not exist then, and nothing older may create it.
    uint64_t absent_ticket = 0;
    bool complete = false;
    bool dropped = false;
    bool is_virtual = false;
    bool dirty = false;
    std::shared_ptr<const SchemaSnapshot::Keyspace> published;
  };

  // Both return the existing object, or create one if `create_ticket` is non-zero and not
  // older than the last complete read that did not list the name. `*overflow` is set when
  // a bound stopped the creation (for an entry, the keyspace is then forgotten as a whole).
  Keyspace* keyspaceFor(const std::string& name, uint64_t create_ticket, bool is_virtual,
                        bool* overflow);
  Entry* entryFor(Keyspace& ks, const std::string& name, uint64_t create_ticket, bool* overflow);
  void forgetKeyspace(Keyspace& ks, uint64_t seq);
  void forgetEverything(uint64_t seq);
  void applyColumns(const Scan& scan, Keyspace& ks, std::span<const Scan::ColumnRow*> rows);
  void applyNames(const Scan& scan, Keyspace& ks, std::span<const Scan::NameRow*> rows);
  void applyIndexes(const Scan& scan, Keyspace& ks, std::span<const Scan::IndexRow*> rows);
  bool buildKey(std::span<const Scan::ColumnRow*> rows, std::vector<KeyColumn>& partition_key,
                std::vector<KeyColumn>& clustering) const;
  void publish(); // with mu_ held

  const CacheLimits limits_;
  std::atomic<uint64_t> sequence_{0};
  std::atomic<uint64_t> generation_{0};

  mutable std::mutex mu_; // master state
  std::unordered_map<std::string, Keyspace> keyspaces_;
  uint64_t floor_ = 0;
  // [0] system_schema, [1] system_virtual_schema: whether all of it has been read, and
  // the ticket of the latest such read.
  bool complete_[2] = {false, false};
  uint64_t absent_ticket_[2] = {0, 0};
  bool dirty_ = false;
  CacheStats stats_;

  mutable std::mutex snapshot_mu_; // the published pointer only
  std::shared_ptr<const SchemaSnapshot> snapshot_;
};

// A reader for one thread or one connection. Not thread-safe itself; many readers may use
// one cache concurrently with each other and with writers.
class SchemaReader final : public SchemaLookup {
public:
  explicit SchemaReader(std::shared_ptr<const SchemaCache> cache) : cache_(std::move(cache)) {}
  Lookup find(std::string_view keyspace, std::string_view name) const override;
  IndexLookup findIndex(std::string_view keyspace, std::string_view index_name) const override;
  // The snapshot lookups currently use, refreshed if the cache has moved on.
  const SchemaSnapshot& current() const;

private:
  std::shared_ptr<const SchemaCache> cache_;
  mutable std::shared_ptr<const SchemaSnapshot> snapshot_;
  mutable uint64_t generation_ = ~uint64_t{0};
};

} // namespace cql::schema
