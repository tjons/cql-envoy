// What the policy engine needs to know about the schema (PLAN.md §4.3), as an interface so
// that the schema cache can be joined later. MapSchema is a small thread-safe
// implementation for tests, benchmarks and static configurations.
#pragma once

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "cql_analyzer/partition_key.h"

namespace cql::authz {

struct TableSchema {
  // Partition-key columns in key order, with their types. For a materialized view: the
  // view's own partition key.
  std::vector<analyzer::KeyColumn> partition_key;
  // Materialized view: the base table (same keyspace). Empty for a table.
  std::string base_table;
};

class SchemaSource {
public:
  virtual ~SchemaSource() = default;
  // The table or materialized view, or nullptr when the source does not know it (not
  // learned yet, or it does not exist). A source must return nullptr rather than a guess: a
  // table whose columns are only partly known is not known. Called from any thread.
  virtual std::shared_ptr<const TableSchema> table(std::string_view keyspace,
                                                   std::string_view table) const = 0;
  // Changes whenever the answer of table() may have changed for any argument. Decisions
  // precomputed for a statement are tagged with the value they were built at and rebuilt
  // when it moves. It must move after (or atomically with) the change becoming visible
  // through table(), never before: the engine reads version() first and table() second.
  // Called on every request that depends on the schema: must be cheap.
  virtual uint64_t version() const = 0;
};

class MapSchema : public SchemaSource {
public:
  void set(std::string_view keyspace, std::string_view table, TableSchema schema) {
    std::lock_guard<std::mutex> lock(mu_);
    tables_[key(keyspace, table)] = std::make_shared<const TableSchema>(std::move(schema));
    version_.fetch_add(1, std::memory_order_release);
  }
  void erase(std::string_view keyspace, std::string_view table) {
    std::lock_guard<std::mutex> lock(mu_);
    tables_.erase(key(keyspace, table));
    version_.fetch_add(1, std::memory_order_release);
  }
  std::shared_ptr<const TableSchema> table(std::string_view keyspace, std::string_view table) const override {
    std::lock_guard<std::mutex> lock(mu_);
    const auto it = tables_.find(key(keyspace, table));
    return it == tables_.end() ? nullptr : it->second;
  }
  uint64_t version() const override { return version_.load(std::memory_order_acquire); }

private:
  static std::string key(std::string_view keyspace, std::string_view table) {
    std::string k;
    k.reserve(keyspace.size() + table.size() + 1);
    k.append(keyspace).push_back('\0');
    return k.append(table);
  }
  mutable std::mutex mu_;
  std::unordered_map<std::string, std::shared_ptr<const TableSchema>> tables_;
  std::atomic<uint64_t> version_{1};
};

} // namespace cql::authz
