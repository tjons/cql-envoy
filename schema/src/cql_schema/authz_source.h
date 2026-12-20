// The schema cache as the policy engine's schema source (authz/src/cql_authz/schema.h).
//
// Header-only and optional: the cache library itself depends on neither the policy engine
// nor the analyzer. Whoever includes this needs ../authz/src and ../analyzer/src on the
// include path (the filter has both).
//
// SchemaSource has two answers, a TableSchema or nullptr, and the engine denies a
// constrained principal on nullptr. The cache knows more shades than that; this is where
// they are folded, always towards nullptr:
//
//   Unknown, Absent                         nullptr
//   Known, partition key not known          nullptr
//   Known, key known, kind Unknown          nullptr: has columns, but nothing has said
//                                           whether it is a table or a view, and the engine
//                                           treats a non-null answer without base_table as
//                                           "a table, certainly not a view"
//   Known, key known, kind Table            the key, base_table empty
//   Known, key known, kind View             the view's own key, base_table set
//
// A returned key is always the complete partition key: from system_schema.columns it is
// only recorded when every position 0..n-1 was present in a complete read (all pages), and
// from PREPARED only when the server listed every key column in pk_indexes. Column types
// the analyzer cannot compare (collections, UDTs, ...) are returned as
// ValueType::Unsupported, which the engine reports as unsupported_key_type.
#pragma once

#include <memory>

#include "cql_analyzer/values.h"
#include "cql_authz/schema.h"
#include "cql_schema/cache.h"

namespace cql::schema {

struct AuthzSourceOptions {
  // Use partition keys known only from PREPARED results (KeySource::Prepared). Such a key
  // is complete and current as of that PREPARED, but it reaches this adapter only when a
  // prepared write has also shown the name to be a table (PreparedKey::written). Turn off
  // to rely on the schema tables alone.
  bool accept_prepared_keys = true;
};

// What the engine may be told about one lookup; nullptr when it is not fully known.
inline std::shared_ptr<const authz::TableSchema> toAuthzTable(const Lookup& lookup,
                                                              const AuthzSourceOptions& options = {}) {
  if (!lookup.hasKey()) {
    return nullptr;
  }
  const TableInfo& info = *lookup.table;
  if (info.kind == RelationKind::Unknown ||
      (info.key_source == KeySource::Prepared && !options.accept_prepared_keys) ||
      (info.kind == RelationKind::View && info.base_table.empty())) {
    return nullptr;
  }
  auto out = std::make_shared<authz::TableSchema>();
  out->partition_key.reserve(info.partition_key.size());
  for (const KeyColumn& column : info.partition_key) {
    out->partition_key.push_back(
        {column.name, column.type.kind == CqlType::Kind::Native
                          ? analyzer::valueTypeFromCqlName(column.type.name)
                          : analyzer::ValueType::Unsupported});
  }
  if (info.kind == RelationKind::View) {
    out->base_table = info.base_table;
  }
  return out;
}

class AuthzSchemaSource final : public authz::SchemaSource {
public:
  explicit AuthzSchemaSource(std::shared_ptr<const SchemaCache> cache, AuthzSourceOptions options = {})
      : cache_(std::move(cache)), options_(options) {}

  // Called when the engine compiles a plan, not per request. Any thread.
  std::shared_ptr<const authz::TableSchema> table(std::string_view keyspace,
                                                  std::string_view table) const override {
    return toAuthzTable(cache_->find(keyspace, table), options_);
  }
  // One atomic load. The cache publishes a snapshot first and moves the generation second,
  // so the number never runs ahead of what table() returns; a plan built in between is
  // tagged with the older number and simply rebuilt once.
  uint64_t version() const override { return cache_->generation(); }

private:
  const std::shared_ptr<const SchemaCache> cache_;
  const AuthzSourceOptions options_;
};

} // namespace cql::schema
