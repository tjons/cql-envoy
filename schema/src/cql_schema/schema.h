// What the schema cache knows about one table or view, and the read interface the policy
// layer uses. Nothing here depends on how the knowledge was obtained.
#pragma once

#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "cql_schema/types.h"

namespace cql::schema {

struct KeyColumn {
  std::string name; // as stored in the schema: case-sensitive, no quotes
  CqlType type;
  bool descending = false; // clustering columns: CLUSTERING ORDER BY (... DESC)
  bool operator==(const KeyColumn&) const = default;
};

enum class RelationKind : uint8_t {
  Unknown, // has columns, but neither system_schema.tables nor .views has confirmed which
  Table,   // listed in system_schema.tables (or system_virtual_schema.tables)
  View,    // listed in system_schema.views; `base_table` is set
};

enum class KeySource : uint8_t {
  None,     // the partition key is not known
  Schema,   // from system_schema.columns: complete, clustering columns included
  Prepared, // from a PREPARED result's pk_indexes: partition key only
};

struct IndexInfo {
  std::string name;
  std::string kind;   // COMPOSITES, KEYS, CUSTOM
  std::string target; // options['target'], empty if not conveyed
  bool operator==(const IndexInfo&) const = default;
};

// Immutable once published; hold the shared_ptr for as long as the answer is needed.
struct TableInfo {
  std::string keyspace;
  std::string name;
  bool is_virtual = false; // learned from system_virtual_schema
  RelationKind kind = RelationKind::Unknown;
  std::string base_table; // View

  KeySource key_source = KeySource::None;
  std::vector<KeyColumn> partition_key; // in key order
  bool clustering_known = false;        // false for KeySource::Prepared
  std::vector<KeyColumn> clustering;    // in key order

  // Secondary indexes seen on this table. Informational: a query that uses an index names
  // the base table, and the list is only as fresh as the last read of system_schema.indexes.
  std::vector<IndexInfo> indexes;

  bool keyKnown() const { return key_source != KeySource::None; }
  bool operator==(const TableInfo&) const = default;
};

enum class LookupStatus : uint8_t {
  // Nothing reliable is known: never seen, or invalidated by a schema change and not read
  // again since. The policy layer must treat this as "cannot authorize".
  Unknown,
  // `table` is set. Check keyKnown() and kind before relying on the key.
  Known,
  // The schema was read in full and has no such table, or it was dropped. Advisory: a
  // table created without any registered connection seeing the event still reads as
  // Absent, so for authorization Absent must be handled like Unknown.
  Absent,
};

struct Lookup {
  LookupStatus status = LookupStatus::Unknown;
  std::shared_ptr<const TableInfo> table; // Known
  // Shorthand for "this is a table or view whose partition key is known".
  bool hasKey() const { return table && table->keyKnown(); }
};

struct IndexLookup {
  bool found = false;
  std::string table; // the indexed table
  IndexInfo index;
};

// The read interface. Implemented by SchemaSnapshot (an immutable point-in-time view),
// SchemaCache (always current, takes a lock) and SchemaReader (always current, lock-free
// while nothing changes; one per thread or connection).
//
// Names are exact: lower case for unquoted identifiers, as written for quoted ones, which
// is how the analyzer reports them and how system_schema stores them.
class SchemaLookup {
public:
  virtual ~SchemaLookup() = default;
  // The table or view `keyspace.name`.
  virtual Lookup find(std::string_view keyspace, std::string_view name) const = 0;
  // The secondary index `keyspace.index_name` (index names are unique per keyspace).
  virtual IndexLookup findIndex(std::string_view keyspace, std::string_view index_name) const = 0;
};

} // namespace cql::schema
