// Combines a statement analysis with the partition-key columns of its table (PLAN.md §5.2).
//
// Two steps, so that the first can be done once and cached with the analysis:
//   1. restrictPartitionKey(): from the statement and the key columns, decide whether every
//      key column is pinned by `=` or `IN`, and to which literals or bind markers.
//   2. evaluatePartitionKey(): with the values bound to a particular request, produce the
//      concrete values each key column can take.
// Both fail closed: any doubt gives restricted == false / ok == false with a reason.
#pragma once

#include <optional>
#include <span>
#include <string>
#include <vector>

#include "cql_analyzer/analysis.h"
#include "cql_analyzer/json.h"
#include "cql_analyzer/values.h"

namespace cql::analyzer {

struct KeyColumn {
  std::string name; // as in the schema (case-sensitive, unquoted)
  ValueType type = ValueType::Unsupported;
};

// How one partition-key column is pinned.
struct KeyComponent {
  std::string column;
  ValueType type = ValueType::Unsupported;
  // Every value the column may take must be among these operands. For `IN ?` there is one
  // operand, the marker, and whole_list is set: the bound value is a list of values.
  std::vector<Operand> operands;
  bool whole_list = false;
  // INSERT ... JSON ?: the one operand is the marker bound to the whole JSON document, not
  // to this column. Same as KeyRestriction::json_document.
  bool json_document = false;
};

struct KeyRestriction {
  // True if every partition-key column is restricted only by `=` / `IN` over literals and
  // bind markers. False means the statement may touch any partition (range scan, token()
  // range, ALLOW FILTERING or index query without the key, ...), or that the analyzer
  // could not tell.
  bool restricted = false;
  std::string reason; // when !restricted
  // One per partition-key column, in key order. Filled only when restricted.
  std::vector<KeyComponent> components;
  // INSERT ... JSON ? / :name. The key is inside the bound document, so nothing is known
  // until the request arrives: every component holds the document's marker as its single
  // operand, and evaluatePartitionKey() reads the key out of the bound text. Code that
  // walks the operands itself must check this flag (or KeyComponent::json_document) first.
  bool json_document = false;
};

// `statement` must come from a parseable Analysis. `partition_key` lists the table's
// partition-key columns in key order.
//
// INSERT ... JSON '<document>' is read with restrictJsonPartitionKey(), so the result looks
// like that of the same row written as INSERT ... (columns) VALUES (literals). For
// INSERT ... JSON ? the result is restricted with json_document set.
KeyRestriction restrictPartitionKey(const Statement& statement,
                                    std::span<const KeyColumn> partition_key);

// The partition key inside the document of an INSERT ... JSON (json.h has Cassandra's rules
// for member names). Each key column becomes one component with one literal operand, the
// CQL literal equal to the JSON value (jsonValueAsLiteral). Not restricted, with a reason,
// when the document cannot be read exactly as Cassandra reads it (malformed, over a limit,
// two members that can name the same column), or when a key column is missing, null, or
// has a JSON value that cannot be a value of its type. Cassandra rejects such an insert, or
// cannot be predicted; either way no key is reported. DEFAULT NULL / DEFAULT UNSET make no
// difference: they only decide what a missing column becomes, and a missing key column is
// an error under both.
KeyRestriction restrictJsonPartitionKey(std::string_view document,
                                        std::span<const KeyColumn> partition_key,
                                        const JsonLimits& limits = {});

// The partition-key columns of a prepared statement's table, learned from the PREPARED
// result: names from the analysis, types from the bind-variable specs, in key order.
//
// pk_indexes must not be used as "the bind positions of the partition key". Cassandra fills
// it with, per key column, the LAST bind marker whose receiver is that column, and sends it
// whenever every key column receives at least one marker. For
//     SELECT ... WHERE tenant_id IN (?, ?)
// it is [1]: checking only that position would let the first value through unchecked. What
// pk_indexes does tell reliably is which columns form the partition key (and, through the
// specs, their types). This function extracts exactly that; the positions to check always
// come from restrictPartitionKey().
//
// nullopt when the server sent no pk_indexes (protocol v3; a key column bound to a literal,
// to `IN ?`, or not bound at all) or when a pk_indexes entry is not a marker the analysis
// ties to a column. The caller then needs the schema.
std::optional<std::vector<KeyColumn>> partitionKeyFromPrepared(const Statement& statement,
                                                               const PreparedMetadata& metadata);

// The values bound in a QUERY, EXECUTE or BATCH statement.
struct BoundValues {
  std::span<const Value> values;
  // QUERY with names for values: one name per value. Empty: values are positional.
  std::span<const std::string_view> names;
};

struct KeyValues {
  bool ok = false;
  std::string reason; // when !ok
  // For each partition-key column, in key order, the values the statement can address.
  // The partitions touched are a subset of the cross product. An empty list (IN ()) means
  // the statement addresses nothing.
  std::vector<std::vector<CanonicalValue>> columns;
};

// Resolves literals and bound values to canonical values. Fails when a marker has no bound
// value, a value is null or unset, or a value cannot be decoded as the column's type.
// For a json_document restriction the bound value is the document: it is read with
// evaluateJsonPartitionKey(), with the default JsonLimits. With named values, a `?` marker
// for the document is called "[json]", as in Cassandra.
KeyValues evaluatePartitionKey(const KeyRestriction& restriction, const BoundValues& bound);

// The partition-key values in a JSON document: the text bound to INSERT ... JSON ? in an
// EXECUTE, QUERY or BATCH entry (or a literal document). Same rules and the same canonical
// values as the row written as a normal INSERT; !ok with a reason in every case in which
// restrictJsonPartitionKey() is not restricted or a value is not valid for its column.
KeyValues evaluateJsonPartitionKey(std::string_view document, std::span<const KeyColumn> partition_key,
                                   const JsonLimits& limits = {});

} // namespace cql::analyzer
