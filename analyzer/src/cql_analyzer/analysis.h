// CQL statement analysis for authorization (PLAN.md §4.2, §5).
//
// analyze() turns the text of one CQL statement (Cassandra 5.0 grammar) into what a policy
// engine needs: the operation, the target keyspace and table, and how each column is
// restricted. It does not know the schema; partition_key.h combines the result with the
// partition-key columns learned elsewhere.
//
// Contract:
//   * Fail closed. A statement is either understood completely (Analysis::parseable) or
//     reported as unparseable with a reason. An unparseable result carries no restrictions
//     and no flags; kind / keyspace / table are still filled in when the parser had read
//     them before it gave up (Statement::target_known).
//   * For every statement that Cassandra 5.0 accepts, a parseable result describes what
//     Cassandra will execute. For text Cassandra rejects, the result is unspecified but
//     harmless: the server will not run it.
//   * No exceptions, no recursion beyond Limits::max_depth, time and memory linear in the
//     statement length.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cql::analyzer {

struct Limits {
  // Longer statements are not looked at.
  size_t max_statement_bytes = 1 << 20;
  // Nesting of parentheses, collection literals, type parameters and expressions.
  int max_depth = 64;
  // Statements inside one BEGIN BATCH ... APPLY BATCH.
  size_t max_batch_statements = 10000;
};

enum class StatementKind : uint8_t {
  Unknown,
  Select,
  Insert,
  Update,
  Delete,
  Batch,
  Use,
  Truncate,
  CreateKeyspace,
  AlterKeyspace,
  DropKeyspace,
  CreateTable,
  AlterTable,
  DropTable,
  CreateIndex,
  DropIndex,
  CreateView,
  AlterView,
  DropView,
  CreateType,
  AlterType,
  DropType,
  CreateFunction,
  DropFunction,
  CreateAggregate,
  DropAggregate,
  CreateTrigger,
  DropTrigger,
  CreateRole, // also CREATE USER
  AlterRole,  // also ALTER USER
  DropRole,   // also DROP USER
  Grant,      // permissions or roles
  Revoke,
  List, // LIST ROLES / USERS / permissions
  Describe,
  AddIdentity,
  DropIdentity,
};
const char* statementKindName(StatementKind k);
// SELECT, or one of the data-modifying statements.
inline bool isDml(StatementKind k) { return k >= StatementKind::Select && k <= StatementKind::Batch; }

enum class LiteralKind : uint8_t { String, Integer, Float, Boolean, Uuid, Hex, Duration };

// One value a column is compared with: a literal or a bind marker.
struct Operand {
  bool is_marker = false;
  // Marker: its position among all bind markers of the whole statement text (for a batch
  // sent as one string: of the whole batch), counting both `?` and `:name` in order of
  // appearance. This is the index into the bound values and into the PREPARED metadata.
  uint16_t marker_index = 0;
  std::string marker_name; // `:name` markers; empty for `?`
  // Literal: its kind and text. Strings have their quoting removed; everything else is the
  // text as written.
  LiteralKind literal_kind = LiteralKind::String;
  std::string text;

  bool operator==(const Operand&) const = default;
};

enum class RestrictionKind : uint8_t {
  Eq,       // column = <operand>; operands.size() == 1
  In,       // column IN (<operand>, ...); operands may be empty
  InMarker, // column IN ?  /  IN :name; operands.size() == 1, the marker for the whole list
  Other,    // anything else; see OtherReason
};

enum class OtherReason : uint8_t {
  None,
  Range,       // < <= > >= !=
  Token,       // column appears inside token(...)
  MultiColumn, // (a, b) = / IN / < ...
  Contains,    // CONTAINS, CONTAINS KEY
  Like,
  IsNotNull,
  Element,    // column[key] = ...
  Expression, // = or IN with a function call, cast, arithmetic, collection, null ...
};

// One relation of the WHERE clause, or one column/value pair of an INSERT. A column can
// appear more than once.
struct Restriction {
  std::string column; // as Cassandra identifies it: lower-cased unless it was quoted
  RestrictionKind kind = RestrictionKind::Other;
  OtherReason other = OtherReason::None;
  std::vector<Operand> operands;
};

enum class BatchType : uint8_t { Logged, Unlogged, Counter };

struct Statement {
  StatementKind kind = StatementKind::Unknown;
  // True once kind, keyspace and table/object below are final.
  bool target_known = false;
  // Keyspace written in the statement. nullopt: the statement uses the connection's
  // current keyspace (USE, or the keyspace parameter of a v5 QUERY/PREPARE/BATCH).
  std::optional<std::string> keyspace;
  // Table (or materialized view) the statement reads or changes. For CREATE MATERIALIZED
  // VIEW this is the base table and `object` the view. Empty when there is none.
  std::string table;
  // Index, type, function, aggregate, trigger, role or view name, when there is one.
  std::string object;

  // SELECT / UPDATE / DELETE: the WHERE clause. INSERT: the column list paired with VALUES.
  std::vector<Restriction> restrictions;

  bool allow_filtering = false;
  bool uses_token = false;            // token(...) relation in WHERE
  bool custom_index_expression = false; // expr(index, ...) in WHERE
  // Lightweight transaction: IF NOT EXISTS, IF EXISTS or IF <conditions>. A failed
  // condition returns the current row to the client, so this is a read as well.
  bool conditional = false;
  bool json = false;     // INSERT ... JSON, SELECT JSON
  bool distinct = false; // SELECT DISTINCT
  // INSERT ... JSON: the document (String literal) or the marker bound to it.
  std::optional<Operand> json_value;
};

struct Analysis {
  bool parseable = false;
  std::string error; // why not, when !parseable
  // The statement; for a batch, kind == Batch and `children` has the nested statements.
  Statement statement;
  BatchType batch_type = BatchType::Logged;
  std::vector<Statement> children;
  // Number of nested statements of a batch (also when unparseable, as far as it was read).
  uint32_t statement_count = 0;
  // When a batch is unparseable: `children` lists only the statements read before the
  // error, each with kind and target only, so the set of tables is incomplete.
  bool batch_targets_complete = false;
  // Total number of bind markers.
  uint32_t marker_count = 0;
  // True if any nested statement (or the statement itself) is conditional.
  bool conditional = false;

  // The statements to authorize one by one: the children of a batch (possibly none), or
  // the statement itself.
  bool isBatch() const { return statement.kind == StatementKind::Batch; }
  const Statement* begin() const { return isBatch() ? children.data() : &statement; }
  const Statement* end() const { return begin() + (isBatch() ? children.size() : 1); }
  // Rough heap footprint, for cache accounting.
  size_t memoryUsage() const;
};

Analysis analyze(std::string_view statement, const Limits& limits = {});

// Compact one-line rendering for logs and tests, e.g.
//   SELECT ks.t {a='x', b=?0, c IN (1,:n@1), d IN ?2, e:range} +filtering markers=3
//   BATCH(unlogged)[INSERT t {a=?0}; DELETE u {a='x'} +lwt] markers=1
//   UNPARSEABLE UPDATE t (expected a relation at offset 30)
std::string describe(const Analysis& analysis);

} // namespace cql::analyzer
