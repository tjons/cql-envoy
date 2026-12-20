// The decision function in two steps, so that the first is done once per statement:
//
//   compile()   one analyzed statement (or batch string) + the rules of a principal + the
//               current keyspace + the schema  ->  a Plan: allowed, denied, or "allowed if
//               these partition-key columns are bound to these values".
//   evaluate()  a Plan + the values bound to one request  ->  a Decision.
//
// A Plan owns all its data and refers to nothing else; it stays valid after the policy
// snapshot or the statement it was built from are gone. Whether it is still *current* is
// the caller's business (engine.h keys plans by PrincipalRules::id() and schema version).
#pragma once

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "cql_analyzer/analysis.h"
#include "cql_analyzer/partition_key.h"
#include "cql_authz/rules.h"
#include "cql_authz/schema.h"

namespace cql::authz {

enum class Verdict : uint8_t {
  Allow,
  Deny,       // answer ERROR 0x2100 Unauthorized with Decision::message
  Unprepared, // answer ERROR 0x2500 Unprepared with Decision::unprepared_id (PLAN.md §5.2)
};

// Machine-readable cause of a denial, for stats and access logs.
enum class Reason : uint8_t {
  None,
  NoMatchingConstraint, // default DENY and no constraint covers the target
  OperationNotAllowed,  // the constraints for the target do not grant the operation
  KeyNotRestricted,     // a partition-key column is not pinned by `=` / `IN` over values
  KeyValueNotAllowed,   // a partition-key value is outside the allowed set
  KeyValueUnreadable,   // a key value is missing, null, unset or not a value of the column's type
  PolicyColumnNotInKey, // the policy names a column that is not in the table's partition key
  UnsupportedKeyType,   // the constrained column has a type whose values cannot be compared
  Unparseable,          // statement not understood, and its target has a partition-key policy
  UnknownTarget,        // the statement's target could not be determined
  SchemaUnknown,        // the partition key (or the nature) of the target is not known yet
  UnknownPreparedId,    // Verdict::Unprepared
};
const char* reasonName(Reason reason);

struct Decision {
  Verdict verdict = Verdict::Allow;
  Reason reason = Reason::None;
  // Deny: text for the client. Names the operation, the table and at most a column; never
  // a bound value, a literal or statement text.
  std::string message;
  // Deny / Unprepared for a BATCH message: the entry that caused it.
  int32_t batch_index = -1;
  // Deny for a batch sent or prepared as one string: the statement inside it.
  int32_t statement_index = -1;
  // Unprepared: the id to put in the error. Points into the request.
  Bytes unprepared_id;

  bool allowed() const { return verdict == Verdict::Allow; }
};

// The typed allowed values of one key column.
class AllowedValues {
public:
  void add(analyzer::CanonicalValue v);
  void seal(); // call once after the last add()
  bool contains(const analyzer::CanonicalValue& v) const;
  bool empty() const { return values_.empty(); }

private:
  std::vector<analyzer::CanonicalValue> values_; // sorted by bytes
};

struct KeyCondition {
  uint16_t column = 0; // index into StatementPlan::columns
  AllowedValues allowed;
};
// One constraint that grants the operation: holds when all its conditions hold.
struct Alternative {
  std::vector<KeyCondition> conditions;
};
// One table the statement must be allowed on: holds when any alternative holds.
struct TargetCheck {
  std::vector<Alternative> alternatives;
};

struct StatementPlan {
  enum class Outcome : uint8_t { Allow, Deny, Evaluate };
  Outcome outcome = Outcome::Allow;
  Reason reason = Reason::None; // Deny
  std::string message;          // Deny
  // "UPDATE on orders.line_items", for messages built at evaluation time.
  std::string subject;
  // Evaluate: the key columns whose bound values are needed, each as a one-column
  // restriction, and the checks over them. Every target must hold.
  std::vector<analyzer::KeyRestriction> columns;
  std::vector<TargetCheck> targets;
};

struct Plan {
  // Allow: every statement is allowed whatever is bound. Deny: statements[denied] is
  // refused whatever is bound. Evaluate: look at the bound values.
  StatementPlan::Outcome outcome = StatementPlan::Outcome::Allow;
  size_t denied = 0;
  bool is_batch = false; // a BEGIN BATCH string: statements are its children
  std::vector<StatementPlan> statements;
  // The schema was consulted: the plan is good for this SchemaSource::version() only.
  bool schema_dependent = false;
  uint64_t schema_version = 0;
};

struct CompileContext {
  const PrincipalRules& rules;
  // Keyspace for unqualified names: the connection's (from the server's Set_keyspace
  // result) or the request's (v5 keyspace flag). Empty: none.
  std::string_view keyspace = {};
  const SchemaSource* schema = nullptr; // may be null: nothing is known
  // README.md, "Materialized views": refuse a SELECT whose target the schema does not know
  // when the principal is constrained on another table of the keyspace.
  bool deny_select_on_unknown_table = true;
  // A statement prepared on its own (not a batch string): what the PREPARED result told.
  // The partition key (analyzer::PreparedStatement::partition_key; empty if not revealed).
  std::span<const analyzer::KeyColumn> prepared_key = {};
  // Keyspace and table as the server reported them; empty if it did not.
  std::string_view server_keyspace = {};
  std::string_view server_table = {};
};

std::shared_ptr<const Plan> compile(const analyzer::Analysis& analysis, const CompileContext& context);

Decision evaluate(const Plan& plan, const analyzer::BoundValues& bound);

// The operation class of a statement kind; nullopt for USE (always allowed), BATCH and
// Unknown.
std::optional<Operation> operationOf(analyzer::StatementKind kind);

} // namespace cql::authz
