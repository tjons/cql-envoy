// The authorization policy model (PLAN.md §5.1) as plain structs, shaped like the YAML
// sketch there and like proto/cql_authz.proto. Nothing here knows the schema or a request;
// rules.h turns a validated Authorization into an immutable snapshot.
//
// Semantics are specified in README.md ("Policy semantics"); they are a security contract.
#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cql::authz {

// What happens to a statement whose target no constraint of the principal covers.
enum class Action : uint8_t { Allow, Deny };

// Operation classes a constraint can grant.
enum class Operation : uint8_t {
  Select,
  Insert,
  Update,
  Delete,
  Truncate,
  Ddl,      // CREATE / ALTER / DROP of keyspaces, tables, indexes, views, types, functions, ...
  Dcl,      // GRANT / REVOKE, role and identity management, LIST
  Describe, // DESCRIBE
  All,      // every operation above
  None,     // no operation: the scope is closed to the principal. Must stand alone.
};
const char* operationName(Operation op);
std::optional<Operation> operationFromName(std::string_view name);

using OperationMask = uint16_t;
constexpr OperationMask operationBit(Operation op) {
  return static_cast<OperationMask>(1u << static_cast<unsigned>(op));
}
constexpr OperationMask kAllOperations = operationBit(Operation::All) - 1;
// The operations that address partitions by key, and so can satisfy a partition-key condition.
constexpr OperationMask kKeyedOperations = operationBit(Operation::Select) | operationBit(Operation::Insert) |
                                           operationBit(Operation::Update) | operationBit(Operation::Delete);

struct StringMatcher {
  enum class Kind : uint8_t { Exact, Prefix, Any };
  Kind kind = Kind::Exact;
  std::string value; // Exact, Prefix

  static StringMatcher exact(std::string v) { return {Kind::Exact, std::move(v)}; }
  static StringMatcher prefix(std::string v) { return {Kind::Prefix, std::move(v)}; }
  static StringMatcher any() { return {Kind::Any, {}}; }
  // `subject` is nullopt when the connection has no such identity; only Any matches then.
  bool matches(const std::optional<std::string>& subject) const;
};

// The identity Envoy authenticated on the downstream connection (the peer certificate's
// SPIFFE ID with mTLS).
struct AuthenticatedPrincipal {
  StringMatcher principal_name;
};

// One entry of a policy's `principals` list. The entries of the list are alternatives; the
// fields set inside one entry must all match.
struct Principal {
  // The CQL role of the connection, known after the server's AUTH_SUCCESS.
  std::optional<StringMatcher> cql_role;
  std::optional<AuthenticatedPrincipal> authenticated;
};

// Allowed values of one partition-key column, written as text and converted to the
// column's type once that is known. Exactly one of the two fields is used.
struct ValueMatcher {
  std::optional<std::string> exact;
  std::vector<std::string> any_of;

  static ValueMatcher of(std::string v) { return {std::move(v), {}}; }
  static ValueMatcher anyOf(std::vector<std::string> v) { return {std::nullopt, std::move(v)}; }
  std::vector<std::string> values() const { return exact ? std::vector<std::string>{*exact} : any_of; }
};

struct Constraint {
  // Keyspace name as stored in the schema (lower case unless it was created quoted), or
  // "*" for every keyspace and for statements that name none.
  std::string keyspace;
  // Table name, or "" / "*" for every table of the keyspace and its keyspace-level
  // statements. Must be "" / "*" when keyspace is "*".
  std::string table;
  // What the principal may do in this scope. Never empty.
  std::vector<Operation> operations;
  // Partition-key column -> the values the principal may address.
  std::map<std::string, ValueMatcher> partition_key;
  // The statement must pin every partition-key column with `=` or `IN`.
  bool require_partition_key = false;
};

struct Policy {
  std::vector<Principal> principals;
  std::vector<Constraint> constraints;
};

struct Authorization {
  Action default_action = Action::Allow;
  std::map<std::string, Policy> policies; // by policy name
};

// Every problem found, each prefixed with the path of the offending field
// ("policies.orders.constraints[0].operations: ..."). Empty: the policy is valid.
std::vector<std::string> validate(const Authorization& authorization);

// The identities of one downstream connection.
struct ConnectionPrincipals {
  std::optional<std::string> cql_role;       // set only after AUTH_SUCCESS
  std::optional<std::string> peer_principal; // e.g. the SPIFFE ID of the peer certificate
};
bool matches(const Principal& principal, const ConnectionPrincipals& connection);

} // namespace cql::authz
