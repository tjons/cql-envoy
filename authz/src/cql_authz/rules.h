// Immutable, shareable forms of a validated policy.
//
//   PolicySnapshot   one validated Authorization. Created once per configuration update,
//                    then only read, by any number of threads.
//   PrincipalRules   the constraints of every policy that matches one connection's
//                    principals, indexed by scope. Shared by all connections that match the
//                    same set of policies, so precomputed per-statement decisions can be
//                    shared too.
#pragma once

#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "cql_authz/policy.h"

namespace cql::authz {

// One constraint of a matching policy.
struct Rule {
  std::string policy; // name of the policy it came from
  std::string keyspace;
  std::string table;
  OperationMask operations = 0; // ALL expanded, NONE = 0
  bool require_partition_key = false;
  // Partition-key column -> allowed values, as written.
  std::vector<std::pair<std::string, std::vector<std::string>>> key_values;

  // True if a statement must show something about its partition key to use this rule.
  bool keyed() const { return require_partition_key || !key_values.empty(); }
};

// How specific a statement's target is. A statement is judged by the constraints of the
// most specific scope that has any (README.md, "Scope").
enum class TargetLevel : uint8_t {
  Table,    // names a table (DML, TRUNCATE, table-level DDL and DCL)
  Keyspace, // names a keyspace only (CREATE TYPE, DROP KEYSPACE, GRANT ... ON KEYSPACE, ...)
  Global,   // names neither (role management, LIST, DESCRIBE, ...)
};

class PrincipalRules {
public:
  PrincipalRules(Action default_action, std::vector<Rule> rules);
  PrincipalRules(const PrincipalRules&) = delete;
  PrincipalRules& operator=(const PrincipalRules&) = delete;

  // Unique among all PrincipalRules ever created in the process; never reused.
  uint64_t id() const { return id_; }
  Action defaultAction() const { return default_action_; }
  const std::vector<Rule>& rules() const { return rules_; }

  // Every statement is allowed whatever it is: default ALLOW with no constraint at all, or
  // nothing but "*" constraints of which one grants every operation unconditionally.
  bool unrestricted() const { return unrestricted_; }

  // The rules that decide a statement with this target: those of the most specific scope
  // (table, then keyspace, then "*") that has any. nullptr: none, the default action applies.
  const std::vector<const Rule*>* applicable(TargetLevel level, std::string_view keyspace,
                                             std::string_view table) const;
  // True if a rule names a table of `keyspace` other than `table`.
  bool constrainsOtherTable(std::string_view keyspace, std::string_view table) const;
  // True if a rule names exactly this table.
  bool constrainsTable(std::string_view keyspace, std::string_view table) const;

private:
  using Index = std::unordered_map<std::string, std::vector<const Rule*>>;

  const uint64_t id_;
  const Action default_action_;
  const std::vector<Rule> rules_;
  Index by_table_;    // "keyspace\0table"
  Index by_keyspace_; // keyspace-wide rules
  Index tables_of_;   // keyspace -> its table-scoped rules
  std::vector<const Rule*> global_;
  bool unrestricted_ = false;
};

class PolicySnapshot {
public:
  // nullptr, with the problems appended to `errors` (if given), when validate() rejects
  // the authorization.
  static std::shared_ptr<const PolicySnapshot> create(Authorization authorization,
                                                      std::vector<std::string>* errors = nullptr);
  // A snapshot that constrains nobody: default ALLOW, no policies.
  static std::shared_ptr<const PolicySnapshot> allowAll();

  const Authorization& authorization() const { return authorization_; }
  // Names of the policies that match, in name order.
  std::vector<std::string> matchingPolicies(const ConnectionPrincipals& principals) const;
  // The rules for a connection. Thread-safe. Connections matched by the same set of
  // policies get the same object.
  std::shared_ptr<const PrincipalRules> rulesFor(const ConnectionPrincipals& principals) const;

private:
  explicit PolicySnapshot(Authorization authorization) : authorization_(std::move(authorization)) {}

  const Authorization authorization_;
  mutable std::mutex mu_;
  // Key: one byte per policy, in name order: matched or not.
  mutable std::unordered_map<std::string, std::shared_ptr<const PrincipalRules>> by_match_;
};

} // namespace cql::authz
