#include "cql_authz/policy.h"

#include <set>

namespace cql::authz {
namespace {

struct OpName {
  Operation op;
  const char* name;
};
constexpr OpName kOpNames[] = {
    {Operation::Select, "SELECT"},     {Operation::Insert, "INSERT"}, {Operation::Update, "UPDATE"},
    {Operation::Delete, "DELETE"},     {Operation::Truncate, "TRUNCATE"}, {Operation::Ddl, "DDL"},
    {Operation::Dcl, "DCL"},           {Operation::Describe, "DESCRIBE"}, {Operation::All, "ALL"},
    {Operation::None, "NONE"},
};

// Cassandra limits keyspace and table names to 48 characters; a column name is a short
// string of the protocol.
constexpr size_t kMaxNameLength = 48;
constexpr size_t kMaxColumnLength = 65535;
constexpr size_t kMaxValueLength = 65535;

bool isWildcard(const std::string& s) { return s.empty() || s == "*"; }

bool hasControlOrSpace(const std::string& s) {
  for (const char c : s) {
    if (static_cast<unsigned char>(c) <= 0x20 || c == 0x7f) {
      return true;
    }
  }
  return false;
}

class Validator {
public:
  void matcher(const std::string& path, const StringMatcher& m) {
    switch (m.kind) {
    case StringMatcher::Kind::Exact:
      if (m.value.empty()) {
        error(path, "exact must not be empty");
      }
      break;
    case StringMatcher::Kind::Prefix:
      if (m.value.empty()) {
        error(path, "prefix must not be empty (use any: true to match every connection)");
      }
      break;
    case StringMatcher::Kind::Any:
      if (!m.value.empty()) {
        error(path, "any takes no value");
      }
      break;
    }
  }

  void constraint(const std::string& path, const Constraint& c) {
    const bool all_keyspaces = c.keyspace == "*";
    if (c.keyspace.empty()) {
      error(path + ".keyspace", "is required (use \"*\" for every keyspace)");
    } else if (!all_keyspaces && (c.keyspace.size() > kMaxNameLength || hasControlOrSpace(c.keyspace))) {
      error(path + ".keyspace", "is not a valid keyspace name");
    }
    if (!isWildcard(c.table)) {
      if (all_keyspaces) {
        error(path + ".table", "cannot name a table when keyspace is \"*\"");
      } else if (c.table.size() > kMaxNameLength || hasControlOrSpace(c.table)) {
        error(path + ".table", "is not a valid table name");
      }
    }

    OperationMask mask = 0;
    bool none = false, all = false;
    if (c.operations.empty()) {
      error(path + ".operations", "must list at least one operation (ALL for every operation, NONE to "
                                  "close the scope)");
    }
    for (const Operation op : c.operations) {
      if (operationName(op) == nullptr) {
        error(path + ".operations", "contains an unknown operation");
        continue;
      }
      if (mask & operationBit(op)) {
        error(path + ".operations", std::string(operationName(op)) + " is listed twice");
      }
      mask = static_cast<OperationMask>(mask | operationBit(op));
      none = none || op == Operation::None;
      all = all || op == Operation::All;
    }
    if ((none || all) && c.operations.size() > 1) {
      error(path + ".operations", std::string(none ? "NONE" : "ALL") + " must be the only entry");
    }

    const bool keyed = !c.partition_key.empty() || c.require_partition_key;
    if (keyed && none) {
      error(path, "a NONE constraint cannot carry partition_key or require_partition_key");
    }
    if (keyed && !none && !all) {
      for (const Operation op : c.operations) {
        if (operationName(op) != nullptr && !(operationBit(op) & kKeyedOperations)) {
          error(path + ".operations",
                std::string(operationName(op)) +
                    " does not address partitions by key and can never satisfy partition_key or "
                    "require_partition_key; grant it in a separate constraint");
        }
      }
    }
    for (const auto& [column, values] : c.partition_key) {
      const std::string cpath = path + ".partition_key." + column;
      if (column.empty() || column.size() > kMaxColumnLength) {
        error(path + ".partition_key", "has an empty or oversized column name");
      }
      if (values.exact.has_value() == !values.any_of.empty()) {
        error(cpath, values.exact ? "set either exact or any_of, not both" : "set exact or a non-empty any_of");
        continue;
      }
      std::set<std::string> seen;
      for (const std::string& v : values.values()) {
        if (v.size() > kMaxValueLength) {
          error(cpath, "a value is longer than 65535 bytes");
        }
        if (!seen.insert(v).second) {
          error(cpath, "a value is listed twice");
        }
      }
    }
  }

  void policy(const std::string& path, const Policy& p) {
    if (p.principals.empty()) {
      error(path + ".principals", "must list at least one principal");
    }
    for (size_t i = 0; i < p.principals.size(); i++) {
      const std::string ppath = path + ".principals[" + std::to_string(i) + "]";
      const Principal& pr = p.principals[i];
      if (!pr.cql_role && !pr.authenticated) {
        error(ppath, "set cql_role or authenticated");
      }
      if (pr.cql_role) {
        matcher(ppath + ".cql_role", *pr.cql_role);
      }
      if (pr.authenticated) {
        matcher(ppath + ".authenticated.principal_name", pr.authenticated->principal_name);
      }
    }
    if (p.constraints.empty()) {
      error(path + ".constraints", "must list at least one constraint");
    }
    for (size_t i = 0; i < p.constraints.size(); i++) {
      constraint(path + ".constraints[" + std::to_string(i) + "]", p.constraints[i]);
    }
  }

  void error(const std::string& path, const std::string& what) { errors.push_back(path + ": " + what); }

  std::vector<std::string> errors;
};

} // namespace

const char* operationName(Operation op) {
  for (const OpName& n : kOpNames) {
    if (n.op == op) {
      return n.name;
    }
  }
  return nullptr;
}

std::optional<Operation> operationFromName(std::string_view name) {
  for (const OpName& n : kOpNames) {
    if (name == n.name) {
      return n.op;
    }
  }
  return std::nullopt;
}

bool StringMatcher::matches(const std::optional<std::string>& subject) const {
  switch (kind) {
  case Kind::Any:
    return true;
  case Kind::Exact:
    return subject && *subject == value;
  case Kind::Prefix:
    return subject && subject->size() >= value.size() && subject->compare(0, value.size(), value) == 0;
  }
  return false;
}

bool matches(const Principal& principal, const ConnectionPrincipals& connection) {
  if (!principal.cql_role && !principal.authenticated) {
    return false; // rejected by validate(); never match by accident
  }
  if (principal.cql_role && !principal.cql_role->matches(connection.cql_role)) {
    return false;
  }
  if (principal.authenticated &&
      !principal.authenticated->principal_name.matches(connection.peer_principal)) {
    return false;
  }
  return true;
}

std::vector<std::string> validate(const Authorization& authorization) {
  Validator v;
  if (authorization.default_action != Action::Allow && authorization.default_action != Action::Deny) {
    v.error("default_action", "must be ALLOW or DENY");
  }
  for (const auto& [name, policy] : authorization.policies) {
    if (name.empty()) {
      v.error("policies", "a policy has an empty name");
    }
    v.policy("policies." + name, policy);
  }
  return std::move(v.errors);
}

} // namespace cql::authz
