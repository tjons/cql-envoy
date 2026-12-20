#include "cql_authz/rules.h"

namespace cql::authz {
namespace {

std::atomic<uint64_t> g_next_rules_id{1};

bool isWildcard(const std::string& s) { return s.empty() || s == "*"; }

std::string tableKey(std::string_view keyspace, std::string_view table) {
  std::string k;
  k.reserve(keyspace.size() + table.size() + 1);
  k.append(keyspace).push_back('\0');
  return k.append(table);
}

Rule toRule(const std::string& policy, const Constraint& c) {
  Rule r;
  r.policy = policy;
  r.keyspace = c.keyspace;
  r.table = isWildcard(c.table) ? std::string() : c.table;
  for (const Operation op : c.operations) {
    if (op == Operation::All) {
      r.operations = kAllOperations;
    } else if (op != Operation::None) {
      r.operations = static_cast<OperationMask>(r.operations | operationBit(op));
    }
  }
  r.require_partition_key = c.require_partition_key;
  for (const auto& [column, values] : c.partition_key) {
    r.key_values.emplace_back(column, values.values());
  }
  return r;
}

} // namespace

PrincipalRules::PrincipalRules(Action default_action, std::vector<Rule> rules)
    : id_(g_next_rules_id.fetch_add(1, std::memory_order_relaxed)), default_action_(default_action),
      rules_(std::move(rules)) {
  bool only_global = true, global_grants_all = false;
  for (const Rule& r : rules_) {
    if (r.keyspace == "*") {
      global_.push_back(&r);
      global_grants_all = global_grants_all || (r.operations == kAllOperations && !r.keyed());
      continue;
    }
    only_global = false;
    if (r.table.empty()) {
      by_keyspace_[r.keyspace].push_back(&r);
    } else {
      by_table_[tableKey(r.keyspace, r.table)].push_back(&r);
      tables_of_[r.keyspace].push_back(&r);
    }
  }
  unrestricted_ = rules_.empty() ? default_action_ == Action::Allow : (only_global && global_grants_all);
}

const std::vector<const Rule*>* PrincipalRules::applicable(TargetLevel level, std::string_view keyspace,
                                                           std::string_view table) const {
  if (level == TargetLevel::Table && !by_table_.empty()) {
    if (const auto it = by_table_.find(tableKey(keyspace, table)); it != by_table_.end()) {
      return &it->second;
    }
  }
  if (level != TargetLevel::Global && !by_keyspace_.empty()) {
    if (const auto it = by_keyspace_.find(std::string(keyspace)); it != by_keyspace_.end()) {
      return &it->second;
    }
  }
  return global_.empty() ? nullptr : &global_;
}

bool PrincipalRules::constrainsOtherTable(std::string_view keyspace, std::string_view table) const {
  const auto it = tables_of_.find(std::string(keyspace));
  if (it == tables_of_.end()) {
    return false;
  }
  for (const Rule* r : it->second) {
    if (r->table != table) {
      return true;
    }
  }
  return false;
}

bool PrincipalRules::constrainsTable(std::string_view keyspace, std::string_view table) const {
  return by_table_.find(tableKey(keyspace, table)) != by_table_.end();
}

std::shared_ptr<const PolicySnapshot> PolicySnapshot::create(Authorization authorization,
                                                             std::vector<std::string>* errors) {
  std::vector<std::string> problems = validate(authorization);
  if (!problems.empty()) {
    if (errors != nullptr) {
      errors->insert(errors->end(), problems.begin(), problems.end());
    }
    return nullptr;
  }
  return std::shared_ptr<const PolicySnapshot>(new PolicySnapshot(std::move(authorization)));
}

std::shared_ptr<const PolicySnapshot> PolicySnapshot::allowAll() { return create(Authorization{}); }

std::vector<std::string> PolicySnapshot::matchingPolicies(const ConnectionPrincipals& principals) const {
  std::vector<std::string> out;
  for (const auto& [name, policy] : authorization_.policies) {
    for (const Principal& p : policy.principals) {
      if (matches(p, principals)) {
        out.push_back(name);
        break;
      }
    }
  }
  return out;
}

std::shared_ptr<const PrincipalRules> PolicySnapshot::rulesFor(const ConnectionPrincipals& principals) const {
  std::string key;
  key.reserve(authorization_.policies.size());
  for (const auto& [name, policy] : authorization_.policies) {
    bool matched = false;
    for (const Principal& p : policy.principals) {
      matched = matched || matches(p, principals);
    }
    key.push_back(matched ? '1' : '0');
  }
  std::lock_guard<std::mutex> lock(mu_);
  auto& slot = by_match_[key];
  if (slot == nullptr) {
    std::vector<Rule> rules;
    size_t i = 0;
    for (const auto& [name, policy] : authorization_.policies) {
      if (key[i++] == '1') {
        for (const Constraint& c : policy.constraints) {
          rules.push_back(toRule(name, c));
        }
      }
    }
    slot = std::make_shared<const PrincipalRules>(authorization_.default_action, std::move(rules));
  }
  return slot;
}

} // namespace cql::authz
