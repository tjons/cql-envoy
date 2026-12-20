// The policy model: the text loader, load-time validation, principal matching and how the
// constraints of several policies are indexed by scope.
#include <algorithm>

#include "helpers.h"

using namespace authz_test;

namespace {

bool anyContains(const std::vector<std::string>& errors, const std::string& needle) {
  return std::any_of(errors.begin(), errors.end(),
                     [&](const std::string& e) { return e.find(needle) != std::string::npos; });
}

std::string joined(const std::vector<std::string>& errors) {
  std::string out;
  for (const std::string& e : errors) {
    out += e + "; ";
  }
  return out;
}

// The sketch of PLAN.md §5.1, verbatim.
const char kPlanSketch[] = R"(
authorization:
  default_action: ALLOW            # Cassandra enforces keyspace/table grants; Envoy adds constraints
  policies:
    orders-tenant-acme:
      principals:
        - cql_role: { exact: "orders_svc" }                                  # after AUTH_SUCCESS
        - authenticated: { principal_name: { exact: "spiffe://prod/ns/orders/sa/orders" } }
      constraints:
        - keyspace: orders
          table: line_items
          operations: [SELECT, INSERT, UPDATE, DELETE]
          partition_key:
            tenant_id: { exact: "acme" }
          require_partition_key: true
)";

} // namespace

TEST(config_plan_sketch_loads) {
  const LoadResult r = loadAuthorization(kPlanSketch);
  CHECK_MSG(r.ok(), joined(r.errors));
  const Authorization& a = r.authorization;
  CHECK(a.default_action == Action::Allow);
  CHECK(a.policies.size() == 1 && a.policies.count("orders-tenant-acme") == 1);
  if (a.policies.size() != 1) {
    return;
  }
  const Policy& p = a.policies.begin()->second;
  CHECK(p.principals.size() == 2 && p.constraints.size() == 1);
  CHECK(p.principals[0].cql_role && p.principals[0].cql_role->kind == StringMatcher::Kind::Exact &&
        p.principals[0].cql_role->value == "orders_svc" && !p.principals[0].authenticated);
  CHECK(p.principals[1].authenticated &&
        p.principals[1].authenticated->principal_name.value == "spiffe://prod/ns/orders/sa/orders");
  const Constraint& c = p.constraints[0];
  CHECK(c.keyspace == "orders" && c.table == "line_items" && c.require_partition_key);
  CHECK(c.operations == (std::vector<Operation>{Operation::Select, Operation::Insert, Operation::Update,
                                                Operation::Delete}));
  CHECK(c.partition_key.size() == 1 && c.partition_key.at("tenant_id").exact == std::optional<std::string>("acme"));
}

TEST(config_yaml_forms) {
  // Block lists at the key's indentation, any_of, prefix and any matchers, quoted "*",
  // single quotes, DENY, comments.
  const LoadResult r = loadAuthorization(R"(default_action: DENY
policies:
  a:
    principals:
    - cql_role: { prefix: 'svc_' }
      authenticated:
        principal_name:
          prefix: "spiffe://prod/"
    - cql_role: { any: true }   # everyone
    constraints:
    - keyspace: "*"
      operations:
        - SELECT
        - DESCRIBE
    - keyspace: ks
      table: t
      operations: [ALL]
      partition_key:
        id: { any_of: [1, "2", 3] }
        region: { exact: '' }
)");
  CHECK_MSG(r.ok(), joined(r.errors));
  const Policy& p = r.authorization.policies.at("a");
  CHECK(r.authorization.default_action == Action::Deny);
  CHECK(p.principals.size() == 2 && p.principals[0].cql_role->kind == StringMatcher::Kind::Prefix &&
        p.principals[0].authenticated->principal_name.value == "spiffe://prod/" &&
        p.principals[1].cql_role->kind == StringMatcher::Kind::Any);
  CHECK(p.constraints.size() == 2 && p.constraints[0].keyspace == "*" && p.constraints[0].operations.size() == 2);
  CHECK(p.constraints[1].partition_key.at("id").any_of == (std::vector<std::string>{"1", "2", "3"}));
  CHECK(p.constraints[1].partition_key.at("region").exact == std::optional<std::string>(""));

  // The same document as JSON (the proto3 JSON mapping of the message).
  const LoadResult j = loadAuthorization(R"({
  "default_action": "ALLOW",
  "policies": {
    "p": {
      "principals": [ { "cql_role": { "exact": "r" } } ],
      "constraints": [ { "keyspace": "ks", "table": "t", "operations": ["SELECT"],
                         "partition_key": { "id": { "any_of": ["1", "2"] } },
                         "require_partition_key": true } ]
    }
  }
})");
  CHECK_MSG(j.ok(), joined(j.errors));
  CHECK(j.authorization.policies.at("p").constraints[0].require_partition_key);

  // Empty documents constrain nobody.
  CHECK(loadAuthorization("").ok() && loadAuthorization("# nothing\n").ok());
  CHECK(loadAuthorization("default_action: ALLOW\n").authorization.policies.empty());
}

TEST(config_syntax_errors) {
  struct Bad {
    const char* yaml;
    const char* expect;
  };
  const Bad bad[] = {
      {"default_action: ALLOW\n\tpolicies: {}\n", "tabs"},
      {"default_action: ALLOW\ndefault_action: DENY\n", "duplicate key"},
      {"policies:\n  a: &anchor\n", "not supported"},
      {"policies:\n  a: *alias\n", "not supported"},
      {"policies:\n  a: |\n    text\n", "not supported"},
      {"policies: { a: [1, 2 }\n", "expected ',' or ']'"},
      {"policies:\n  a:\n      b: 1\n    c: 2\n", "indentation"},
      {"default_action: \"ALLOW\n", "unterminated"},
      {"just a scalar\n", "key: value"},
      {"default_action: ALLOW\n---\ndefault_action: DENY\n", "line 2"},
  };
  for (const Bad& b : bad) {
    const LoadResult r = loadAuthorization(b.yaml);
    CHECK_MSG(!r.ok() && anyContains(r.errors, b.expect), b.yaml << " => " << joined(r.errors));
  }
}

TEST(config_field_errors) {
  struct Bad {
    const char* yaml;
    const char* expect;
  };
  const char* head = "policies:\n  p:\n    principals: [ { cql_role: { exact: r } } ]\n    constraints:\n";
  const Bad bad[] = {
      {"default_action: MAYBE\n", "default_action (line 1): must be ALLOW or DENY"},
      {"default_actoin: ALLOW\n", "default_actoin (line 1): unknown field"},
      {"authorization: {}\nother: 1\n", "other (line 2): unknown field"},
      {"policies: [a]\n", "policies (line 1): must be a map"},
      {"policies:\n  p:\n    principals: [ { cql_role: { exact: r } } ]\n", "policies.p.constraints: must list at least one"},
      {"policies:\n  p:\n    constraints: [ { keyspace: k, operations: [SELECT] } ]\n",
       "policies.p.principals: must list at least one"},
      {"policies:\n  p:\n    principals: [ {} ]\n    constraints: [ { keyspace: k, operations: [SELECT] } ]\n",
       "principals[0]: set cql_role or authenticated"},
      {"policies:\n  p:\n    principals: [ { cql_role: { exact: r, prefix: s } } ]\n    constraints: []\n",
       "exactly one of exact, prefix, any"},
      {"policies:\n  p:\n    principals: [ { cql_role: { any: false } } ]\n    constraints: []\n", "must be true when present"},
      {"policies:\n  p:\n    principals: [ { cql_role: { exact: \"\" } } ]\n    constraints: []\n", "exact must not be empty"},
      {"policies:\n  p:\n    principals: [ { cql_role: { regex: x } } ]\n    constraints: []\n", "cql_role.regex"},
      {"policies:\n  p:\n    principals: [ { authenticated: {} } ]\n    constraints: []\n", "principal_name is required"},
  };
  for (const Bad& b : bad) {
    const LoadResult r = loadAuthorization(b.yaml);
    CHECK_MSG(!r.ok() && anyContains(r.errors, b.expect), b.yaml << " => " << joined(r.errors));
  }
  const Bad constraints[] = {
      {"      - { operations: [SELECT] }\n", "constraints[0].keyspace: is required"},
      {"      - { keyspace: k }\n", "constraints[0].operations: must list at least one operation"},
      {"      - { keyspace: k, operations: [] }\n", "must list at least one operation"},
      {"      - { keyspace: k, operations: [select] }\n", "unknown operation 'select'"},
      {"      - { keyspace: k, operations: [SELECT, SELECT] }\n", "SELECT is listed twice"},
      {"      - { keyspace: k, operations: [ALL, SELECT] }\n", "ALL must be the only entry"},
      {"      - { keyspace: k, operations: [NONE, SELECT] }\n", "NONE must be the only entry"},
      {"      - { keyspace: k, operations: [NONE], require_partition_key: true }\n", "NONE constraint cannot carry"},
      {"      - { keyspace: \"*\", table: t, operations: [SELECT] }\n", "cannot name a table when keyspace is \"*\""},
      {"      - { keyspace: \"two words\", operations: [SELECT] }\n", "not a valid keyspace name"},
      {"      - { keyspace: k, table: t, operations: [SELECT, TRUNCATE], require_partition_key: true }\n",
       "TRUNCATE does not address partitions by key"},
      {"      - { keyspace: k, table: t, operations: [DDL], partition_key: { a: { exact: x } } }\n",
       "DDL does not address partitions by key"},
      {"      - { keyspace: k, table: t, operations: [SELECT], partition_key: { a: {} } }\n",
       "partition_key.a: set exact or a non-empty any_of"},
      {"      - { keyspace: k, table: t, operations: [SELECT], partition_key: { a: { exact: x, any_of: [y] } } }\n",
       "partition_key.a: set either exact or any_of"},
      {"      - { keyspace: k, table: t, operations: [SELECT], partition_key: { a: { any_of: [x, x] } } }\n",
       "a value is listed twice"},
      {"      - { keyspace: k, table: t, operations: [SELECT], partition_key: { a: x } }\n", "partition_key.a (line 5): must be a map"},
      {"      - { keyspace: k, table: t, operations: [SELECT], require_partition_key: yes }\n", "must be true or false"},
      {"      - { keyspace: k, table: t, operations: [SELECT], deny: true }\n", "constraints[0].deny (line 5): unknown field"},
  };
  for (const Bad& b : constraints) {
    const LoadResult r = loadAuthorization(std::string(head) + b.yaml);
    CHECK_MSG(!r.ok() && anyContains(r.errors, b.expect), b.yaml << " => " << joined(r.errors));
  }
  // Several problems are all reported, each with its path.
  const LoadResult many = loadAuthorization(std::string(head) +
                                            "      - { keyspace: k, operations: [] }\n      - { operations: [ALL] }\n");
  CHECK_MSG(many.errors.size() == 2 && anyContains(many.errors, "constraints[0].operations") &&
                anyContains(many.errors, "constraints[1].keyspace"),
            joined(many.errors));
}

TEST(policy_validate_structs) {
  // The same checks apply to structs built in code (as the filter will from its proto).
  Authorization a;
  Policy& p = a.policies["p"];
  p.principals.push_back(Principal{StringMatcher::exact("r"), std::nullopt});
  Constraint c;
  c.keyspace = "ks";
  c.table = "t";
  c.operations = {Operation::Select};
  c.partition_key["id"] = ValueMatcher::of("1");
  p.constraints.push_back(c);
  CHECK(validate(a).empty());
  CHECK(PolicySnapshot::create(a) != nullptr);

  a.policies["p"].constraints[0].operations.clear();
  std::vector<std::string> errors;
  CHECK(PolicySnapshot::create(a, &errors) == nullptr);
  CHECK_MSG(anyContains(errors, "policies.p.constraints[0].operations"), joined(errors));

  CHECK(operationFromName("SELECT") == std::optional<Operation>(Operation::Select));
  CHECK(!operationFromName("select") && !operationFromName(""));
  CHECK((kAllOperations & operationBit(Operation::Describe)) != 0 &&
        (kAllOperations & operationBit(Operation::All)) == 0 && (kAllOperations & operationBit(Operation::None)) == 0);
}

TEST(policy_principal_matching) {
  const auto snapshot = policyFromYaml(R"(
policies:
  by-role:
    principals: [ { cql_role: { exact: app } } ]
    constraints: [ { keyspace: a, operations: [SELECT] } ]
  by-prefix:
    principals: [ { cql_role: { prefix: svc_ } } ]
    constraints: [ { keyspace: b, operations: [SELECT] } ]
  by-spiffe:
    principals: [ { authenticated: { principal_name: { prefix: "spiffe://prod/ns/x/" } } } ]
    constraints: [ { keyspace: c, operations: [SELECT] } ]
  both:
    principals: [ { cql_role: { exact: app }, authenticated: { principal_name: { exact: "spiffe://prod/ns/x/sa/y" } } } ]
    constraints: [ { keyspace: d, operations: [SELECT] } ]
  everyone:
    principals: [ { cql_role: { any: true } } ]
    constraints: [ { keyspace: e, operations: [SELECT] } ]
)");
  using Names = std::vector<std::string>;
  auto match = [&](std::optional<std::string> role, std::optional<std::string> peer) {
    return snapshot->matchingPolicies(ConnectionPrincipals{std::move(role), std::move(peer)});
  };
  CHECK(match("app", std::nullopt) == (Names{"by-role", "everyone"}));
  CHECK(match("App", std::nullopt) == (Names{"everyone"})); // exact, case-sensitive
  CHECK(match("svc_orders", std::nullopt) == (Names{"by-prefix", "everyone"}));
  CHECK(match("svc", std::nullopt) == (Names{"everyone"}));
  CHECK(match("other", "spiffe://prod/ns/x/sa/y") == (Names{"by-spiffe", "everyone"}));
  CHECK(match("app", "spiffe://prod/ns/x/sa/y") == (Names{"both", "by-role", "by-spiffe", "everyone"}));
  CHECK(match("app", "spiffe://prod/ns/x/sa/z") == (Names{"by-role", "by-spiffe", "everyone"}));
  // `any` matches a connection with no identity at all, so an "everyone" policy cannot be
  // escaped by not authenticating.
  CHECK(match(std::nullopt, std::nullopt) == (Names{"everyone"}));

  // Connections matched by the same policies share one PrincipalRules; others do not.
  const auto r1 = snapshot->rulesFor({std::string("app"), std::nullopt});
  const auto r2 = snapshot->rulesFor({std::string("app"), std::string("spiffe://elsewhere")});
  const auto r3 = snapshot->rulesFor({std::string("svc_a"), std::nullopt});
  const auto r4 = snapshot->rulesFor({std::string("svc_b"), std::nullopt});
  CHECK(r1 == r2 && r3 == r4 && r1 != r3 && r1->id() != r3->id());
  CHECK(r1->rules().size() == 2 && !r1->unrestricted());
}

TEST(policy_scope_selection) {
  const auto snapshot = policyFromYaml(R"(
policies:
  p:
    principals: [ { cql_role: { exact: r } } ]
    constraints:
      - { keyspace: "*", operations: [SELECT] }
      - { keyspace: ks, operations: [SELECT, INSERT] }
      - { keyspace: ks, table: t, operations: [UPDATE] }
      - { keyspace: ks, table: t, operations: [DELETE] }
  q:
    principals: [ { cql_role: { exact: r } } ]
    constraints:
      - { keyspace: ks, table: "*", operations: [DDL] }
)");
  const auto rules = snapshot->rulesFor({std::string("r"), std::nullopt});
  auto ops = [&](TargetLevel level, const char* ks, const char* table) {
    OperationMask m = 0;
    const auto* list = rules->applicable(level, ks, table);
    for (const Rule* r : list != nullptr ? *list : std::vector<const Rule*>{}) {
      m = static_cast<OperationMask>(m | r->operations);
    }
    return m;
  };
  const OperationMask sel = operationBit(Operation::Select), ins = operationBit(Operation::Insert),
                      upd = operationBit(Operation::Update), del = operationBit(Operation::Delete),
                      ddl = operationBit(Operation::Ddl);
  // The most specific scope with any constraint decides alone; within it, constraints of
  // all matching policies add up.
  CHECK(ops(TargetLevel::Table, "ks", "t") == (upd | del));
  CHECK(ops(TargetLevel::Table, "ks", "u") == (sel | ins | ddl));
  CHECK(ops(TargetLevel::Keyspace, "ks", "") == (sel | ins | ddl));
  CHECK(ops(TargetLevel::Table, "other", "t") == sel);
  CHECK(ops(TargetLevel::Global, "", "") == sel);
  CHECK(rules->constrainsOtherTable("ks", "u") && !rules->constrainsOtherTable("ks", "t") &&
        !rules->constrainsOtherTable("other", "u"));

  // Unrestricted: nothing at all under ALLOW, or only "*" constraints with an
  // unconditional ALL.
  CHECK(PolicySnapshot::allowAll()->rulesFor({})->unrestricted());
  CHECK(snapshot->rulesFor({std::string("someone-else"), std::nullopt})->unrestricted());
  const auto deny = policyFromYaml(R"(
default_action: DENY
policies:
  admin:
    principals: [ { cql_role: { exact: admin } } ]
    constraints: [ { keyspace: "*", operations: [ALL] } ]
  reader:
    principals: [ { cql_role: { exact: reader } } ]
    constraints: [ { keyspace: "*", operations: [SELECT] } ]
)");
  CHECK(deny->rulesFor({std::string("admin"), std::nullopt})->unrestricted());
  CHECK(!deny->rulesFor({std::string("reader"), std::nullopt})->unrestricted());
  CHECK(!deny->rulesFor({std::string("nobody"), std::nullopt})->unrestricted());
}
