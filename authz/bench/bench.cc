// Micro-benchmark of the decision function (PLAN.md §5.1 cost model): what one request
// costs once its statement has been seen. `make bench`.
//
// The claims it is meant to show:
//   * a principal no policy constrains pays one atomic load;
//   * EXECUTE on a table with no partition-key policy pays one lookup: in the connection's
//     own table of recently used plans, or, the first time on a connection, in the shared
//     map (compare with the bare cache lookup printed first);
//   * EXECUTE on a constrained table additionally decodes the constrained key columns'
//     values and nothing else (compare with the analyzer's evaluatePartitionKey alone).
#include <chrono>
#include <cstdio>
#include <cstring>
#include <functional>
#include <thread>

#include "../test/helpers.h"

// test/helpers.h expects the test harness; the benchmark only needs this symbol.
std::string g_fixtures_dir;

using namespace authz_test;

namespace {

const char kOrder[] = "11111111-1111-1111-1111-111111111111";

const char kPolicy[] = R"(
policies:
  tenant:
    principals: [ { cql_role: { exact: app } } ]
    constraints:
      - keyspace: orders
        table: line_items
        operations: [SELECT, INSERT, UPDATE, DELETE]
        partition_key: { tenant_id: { exact: acme } }
        require_partition_key: true
      - keyspace: orders
        table: audit
        operations: [NONE]
)";

volatile uint64_t g_sink = 0;

double measure(const char* name, uint64_t iterations, const std::function<bool()>& fn) {
  for (uint64_t i = 0; i < iterations / 10 + 1; i++) {
    g_sink = g_sink + (fn() ? 1 : 0); // warm up: builds and caches the plan
  }
  const auto start = std::chrono::steady_clock::now();
  uint64_t yes = 0;
  for (uint64_t i = 0; i < iterations; i++) {
    yes += fn() ? 1 : 0;
  }
  const double ns = std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - start).count() /
                    static_cast<double>(iterations);
  g_sink = g_sink + yes;
  std::printf("  %-74s %8.1f ns/op  (%s)\n", name, ns, yes == iterations ? "allow" : yes == 0 ? "not allowed" : "mixed");
  return ns;
}

} // namespace

int main() {
  Cluster cluster;
  cluster.addTable("orders", "line_items",
                   {{{"tenant_id", "text"}, {"order_id", "uuid"}, {"line", "int"}, {"sku", "text"}, {"qty", "int"}},
                    {"tenant_id", "order_id"},
                    ""});
  cluster.addTable("orders", "users", {{{"id", "uuid"}, {"name", "text"}}, {"id"}, ""});
  const auto schema = cluster.schema();
  Engine engine(policyFromYaml(kPolicy), schema);

  const std::string select = "SELECT line, sku, qty FROM line_items WHERE tenant_id = ? AND order_id = ?";
  const std::string select_in = "SELECT * FROM line_items WHERE tenant_id IN (?, ?, ?) AND order_id = ?";
  const std::string insert = "INSERT INTO line_items (tenant_id, order_id, line, sku, qty) VALUES (?, ?, ?, ?, ?)";
  const std::string users = "SELECT * FROM users WHERE id = ?";
  const std::string literal = std::string("SELECT line, sku, qty FROM line_items WHERE tenant_id = 'acme' AND order_id = ") + kOrder;
  const auto p_select = cluster.prepare(select, "orders");
  const auto p_select_in = cluster.prepare(select_in, "orders");
  const auto p_insert = cluster.prepare(insert, "orders");
  const auto p_users = cluster.prepare(users, "orders");
  for (const auto* p : {&p_select, &p_select_in, &p_insert, &p_users}) {
    engine.onPrepared(p == &p_select ? select : p == &p_select_in ? select_in : p == &p_insert ? insert : users, "orders",
                      (*p)->prepared);
  }

  ConnectionState app, admin;
  app.setCqlRole(std::string("app"));
  app.setKeyspace("orders");
  admin.setCqlRole(std::string("admin"));
  admin.setKeyspace("orders");

  const std::vector<Val> acme_vals = {text("acme"), uuid(kOrder)};
  const std::vector<Val> evil_vals = {text("evil"), uuid(kOrder)};
  const std::vector<Value> v_acme = toValues(acme_vals), v_evil = toValues(evil_vals);
  const std::vector<Val> in_vals = {text("acme"), text("acme"), text("acme"), uuid(kOrder)};
  const std::vector<Value> v_in = toValues(in_vals);
  const std::vector<Val> insert_vals = {text("acme"), uuid(kOrder), int32(1), text("sku-1"), int32(3)};
  const std::vector<Value> v_insert = toValues(insert_vals);
  const std::vector<Val> user_vals = {uuid(kOrder)};
  const std::vector<Value> v_user = toValues(user_vals);

  auto execute = [](const std::string& id, const std::vector<Value>& values) {
    Execute e;
    e.id = asBytes(id);
    e.params.values = values;
    return e;
  };
  const Execute e_select = execute(p_select->id, v_acme), e_select_evil = execute(p_select->id, v_evil),
                e_in = execute(p_select_in->id, v_in), e_insert = execute(p_insert->id, v_insert),
                e_users = execute(p_users->id, v_user);
  const Query q_literal = Request::makeQuery(literal, {}, {});
  const Query q_bound = Request::makeQuery(select, v_acme, {});
  const Query q_users = Request::makeQuery(users, v_user, {});
  Batch batch;
  for (int i = 0; i < 10; i++) {
    BatchStatement s;
    s.kind = 1;
    s.id = asBytes(p_insert->id);
    s.values = v_insert;
    batch.statements.push_back(s);
  }

  const uint64_t n = 2000000;
  std::printf("authz micro-benchmark, single thread, %llu iterations each\n", static_cast<unsigned long long>(n));

  std::printf(" reference points\n");
  analyzer::PreparedCache reference_cache;
  reference_cache.put(asBytes(p_select->id), analyzer::makePreparedStatement(
                                                 std::make_shared<const analyzer::Analysis>(analyzer::analyze(select)),
                                                 p_select->prepared));
  measure("analyzer::PreparedCache::get (one sharded hash lookup)", n,
          [&] { return reference_cache.get(asBytes(p_select->id)) != nullptr; });
  const auto reference_ps = reference_cache.get(asBytes(p_select->id));
  measure("analyzer::evaluatePartitionKey, whole key (text + uuid)", n, [&] {
    return analyzer::evaluatePartitionKey(reference_ps->key, analyzer::BoundValues{v_acme, {}}).ok;
  });

  std::printf(" EXECUTE\n");
  measure("principal no policy mentions", n, [&] { return engine.authorize(admin, e_select).allowed(); });
  const double no_pk = measure("constrained principal, table with no partition-key policy", n,
                               [&] { return engine.authorize(app, e_users).allowed(); });
  const double constrained = measure("constrained table, tenant_id = ? AND order_id = ?", n,
                                     [&] { return engine.authorize(app, e_select).allowed(); });
  measure("constrained table, INSERT with 5 values (2 key columns)", n,
          [&] { return engine.authorize(app, e_insert).allowed(); });
  measure("constrained table, tenant_id IN (?, ?, ?)", n, [&] { return engine.authorize(app, e_in).allowed(); });
  measure("constrained table, denied (builds the error message)", n,
          [&] { return engine.authorize(app, e_select_evil).allowed(); });
  measure("unknown prepared id -> UNPREPARED", n, [&] {
    Execute e;
    e.id = asBytes(std::string_view("0123456789abcdef"));
    return engine.authorize(app, e).allowed();
  });

  std::printf(" QUERY (statement string seen before)\n");
  measure("table with no partition-key policy, bound value", n, [&] { return engine.authorize(app, q_users).allowed(); });
  measure("constrained table, key as literals (decided when first seen)", n,
          [&] { return engine.authorize(app, q_literal).allowed(); });
  measure("constrained table, key as bound values", n, [&] { return engine.authorize(app, q_bound).allowed(); });

  std::printf(" BATCH\n");
  measure("10 prepared INSERTs on the constrained table", n / 10, [&] { return engine.authorize(app, batch).allowed(); });

  std::printf(" first use of a statement (per statement, per principal rules)\n");
  const auto rules = engine.rulesFor(app);
  const analyzer::Analysis analysis = analyzer::analyze(select);
  measure("analyzer::analyze of the SELECT", n / 10, [&] { return analyzer::analyze(select).parseable; });
  measure("authz::compile of its plan", n / 10, [&] {
    CompileContext ctx{*rules};
    ctx.keyspace = "orders";
    ctx.schema = schema.get();
    return compile(analysis, ctx)->outcome == StatementPlan::Outcome::Evaluate;
  });

  std::printf(" %d threads sharing the engine, EXECUTE on the constrained table\n", 4);
  {
    std::vector<std::thread> threads;
    std::vector<double> per_thread(4);
    for (int t = 0; t < 4; t++) {
      threads.emplace_back([&, t] {
        ConnectionState c;
        c.setCqlRole(std::string("app"));
        c.setKeyspace("orders");
        const auto start = std::chrono::steady_clock::now();
        uint64_t yes = 0;
        for (uint64_t i = 0; i < n; i++) {
          yes += engine.authorize(c, e_select).allowed() ? 1 : 0;
        }
        per_thread[t] = std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - start).count() /
                        static_cast<double>(n);
        g_sink = g_sink + yes;
      });
    }
    double sum = 0;
    for (int t = 0; t < 4; t++) {
      threads[t].join();
      sum += per_thread[t];
    }
    std::printf("  %-74s %8.1f ns/op  per thread, mean\n", "same prepared statement on every thread (worst case: one shard)",
                sum / 4);
  }
  std::printf(" plans compiled in total: %llu\n", static_cast<unsigned long long>(engine.stats().plans_compiled));
  std::printf(" decoding the key costs %.1f ns on top of the %.1f ns lookup path\n", constrained - no_pk, no_pk);
  return 0;
}
