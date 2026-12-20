// The threading model under load (run under ThreadSanitizer with `make test-tsan`):
// worker threads decide requests on their own connections while other threads swap the
// policy snapshot, change the schema and re-prepare statements.
#include <atomic>
#include <thread>

#include "helpers.h"

using namespace authz_test;

namespace {

const char kOrder[] = "11111111-1111-1111-1111-111111111111";

std::string tenantPolicy(const std::string& tenant) {
  return R"(
policies:
  tenant:
    principals: [ { cql_role: { exact: app } } ]
    constraints:
      - keyspace: orders
        table: line_items
        operations: [SELECT, INSERT]
        partition_key: { tenant_id: { exact: )" +
         tenant + R"( } }
        require_partition_key: true
  reader:
    principals: [ { cql_role: { exact: reader } } ]
    constraints: [ { keyspace: orders, operations: [SELECT] } ]
)";
}

Cluster makeCluster() {
  Cluster c;
  c.addTable("orders", "line_items",
             {{{"tenant_id", "text"}, {"order_id", "uuid"}, {"line", "int"}}, {"tenant_id", "order_id"}, ""});
  c.addTable("orders", "misc", {{{"k", "int"}}, {"k"}, ""});
  return c;
}

} // namespace

TEST(threads_policy_and_schema_swaps) {
  const Cluster cluster = makeCluster();
  const auto schema = cluster.schema();
  const auto acme = policyFromYaml(tenantPolicy("acme"));
  const auto globex = policyFromYaml(tenantPolicy("globex"));
  Engine engine(acme, schema);

  const std::string select = "SELECT * FROM line_items WHERE tenant_id = ? AND order_id = ?";
  const std::string insert = "INSERT INTO line_items (tenant_id, order_id, line) VALUES (?, ?, ?)";
  const auto prepared_select = cluster.prepare(select, "orders");
  const auto prepared_insert = cluster.prepare(insert, "orders");
  engine.onPrepared(select, "orders", prepared_select->prepared);
  engine.onPrepared(insert, "orders", prepared_insert->prepared);

  constexpr int kWorkers = 6;
  constexpr int kIterations = 3000;
  std::atomic<bool> stop{false};
  std::atomic<uint64_t> wrong{0}, decided{0}, allowed_acme{0}, allowed_globex{0};

  auto worker = [&](int seed) {
    ConnectionState app, reader, admin;
    app.setCqlRole(std::string("app"));
    app.setKeyspace("orders");
    reader.setCqlRole(std::string("reader"));
    reader.setKeyspace("orders");
    admin.setCqlRole(std::string("admin"));
    const Val order = uuid(kOrder);
    const char* tenants[] = {"acme", "globex", "evil"};
    for (int i = 0; i < kIterations; i++) {
      const std::string tenant = tenants[(i + seed) % 3];
      const bool evil = tenant == "evil";
      // EXECUTE
      Decision d = runExecute(engine, app, prepared_select->id, {text(tenant), order});
      // Whatever snapshot the request ran under, "evil" is in neither.
      wrong += (evil && d.allowed()) ? 1 : 0;
      wrong += (!d.allowed() && d.reason != Reason::KeyValueNotAllowed) ? 1 : 0;
      allowed_acme += (d.allowed() && tenant == "acme") ? 1 : 0;
      allowed_globex += (d.allowed() && tenant == "globex") ? 1 : 0;
      // QUERY with a literal (a different statement string per tenant)
      d = runQuery(engine, app, "SELECT * FROM line_items WHERE tenant_id = '" + tenant + "' AND order_id = " + kOrder);
      wrong += (evil && d.allowed()) ? 1 : 0;
      // BATCH: a prepared and an unprepared entry
      {
        const std::vector<Val> vals1 = {text("acme"), order, int32(1)}, vals2 = {text(tenant), order, int32(2)};
        const std::vector<Value> v1 = toValues(vals1), v2 = toValues(vals2);
        Batch b;
        BatchStatement s1, s2;
        s1.kind = 1;
        s1.id = asBytes(prepared_insert->id);
        s1.values = v1;
        s2.query = insert;
        s2.values = v2;
        b.statements = {s1, s2};
        d = engine.authorize(app, b);
        // acme + globex are never both allowed, acme + evil never.
        wrong += (tenant != "acme" && d.allowed()) ? 1 : 0;
      }
      // Principals whose rules are the same in both snapshots.
      wrong += runExecute(engine, reader, prepared_select->id, {text(tenant), order}).allowed() ? 0 : 1;
      wrong += runExecute(engine, reader, prepared_insert->id, {text(tenant), order, int32(1)}).allowed() ? 1 : 0;
      wrong += runQuery(engine, admin, "TRUNCATE orders.line_items").allowed() ? 0 : 1;
      // A table that comes and goes in the schema: allowed when known, schema_unknown when
      // not, never anything else.
      d = runQuery(engine, app, "SELECT * FROM flapping");
      wrong += (d.allowed() || d.reason == Reason::SchemaUnknown) ? 0 : 1;
      decided += 7;
    }
  };

  std::thread policy_swapper([&] {
    for (int i = 0; !stop.load(); i++) {
      engine.setPolicy(i % 2 == 0 ? globex : acme);
      std::this_thread::yield();
    }
  });
  std::thread schema_changer([&] {
    for (int i = 0; !stop.load(); i++) {
      if (i % 2 == 0) {
        schema->set("orders", "flapping", TableSchema{{{"k", ValueType::Int}}, ""});
      } else {
        schema->erase("orders", "flapping");
      }
      std::this_thread::yield();
    }
  });
  std::thread preparer([&] {
    // Drivers re-prepare all the time; every PREPARED result replaces the entry.
    for (int i = 0; !stop.load(); i++) {
      engine.onPrepared(i % 2 == 0 ? select : insert, "orders",
                        (i % 2 == 0 ? prepared_select : prepared_insert)->prepared);
      std::this_thread::yield();
    }
  });

  std::vector<std::thread> workers;
  for (int i = 0; i < kWorkers; i++) {
    workers.emplace_back(worker, i);
  }
  for (std::thread& t : workers) {
    t.join();
  }
  stop = true;
  policy_swapper.join();
  schema_changer.join();
  preparer.join();

  CHECK_EQ(wrong.load(), 0u);
  CHECK_EQ(decided.load(), static_cast<uint64_t>(kWorkers) * kIterations * 7);
  std::printf("  %llu decisions on %d threads during swaps; EXECUTE allowed for acme %llu times, for globex %llu times; "
              "%llu plans compiled\n",
              static_cast<unsigned long long>(decided.load()), kWorkers,
              static_cast<unsigned long long>(allowed_acme.load()),
              static_cast<unsigned long long>(allowed_globex.load()),
              static_cast<unsigned long long>(engine.stats().plans_compiled));

  // Once the swaps have stopped, every connection sees the final policy at its next request.
  engine.setPolicy(globex);
  ConnectionState app;
  app.setCqlRole(std::string("app"));
  app.setKeyspace("orders");
  CHECK(runExecute(engine, app, prepared_select->id, {text("globex"), uuid(kOrder)}).allowed());
  CHECK(!runExecute(engine, app, prepared_select->id, {text("acme"), uuid(kOrder)}).allowed());
  engine.setPolicy(acme);
  CHECK(runExecute(engine, app, prepared_select->id, {text("acme"), uuid(kOrder)}).allowed());
  CHECK(!runExecute(engine, app, prepared_select->id, {text("globex"), uuid(kOrder)}).allowed());
}

TEST(threads_shared_rules_and_plans) {
  // Many connections of the same principal, on many threads, share one PrincipalRules and
  // one plan per statement.
  const Cluster cluster = makeCluster();
  Engine engine(policyFromYaml(tenantPolicy("acme")), cluster.schema());
  const std::string select = "SELECT * FROM line_items WHERE tenant_id = ? AND order_id = ?";
  const auto prepared = cluster.prepare(select, "orders");
  engine.onPrepared(select, "orders", prepared->prepared);

  constexpr int kThreads = 8;
  std::vector<std::shared_ptr<const PrincipalRules>> rules(kThreads);
  std::atomic<uint64_t> wrong{0};
  std::vector<std::thread> threads;
  for (int t = 0; t < kThreads; t++) {
    threads.emplace_back([&, t] {
      for (int i = 0; i < 500; i++) {
        ConnectionState c; // a new connection each time
        c.setCqlRole(std::string("app"));
        c.setPeerPrincipal("spiffe://prod/ns/x/sa/" + std::to_string(t * 1000 + i));
        wrong += runExecute(engine, c, prepared->id, {text("acme"), uuid(kOrder)}).allowed() ? 0 : 1;
        wrong += runExecute(engine, c, prepared->id, {text("evil"), uuid(kOrder)}).allowed() ? 1 : 0;
        rules[t] = engine.rulesFor(c);
      }
    });
  }
  for (std::thread& t : threads) {
    t.join();
  }
  CHECK_EQ(wrong.load(), 0u);
  for (int t = 1; t < kThreads; t++) {
    CHECK(rules[t] == rules[0]);
  }
  // Threads that miss at the same moment may each build the plan once; never more than one
  // per thread.
  CHECK(engine.stats().plans_compiled >= 1 && engine.stats().plans_compiled <= static_cast<uint64_t>(kThreads));
}
