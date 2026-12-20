// The adapter to the policy engine's SchemaSource (src/cql_schema/authz_source.h): what it
// hands over, what it withholds, and the engine's view rules driven from the cache.
#ifdef CQL_SCHEMA_WITH_AUTHZ

#include "cql_authz/config.h"
#include "cql_authz/engine.h"
#include "cql_schema/authz_source.h"
#include "cql_schema/tracker.h"
#include "test.h"

using namespace cql;
using namespace cql::schema;
using analyzer::ValueType;

namespace {

Scan columns(SchemaCache& cache, Scope scope, std::vector<Scan::ColumnRow> rows) {
  Scan s;
  s.source = Source::Columns;
  s.scope = std::move(scope);
  s.ticket = cache.ticket();
  s.columns = std::move(rows);
  return s;
}
Scan names(SchemaCache& cache, Source source, Scope scope, std::vector<Scan::NameRow> rows) {
  Scan s;
  s.source = source;
  s.scope = std::move(scope);
  s.ticket = cache.ticket();
  s.names = std::move(rows);
  return s;
}
SchemaChange change(const char* type, const char* name) {
  SchemaChange c;
  c.change_type = type;
  c.target = "TABLE";
  c.keyspace = "orders";
  c.name = name;
  return c;
}

} // namespace

TEST(authz_source_hands_over_only_what_is_fully_known) {
  auto cache = std::make_shared<SchemaCache>();
  const AuthzSchemaSource source(cache);
  const authz::SchemaSource& s = source;
  CHECK(s.table("orders", "line_items") == nullptr);
  uint64_t v = s.version();

  // Listed as a table, columns not read yet: not known.
  cache->apply(names(*cache, Source::Tables, {}, {{"orders", "line_items", ""}}));
  CHECK(s.table("orders", "line_items") == nullptr);
  CHECK(s.version() != v);
  // Columns read, kind not confirmed (a second cache, columns first): not known either,
  // because a non-null answer without base_table tells the engine "not a view".
  auto other = std::make_shared<SchemaCache>();
  const AuthzSchemaSource other_source(other);
  other->apply(columns(*other, {}, {{"orders", "line_items", "tenant_id", "text", true, 0, false}}));
  CHECK(other->find("orders", "line_items").hasKey());
  CHECK(other_source.table("orders", "line_items") == nullptr);

  // Both: the key in order, with the analyzer's types.
  v = s.version();
  cache->apply(columns(*cache, {},
                       {{"orders", "line_items", "order_id", "uuid", true, 1, false},
                        {"orders", "line_items", "tenant_id", "text", true, 0, false},
                        {"orders", "line_items", "line", "int", false, 0, false},
                        {"orders", "by_sku", "sku", "text", true, 0, false},
                        {"orders", "odd", "k1", "frozen<list<int>>", true, 0, false},
                        {"orders", "odd", "k2", "timeuuid", true, 1, false},
                        {"orders", "odd", "k3", "\"text\"", true, 2, false}}));
  CHECK(s.version() != v);
  auto t = s.table("orders", "line_items");
  CHECK(t && t->base_table.empty() && t->partition_key.size() == 2);
  CHECK(t && t->partition_key[0].name == "tenant_id" && t->partition_key[0].type == ValueType::Text);
  CHECK(t && t->partition_key[1].name == "order_id" && t->partition_key[1].type == ValueType::Uuid);
  // by_sku and odd have columns but no kind yet.
  CHECK(s.table("orders", "by_sku") == nullptr && s.table("orders", "odd") == nullptr);
  cache->apply(names(*cache, Source::Views, {}, {{"orders", "by_sku", "line_items"}}));
  cache->apply(names(*cache, Source::Tables, {}, {{"orders", "line_items", ""}, {"orders", "odd", ""}}));
  t = s.table("orders", "by_sku");
  CHECK(t && t->base_table == "line_items" && t->partition_key.size() == 1 && t->partition_key[0].name == "sku");
  // Types the analyzer cannot compare are passed as Unsupported, not hidden; a UDT that is
  // named like a native type is not that native type.
  t = s.table("orders", "odd");
  CHECK(t && t->partition_key.size() == 3 && t->partition_key[0].type == ValueType::Unsupported &&
        t->partition_key[1].type == ValueType::TimeUuid && t->partition_key[2].type == ValueType::Unsupported);
  // Absent and unknown keyspaces.
  CHECK(s.table("orders", "nope") == nullptr && s.table("nowhere", "t") == nullptr);

  // version() does not move when nothing changes, and moves with every invalidation.
  v = s.version();
  cache->apply(names(*cache, Source::Views, {}, {{"orders", "by_sku", "line_items"}}));
  CHECK_EQ(s.version(), v);
  cache->onSchemaChange(change("UPDATED", "line_items"));
  CHECK(s.version() != v);
  CHECK(s.table("orders", "line_items") == nullptr);
  CHECK(s.table("orders", "by_sku") == nullptr); // views of an altered table go with it
  CHECK(s.table("orders", "odd") != nullptr);

  // A partition key seen only in a PREPARED result.
  PreparedKey key;
  key.keyspace = "orders";
  key.table = "line_items";
  key.partition_key = {{"tenant_id", *parseCqlType("text"), false}, {"order_id", *parseCqlType("uuid"), false}};
  cache->learnPrepared(key, cache->ticket()); // from a SELECT: could be a view
  CHECK(cache->find("orders", "line_items").hasKey() && s.table("orders", "line_items") == nullptr);
  key.written = true;                          // from an INSERT: a table
  cache->learnPrepared(key, cache->ticket());
  t = s.table("orders", "line_items");
  CHECK(t && t->partition_key.size() == 2 && t->base_table.empty());
  AuthzSourceOptions strict;
  strict.accept_prepared_keys = false;
  CHECK(AuthzSchemaSource(cache, strict).table("orders", "line_items") == nullptr);
  CHECK(AuthzSchemaSource(cache, strict).table("orders", "odd") != nullptr);
}

// A page of a schema read, or a read that did not cover the table, never reaches the engine
// as a key.
TEST(authz_source_never_a_partial_key) {
  auto cache = std::make_shared<SchemaCache>();
  const AuthzSchemaSource source(cache);
  cache->apply(names(*cache, Source::Tables, {}, {{"orders", "line_items", ""}}));
  // Only the second key column arrived (as if the first were on a page never fetched and
  // the tracker had passed the rows on regardless): no key.
  cache->apply(columns(*cache, {std::string("orders"), std::string("line_items")},
                       {{"orders", "line_items", "order_id", "uuid", true, 1, false}}));
  CHECK(source.table("orders", "line_items") == nullptr);
  // A read scoped to another table says nothing about this one.
  cache->apply(columns(*cache, {std::string("orders"), std::string("other")},
                       {{"orders", "other", "k", "int", true, 0, false}}));
  CHECK(source.table("orders", "line_items") == nullptr);
  cache->apply(columns(*cache, {std::string("orders"), std::string("line_items")},
                       {{"orders", "line_items", "order_id", "uuid", true, 1, false},
                        {"orders", "line_items", "tenant_id", "text", true, 0, false}}));
  CHECK(source.table("orders", "line_items") != nullptr);
}

// The engine's materialized-view rules, with the cache as its only schema source.
TEST(authz_source_engine_views) {
  using namespace cql::authz;
  const LoadResult loaded = loadAuthorization(R"(
default_action: ALLOW
policies:
  tenant-acme:
    principals:
      - cql_role: { exact: svc }
    constraints:
      - keyspace: orders
        table: line_items
        operations: [SELECT, INSERT, UPDATE, DELETE]
        partition_key:
          tenant_id: { exact: acme }
        require_partition_key: true
)");
  CHECK_MSG(loaded.ok(), (loaded.errors.empty() ? std::string() : loaded.errors[0]));
  const auto policy = PolicySnapshot::create(loaded.authorization, nullptr);
  CHECK(policy != nullptr);
  if (!policy) {
    return;
  }
  auto cache = std::make_shared<SchemaCache>();
  Engine engine(policy, std::make_shared<AuthzSchemaSource>(cache));
  ConnectionState conn;
  conn.setCqlRole("svc");
  conn.setKeyspace("orders");
  const auto decide = [&](const std::string& cql) {
    Query q;
    q.query = cql;
    q.params.consistency = 1;
    return engine.authorize(conn, q);
  };
  const std::string order = "11111111-2222-3333-4444-555555555555";
  const std::string through_view = "SELECT * FROM by_sku WHERE sku = 'x'";
  const std::string pinned = "SELECT * FROM by_sku WHERE sku = 'x' AND tenant_id = 'acme' AND order_id = " + order;
  const std::string pinned_evil = "SELECT * FROM by_sku WHERE sku = 'x' AND tenant_id = 'evil' AND order_id = " + order;

  // Nothing learned yet: the view could be anything, so reading through it is refused.
  Decision d = decide(through_view);
  CHECK_MSG(!d.allowed() && d.reason == Reason::SchemaUnknown, reasonName(d.reason));

  // A driver starts up and reads columns, tables and views (in that order of arrival).
  cache->apply(columns(*cache, {},
                       {{"orders", "line_items", "tenant_id", "text", true, 0, false},
                        {"orders", "line_items", "order_id", "uuid", true, 1, false},
                        {"orders", "by_sku", "sku", "text", true, 0, false},
                        {"orders", "by_sku", "tenant_id", "text", false, 0, false},
                        {"orders", "by_sku", "order_id", "uuid", false, 1, false},
                        {"orders", "skus", "sku", "text", true, 0, false}}));
  // Columns alone: by_sku has a key but could still be a view of anything.
  d = decide(through_view);
  CHECK_MSG(!d.allowed() && d.reason == Reason::SchemaUnknown, reasonName(d.reason));
  d = decide("SELECT * FROM skus WHERE sku = 'x'");
  CHECK_MSG(!d.allowed() && d.reason == Reason::SchemaUnknown, reasonName(d.reason));
  cache->apply(names(*cache, Source::Tables, {}, {{"orders", "line_items", ""}, {"orders", "skus", ""}}));
  // `skus` is now known to be a table, hence not a view of line_items: no constraint, allowed.
  d = decide("SELECT * FROM skus WHERE sku = 'x'");
  CHECK_MSG(d.allowed(), reasonName(d.reason));
  d = decide(through_view);
  CHECK_MSG(!d.allowed() && d.reason == Reason::SchemaUnknown, reasonName(d.reason));
  cache->apply(names(*cache, Source::Views, {}, {{"orders", "by_sku", "line_items"}}));
  // Known to be a view of line_items: the base table's key must be pinned to allowed values.
  d = decide(through_view);
  CHECK_MSG(!d.allowed() && d.reason != Reason::SchemaUnknown, reasonName(d.reason));
  d = decide(pinned_evil);
  CHECK_MSG(!d.allowed(), reasonName(d.reason));
  d = decide(pinned);
  CHECK_MSG(d.allowed(), reasonName(d.reason));

  // The view is dropped and a table of the same name created; until someone reads the
  // schema again the name is unknown, then it is a plain table.
  cache->onSchemaChange(change("DROPPED", "by_sku"));
  cache->onSchemaChange(change("CREATED", "by_sku"));
  d = decide(pinned);
  CHECK_MSG(!d.allowed() && d.reason == Reason::SchemaUnknown, reasonName(d.reason));
  const Scope one = {std::string("orders"), std::string("by_sku")};
  cache->apply(columns(*cache, one, {{"orders", "by_sku", "sku", "text", true, 0, false}}));
  cache->apply(names(*cache, Source::Tables, one, {{"orders", "by_sku", ""}}));
  cache->apply(names(*cache, Source::Views, one, {}));
  d = decide(through_view);
  CHECK_MSG(d.allowed(), reasonName(d.reason));
}

#endif // CQL_SCHEMA_WITH_AUTHZ
