// "Is the partition key fully restricted, and to which values": the pitfalls of PLAN.md
// §5.3, end to end from statement text and bound values to canonical key values.
#include <string>

#include "cql_analyzer/cache.h"
#include "cql_analyzer/partition_key.h"
#include "test.h"

using namespace cql;
using namespace cql::analyzer;

namespace {

const std::vector<KeyColumn> kTenant = {{"tenant_id", ValueType::Text}};
const std::vector<KeyColumn> kTenantOrder = {{"tenant_id", ValueType::Text}, {"order_id", ValueType::Int}};

Buffer text(std::string_view s) { return Buffer(s.begin(), s.end()); }
Buffer int32(int32_t v) {
  Buffer b;
  putI32(b, v);
  return b;
}
Buffer listOf(const std::vector<Buffer>& items) {
  Buffer b;
  putI32(b, static_cast<int32_t>(items.size()));
  for (const Buffer& i : items) {
    putValue(b, Value::of(i));
  }
  return b;
}

// Renders the outcome: "tenant_id=[acme|initech] order_id=[1]" or "DENY: <reason>".
std::string keys(const char* cql, const std::vector<KeyColumn>& pk, const std::vector<Value>& values = {},
                 const std::vector<std::string_view>& names = {}) {
  const Analysis a = analyze(cql);
  if (!a.parseable) {
    return "UNPARSEABLE";
  }
  std::string out;
  for (const Statement& s : a) {
    const KeyRestriction r = restrictPartitionKey(s, pk);
    const KeyValues v = evaluatePartitionKey(r, BoundValues{values, names});
    if (!out.empty()) {
      out += " ; ";
    }
    if (!v.ok) {
      out += "DENY: " + v.reason;
      continue;
    }
    for (size_t i = 0; i < v.columns.size(); i++) {
      out += (i ? " " : "") + pk[i].name + "=[";
      for (size_t j = 0; j < v.columns[i].size(); j++) {
        const CanonicalValue& c = v.columns[i][j];
        out += (j ? "|" : "");
        if (c.cls == CanonicalValue::Class::Text) {
          out += c.bytes;
        } else {
          out += toString(c);
        }
      }
      out += "]";
    }
  }
  return out;
}

bool denied(const std::string& outcome) { return outcome.rfind("DENY", 0) == 0 || outcome == "UNPARSEABLE"; }

} // namespace

TEST(key_literals_and_markers) {
  CHECK_EQ(keys("SELECT * FROM t WHERE tenant_id = 'acme'", kTenant), "tenant_id=[acme]");
  CHECK_EQ(keys("SELECT * FROM t WHERE tenant_id = 'acme' AND c > 5 ORDER BY c LIMIT 3", kTenant), "tenant_id=[acme]");
  const Buffer acme = text("acme"), evil = text("evil"), one = int32(1), two = int32(2);
  CHECK_EQ(keys("SELECT * FROM t WHERE tenant_id = ?", kTenant, {Value::of(acme)}), "tenant_id=[acme]");
  CHECK_EQ(keys("SELECT * FROM t WHERE tenant_id = :t", kTenant, {Value::of(acme)}), "tenant_id=[acme]");
  // the key marker is not the first marker
  CHECK_EQ(keys("SELECT ?, f(?) FROM t WHERE c = ? AND tenant_id = ? LIMIT ?", kTenant,
                {Value::of(evil), Value::of(evil), Value::of(evil), Value::of(acme), Value::of(one)}),
           "tenant_id=[acme]");
  CHECK_EQ(keys("UPDATE t USING TTL ? SET v = ? WHERE tenant_id = ? IF v = ?", kTenant,
                {Value::of(one), Value::of(evil), Value::of(acme), Value::of(evil)}),
           "tenant_id=[acme]");
  CHECK_EQ(keys("INSERT INTO t (v, tenant_id, w) VALUES (?, ?, ?)", kTenant,
                {Value::of(evil), Value::of(acme), Value::of(evil)}),
           "tenant_id=[acme]");
  CHECK_EQ(keys("INSERT INTO t (tenant_id, v) VALUES ('acme', ?)", kTenant, {Value::of(evil)}), "tenant_id=[acme]");
  CHECK_EQ(keys("DELETE FROM t WHERE tenant_id = 'acme' AND c = ?", kTenant, {Value::of(evil)}), "tenant_id=[acme]");
  // composite key, mixed literal and marker, any order
  CHECK_EQ(keys("SELECT * FROM t WHERE order_id = ? AND tenant_id = 'acme'", kTenantOrder, {Value::of(two)}),
           "tenant_id=[acme] order_id=[int:02]");
  CHECK_EQ(keys("SELECT * FROM t WHERE order_id = 2 AND tenant_id = ?", kTenantOrder, {Value::of(acme)}),
           "tenant_id=[acme] order_id=[int:02]");
  // quoted column names are case-sensitive: "Tenant_Id" is another column
  CHECK(denied(keys("SELECT * FROM t WHERE \"Tenant_Id\" = 'acme'", kTenant)));
  CHECK_EQ(keys("SELECT * FROM t WHERE TENANT_ID = 'acme'", kTenant), "tenant_id=[acme]");
  CHECK_EQ(keys("SELECT * FROM t WHERE \"tenant_id\" = 'acme'", kTenant), "tenant_id=[acme]");
}

TEST(key_in_lists) {
  const Buffer acme = text("acme"), evil = text("evil"), one = int32(1);
  CHECK_EQ(keys("SELECT * FROM t WHERE tenant_id IN ('acme', 'initech')", kTenant), "tenant_id=[acme|initech]");
  // every value of the list is reported: the policy must accept all of them
  CHECK_EQ(keys("SELECT * FROM t WHERE tenant_id IN ('acme', 'evil')", kTenant), "tenant_id=[acme|evil]");
  CHECK_EQ(keys("SELECT * FROM t WHERE tenant_id IN (?, ?)", kTenant, {Value::of(evil), Value::of(acme)}),
           "tenant_id=[evil|acme]");
  CHECK_EQ(keys("SELECT * FROM t WHERE tenant_id IN ('acme', ?)", kTenant, {Value::of(evil)}), "tenant_id=[acme|evil]");
  const Buffer list = listOf({acme, evil});
  CHECK_EQ(keys("SELECT * FROM t WHERE tenant_id IN ?", kTenant, {Value::of(list)}), "tenant_id=[acme|evil]");
  CHECK_EQ(keys("SELECT * FROM t WHERE tenant_id IN :ts", kTenant, {Value::of(list)}), "tenant_id=[acme|evil]");
  CHECK_EQ(keys("SELECT * FROM t WHERE tenant_id IN ()", kTenant), "tenant_id=[]");
  const Buffer empty_list = listOf({});
  CHECK_EQ(keys("SELECT * FROM t WHERE tenant_id IN ?", kTenant, {Value::of(empty_list)}), "tenant_id=[]");
  CHECK_EQ(keys("SELECT * FROM t WHERE tenant_id = 'acme' AND order_id IN (1, 2, ?)", kTenantOrder, {Value::of(one)}),
           "tenant_id=[acme] order_id=[int:01|int:02|int:01]");
  // a list bound to IN ? that is not a well-formed list<text>
  CHECK(denied(keys("SELECT * FROM t WHERE tenant_id IN ?", kTenant, {Value::of(acme)})));
  CHECK(denied(keys("SELECT * FROM t WHERE tenant_id IN ?", kTenant, {Value::null()})));
  // an IN list with something other than values
  CHECK(denied(keys("SELECT * FROM t WHERE tenant_id IN ('acme', lower('EVIL'))", kTenant)));
  // multi-column IN never restricts the partition key
  CHECK(denied(keys("SELECT * FROM t WHERE (tenant_id, order_id) IN (('acme', 1))", kTenantOrder)));
  CHECK(denied(keys("SELECT * FROM t WHERE (tenant_id) = ('acme')", kTenant)));
  // the same column restricted twice: all values count
  CHECK_EQ(keys("SELECT * FROM t WHERE tenant_id = 'acme' AND tenant_id = 'evil'", kTenant), "tenant_id=[acme|evil]");
  CHECK_EQ(keys("SELECT * FROM t WHERE tenant_id = 'acme' AND tenant_id IN ('acme', 'evil')", kTenant),
           "tenant_id=[acme|acme|evil]");
  CHECK(denied(keys("SELECT * FROM t WHERE tenant_id = 'acme' AND tenant_id IN ?", kTenant, {Value::of(list)})));
  CHECK(denied(keys("SELECT * FROM t WHERE tenant_id IN ? AND tenant_id = 'acme'", kTenant, {Value::of(list)})));
  CHECK(denied(keys("SELECT * FROM t WHERE tenant_id = 'acme' AND tenant_id > 'a'", kTenant)));
}

TEST(key_not_restricted) {
  const Buffer acme = text("acme"), one = int32(1);
  for (const char* cql : {
           "SELECT * FROM t",
           "SELECT * FROM t LIMIT 10",
           "SELECT * FROM t WHERE c = 1 ALLOW FILTERING",
           "SELECT * FROM t WHERE email = 'a@b' ",                      // index / SAI query
           "SELECT * FROM t WHERE v > 5 ALLOW FILTERING",
           "SELECT * FROM t WHERE token(tenant_id) > 0",
           "SELECT * FROM t WHERE token(tenant_id) = token('acme')",
           "SELECT * FROM t WHERE token(tenant_id) >= ? AND token(tenant_id) < ?",
           "SELECT * FROM t WHERE tenant_id > 'acme'",
           "SELECT * FROM t WHERE tenant_id >= 'acme' AND tenant_id <= 'acme'",
           "SELECT * FROM t WHERE tenant_id != 'evil'",
           "SELECT * FROM t WHERE tenant_id LIKE 'ac%'",
           "SELECT * FROM t WHERE tenant_id IS NOT NULL",
           "SELECT * FROM t WHERE tenant_id CONTAINS 'acme'",
           "SELECT * FROM t WHERE tenant_id['x'] = 'acme'",
           "SELECT * FROM t WHERE expr(idx, 'tenant_id:acme')",
           "SELECT * FROM t WHERE tenant_id = lower('ACME')",
           "SELECT * FROM t WHERE tenant_id = (text) 'acme'",
           "SELECT * FROM t WHERE tenant_id = null",
           "SELECT * FROM t ORDER BY v ANN OF [1.0, 2.0] LIMIT 3",
           "SELECT DISTINCT tenant_id FROM t",
           "SELECT 'acme' AS tenant_id FROM t",
           "UPDATE t SET tenant_id = 'acme' WHERE c = 1",
           "UPDATE t SET v = 1 WHERE c = 1 IF tenant_id = 'acme'",
           "INSERT INTO t (c, v) VALUES (1, 2)",
           "INSERT INTO t (tenant_id) VALUES (now())",
           "INSERT INTO t JSON '{\"v\": \"acme\"}'",
           "INSERT INTO t JSON '[\"tenant_id\", \"acme\"]'",
           "INSERT INTO t JSON :doc", // the bound values are not documents
           "TRUNCATE t",
           "DROP TABLE t",
       }) {
    CHECK_MSG(denied(keys(cql, kTenant, {Value::of(acme), Value::of(acme)})), cql);
  }
  // only part of a composite key
  CHECK(denied(keys("SELECT * FROM t WHERE tenant_id = 'acme'", kTenantOrder)));
  CHECK(denied(keys("SELECT * FROM t WHERE order_id = 1", kTenantOrder)));
  CHECK(denied(keys("SELECT * FROM t WHERE tenant_id = 'acme' AND order_id > 1", kTenantOrder)));
  CHECK(denied(keys("SELECT * FROM t WHERE tenant_id = 'acme' AND token(tenant_id, order_id) > 1", kTenantOrder)));
  // no key columns known
  CHECK(denied(keys("SELECT * FROM t WHERE tenant_id = 'acme'", {})));
  // flags are there for the policy to look at
  const Analysis a = analyze("SELECT * FROM t WHERE tenant_id = 'acme' AND v > 5 ALLOW FILTERING");
  CHECK(a.parseable && a.statement.allow_filtering);
  CHECK_EQ(keys("SELECT * FROM t WHERE tenant_id = 'acme' AND v > 5 ALLOW FILTERING", kTenant), "tenant_id=[acme]");
  (void)one;
}

TEST(key_bound_value_problems) {
  const Buffer acme = text("acme"), one = int32(1), three = {0, 0, 1};
  const char* q = "SELECT * FROM t WHERE tenant_id = ? AND order_id = ?";
  CHECK_EQ(keys(q, kTenantOrder, {Value::of(acme), Value::of(one)}), "tenant_id=[acme] order_id=[int:01]");
  CHECK(denied(keys(q, kTenantOrder, {Value::of(acme)})));                      // too few values
  CHECK(denied(keys(q, kTenantOrder, {})));
  CHECK(denied(keys(q, kTenantOrder, {Value::of(acme), Value::null()})));       // null
  CHECK(denied(keys(q, kTenantOrder, {Value::of(acme), Value::unset()})));      // unset
  CHECK(denied(keys(q, kTenantOrder, {Value::of(acme), Value::of(three)})));    // not an int
  CHECK(denied(keys("SELECT * FROM t WHERE tenant_id = 5", kTenant)));          // literal of the wrong kind
  CHECK(denied(keys("SELECT * FROM t WHERE tenant_id = 'a' AND order_id = 'x'", kTenantOrder)));
  CHECK(denied(keys("SELECT * FROM t WHERE tenant_id = 'a' AND order_id = 99999999999", kTenantOrder)));
  const std::vector<KeyColumn> odd = {{"tenant_id", ValueType::Unsupported}};
  CHECK(denied(keys("SELECT * FROM t WHERE tenant_id = 'acme'", odd)));

  // QUERY with names for values
  CHECK_EQ(keys("SELECT * FROM t WHERE tenant_id = :t AND order_id = :o", kTenantOrder,
                {Value::of(one), Value::of(acme)}, {"o", "t"}),
           "tenant_id=[acme] order_id=[int:01]");
  // a '?' marker takes the name of its column
  CHECK_EQ(keys(q, kTenantOrder, {Value::of(one), Value::of(acme)}, {"order_id", "tenant_id"}),
           "tenant_id=[acme] order_id=[int:01]");
  const Buffer list = listOf({acme});
  CHECK_EQ(keys("SELECT * FROM t WHERE tenant_id IN ?", kTenant, {Value::of(list)}, {"in(tenant_id)"}), "tenant_id=[acme]");
  CHECK(denied(keys("SELECT * FROM t WHERE tenant_id = :t", kTenant, {Value::of(acme)}, {"x"})));        // no such name
  CHECK(denied(keys("SELECT * FROM t WHERE tenant_id = :t", kTenant, {Value::of(acme), Value::of(acme)}, {"t", "t"})));
  CHECK(denied(keys("SELECT * FROM t WHERE tenant_id = :t", kTenant, {Value::of(acme), Value::of(acme)}, {"t"})));
  CHECK(denied(keys("SELECT * FROM t WHERE tenant_id = :T", kTenant, {Value::of(acme)}, {"T"})));        // :T folds to t
  CHECK_EQ(keys("SELECT * FROM t WHERE tenant_id = :\"T\"", kTenant, {Value::of(acme)}, {"T"}), "tenant_id=[acme]");
}

TEST(key_batches) {
  const Buffer acme = text("acme"), evil = text("evil");
  // every statement is evaluated; one bad statement shows up as a denial
  CHECK_EQ(keys("BEGIN BATCH INSERT INTO a (tenant_id) VALUES ('acme'); UPDATE b SET v = 1 WHERE tenant_id = ?; "
                "DELETE FROM c WHERE tenant_id IN ('acme', ?) APPLY BATCH",
                kTenant, {Value::of(acme), Value::of(evil)}),
           "tenant_id=[acme] ; tenant_id=[acme] ; tenant_id=[acme|evil]");
  const std::string mixed = keys("BEGIN BATCH INSERT INTO a (tenant_id) VALUES ('acme'); "
                                 "DELETE FROM a WHERE c = 1 APPLY BATCH",
                                 kTenant);
  CHECK(mixed.find("tenant_id=[acme] ; DENY") == 0);
  // the tables of a batch are all reported
  const Analysis a = analyze("BEGIN BATCH INSERT INTO a (k) VALUES (1); INSERT INTO ks.b (k) VALUES (2); "
                             "UPDATE \"C\" SET v = 1 WHERE k = 3 APPLY BATCH");
  CHECK(a.parseable && a.statement_count == 3);
  if (a.statement_count == 3) {
    CHECK(a.children[0].table == "a" && !a.children[0].keyspace);
    CHECK(a.children[1].table == "b" && a.children[1].keyspace == std::optional<std::string>("ks"));
    CHECK(a.children[2].table == "C");
  }
}

// Cassandra's pk_indexes: one entry per key column, pointing at the LAST marker bound to
// that column. Using it as "the positions to check" would miss earlier markers of an IN.
TEST(key_from_prepared_metadata) {
  auto spec = [](std::string_view name, uint16_t type) {
    ColumnSpec c;
    c.name = name;
    c.type.id = type;
    return c;
  };
  const Buffer acme = text("acme"), evil = text("evil"), one = int32(1);
  {
    const auto a = std::make_shared<const Analysis>(analyze("SELECT * FROM t WHERE tenant_id IN (?, ?) AND order_id = ?"));
    Prepared p;
    p.metadata.columns = {spec("tenant_id", 0x000D), spec("tenant_id", 0x000D), spec("order_id", 0x0009)};
    p.metadata.pk_indexes = {1, 2}; // what Cassandra sends for this statement
    const auto ps = makePreparedStatement(a, p);
    CHECK(ps->partition_key.size() == 2);
    CHECK(ps->key.restricted);
    const std::vector<Value> values = {Value::of(evil), Value::of(acme), Value::of(one)};
    const KeyValues v = evaluatePartitionKey(ps->key, BoundValues{values, {}});
    CHECK(v.ok && v.columns.size() == 2);
    // both markers of the IN list are checked, not only position 1
    CHECK(v.ok && v.columns[0].size() == 2 && v.columns[0][0].bytes == "evil" && v.columns[0][1].bytes == "acme");
    CHECK(ps->bind_columns.size() == 3 && ps->bind_columns[2].type == ValueType::Int);
  }
  {
    // named markers: the spec carries the marker name, the column comes from the analysis
    const auto a = std::make_shared<const Analysis>(analyze("INSERT INTO t (v, tenant_id) VALUES (:a, :b)"));
    Prepared p;
    p.metadata.columns = {spec("a", 0x000D), spec("b", 0x000D)};
    p.metadata.pk_indexes = {1};
    const auto ps = makePreparedStatement(a, p);
    CHECK(ps->partition_key.size() == 1 && ps->partition_key[0].name == "tenant_id" &&
          ps->partition_key[0].type == ValueType::Text);
    CHECK(ps->key.restricted);
  }
  {
    // no pk_indexes (literal key, IN ?, v3): nothing is learned, the schema must supply it
    const auto a = std::make_shared<const Analysis>(analyze("SELECT * FROM t WHERE tenant_id = 'acme' AND c = ?"));
    Prepared p;
    p.metadata.columns = {spec("c", 0x0009)};
    const auto ps = makePreparedStatement(a, p);
    CHECK(ps->partition_key.empty() && !ps->key.restricted);
    CHECK(!evaluatePartitionKey(ps->key, BoundValues{}).ok);
  }
  {
    // inconsistent metadata is refused
    const auto a = std::make_shared<const Analysis>(analyze("SELECT * FROM t WHERE tenant_id = ?"));
    Prepared p;
    p.metadata.columns = {spec("tenant_id", 0x000D)};
    p.metadata.pk_indexes = {5};
    CHECK(!makePreparedStatement(a, p)->key.restricted);
    p.metadata.pk_indexes = {0, 0};
    CHECK(!makePreparedStatement(a, p)->key.restricted);
    // an unparseable statement never yields a key
    const auto bad = std::make_shared<const Analysis>(analyze("SELECT * FROM t WHERE tenant_id = ? OR 1 = 1"));
    p.metadata.pk_indexes = {0};
    CHECK(!makePreparedStatement(bad, p)->key.restricted);
    // a marker outside any restriction (LIMIT ?) is not a key column
    const auto lim = std::make_shared<const Analysis>(analyze("SELECT * FROM t WHERE tenant_id = 'a' LIMIT ?"));
    CHECK(!makePreparedStatement(lim, p)->key.restricted);
  }
}
