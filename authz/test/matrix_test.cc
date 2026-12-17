// The policy matrix (PLAN.md §8): principals x operations x key shapes x request types.
//
// Every row of the tables below is one statement with its bound values and the decision
// expected for one principal. Each row is sent in every request shape it can take:
//   QUERY (literals, or bound values, positional or named), EXECUTE of the prepared
//   statement, a BATCH holding it as a prepared entry and a BATCH holding it as a query
//   string. The decision must be the same in all of them.
#include <functional>

#include "helpers.h"

using namespace authz_test;

namespace {

const char kOrderA[] = "11111111-1111-1111-1111-111111111111";
const char kOrderB[] = "22222222-2222-2222-2222-222222222222";

Cluster makeCluster() {
  Cluster c;
  c.addTable("orders", "line_items",
             {{{"tenant_id", "text"}, {"order_id", "uuid"}, {"line", "int"}, {"sku", "text"}, {"qty", "int"}},
              {"tenant_id", "order_id"},
              ""});
  c.addTable("orders", "events", {{{"tenant_id", "text"}, {"ts", "timestamp"}, {"what", "text"}}, {"tenant_id"}, ""});
  c.addTable("orders", "metrics",
             {{{"tenant_id", "text"}, {"bucket", "int"}, {"v", "int"}}, {"tenant_id", "bucket"}, ""});
  c.addTable("orders", "accounts", {{{"id", "int"}, {"name", "text"}}, {"id"}, ""});
  c.addTable("orders", "hosts", {{{"addr", "inet"}, {"name", "text"}}, {"addr"}, ""});
  c.addTable("orders", "audit", {{{"id", "uuid"}, {"what", "text"}}, {"id"}, ""});
  c.addTable("orders", "misc", {{{"k", "int"}, {"v", "text"}}, {"k"}, ""});
  // A view of line_items keyed by sku.
  c.addTable("orders", "items_by_sku",
             {{{"sku", "text"}, {"tenant_id", "text"}, {"order_id", "uuid"}, {"line", "int"}, {"qty", "int"}},
              {"sku"},
              "line_items"});
  c.addTable("other", "t", {{{"id", "int"}, {"v", "text"}}, {"id"}, ""});
  return c;
}

const char kPolicy[] = R"(
default_action: ALLOW
policies:
  acme-rw:
    principals:
      - cql_role: { exact: acme_rw }
    constraints:
      - keyspace: orders
        table: line_items
        operations: [SELECT, INSERT, UPDATE, DELETE]
        partition_key:
          tenant_id: { exact: acme }
        require_partition_key: true
      - keyspace: orders
        table: events
        operations: [SELECT, INSERT]
        partition_key:
          tenant_id: { any_of: [acme, acme-eu] }
      - keyspace: orders
        table: metrics
        operations: [SELECT, UPDATE]
        partition_key:
          tenant_id: { exact: acme }
      - keyspace: orders
        table: accounts
        operations: [SELECT, UPDATE]
        partition_key:
          id: { any_of: [7, 42] }
        require_partition_key: true
      - keyspace: orders
        table: hosts
        operations: [SELECT]
        partition_key:
          addr: { exact: 10.0.0.1 }
        require_partition_key: true
      - keyspace: orders
        table: audit
        operations: [NONE]
  # Write-only on its tenant: no SELECT.
  acme-writer:
    principals:
      - cql_role: { exact: acme_w }
    constraints:
      - keyspace: orders
        table: line_items
        operations: [INSERT, UPDATE, DELETE]
        partition_key:
          tenant_id: { exact: acme }
        require_partition_key: true
  read-only:
    principals:
      - cql_role: { exact: ro }
    constraints:
      - keyspace: orders
        operations: [SELECT]
  no-scans:
    principals:
      - cql_role: { exact: noscan }
    constraints:
      - keyspace: orders
        table: line_items
        operations: [SELECT]
        require_partition_key: true
  globex-by-identity:
    principals:
      - authenticated: { principal_name: { prefix: "spiffe://prod/ns/globex/" } }
    constraints:
      - keyspace: orders
        table: line_items
        operations: [SELECT, INSERT, UPDATE, DELETE]
        partition_key:
          tenant_id: { exact: globex }
        require_partition_key: true
  wrong-column:
    principals:
      - cql_role: { exact: badpol }
    constraints:
      - keyspace: orders
        table: line_items
        operations: [SELECT]
        partition_key:
          sku: { exact: widget }
)";

enum Expect { ALLOW, DENY };

struct Row {
  const char* role;
  std::string cql;
  std::vector<Val> values;
  Expect expect;
  Reason reason;
  std::vector<std::string> names = {}; // QUERY with names for values (then QUERY only)
};

struct Harness {
  Cluster cluster = makeCluster();
  std::shared_ptr<MapSchema> schema = cluster.schema();
  Engine engine{policyFromYaml(kPolicy), schema};
  size_t shapes = 0;

  ConnectionState connection(const std::string& role, const std::string& keyspace = "orders",
                             std::optional<std::string> peer = std::nullopt) {
    ConnectionState c;
    c.setCqlRole(role);
    c.setPeerPrincipal(std::move(peer));
    c.setKeyspace(keyspace);
    return c;
  }

  void expect(const Row& row, const char* shape, const Decision& d, int batch_index) {
    const bool verdict_ok = row.expect == ALLOW ? d.verdict == Verdict::Allow : d.verdict == Verdict::Deny;
    CHECK_MSG(verdict_ok && d.reason == row.reason,
              "[" << row.role << "] " << shape << ": " << row.cql << " => " << d << ", expected "
                  << (row.expect == ALLOW ? "ALLOW" : "DENY") << "/" << reasonName(row.reason));
    if (d.verdict == Verdict::Deny) {
      CHECK_MSG(d.batch_index == batch_index, shape << ": " << row.cql << " batch_index " << d.batch_index);
      CHECK_MSG(d.message.find("cql-proxy authorization: ") == 0, d.message);
      // The message never carries a bound value.
      for (const Val& v : row.values) {
        if (v.bytes.size() >= 4 && v.bytes.find_first_not_of("abcdefghijklmnopqrstuvwxyz-") == std::string::npos) {
          CHECK_MSG(d.message.find(v.bytes) == std::string::npos, "bound value in message: " << d.message);
        }
      }
    } else {
      CHECK(d.message.empty() && d.batch_index == -1);
    }
    shapes++;
  }

  void run(const Row& row, const std::string& keyspace = "orders", std::optional<std::string> peer = std::nullopt) {
    ConnectionState c = connection(row.role, keyspace, std::move(peer));
    const std::vector<Value> values = toValues(row.values);
    const Query q = Request::makeQuery(row.cql, values, row.names);
    expect(row, row.names.empty() ? (values.empty() ? "QUERY" : "QUERY+values") : "QUERY+named", engine.authorize(c, q), -1);
    if (!row.names.empty()) {
      return;
    }
    const analyzer::Analysis a = analyzer::analyze(row.cql);

    // BATCH with the statement as a query string, behind an entry that is always allowed.
    Batch unprepared;
    BatchStatement harmless;
    harmless.query = "INSERT INTO other.t (id, v) VALUES (1, 'x')";
    BatchStatement entry;
    entry.query = row.cql;
    entry.values = values;
    unprepared.statements = {harmless, entry};
    expect(row, "BATCH[query]", engine.authorize(c, unprepared), 1);

    if (!a.parseable) {
      return; // Cassandra would not have prepared it
    }
    const auto prepared = cluster.prepare(row.cql, keyspace);
    engine.onPrepared(row.cql, keyspace, prepared->prepared);
    Execute e;
    e.id = asBytes(prepared->id);
    e.params.values = values;
    expect(row, "EXECUTE", engine.authorize(c, e), -1);
    // The executing connection's own keyspace does not matter for a prepared statement.
    ConnectionState elsewhere = connection(row.role, "other", c.principals().peer_principal);
    expect(row, "EXECUTE(other keyspace)", engine.authorize(elsewhere, e), -1);

    Batch with_prepared;
    BatchStatement by_id;
    by_id.kind = 1;
    by_id.id = asBytes(prepared->id);
    by_id.values = values;
    with_prepared.statements = {harmless, by_id};
    expect(row, "BATCH[prepared]", engine.authorize(c, with_prepared), 1);
  }
};

const Reason OK = Reason::None;
const Reason OP = Reason::OperationNotAllowed;
const Reason KEY = Reason::KeyNotRestricted;
const Reason VAL = Reason::KeyValueNotAllowed;
const Reason BAD = Reason::KeyValueUnreadable;

} // namespace

TEST(matrix_key_values) {
  Harness h;
  const Val A = uuid(kOrderA), B = uuid(kOrderB);
  const std::string lit_a = std::string(" AND order_id = ") + kOrderA;
  const std::vector<Row> rows = {
      // ---- equality, literals and markers, every DML operation ----
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id = ? AND order_id = ?", {text("acme"), A}, ALLOW, OK},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id = ? AND order_id = ?", {text("evil"), A}, DENY, VAL},
      {"acme_rw", "SELECT * FROM orders.line_items WHERE tenant_id = ? AND order_id = ?", {text("globex"), A}, DENY, VAL},
      {"acme_rw", "INSERT INTO line_items (tenant_id, order_id, line, sku, qty) VALUES (?, ?, ?, ?, ?)",
       {text("acme"), A, int32(1), text("sku"), int32(2)}, ALLOW, OK},
      {"acme_rw", "INSERT INTO line_items (tenant_id, order_id, line, sku, qty) VALUES (?, ?, ?, ?, ?)",
       {text("evil"), A, int32(1), text("sku"), int32(2)}, DENY, VAL},
      // The key markers are not the first markers: positions come from the parse.
      {"acme_rw", "UPDATE line_items SET qty = ?, sku = ? WHERE tenant_id = ? AND order_id = ? AND line = ?",
       {int32(5), text("acme"), text("acme"), A, int32(1)}, ALLOW, OK},
      {"acme_rw", "UPDATE line_items SET qty = ?, sku = ? WHERE tenant_id = ? AND order_id = ? AND line = ?",
       {int32(5), text("acme"), text("evil"), A, int32(1)}, DENY, VAL},
      {"acme_rw", "DELETE FROM line_items WHERE order_id = ? AND tenant_id = ?", {A, text("acme")}, ALLOW, OK},
      {"acme_rw", "DELETE FROM line_items WHERE order_id = ? AND tenant_id = ?", {A, text("evil")}, DENY, VAL},
      {"acme_rw", "DELETE qty FROM line_items USING TIMESTAMP ? WHERE tenant_id = ? AND order_id = ? AND line = ?",
       {int64(1), text("evil"), A, int32(1)}, DENY, VAL},
  };
  for (const Row& r : rows) {
    h.run(r);
  }
  const std::vector<Row> literals = {
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id = 'acme'" + lit_a, {}, ALLOW, OK},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id = 'evil'" + lit_a, {}, DENY, VAL},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id = 'ACME'" + lit_a, {}, DENY, VAL},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id = 'acme '" + lit_a, {}, DENY, VAL},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id = ''" + lit_a, {}, DENY, VAL},
      {"acme_rw", "SELECT * FROM \"line_items\" WHERE \"tenant_id\" = 'acme'" + lit_a, {}, ALLOW, OK},
      {"acme_rw",
       "INSERT INTO line_items (tenant_id, order_id, line) VALUES ('acme', 11111111-1111-1111-1111-111111111111, 1)",
       {}, ALLOW, OK},
      {"acme_rw",
       "INSERT INTO line_items (tenant_id, order_id, line) VALUES ('evil', 11111111-1111-1111-1111-111111111111, 1)",
       {}, DENY, VAL},
      {"acme_rw", "UPDATE line_items SET qty = 1 WHERE tenant_id = 'evil'" + lit_a + " AND line = 1", {}, DENY, VAL},
      {"acme_rw", "DELETE FROM line_items WHERE tenant_id = 'evil'" + lit_a, {}, DENY, VAL},
      // A literal and a marker mixed.
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id = 'acme' AND order_id = ?", {A}, ALLOW, OK},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id = 'evil' AND order_id = ?", {A}, DENY, VAL},
  };
  for (const Row& r : literals) {
    h.run(r);
  }
  CHECK(h.shapes > 100);
}

TEST(matrix_in_lists) {
  Harness h;
  const Val A = uuid(kOrderA), B = uuid(kOrderB);
  const std::vector<Row> rows = {
      // pk_indexes names only the last marker of tenant_id; the first must be checked too.
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id IN (?, ?) AND order_id = ?",
       {text("evil"), text("acme"), A}, DENY, VAL},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id IN (?, ?) AND order_id = ?",
       {text("acme"), text("evil"), A}, DENY, VAL},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id IN (?, ?) AND order_id = ?",
       {text("acme"), text("acme"), A}, ALLOW, OK},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id IN ('acme', ?) AND order_id = ?", {text("evil"), A}, DENY, VAL},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id IN ('evil', ?) AND order_id = ?", {text("acme"), A}, DENY, VAL},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id IN ('acme', 'evil') AND order_id = ?", {A}, DENY, VAL},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id IN ('acme', 'acme') AND order_id IN (?, ?)", {A, B}, ALLOW, OK},
      // One marker bound to a whole list: every element.
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id IN ? AND order_id = ?",
       {list({text("acme"), text("evil")}), A}, DENY, VAL},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id IN ? AND order_id = ?",
       {list({text("evil"), text("acme")}), A}, DENY, VAL},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id IN ? AND order_id = ?", {list({text("acme")}), A}, ALLOW, OK},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id IN ? AND order_id = ?",
       {list({text("acme"), null()}), A}, DENY, BAD},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id IN ? AND order_id = ?", {raw("\x00\x00"), A}, DENY, BAD},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id IN ? AND order_id = ?", {null(), A}, DENY, BAD},
      // An empty list addresses nothing.
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id IN ? AND order_id = ?", {list({}), A}, ALLOW, OK},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id IN () AND order_id = ?", {A}, ALLOW, OK},
      // The same column restricted twice: every value mentioned counts.
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id = ? AND tenant_id = ? AND order_id = ?",
       {text("acme"), text("evil"), A}, DENY, VAL},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id = 'acme' AND tenant_id = 'evil' AND order_id = ?", {A}, DENY, VAL},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id = 'acme' AND tenant_id IN (?) AND order_id = ?",
       {text("evil"), A}, DENY, VAL},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id = 'acme' AND tenant_id > 'a' AND order_id = ?", {A}, DENY, KEY},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id = 'acme' AND tenant_id IN ? AND order_id = ?",
       {list({text("acme")}), A}, DENY, KEY},
      // any_of in the policy.
      {"acme_rw", "SELECT * FROM events WHERE tenant_id IN (?, ?)", {text("acme"), text("acme-eu")}, ALLOW, OK},
      {"acme_rw", "SELECT * FROM events WHERE tenant_id IN (?, ?)", {text("acme"), text("acme-us")}, DENY, VAL},
      {"acme_rw", "INSERT INTO events (tenant_id, ts, what) VALUES (?, ?, ?)", {text("acme-eu"), int64(1), text("x")}, ALLOW, OK},
      {"acme_rw", "INSERT INTO events (tenant_id, ts, what) VALUES (?, ?, ?)", {text("globex"), int64(1), text("x")}, DENY, VAL},
      // IN on a DELETE / UPDATE.
      {"acme_rw", "DELETE FROM line_items WHERE tenant_id IN (?, ?) AND order_id = ?", {text("acme"), text("evil"), A}, DENY, VAL},
      {"acme_rw", "UPDATE line_items SET qty = 0 WHERE tenant_id IN ? AND order_id = ? AND line = 1",
       {list({text("acme"), text("globex")}), A}, DENY, VAL},
  };
  for (const Row& r : rows) {
    h.run(r);
  }
}

TEST(matrix_key_not_restricted) {
  Harness h;
  const Val A = uuid(kOrderA);
  const std::vector<Row> rows = {
      // require_partition_key: scans, filtering, token ranges, index-only queries.
      {"acme_rw", "SELECT * FROM line_items", {}, DENY, KEY},
      {"acme_rw", "SELECT * FROM line_items LIMIT 1", {}, DENY, KEY},
      {"acme_rw", "SELECT * FROM line_items WHERE qty > ? ALLOW FILTERING", {int32(3)}, DENY, KEY},
      {"acme_rw", "SELECT * FROM line_items WHERE token(tenant_id, order_id) > ? LIMIT 5", {int64(-5)}, DENY, KEY},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id = 'acme' AND token(tenant_id, order_id) > 0", {}, DENY, KEY},
      {"acme_rw", "SELECT * FROM line_items WHERE sku = ?", {text("acme")}, DENY, KEY},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id >= 'acme' AND tenant_id <= 'acme' ALLOW FILTERING", {}, DENY, KEY},
      {"acme_rw", "SELECT * FROM line_items WHERE (tenant_id, order_id) = ('acme', 11111111-1111-1111-1111-111111111111)", {}, DENY, KEY},
      {"acme_rw", "SELECT DISTINCT tenant_id, order_id FROM line_items", {}, DENY, KEY},
      // The composite key is only partly pinned: the constrained column is fine, but
      // require_partition_key wants all of it.
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id = 'acme' ALLOW FILTERING", {}, DENY, KEY},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id = ? ALLOW FILTERING", {text("acme")}, DENY, KEY},
      {"acme_rw", "SELECT * FROM line_items WHERE order_id = ? ALLOW FILTERING", {A}, DENY, KEY},
      {"acme_rw", "DELETE FROM line_items WHERE tenant_id = 'acme'", {}, DENY, KEY},
      {"acme_rw", "INSERT INTO line_items (order_id, line) VALUES (?, 1)", {A}, DENY, KEY},
      // Key values written as expressions count as not restricted.
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id = (text)'acme' AND order_id = ?", {A}, DENY, KEY},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id = CAST('acme' AS text) AND order_id = ?", {A}, DENY, KEY},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id = blobastext(0x61636d65) AND order_id = ?", {A}, DENY, KEY},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id = 'acme' AND order_id = uuid()", {}, DENY, KEY},
      {"acme_rw", "INSERT INTO line_items (tenant_id, order_id, line) VALUES ('acme', now(), 1)", {}, DENY, KEY},
      {"acme_rw", "SELECT * FROM accounts WHERE id = 3 + 4", {}, DENY, KEY},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id = null AND order_id = ?", {A}, DENY, KEY},
      // A comment is not a restriction.
      {"acme_rw", "SELECT * FROM line_items /* WHERE tenant_id = 'acme' AND order_id = 1 */", {}, DENY, KEY},
      {"acme_rw", "SELECT * FROM line_items -- WHERE tenant_id = 'acme'\n", {}, DENY, KEY},

      // Without require_partition_key the constrained column must still be pinned to
      // allowed values; the rest of the key may be left open (a filtering scan confined to
      // the tenant).
      {"acme_rw", "SELECT * FROM metrics WHERE tenant_id = 'acme' ALLOW FILTERING", {}, ALLOW, OK},
      {"acme_rw", "SELECT * FROM metrics WHERE tenant_id = ? AND v > 3 ALLOW FILTERING", {text("acme")}, ALLOW, OK},
      {"acme_rw", "SELECT * FROM metrics WHERE tenant_id = ? AND v > 3 ALLOW FILTERING", {text("evil")}, DENY, VAL},
      {"acme_rw", "SELECT * FROM metrics WHERE tenant_id = ? AND bucket = ?", {text("acme"), int32(1)}, ALLOW, OK},
      {"acme_rw", "SELECT * FROM metrics", {}, DENY, KEY},
      {"acme_rw", "SELECT * FROM metrics WHERE bucket = 1 ALLOW FILTERING", {}, DENY, KEY},
      {"acme_rw", "SELECT * FROM metrics WHERE token(tenant_id, bucket) > 0", {}, DENY, KEY},
      {"acme_rw", "SELECT * FROM events", {}, DENY, KEY},
      {"acme_rw", "SELECT * FROM events WHERE what = 'x' ALLOW FILTERING", {}, DENY, KEY},

      // require_partition_key with no values: any partition, but one at a time.
      {"noscan", "SELECT * FROM line_items WHERE tenant_id = ? AND order_id = ?", {text("anything"), A}, ALLOW, OK},
      {"noscan", "SELECT * FROM line_items WHERE tenant_id IN ('a', 'b') AND order_id = ?", {A}, ALLOW, OK},
      {"noscan", "SELECT * FROM line_items", {}, DENY, KEY},
      {"noscan", "SELECT * FROM line_items WHERE tenant_id = 'a' ALLOW FILTERING", {}, DENY, KEY},
      {"noscan", "SELECT * FROM line_items WHERE token(tenant_id, order_id) > 0", {}, DENY, KEY},
      {"noscan", "INSERT INTO line_items (tenant_id, order_id, line) VALUES ('a', 11111111-1111-1111-1111-111111111111, 1)",
       {}, DENY, OP},
      {"noscan", "SELECT * FROM misc", {}, ALLOW, OK},
  };
  for (const Row& r : rows) {
    h.run(r);
  }
}

TEST(matrix_types_and_bound_value_shapes) {
  Harness h;
  const Val A = uuid(kOrderA);
  const std::vector<Row> rows = {
      // int key, policy values 7 and 42.
      {"acme_rw", "SELECT * FROM accounts WHERE id = ?", {int32(7)}, ALLOW, OK},
      {"acme_rw", "SELECT * FROM accounts WHERE id = ?", {int32(42)}, ALLOW, OK},
      {"acme_rw", "SELECT * FROM accounts WHERE id = ?", {int32(8)}, DENY, VAL},
      {"acme_rw", "SELECT * FROM accounts WHERE id = ?", {int32(-7)}, DENY, VAL},
      {"acme_rw", "SELECT * FROM accounts WHERE id = 7", {}, ALLOW, OK},
      {"acme_rw", "SELECT * FROM accounts WHERE id = 007", {}, ALLOW, OK},
      {"acme_rw", "SELECT * FROM accounts WHERE id = 70", {}, DENY, VAL},
      {"acme_rw", "SELECT * FROM accounts WHERE id IN (7, 42)", {}, ALLOW, OK},
      {"acme_rw", "SELECT * FROM accounts WHERE id IN (7, 42, 43)", {}, DENY, VAL},
      // int versus text: the ASCII digit, an 8-byte encoding, a string literal.
      {"acme_rw", "SELECT * FROM accounts WHERE id = ?", {text("7")}, DENY, BAD},
      {"acme_rw", "SELECT * FROM accounts WHERE id = ?", {int64(7)}, DENY, BAD},
      {"acme_rw", "SELECT * FROM accounts WHERE id = ?", {raw("")}, DENY, VAL},
      {"acme_rw", "SELECT * FROM accounts WHERE id = '7'", {}, DENY, BAD},
      {"acme_rw", "SELECT * FROM accounts WHERE id = 7.0", {}, DENY, BAD},
      {"acme_rw", "SELECT * FROM accounts WHERE id = 99999999999", {}, DENY, BAD},
      // text key bound to bytes that only look alike.
      {"acme_rw", "SELECT * FROM events WHERE tenant_id = ?", {raw(std::string("acme\0", 5))}, DENY, VAL},
      {"acme_rw", "SELECT * FROM events WHERE tenant_id = ?", {raw("acm")}, DENY, VAL},
      {"acme_rw", "SELECT * FROM events WHERE tenant_id = 7", {}, DENY, BAD},
      // inet: 4 bytes versus 16 bytes. The 16-byte IPv4-mapped form is a different key on
      // the wire; the literal form of it is the 4-byte address, as in Cassandra.
      {"acme_rw", "SELECT * FROM hosts WHERE addr = ?", {raw(std::string("\x0a\x00\x00\x01", 4))}, ALLOW, OK},
      {"acme_rw", "SELECT * FROM hosts WHERE addr = ?", {raw(std::string("\x0a\x00\x00\x02", 4))}, DENY, VAL},
      {"acme_rw", "SELECT * FROM hosts WHERE addr = ?",
       {raw(std::string("\0\0\0\0\0\0\0\0\0\0\xff\xff\x0a\x00\x00\x01", 16))}, DENY, VAL},
      {"acme_rw", "SELECT * FROM hosts WHERE addr = ?", {raw(std::string("\x0a\x00\x00\x01\x00", 5))}, DENY, BAD},
      {"acme_rw", "SELECT * FROM hosts WHERE addr = ?", {text("10.0.0.1")}, DENY, BAD},
      {"acme_rw", "SELECT * FROM hosts WHERE addr = '10.0.0.1'", {}, ALLOW, OK},
      {"acme_rw", "SELECT * FROM hosts WHERE addr = '::ffff:10.0.0.1'", {}, ALLOW, OK},
      {"acme_rw", "SELECT * FROM hosts WHERE addr = '10.0.0.2'", {}, DENY, VAL},
      {"acme_rw", "SELECT * FROM hosts WHERE addr = '::1'", {}, DENY, VAL},
      // Missing, null and unset key values.
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id = ? AND order_id = ?", {null(), A}, DENY, BAD},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id = ? AND order_id = ?", {unset(), A}, DENY, BAD},
      {"acme_rw", "UPDATE line_items SET qty = ? WHERE tenant_id = ? AND order_id = ? AND line = 1",
       {int32(1)}, DENY, BAD},
      // The unconstrained part of the key is Cassandra's to validate.
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id = ? AND order_id = ?", {text("acme"), raw("short")}, ALLOW, OK},
  };
  for (const Row& r : rows) {
    h.run(r);
  }
  // Statements whose key markers have no bound value at all (a QUERY sent without values).
  ConnectionState c = h.connection("acme_rw");
  const Decision d = runQuery(h.engine, c, "SELECT * FROM line_items WHERE tenant_id = ? AND order_id = ?");
  CHECK_MSG(d.verdict == Verdict::Deny && d.reason == BAD, d);
}

TEST(matrix_named_values) {
  Harness h;
  const Val A = uuid(kOrderA);
  const char* named = "SELECT * FROM line_items WHERE tenant_id = :t AND order_id = :o";
  const char* positional = "SELECT * FROM line_items WHERE tenant_id = ? AND order_id = ?";
  const std::vector<Row> rows = {
      {"acme_rw", named, {text("acme"), A}, ALLOW, OK, {"t", "o"}},
      {"acme_rw", named, {A, text("acme")}, ALLOW, OK, {"o", "t"}},
      {"acme_rw", named, {text("evil"), A}, DENY, VAL, {"t", "o"}},
      // The order of the values does not matter, the names do.
      {"acme_rw", named, {text("acme"), text("evil")}, DENY, VAL, {"o", "t"}},
      // Names that do not match the markers: Cassandra would bind nothing to :t.
      {"acme_rw", named, {text("acme"), A}, DENY, BAD, {"tenant_id", "o"}},
      {"acme_rw", named, {text("acme"), A}, DENY, BAD, {"T", "o"}},
      {"acme_rw", named, {text("acme"), text("evil"), A}, DENY, BAD, {"t", "t", "o"}},
      {"acme_rw", named, {A}, DENY, BAD, {"o"}},
      // `?` markers take the name of their column.
      {"acme_rw", positional, {A, text("acme")}, ALLOW, OK, {"order_id", "tenant_id"}},
      {"acme_rw", positional, {A, text("evil")}, DENY, VAL, {"order_id", "tenant_id"}},
      {"acme_rw", positional, {text("acme"), A}, DENY, BAD, {"t", "o"}},
      // One name serves every marker of that name.
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id IN (:t, :t) AND order_id = :o", {text("acme"), A}, ALLOW, OK, {"t", "o"}},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id IN (:t, :u) AND order_id = :o",
       {text("acme"), text("evil"), A}, DENY, VAL, {"t", "u", "o"}},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id IN :ts AND order_id = :o",
       {list({text("acme"), text("evil")}), A}, DENY, VAL, {"ts", "o"}},
  };
  for (const Row& r : rows) {
    h.run(r);
  }
  // Named markers sent positionally (as a driver does for a prepared statement).
  h.run({"acme_rw", named, {text("acme"), A}, ALLOW, OK});
  h.run({"acme_rw", named, {text("evil"), A}, DENY, VAL});
  // EXECUTE with names for values: Cassandra reorders by name, so must the check.
  const auto prepared = h.cluster.prepare(named, "orders");
  h.engine.onPrepared(named, "orders", prepared->prepared);
  ConnectionState c = h.connection("acme_rw");
  Decision d = runExecute(h.engine, c, prepared->id, {A, text("acme")}, {"o", "t"});
  CHECK_MSG(d.allowed(), d);
  d = runExecute(h.engine, c, prepared->id, {text("acme"), text("evil")}, {"o", "t"});
  CHECK_MSG(d.verdict == Verdict::Deny && d.reason == VAL, d);
}

TEST(matrix_operations) {
  Harness h;
  const Val A = uuid(kOrderA);
  const std::string key = std::string(" WHERE tenant_id = 'acme' AND order_id = ") + kOrderA;
  const std::vector<Row> rows = {
      // Staying inside the partition is fine, whatever else the statement does.
      {"acme_rw", "SELECT JSON * FROM line_items" + key, {}, ALLOW, OK},
      {"acme_rw", "SELECT writetime(qty), ttl(qty), count(*) FROM line_items" + key + " AND line > 3 ORDER BY line DESC LIMIT 2",
       {}, ALLOW, OK},
      {"acme_rw", "SELECT * FROM line_items" + key + " AND qty > 1 ALLOW FILTERING", {}, ALLOW, OK},
      {"acme_rw", "UPDATE line_items USING TIMESTAMP 1 AND TTL 60 SET qty = 1" + key + " AND line = 1", {}, ALLOW, OK},
      {"acme_rw", "INSERT INTO line_items (tenant_id, order_id, line) VALUES (?, ?, ?) USING TIMESTAMP ?",
       {text("acme"), A, int32(1), int64(99)}, ALLOW, OK},
      // Operations the constraint on the table does not list.
      {"acme_rw", "TRUNCATE line_items", {}, DENY, OP},
      {"acme_rw", "TRUNCATE TABLE orders.line_items", {}, DENY, OP},
      {"acme_rw", "ALTER TABLE line_items ADD note text", {}, DENY, OP},
      {"acme_rw", "DROP TABLE line_items", {}, DENY, OP},
      {"acme_rw", "CREATE TABLE line_items (tenant_id text PRIMARY KEY)", {}, DENY, OP},
      {"acme_rw", "CREATE INDEX ON line_items (sku)", {}, DENY, OP},
      {"acme_rw", "CREATE MATERIALIZED VIEW v AS SELECT * FROM line_items WHERE sku IS NOT NULL PRIMARY KEY (sku, tenant_id, order_id, line)",
       {}, DENY, OP},
      {"acme_rw", "CREATE TRIGGER t ON line_items USING 'x.Y'", {}, DENY, OP},
      {"acme_rw", "GRANT SELECT ON TABLE orders.line_items TO someone", {}, DENY, OP},
      {"acme_rw", "GRANT SELECT ON line_items TO someone", {}, DENY, OP},
      {"acme_rw", "UPDATE events SET what = 'x' WHERE tenant_id = 'acme' AND ts = 1", {}, DENY, OP},
      {"acme_rw", "DELETE FROM accounts WHERE id = 7", {}, DENY, OP},
      // NONE closes the table.
      {"acme_rw", "SELECT * FROM audit WHERE id = ?", {A}, DENY, OP},
      {"acme_rw", "INSERT INTO audit (id, what) VALUES (?, 'x')", {A}, DENY, OP},
      {"acme_rw", "DROP TABLE orders.audit", {}, DENY, OP},
      // Tables and keyspaces the principal has no constraint on: Cassandra decides.
      {"acme_rw", "SELECT * FROM misc", {}, ALLOW, OK},
      {"acme_rw", "TRUNCATE misc", {}, ALLOW, OK},
      {"acme_rw", "INSERT INTO other.t (id, v) VALUES (1, 'x')", {}, ALLOW, OK},
      {"acme_rw", "SELECT * FROM system.local", {}, ALLOW, OK},
      {"acme_rw", "CREATE TYPE orders.address (street text)", {}, ALLOW, OK},
      {"acme_rw", "DROP KEYSPACE orders", {}, ALLOW, OK},
      {"acme_rw", "CREATE ROLE x", {}, ALLOW, OK},
      {"acme_rw", "LIST ROLES", {}, ALLOW, OK},
      {"acme_rw", "USE orders", {}, ALLOW, OK},
      {"acme_rw", "USE other", {}, ALLOW, OK},

      // Read-only on a keyspace.
      {"ro", "SELECT * FROM line_items", {}, ALLOW, OK},
      {"ro", "SELECT * FROM line_items WHERE token(tenant_id, order_id) > 0", {}, ALLOW, OK},
      {"ro", "SELECT * FROM orders.accounts WHERE id = ?", {int32(1)}, ALLOW, OK},
      {"ro", "SELECT * FROM items_by_sku WHERE sku = 'x'", {}, ALLOW, OK},
      {"ro", "SELECT * FROM not_in_the_schema", {}, ALLOW, OK},
      {"ro", "INSERT INTO line_items (tenant_id, order_id, line) VALUES (?, ?, 1)", {text("acme"), A}, DENY, OP},
      {"ro", "INSERT INTO line_items (tenant_id, order_id, line) VALUES (?, ?, 1) IF NOT EXISTS", {text("acme"), A}, DENY, OP},
      {"ro", "UPDATE accounts SET name = 'x' WHERE id = 1", {}, DENY, OP},
      {"ro", "DELETE FROM accounts WHERE id = 1", {}, DENY, OP},
      {"ro", "TRUNCATE accounts", {}, DENY, OP},
      {"ro", "CREATE TABLE orders.fresh (id int PRIMARY KEY)", {}, DENY, OP},
      {"ro", "DROP TABLE accounts", {}, DENY, OP},
      {"ro", "CREATE TYPE orders.address (street text)", {}, DENY, OP},
      {"ro", "DROP KEYSPACE orders", {}, DENY, OP},
      {"ro", "ALTER KEYSPACE orders WITH durable_writes = false", {}, DENY, OP},
      {"ro", "GRANT ALL ON KEYSPACE orders TO ro", {}, DENY, OP},
      {"ro", "DROP INDEX orders.some_idx", {}, DENY, OP},
      {"ro", "INSERT INTO other.t (id, v) VALUES (1, 'x')", {}, ALLOW, OK},
      {"ro", "DROP KEYSPACE other", {}, ALLOW, OK},
      {"ro", "CREATE ROLE x", {}, ALLOW, OK},
      {"ro", "DESCRIBE KEYSPACE orders", {}, ALLOW, OK},
      {"ro", "USE orders", {}, ALLOW, OK},

      // A principal no policy mentions.
      {"admin", "SELECT * FROM line_items", {}, ALLOW, OK},
      {"admin", "INSERT INTO line_items (tenant_id, order_id, line) VALUES (?, ?, 1)", {text("evil"), A}, ALLOW, OK},
      {"admin", "TRUNCATE line_items", {}, ALLOW, OK},
      {"admin", "DROP KEYSPACE orders", {}, ALLOW, OK},
  };
  for (const Row& r : rows) {
    h.run(r);
  }
}

// PLAN.md §5.3, decided 2026-12-17: a principal that may write a partition may run
// conditional writes on it without read access. This test pins the decision; if it fails,
// someone changed the rule, not fixed a bug.
TEST(matrix_lwt_by_write_only_principal_is_allowed) {
  Harness h;
  const Val A = uuid(kOrderA);
  const std::vector<Row> rows = {
      // acme_w has INSERT, UPDATE, DELETE on tenant acme and no SELECT.
      {"acme_w", "SELECT * FROM line_items WHERE tenant_id = ? AND order_id = ?", {text("acme"), A}, DENY, OP},
      {"acme_w", "INSERT INTO line_items (tenant_id, order_id, line) VALUES (?, ?, 1)", {text("acme"), A}, ALLOW, OK},
      // Conditional writes inside the allowed partition: allowed, although a failed
      // condition returns the current row.
      {"acme_w", "INSERT INTO line_items (tenant_id, order_id, line) VALUES (?, ?, 1) IF NOT EXISTS", {text("acme"), A}, ALLOW, OK},
      {"acme_w", "UPDATE line_items SET qty = 2 WHERE tenant_id = ? AND order_id = ? AND line = 1 IF qty = 1",
       {text("acme"), A}, ALLOW, OK},
      {"acme_w", "UPDATE line_items SET qty = 2 WHERE tenant_id = ? AND order_id = ? AND line = 1 IF EXISTS",
       {text("acme"), A}, ALLOW, OK},
      {"acme_w", "DELETE FROM line_items WHERE tenant_id = ? AND order_id = ? AND line = 1 IF EXISTS", {text("acme"), A}, ALLOW, OK},
      {"acme_w", "DELETE FROM line_items WHERE tenant_id = ? AND order_id = ? AND line = 1 IF qty IN (1, 2)",
       {text("acme"), A}, ALLOW, OK},
      // The partition-key constraint applies to them in full.
      {"acme_w", "INSERT INTO line_items (tenant_id, order_id, line) VALUES (?, ?, 1) IF NOT EXISTS", {text("evil"), A}, DENY, VAL},
      {"acme_w", "UPDATE line_items SET qty = 2 WHERE tenant_id = ? AND order_id = ? AND line = 1 IF qty = 1",
       {text("evil"), A}, DENY, VAL},
      {"acme_w", "DELETE FROM line_items WHERE tenant_id = ? AND order_id = ? AND line = 1 IF EXISTS", {text("evil"), A}, DENY, VAL},
      {"acme_w", "UPDATE line_items SET qty = 2 WHERE tenant_id IN (?, ?) AND order_id = ? AND line = 1 IF qty = 1",
       {text("acme"), text("evil"), A}, DENY, VAL},
      {"acme_w", "DELETE FROM line_items WHERE tenant_id = 'acme' IF EXISTS", {}, DENY, KEY},
      // The same for a read-write principal.
      {"acme_rw", "INSERT INTO line_items (tenant_id, order_id, line) VALUES (?, ?, 1) IF NOT EXISTS", {text("acme"), A}, ALLOW, OK},
      {"acme_rw", "INSERT INTO line_items (tenant_id, order_id, line) VALUES (?, ?, 1) IF NOT EXISTS", {text("evil"), A}, DENY, VAL},
  };
  for (const Row& r : rows) {
    h.run(r);
  }
  // A conditional batch string.
  ConnectionState c = h.connection("acme_w");
  const std::string ok = std::string("BEGIN BATCH UPDATE line_items SET qty = 1 WHERE tenant_id = 'acme' AND order_id = ") +
                         kOrderA + " AND line = 1 IF qty = 0; APPLY BATCH";
  CHECK(runQuery(h.engine, c, ok).allowed());
}

TEST(matrix_unparseable_and_unknown_targets) {
  Harness h;
  const std::string a_key = std::string("tenant_id = 'acme' AND order_id = ") + kOrderA;
  const Reason UNP = Reason::Unparseable, UNK = Reason::UnknownTarget;
  const std::vector<Row> rows = {
      // Unparseable, target read before the error, table has a partition-key policy.
      {"acme_rw", "SELECT * FROM line_items WHERE " + a_key + "; DROP TABLE misc", {}, DENY, UNP},
      {"acme_rw", "SELECT * FROM line_items WHERE " + a_key + " OR tenant_id = 'evil'", {}, DENY, UNP},
      {"acme_rw", "SELECT * FROM line_items WHERE " + a_key + " garbage", {}, DENY, UNP},
      {"acme_rw", "INSERT INTO line_items (tenant_id, order_id) VALUES ('acme', 1) trailing", {}, DENY, UNP},
      {"acme_rw", "SELECT * FROM line_items WHERE tenant_id='acme'AND order_id=1AND line=2", {}, DENY, UNP},
      // Unparseable on a table with no constraint for the principal: Cassandra decides.
      {"acme_rw", "SELECT * FROM misc WHERE k = 1 OR k = 2", {}, ALLOW, OK},
      {"acme_rw", "SELECT * FROM other.t WHERE id = 1 garbage", {}, ALLOW, OK},
      // Unparseable under an operation-only constraint: the operation is still known.
      {"ro", "SELECT * FROM misc WHERE k = 1 OR k = 2", {}, ALLOW, OK},
      {"ro", "INSERT INTO misc (k, v) VALUES (1, 'x') garbage", {}, DENY, OP},
      // Target unknown: denied for every principal that is constrained anywhere.
      {"acme_rw", "SELEC * FROM users", {}, DENY, UNP},
      {"acme_rw", "", {}, DENY, UNP},
      {"acme_rw", ";", {}, DENY, UNP},
      {"acme_rw", "SELECT * FROM", {}, DENY, UNP},
      {"acme_rw", "\x01\x02 SELECT", {}, DENY, UNP},
      {"ro", "SELEC * FROM users", {}, DENY, UNP},
      {"noscan", "EXPLAIN SELECT * FROM line_items", {}, DENY, UNP},
      {"admin", "SELEC * FROM users", {}, ALLOW, OK},
      {"admin", "SELECT * FROM line_items WHERE a = 1 OR b = 2", {}, ALLOW, OK},
      // A batch string that cannot be read to the end: its tables are not all known.
      {"acme_rw", "BEGIN BATCH INSERT INTO misc (k, v) VALUES (1, 'x'); garbage APPLY BATCH", {}, DENY, UNP},
      {"acme_rw", "BEGIN BATCH INSERT INTO misc (k, v) VALUES (1, 'x'); APPLY BATCH; SELECT 1", {}, DENY, UNP},
      {"admin", "BEGIN BATCH INSERT INTO misc (k, v) VALUES (1, 'x'); garbage APPLY BATCH", {}, ALLOW, OK},
  };
  for (const Row& r : rows) {
    h.run(r);
  }
  // An unqualified name on a connection with no keyspace is an unknown target.
  const std::vector<Row> no_keyspace = {
      {"acme_rw", "SELECT * FROM line_items WHERE " + a_key, {}, DENY, UNK},
      {"acme_rw", "SELECT * FROM misc", {}, DENY, UNK},
      {"acme_rw", "TRUNCATE misc", {}, DENY, UNK},
      {"ro", "SELECT * FROM misc", {}, DENY, UNK},
      {"acme_rw", "SELECT * FROM orders.line_items WHERE " + a_key, {}, ALLOW, OK},
      {"acme_rw", "SELECT * FROM other.t", {}, ALLOW, OK},
      {"acme_rw", "CREATE ROLE x", {}, ALLOW, OK},
      {"acme_rw", "USE orders", {}, ALLOW, OK},
      {"admin", "SELECT * FROM line_items", {}, ALLOW, OK},
  };
  for (const Row& r : no_keyspace) {
    // The toy cluster cannot prepare an unqualified statement without a keyspace either,
    // so only the QUERY and BATCH[query] shapes apply.
    ConnectionState c = h.connection(r.role, "");
    const Query q = Request::makeQuery(r.cql, {}, {});
    h.expect(r, "QUERY(no keyspace)", h.engine.authorize(c, q), -1);
    Batch b;
    BatchStatement s;
    s.query = r.cql;
    b.statements = {s};
    h.expect(r, "BATCH(no keyspace)", h.engine.authorize(c, b), 0);
  }
  // The keyspace of a v5 request overrides the connection's.
  ConnectionState c = h.connection("acme_rw", "other");
  const std::string cql = "SELECT * FROM line_items WHERE tenant_id = 'evil' AND order_id = " + std::string(kOrderA);
  Query q = Request::makeQuery(cql, {}, {});
  CHECK(h.engine.authorize(c, q).allowed()); // other.line_items: no constraint
  q.params.flags |= QueryFlags::Keyspace;
  q.params.keyspace = "orders";
  Decision d = h.engine.authorize(c, q);
  CHECK_MSG(d.verdict == Verdict::Deny && d.reason == VAL, d);
  Batch b;
  BatchStatement s;
  s.query = cql;
  b.statements = {s};
  CHECK(h.engine.authorize(c, b).allowed());
  b.flags |= QueryFlags::Keyspace;
  b.keyspace = "orders";
  d = h.engine.authorize(c, b);
  CHECK_MSG(d.verdict == Verdict::Deny && d.reason == VAL && d.batch_index == 0, d);
}

TEST(matrix_batches) {
  Harness h;
  const Val A = uuid(kOrderA);
  const std::string insert = "INSERT INTO line_items (tenant_id, order_id, line) VALUES (?, ?, ?)";
  const auto prepared = h.cluster.prepare(insert, "orders");
  h.engine.onPrepared(insert, "orders", prepared->prepared);
  const std::string lit = "INSERT INTO line_items (tenant_id, order_id, line) VALUES ('%s', 11111111-1111-1111-1111-111111111111, 4)";
  auto literal = [&](const std::string& tenant) { return std::string(lit).replace(lit.find("%s"), 2, tenant); };

  struct Entry {
    bool by_id;
    std::string text; // query, or the prepared id
    std::vector<Val> vals;
  };
  auto run = [&](const char* role, const std::vector<Entry>& entries) {
    std::vector<std::vector<Value>> values;
    Batch b;
    for (const Entry& e : entries) {
      values.push_back(toValues(e.vals));
      BatchStatement s;
      s.kind = e.by_id ? 1 : 0;
      b.statements.push_back(s);
    }
    for (size_t i = 0; i < entries.size(); i++) {
      if (entries[i].by_id) {
        b.statements[i].id = asBytes(entries[i].text);
      } else {
        b.statements[i].query = entries[i].text;
      }
      b.statements[i].values = values[i];
    }
    ConnectionState c = h.connection(role);
    return h.engine.authorize(c, b);
  };
  const Entry acme{true, prepared->id, {text("acme"), A, int32(1)}};
  const Entry evil{true, prepared->id, {text("evil"), A, int32(1)}};
  const Entry acme_lit{false, literal("acme"), {}};
  const Entry evil_lit{false, literal("evil"), {}};
  const Entry bound_query{false, insert, {text("acme"), A, int32(2)}};
  const Entry bound_query_evil{false, insert, {text("evil"), A, int32(2)}};
  const Entry elsewhere{false, "UPDATE other.t SET v = 'x' WHERE id = 1", {}};
  const Entry unknown_id{true, std::string(16, 'z'), {text("acme"), A, int32(1)}};

  Decision d = run("acme_rw", {acme, acme_lit, bound_query, elsewhere});
  CHECK_MSG(d.allowed(), d);
  // One denial denies the whole batch, wherever it stands and however it is written.
  const std::vector<std::pair<std::vector<Entry>, int>> denied = {
      {{evil, acme, acme}, 0},        {{acme, evil, acme}, 1},           {{acme, acme, evil}, 2},
      {{acme, acme_lit, evil_lit}, 2}, {{acme_lit, bound_query_evil}, 1}, {{elsewhere, elsewhere, evil_lit}, 2},
  };
  for (const auto& [entries, index] : denied) {
    d = run("acme_rw", entries);
    CHECK_MSG(d.verdict == Verdict::Deny && d.reason == VAL && d.batch_index == index, d << " index " << d.batch_index);
  }
  // Mixed tables: each entry is judged by its own table.
  d = run("acme_rw", {acme, Entry{false, "INSERT INTO audit (id, what) VALUES (11111111-1111-1111-1111-111111111111, 'x')", {}}});
  CHECK_MSG(d.verdict == Verdict::Deny && d.reason == OP && d.batch_index == 1, d);
  d = run("ro", {elsewhere, acme});
  CHECK_MSG(d.verdict == Verdict::Deny && d.reason == OP && d.batch_index == 1, d);
  // A prepared id the proxy has not seen: UNPREPARED for a constrained principal, with
  // the id; nothing to say for an unconstrained one.
  const std::vector<Entry> with_unknown = {acme, unknown_id}; // outlives the decision's id view
  d = run("acme_rw", with_unknown);
  CHECK_MSG(d.verdict == Verdict::Unprepared && d.reason == Reason::UnknownPreparedId && d.batch_index == 1 &&
                asStringView(d.unprepared_id) == std::string(16, 'z'),
            d);
  CHECK(run("admin", {acme, unknown_id, evil, evil_lit}).allowed());
  CHECK(run("acme_rw", {}).allowed()); // an empty batch

  // A batch sent as one string: every statement, with the markers numbered across it.
  ConnectionState c = h.connection("acme_rw");
  const std::string two = "BEGIN BATCH " + insert + "; " + insert + "; APPLY BATCH";
  d = runQuery(h.engine, c, two, {text("acme"), A, int32(1), text("acme"), A, int32(2)});
  CHECK_MSG(d.allowed(), d);
  d = runQuery(h.engine, c, two, {text("acme"), A, int32(1), text("evil"), A, int32(2)});
  CHECK_MSG(d.verdict == Verdict::Deny && d.reason == VAL && d.statement_index == 1, d);
  d = runQuery(h.engine, c, "BEGIN UNLOGGED BATCH " + literal("acme") + "; " + literal("evil") + " APPLY BATCH");
  CHECK_MSG(d.verdict == Verdict::Deny && d.reason == VAL && d.statement_index == 1, d);
  d = runQuery(h.engine, c, "BEGIN BATCH " + literal("acme") + "; TRUNCATE misc; APPLY BATCH");
  CHECK_MSG(d.verdict == Verdict::Deny, d); // not a batch Cassandra accepts; unparseable here
  // The same batch string, prepared and executed.
  const auto prepared_batch = h.cluster.prepare(two, "orders");
  h.engine.onPrepared(two, "orders", prepared_batch->prepared);
  d = runExecute(h.engine, c, prepared_batch->id, {text("acme"), A, int32(1), text("evil"), A, int32(2)});
  CHECK_MSG(d.verdict == Verdict::Deny && d.reason == VAL && d.statement_index == 1, d);
  d = runExecute(h.engine, c, prepared_batch->id, {text("acme"), A, int32(1), text("acme"), A, int32(2)});
  CHECK_MSG(d.allowed(), d);
}

TEST(matrix_prepared_ids) {
  Harness h;
  const Val A = uuid(kOrderA);
  const std::string select = "SELECT * FROM line_items WHERE tenant_id = ? AND order_id = ?";
  ConnectionState rw = h.connection("acme_rw"), admin = h.connection("admin");

  // Unknown id: UNPREPARED for anyone who is constrained (never authorize by id alone).
  const std::string unknown(16, 'q'); // the decision's id is a view of the request's
  Decision d = runExecute(h.engine, rw, unknown, {text("acme"), A});
  CHECK_MSG(d.verdict == Verdict::Unprepared && asStringView(d.unprepared_id) == unknown && d.message.empty(), d);
  ConnectionState ro = h.connection("ro");
  CHECK(runExecute(h.engine, ro, unknown).verdict == Verdict::Unprepared);
  CHECK(runExecute(h.engine, admin, unknown).allowed());

  // The id is tied to the keyspace it was prepared under, not to the executing connection.
  const auto in_orders = h.cluster.prepare(select, "orders");
  const auto in_other = h.cluster.prepare(select, "other");
  CHECK(in_orders->id != in_other->id);
  h.engine.onPrepared(select, "orders", in_orders->prepared);
  h.engine.onPrepared(select, "other", in_other->prepared);
  ConnectionState rw_other = h.connection("acme_rw", "other");
  d = runExecute(h.engine, rw_other, in_orders->id, {text("evil"), A});
  CHECK_MSG(d.verdict == Verdict::Deny && d.reason == VAL, d);
  CHECK(runExecute(h.engine, rw, in_other->id, {text("evil"), A}).allowed()); // other.line_items

  // The server's own word on the table wins over a keyspace the proxy lost track of.
  const auto really_orders = h.cluster.prepare(select, "orders");
  h.engine.onPrepared(select, "other", really_orders->prepared); // caller claims "other"
  d = runExecute(h.engine, rw, really_orders->id, {text("acme"), A});
  CHECK_MSG(d.verdict == Verdict::Deny && d.reason == Reason::UnknownTarget, d);
  h.engine.onPrepared(select, "", really_orders->prepared); // caller knows no keyspace
  d = runExecute(h.engine, rw, really_orders->id, {text("evil"), A});
  CHECK_MSG(d.verdict == Verdict::Deny && d.reason == VAL, d);
  CHECK(runExecute(h.engine, rw, really_orders->id, {text("acme"), A}).allowed());

  // forgetPrepared
  h.engine.forgetPrepared(asBytes(really_orders->id));
  CHECK(h.engine.prepared(asBytes(really_orders->id)) == nullptr);
  CHECK(runExecute(h.engine, rw, really_orders->id, {text("acme"), A}).verdict == Verdict::Unprepared);
}

TEST(matrix_views_and_schema) {
  Harness h;
  const std::string a_key = std::string("tenant_id = 'acme' AND order_id = ") + kOrderA;
  const Reason SCH = Reason::SchemaUnknown;
  const std::vector<Row> rows = {
      // A view of line_items: a read of the base table under another key layout. It must
      // pin the base table's partition key to allowed values, by name.
      {"acme_rw", "SELECT * FROM items_by_sku WHERE sku = 'x'", {}, DENY, KEY},
      {"acme_rw", "SELECT * FROM items_by_sku", {}, DENY, KEY},
      {"acme_rw", "SELECT * FROM items_by_sku WHERE sku = 'x' AND " + a_key, {}, ALLOW, OK},
      {"acme_rw", "SELECT * FROM items_by_sku WHERE sku = ? AND tenant_id = ? AND order_id = ?",
       {text("x"), text("acme"), uuid(kOrderA)}, ALLOW, OK},
      {"acme_rw", "SELECT * FROM items_by_sku WHERE sku = ? AND tenant_id = ? AND order_id = ?",
       {text("x"), text("evil"), uuid(kOrderA)}, DENY, VAL},
      {"acme_rw", "SELECT * FROM items_by_sku WHERE sku = 'x' AND tenant_id = 'acme' ALLOW FILTERING", {}, DENY, KEY},
      // The write-only principal cannot read the base table, so not the view either.
      {"acme_w", "SELECT * FROM items_by_sku WHERE sku = 'x' AND " + a_key, {}, DENY, OP},
      {"noscan", "SELECT * FROM items_by_sku WHERE sku = 'x'", {}, DENY, KEY},
      {"noscan", "SELECT * FROM items_by_sku WHERE sku = 'x' AND tenant_id = 'any' AND order_id = " + std::string(kOrderA), {}, ALLOW, OK},
      // A name the schema does not know, in a keyspace where the principal is constrained
      // on some table: it could be a view of that table.
      {"acme_rw", "SELECT * FROM mystery WHERE k = 1", {}, DENY, SCH},
      {"noscan", "SELECT * FROM mystery", {}, DENY, SCH},
      // Views are read-only, so this does not apply to writes; nor to other keyspaces, nor
      // to principals without table constraints there.
      {"acme_rw", "INSERT INTO mystery (k) VALUES (1)", {}, ALLOW, OK},
      {"acme_rw", "SELECT * FROM other.mystery", {}, ALLOW, OK},
      {"ro", "SELECT * FROM mystery", {}, ALLOW, OK},
      {"admin", "SELECT * FROM mystery", {}, ALLOW, OK},
      // The policy names a column that is not in the partition key: nothing can satisfy it.
      {"badpol", "SELECT * FROM line_items WHERE sku = 'widget' ALLOW FILTERING", {}, DENY, Reason::PolicyColumnNotInKey},
      {"badpol", "SELECT * FROM line_items WHERE " + a_key + " AND sku = 'widget' ALLOW FILTERING", {}, DENY,
       Reason::PolicyColumnNotInKey},
  };
  for (const Row& r : rows) {
    h.run(r);
  }

  // Without any schema source: an unprepared statement on a constrained table cannot be
  // judged, a prepared one can when the PREPARED result reveals the key.
  Engine bare(policyFromYaml(kPolicy), nullptr);
  ConnectionState c = h.connection("acme_rw");
  const std::string select = "SELECT * FROM line_items WHERE tenant_id = ? AND order_id = ?";
  Decision d = runQuery(bare, c, select, {text("acme"), uuid(kOrderA)});
  CHECK_MSG(d.verdict == Verdict::Deny && d.reason == SCH, d);
  const auto prepared = h.cluster.prepare(select, "orders");
  CHECK(prepared->prepared.metadata.pk_indexes == (std::vector<uint16_t>{0, 1}));
  bare.onPrepared(select, "orders", prepared->prepared);
  CHECK(runExecute(bare, c, prepared->id, {text("acme"), uuid(kOrderA)}).allowed());
  d = runExecute(bare, c, prepared->id, {text("evil"), uuid(kOrderA)});
  CHECK_MSG(d.verdict == Verdict::Deny && d.reason == VAL, d);
  // IN (?, ?): pk_indexes is [1, 2], and marker 0 is checked all the same.
  const std::string in = "SELECT * FROM line_items WHERE tenant_id IN (?, ?) AND order_id = ?";
  const auto prepared_in = h.cluster.prepare(in, "orders");
  CHECK(prepared_in->prepared.metadata.pk_indexes == (std::vector<uint16_t>{1, 2}));
  bare.onPrepared(in, "orders", prepared_in->prepared);
  d = runExecute(bare, c, prepared_in->id, {text("evil"), text("acme"), uuid(kOrderA)});
  CHECK_MSG(d.verdict == Verdict::Deny && d.reason == VAL, d);
  CHECK(runExecute(bare, c, prepared_in->id, {text("acme"), text("acme"), uuid(kOrderA)}).allowed());
  // No pk_indexes (the tenant is a literal) and no schema: the key is not known.
  const std::string lit = "SELECT * FROM line_items WHERE tenant_id = 'acme' AND order_id = ?";
  const auto prepared_lit = h.cluster.prepare(lit, "orders");
  CHECK(prepared_lit->prepared.metadata.pk_indexes.empty());
  bare.onPrepared(lit, "orders", prepared_lit->prepared);
  d = runExecute(bare, c, prepared_lit->id, {uuid(kOrderA)});
  CHECK_MSG(d.verdict == Verdict::Deny && d.reason == SCH, d);
  // ... while the engine with a schema source decides it.
  h.engine.onPrepared(lit, "orders", prepared_lit->prepared);
  CHECK(runExecute(h.engine, c, prepared_lit->id, {uuid(kOrderA)}).allowed());

  // The view check can be switched off (and then a view unknown to the schema leaks).
  EngineConfig lax;
  lax.deny_select_on_unknown_table = false;
  Engine lax_engine(policyFromYaml(kPolicy), h.schema, lax);
  CHECK(runQuery(lax_engine, c, "SELECT * FROM mystery WHERE k = 1").allowed());
}

TEST(matrix_insert_json) {
  // The analyzer reports the key of INSERT ... JSON as not restricted today; key
  // extraction is being added. Both are handled: never allowed outside the tenant, and
  // inside it either allowed (extraction) or denied as not restricted (no extraction).
  Harness h;
  ConnectionState rw = h.connection("acme_rw"), ro = h.connection("ro"), admin = h.connection("admin");
  const std::string doc_acme = R"({"tenant_id": "acme", "order_id": "11111111-1111-1111-1111-111111111111", "line": 1})";
  const std::string doc_evil = R"({"tenant_id": "evil", "order_id": "11111111-1111-1111-1111-111111111111", "line": 1})";
  const std::string no_key = R"({"line": 1})";
  auto literal = [](const std::string& doc) { return "INSERT INTO line_items JSON '" + doc + "'"; };

  for (const std::string& doc : {doc_evil, no_key}) {
    Decision d = runQuery(h.engine, rw, literal(doc));
    CHECK_MSG(d.verdict == Verdict::Deny && (d.reason == KEY || d.reason == VAL || d.reason == BAD), d);
    d = runQuery(h.engine, rw, "INSERT INTO line_items JSON ?", {text(doc)});
    CHECK_MSG(d.verdict == Verdict::Deny && (d.reason == KEY || d.reason == VAL || d.reason == BAD), d);
  }
  for (const Decision& d : {runQuery(h.engine, rw, literal(doc_acme)),
                            runQuery(h.engine, rw, "INSERT INTO line_items JSON ?", {text(doc_acme)})}) {
    CHECK_MSG(d.allowed() || (d.verdict == Verdict::Deny && d.reason == KEY), d);
  }
  const Decision now = runQuery(h.engine, rw, literal(doc_acme));
  std::printf("  INSERT JSON inside the allowed tenant is currently %s\n",
              now.allowed() ? "allowed (the analyzer extracts the key)" : "denied (key reported as not restricted)");
  // Where no key condition applies, it is an INSERT like any other.
  CHECK(runQuery(h.engine, rw, "INSERT INTO misc JSON '{\"k\": 1}'").allowed());
  CHECK(runQuery(h.engine, admin, literal(doc_evil)).allowed());
  const Decision d = runQuery(h.engine, ro, literal(doc_acme));
  CHECK_MSG(d.verdict == Verdict::Deny && d.reason == OP, d);
}

TEST(matrix_several_policies_and_identities) {
  Harness h;
  const Val A = uuid(kOrderA);
  const char* select = "SELECT * FROM line_items WHERE tenant_id = ? AND order_id = ?";
  const std::string spiffe = "spiffe://prod/ns/globex/sa/billing";
  // Matched through the peer identity alone.
  h.run({"some_role", select, {text("globex"), A}, ALLOW, OK}, "orders", spiffe);
  h.run({"some_role", select, {text("acme"), A}, DENY, VAL}, "orders", spiffe);
  h.run({"some_role", "SELECT * FROM line_items", {}, DENY, KEY}, "orders", spiffe);
  // An identity outside the prefix matches nothing: unconstrained under default ALLOW.
  h.run({"some_role", select, {text("acme"), A}, ALLOW, OK}, "orders", std::string("spiffe://prod/ns/other/sa/x"));
  // Role and identity each match a policy on the same table: the grants add up.
  h.run({"acme_rw", select, {text("acme"), A}, ALLOW, OK}, "orders", spiffe);
  h.run({"acme_rw", select, {text("globex"), A}, ALLOW, OK}, "orders", spiffe);
  h.run({"acme_rw", select, {text("evil"), A}, DENY, VAL}, "orders", spiffe);
  h.run({"acme_rw", "SELECT * FROM line_items WHERE tenant_id IN (?, ?) AND order_id = ?",
         {text("acme"), text("globex"), A}, DENY, VAL},
        "orders", spiffe); // no single grant covers both values
  h.run({"acme_rw", "SELECT * FROM line_items", {}, DENY, KEY}, "orders", spiffe);
  // The write-only role plus the identity: SELECT comes from the identity's grant only.
  h.run({"acme_w", select, {text("globex"), A}, ALLOW, OK}, "orders", spiffe);
  h.run({"acme_w", select, {text("acme"), A}, DENY, VAL}, "orders", spiffe);

  // A table constraint is not widened by a broader grant of another policy.
  Engine layered(policyFromYaml(R"(
policies:
  everyone-reads-orders:
    principals: [ { cql_role: { any: true } } ]
    constraints: [ { keyspace: orders, operations: [SELECT] } ]
  tenant:
    principals: [ { cql_role: { exact: acme_rw } } ]
    constraints:
      - keyspace: orders
        table: line_items
        operations: [SELECT, INSERT]
        partition_key: { tenant_id: { exact: acme } }
)"),
                 h.schema);
  ConnectionState rw = h.connection("acme_rw"), other = h.connection("someone");
  Decision d = runQuery(layered, rw, select, {text("evil"), A});
  CHECK_MSG(d.verdict == Verdict::Deny && d.reason == VAL, d);
  CHECK(runQuery(layered, rw, select, {text("acme"), A}).allowed());
  CHECK(runQuery(layered, rw, "SELECT * FROM accounts").allowed());          // keyspace grant
  CHECK(!runQuery(layered, rw, "TRUNCATE accounts").allowed());              // SELECT only there
  CHECK(runQuery(layered, other, select, {text("evil"), A}).allowed());      // no table constraint
  CHECK(!runQuery(layered, other, "DELETE FROM accounts WHERE id = 1").allowed());
}

TEST(matrix_default_deny) {
  Cluster cluster = makeCluster();
  const auto schema = cluster.schema();
  Engine engine(policyFromYaml(R"(
default_action: DENY
policies:
  drivers:
    principals: [ { cql_role: { any: true } } ]
    constraints:
      - { keyspace: system, operations: [SELECT] }
      - { keyspace: system_schema, operations: [SELECT] }
  app:
    principals: [ { cql_role: { exact: app } } ]
    constraints:
      - keyspace: orders
        table: line_items
        operations: [SELECT, INSERT]
        partition_key: { tenant_id: { exact: acme } }
        require_partition_key: true
      - { keyspace: orders, table: misc, operations: [ALL] }
  admin:
    principals: [ { cql_role: { exact: admin } } ]
    constraints: [ { keyspace: "*", operations: [ALL] } ]
)"),
                schema);
  auto conn = [](const char* role) {
    ConnectionState c;
    c.setCqlRole(std::string(role));
    c.setKeyspace("orders");
    return c;
  };
  ConnectionState app = conn("app"), stranger = conn("stranger"), admin = conn("admin"), anonymous;
  const std::string key = std::string(" WHERE tenant_id = 'acme' AND order_id = ") + kOrderA;
  auto denied = [&](ConnectionState& c, const std::string& cql, Reason reason) {
    const Decision d = runQuery(engine, c, cql);
    CHECK_MSG(d.verdict == Verdict::Deny && d.reason == reason, cql << " => " << d);
  };
  const Reason NONE = Reason::NoMatchingConstraint;

  CHECK(runQuery(engine, app, "SELECT * FROM line_items" + key).allowed());
  denied(app, "SELECT * FROM line_items WHERE tenant_id = 'evil' AND order_id = " + std::string(kOrderA), VAL);
  denied(app, "DELETE FROM line_items" + key, OP);
  CHECK(runQuery(engine, app, "TRUNCATE misc").allowed());
  CHECK(runQuery(engine, app, "ALTER TABLE misc ADD x int").allowed());
  // Nothing covers these for `app`.
  denied(app, "SELECT * FROM accounts WHERE id = 1", NONE);
  denied(app, "SELECT * FROM other.t", NONE);
  denied(app, "CREATE TYPE orders.address (street text)", NONE);
  denied(app, "CREATE ROLE x", NONE);
  denied(app, "LIST ROLES", NONE);
  denied(app, "DESCRIBE TABLES", NONE);
  denied(app, "SELEC * FROM users", Reason::Unparseable);
  // What every driver needs is granted to everyone, authenticated or not.
  for (ConnectionState* c : {&app, &stranger, &anonymous}) {
    CHECK(runQuery(engine, *c, "SELECT * FROM system.local WHERE key='local'").allowed());
    CHECK(runQuery(engine, *c, "SELECT * FROM system_schema.tables").allowed());
    CHECK(runQuery(engine, *c, "USE orders").allowed());
    denied(*c, "INSERT INTO system.local (key) VALUES ('x')", OP);
  }
  // A principal no policy names specifically.
  denied(stranger, "SELECT * FROM line_items" + key, NONE);
  denied(stranger, "SELECT * FROM misc", NONE);
  CHECK(runExecute(engine, stranger, std::string(16, 'x')).verdict == Verdict::Unprepared);
  // The admin matches `drivers` too, and the most specific scope decides alone: on the
  // system keyspaces the admin is read-only like everyone else, and so is not
  // "unrestricted" (unparseable statements and unknown prepared ids are refused).
  for (const char* cql : {"SELECT * FROM line_items", "DROP KEYSPACE orders", "CREATE ROLE x", "TRUNCATE other.t",
                          "SELECT * FROM system.peers"}) {
    CHECK_MSG(runQuery(engine, admin, cql).allowed(), cql);
  }
  denied(admin, "INSERT INTO system.local (key) VALUES ('x')", OP);
  denied(admin, "SELEC * FROM users", Reason::Unparseable);
  CHECK(runExecute(engine, admin, std::string(16, 'x')).verdict == Verdict::Unprepared);

  // With nothing but "*" constraints, one of them an unconditional ALL, every restriction
  // is lifted, unparseable statements included.
  Engine open(policyFromYaml(R"(
default_action: DENY
policies:
  admin:
    principals: [ { cql_role: { exact: admin } } ]
    constraints:
      - { keyspace: "*", operations: [ALL] }
      - { keyspace: "*", operations: [SELECT] }
)"),
              schema);
  for (const char* cql : {"SELECT * FROM line_items", "DROP KEYSPACE orders", "CREATE ROLE x", "SELEC * FROM users",
                          "INSERT INTO system.local (key) VALUES ('x')"}) {
    CHECK_MSG(runQuery(open, admin, cql).allowed(), cql);
  }
  CHECK(runExecute(open, admin, std::string(16, 'x')).allowed());
  CHECK(!runQuery(open, app, "USE orders; SELECT 1").allowed());
  CHECK(runQuery(open, app, "USE orders").allowed());
}

TEST(engine_precomputation_and_invalidation) {
  Harness h;
  const Val A = uuid(kOrderA);
  const std::string select = "SELECT * FROM line_items WHERE tenant_id = ? AND order_id = ?";
  const auto prepared = h.cluster.prepare(select, "orders");
  h.engine.onPrepared(select, "orders", prepared->prepared);
  ConnectionState rw = h.connection("acme_rw"), rw2 = h.connection("acme_rw", "other"), ro = h.connection("ro");
  auto compiled = [&] { return h.engine.stats().plans_compiled; };

  // One plan per (statement, rules), however many requests and connections use it.
  CHECK(compiled() == 0);
  for (int i = 0; i < 50; i++) {
    CHECK(runExecute(h.engine, rw, prepared->id, {text("acme"), A}).allowed());
    CHECK(!runExecute(h.engine, rw2, prepared->id, {text("evil"), A}).allowed());
  }
  CHECK_EQ(compiled(), 1u);
  CHECK(runExecute(h.engine, ro, prepared->id, {text("evil"), A}).allowed());
  CHECK_EQ(compiled(), 2u);
  // An unconstrained principal costs nothing: no plan, no lookup.
  ConnectionState admin = h.connection("admin");
  CHECK(runExecute(h.engine, admin, prepared->id, {text("evil"), A}).allowed());
  CHECK_EQ(compiled(), 2u);
  // QUERY strings likewise, per keyspace.
  for (int i = 0; i < 10; i++) {
    CHECK(runQuery(h.engine, rw, select, {text("acme"), A}).allowed());
  }
  CHECK_EQ(compiled(), 3u);
  CHECK(runQuery(h.engine, rw2, select, {text("evil"), A}).allowed()); // other.line_items
  CHECK_EQ(compiled(), 4u);

  // A schema change rebuilds the plans that looked at the schema, once.
  h.schema->set("orders", "brand_new", TableSchema{{{"id", ValueType::Int}}, ""});
  CHECK(runExecute(h.engine, rw, prepared->id, {text("acme"), A}).allowed());
  CHECK(runExecute(h.engine, rw, prepared->id, {text("acme"), A}).allowed());
  CHECK_EQ(compiled(), 5u);
  // ... and takes effect: line_items loses a key column, so `order_id` no longer matters
  // and the old "mystery" table becomes known.
  Decision d = runQuery(h.engine, rw, "SELECT * FROM mystery");
  CHECK(d.reason == Reason::SchemaUnknown);
  h.schema->set("orders", "mystery", TableSchema{{{"k", ValueType::Int}}, ""});
  CHECK(runQuery(h.engine, rw, "SELECT * FROM mystery").allowed());
  h.schema->set("orders", "mystery", TableSchema{{{"k", ValueType::Int}}, "line_items"}); // now a view
  d = runQuery(h.engine, rw, "SELECT * FROM mystery");
  CHECK_MSG(d.verdict == Verdict::Deny && d.reason == KEY, d);
  h.schema->erase("orders", "mystery");
  CHECK(runQuery(h.engine, rw, "SELECT * FROM mystery").reason == Reason::SchemaUnknown);

  // A new policy snapshot applies to the next request of every connection.
  const uint64_t before = compiled();
  h.engine.setPolicy(policyFromYaml(R"(
policies:
  now-globex:
    principals: [ { cql_role: { exact: acme_rw } } ]
    constraints:
      - keyspace: orders
        table: line_items
        operations: [SELECT]
        partition_key: { tenant_id: { exact: globex } }
        require_partition_key: true
)"));
  d = runExecute(h.engine, rw, prepared->id, {text("acme"), A});
  CHECK_MSG(d.verdict == Verdict::Deny && d.reason == VAL, d);
  CHECK(runExecute(h.engine, rw, prepared->id, {text("globex"), A}).allowed());
  CHECK(runExecute(h.engine, rw2, prepared->id, {text("globex"), A}).allowed());
  CHECK_EQ(compiled(), before + 1);
  CHECK(runQuery(h.engine, ro, "TRUNCATE accounts").allowed()); // `ro` is no longer mentioned
  h.engine.setPolicy(PolicySnapshot::allowAll());
  CHECK(runExecute(h.engine, rw, prepared->id, {text("acme"), A}).allowed());
  h.engine.setPolicy(nullptr); // ignored
  CHECK(h.engine.policy() != nullptr);
  h.engine.setPolicy(policyFromYaml(kPolicy));
  CHECK(!runExecute(h.engine, rw, prepared->id, {text("globex"), A}).allowed());

  // The same id prepared again (a table dropped and recreated with another key) replaces
  // what was known, plans included.
  Cluster changed = makeCluster();
  changed.addTable("orders", "line_items", {{{"tenant_id", "text"}, {"order_id", "uuid"}}, {"order_id"}, ""});
  const auto reprepared = changed.prepare(select, "orders");
  CHECK(reprepared->id == prepared->id && reprepared->prepared.metadata.pk_indexes == (std::vector<uint16_t>{1}));
  h.engine.onPrepared(select, "orders", reprepared->prepared);
  d = runExecute(h.engine, rw, prepared->id, {text("acme"), A});
  CHECK_MSG(d.verdict == Verdict::Deny && d.reason == Reason::PolicyColumnNotInKey, d);

  // A connection whose identity changes gets the rules of the new identity.
  ConnectionState c = h.connection("admin");
  CHECK(runQuery(h.engine, c, "SELECT * FROM audit").allowed());
  c.setCqlRole(std::string("acme_rw"));
  CHECK(!runQuery(h.engine, c, "SELECT * FROM audit").allowed());

  // Statements too long to cache are decided every time, the same way.
  EngineConfig small;
  small.max_cached_statement_bytes = 16;
  Engine uncached(policyFromYaml(kPolicy), h.schema, small);
  for (int i = 0; i < 3; i++) {
    CHECK(runQuery(uncached, rw, select, {text("acme"), A}).allowed());
    CHECK(!runQuery(uncached, rw, select, {text("evil"), A}).allowed());
  }
  CHECK(uncached.stats().statements.entries == 0 && uncached.stats().plans_compiled == 6);
}
