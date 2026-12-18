#include "cql_topology/classifier.h"
#include "test.h"

using namespace cql::topology;

namespace {

void expect(std::string_view cql, Table table, bool qualified, int line) {
  const Classification c = classifyStatement(cql);
  if (c.table != table || c.qualified != qualified) {
    testing::fail(__FILE__, line,
                  "classify(" + std::string(cql) + ") = " + tableName(c.table) +
                      (c.qualified ? " (qualified)" : " (bare)") + ", want " + tableName(table));
  }
}
#define EXPECT_TABLE(cql, table) expect(cql, table, true, __LINE__)
#define EXPECT_BARE(cql, table) expect(cql, table, false, __LINE__)
#define EXPECT_NONE(cql) expect(cql, Table::None, false, __LINE__)

} // namespace

TEST(classifier_driver_queries) {
  // Every topology statement in the captures (see fixtures_rewrite_all_nodes_visible).
  // gocql v2.2.0
  EXPECT_TABLE("SELECT * FROM system.local WHERE key='local'", Table::Local);
  EXPECT_TABLE("SELECT * FROM system.peers", Table::Peers);
  EXPECT_TABLE("SELECT * FROM system.peers_v2", Table::PeersV2);
  EXPECT_TABLE("SELECT schema_version FROM system.local WHERE key='local'", Table::Local);
  // Java 4.19.4
  EXPECT_TABLE("SELECT * FROM system.local", Table::Local);
  EXPECT_TABLE("SELECT cluster_name FROM system.local", Table::Local);
  // Python 3.30.1
  EXPECT_TABLE("SELECT host_id, peer, peer_port, native_address, native_port, schema_version "
               "FROM system.peers_v2",
               Table::PeersV2);
  // The workloads' own query after USE "system".
  EXPECT_BARE("SELECT cluster_name FROM local", Table::Local);
  // In the drivers' source but not in the captures.
  EXPECT_TABLE("SELECT * FROM system.peers_v2 WHERE peer = :address and peer_port = :port",
               Table::PeersV2);
  EXPECT_TABLE("SELECT * FROM system.peers WHERE peer = :address", Table::Peers);
  EXPECT_TABLE("SELECT peer, host_id, rpc_address, schema_version FROM system.peers", Table::Peers);
  EXPECT_TABLE("SELECT rpc_address FROM system.local WHERE key='local'", Table::Local);
}

TEST(classifier_variations) {
  EXPECT_TABLE("select * from system.peers_v2", Table::PeersV2);
  EXPECT_TABLE("SeLeCt * FrOm SYSTEM.PEERS_V2", Table::PeersV2);
  EXPECT_TABLE("  \n\tSELECT\n  *\n FROM\tsystem.local\n WHERE key = 'local' ;", Table::Local);
  EXPECT_TABLE("SELECT * FROM system . peers", Table::Peers);
  EXPECT_TABLE("SELECT * FROM system.peers;", Table::Peers);
  EXPECT_TABLE("SELECT * FROM \"system\".\"peers_v2\"", Table::PeersV2);
  EXPECT_TABLE("SELECT * FROM \"system\".local", Table::Local);
  EXPECT_TABLE("SELECT * FROM system.\"peers\"", Table::Peers);
  EXPECT_TABLE("/* hello */ SELECT /* from nowhere */ * FROM system.peers -- trailing", Table::Peers);
  EXPECT_TABLE("-- leading comment\nSELECT * FROM system.local", Table::Local);
  EXPECT_TABLE("// leading comment\nSELECT * FROM/**/system/**/./**/local", Table::Local);
  EXPECT_TABLE("SELECT JSON * FROM system.peers_v2", Table::PeersV2);
  EXPECT_TABLE("SELECT DISTINCT peer FROM system.peers", Table::Peers);
  EXPECT_TABLE("SELECT count(*), max(writetime(rack)) FROM system.local", Table::Local);
  EXPECT_TABLE("SELECT 'from x', $$ from y $$, \"from\" FROM system.peers", Table::Peers);
  EXPECT_TABLE("SELECT * FROM system.peers WHERE peer = '10.0.0.1' ALLOW FILTERING", Table::Peers);
  // The tail of the statement does not matter, even if it is broken.
  EXPECT_TABLE("SELECT * FROM system.peers WHERE x = 'unterminated", Table::Peers);
  EXPECT_BARE("SELECT * FROM peers_v2", Table::PeersV2);
  EXPECT_BARE("select * from \"peers\" where peer = ?", Table::Peers);
  EXPECT_BARE("SELECT * FROM LOCAL", Table::Local);
}

TEST(classifier_negatives) {
  EXPECT_NONE("");
  EXPECT_NONE("   ");
  EXPECT_NONE("SELECT");
  EXPECT_NONE("SELECT * FROM");
  EXPECT_NONE("SELECT * FROM system");
  EXPECT_NONE("SELECT * FROM system.");
  EXPECT_NONE("SELECT * FROM users WHERE id = ?");
  EXPECT_NONE("SELECT * FROM testbed.users");
  EXPECT_NONE("SELECT keyspace_name, table_name FROM system_schema.tables");
  EXPECT_NONE("SELECT * FROM system_traces.sessions WHERE session_id = 3c994460-f9cf-11f1-8d01-0f53db1d9796");
  EXPECT_NONE("SELECT * FROM system_views.peers");
  EXPECT_NONE("SELECT * FROM system.peers_v3");
  EXPECT_NONE("SELECT * FROM system.peers_v2x");
  EXPECT_NONE("SELECT * FROM system.local_stuff");
  EXPECT_NONE("SELECT * FROM system.size_estimates");
  // Another keyspace's table of the same name.
  EXPECT_NONE("SELECT * FROM app.peers");
  EXPECT_NONE("SELECT * FROM app.local");
  EXPECT_NONE("SELECT * FROM \"app\".\"peers_v2\"");
  // Quoted identifiers are case-sensitive: these are not the system tables.
  EXPECT_NONE("SELECT * FROM \"System\".peers");
  EXPECT_NONE("SELECT * FROM \"SYSTEM\".\"LOCAL\"");
  EXPECT_NONE("SELECT * FROM system.\"Peers\"");
  EXPECT_NONE("SELECT * FROM \"Local\"");
  EXPECT_NONE("SELECT * FROM \"sys\"\"tem\".peers");
  // The table only appears inside a literal, a comment or a quoted column name.
  EXPECT_NONE("SELECT * FROM notes WHERE body = 'SELECT * FROM system.peers'");
  EXPECT_NONE("SELECT 'x FROM system.peers' FROM notes");
  EXPECT_NONE("SELECT $$ FROM system.local $$ FROM notes");
  EXPECT_NONE("SELECT \"FROM system.peers\" FROM notes");
  EXPECT_NONE("SELECT a /* FROM system.peers */ FROM notes");
  EXPECT_NONE("SELECT a -- FROM system.peers\n FROM notes");
  EXPECT_NONE("SELECT * FROM notes WHERE t = 'it''s FROM system.local'");
  EXPECT_NONE("SELECT * FROM notes WHERE system.peers = 1");
  // Not SELECT.
  EXPECT_NONE("INSERT INTO system.peers (peer) VALUES ('10.0.0.1')");
  EXPECT_NONE("UPDATE system.local SET cluster_name = 'x' WHERE key = 'local'");
  EXPECT_NONE("DELETE FROM system.peers WHERE peer = '10.0.0.1'");
  EXPECT_NONE("USE system");
  EXPECT_NONE("USE \"system\"");
  EXPECT_NONE("BEGIN BATCH INSERT INTO t (a) VALUES (1) APPLY BATCH");
  EXPECT_NONE("-- SELECT * FROM system.peers");
  EXPECT_NONE("/* SELECT * FROM system.peers");
  EXPECT_NONE("SELECT 'unterminated FROM system.peers");
  EXPECT_NONE("SELECTED * FROM system.peers");
  EXPECT_NONE("SELECT * FROMM system.peers");
}

TEST(classifier_metadata_names) {
  CHECK(tableFromMetadata("system", "local") == Table::Local);
  CHECK(tableFromMetadata("system", "peers") == Table::Peers);
  CHECK(tableFromMetadata("system", "peers_v2") == Table::PeersV2);
  CHECK(tableFromMetadata("System", "peers") == Table::None);
  CHECK(tableFromMetadata("app", "peers") == Table::None);
  CHECK(tableFromMetadata("system", "peers_v3") == Table::None);
}

TEST(classifier_restricted) {
  // A WHERE clause right after the table name: a lookup by key.
  CHECK(classifyStatement("SELECT * FROM system.peers WHERE peer = :address").restricted);
  CHECK(classifyStatement("SELECT * FROM system.peers_v2 WHERE peer = :address and peer_port = :port").restricted);
  CHECK(classifyStatement("select * from \"system\".\"peers_v2\"\n where peer = '10.0.0.1'").restricted);
  CHECK(classifyStatement("SELECT * FROM system.local WHERE key='local'").restricted);
  CHECK(classifyStatement("SELECT * FROM peers WHERE peer = ?").restricted);
  CHECK(!classifyStatement("SELECT * FROM peers WHERE peer = ?").qualified);
  CHECK(!classifyStatement("SELECT * FROM system.peers").restricted);
  CHECK(!classifyStatement("SELECT * FROM system.peers_v2;").restricted);
  CHECK(!classifyStatement("SELECT * FROM system.peers LIMIT 10").restricted);
  CHECK(!classifyStatement("SELECT * FROM peers_v2").restricted);
  CHECK(!classifyStatement("SELECT * FROM system.peers -- WHERE peer = 1").restricted);
  CHECK(!classifyStatement("SELECT * FROM app.t WHERE peer = ?").restricted);
}
