#include "cql_schema/classifier.h"
#include "test.h"

using namespace cql::schema;
using Kind = Classification::Kind;

TEST(classifier_schema_reads) {
  struct Case {
    const char* cql;
    Source source;
    bool qualified;
    bool is_virtual;
    const char* keyspace; // nullptr: no filter, "?": marker
    const char* name;
  };
  const Case cases[] = {
      // What the four drivers send (see the fixture report).
      {"SELECT * FROM system_schema.columns", Source::Columns, true, false, nullptr, nullptr},
      {"SELECT * FROM system_schema.tables", Source::Tables, true, false, nullptr, nullptr},
      {"SELECT * FROM system_schema.views", Source::Views, true, false, nullptr, nullptr},
      {"SELECT * FROM system_schema.indexes", Source::Indexes, true, false, nullptr, nullptr},
      {"SELECT * from system_virtual_schema.columns", Source::Columns, true, true, nullptr, nullptr},
      {"SELECT * FROM system_virtual_schema.tables", Source::Tables, true, true, nullptr, nullptr},
      {"SELECT * FROM system_schema.columns WHERE keyspace_name = 'testbed' AND table_name = 'users'",
       Source::Columns, true, false, "testbed", "users"},
      {"SELECT * FROM system_schema.views WHERE keyspace_name = 'testbed' AND view_name = 'users'",
       Source::Views, true, false, "testbed", "users"},
      {"SELECT * FROM system_schema.indexes WHERE keyspace_name='testbed' AND table_name='users'",
       Source::Indexes, true, false, "testbed", "users"},
      {"\n\t\tSELECT\n\t\t\tkeyspace_name, table_name\n\t\tFROM system_schema.tables", Source::Tables,
       true, false, nullptr, nullptr},
      {"SELECT keyspace_name, table_name, column_name, clustering_order, type, kind, position "
       "FROM system_schema.columns",
       Source::Columns, true, false, nullptr, nullptr},
      // Other spellings of the same shapes.
      {"select * from System_Schema.Columns;", Source::Columns, true, false, nullptr, nullptr},
      {"SELECT * FROM \"system_schema\".\"columns\"", Source::Columns, true, false, nullptr, nullptr},
      {"/* x */ SELECT * -- y\n FROM system_schema.columns // z\n", Source::Columns, true, false,
       nullptr, nullptr},
      {"SELECT * FROM system_schema.columns WHERE keyspace_name = 'ks'", Source::Columns, true,
       false, "ks", nullptr},
      {"SELECT * FROM system_schema.columns WHERE table_name = 't' AND keyspace_name = 'it''s'",
       Source::Columns, true, false, "it's", "t"},
      {"SELECT * FROM system_schema.columns WHERE keyspace_name = $$k$$", Source::Columns, true,
       false, "k", nullptr},
      {"SELECT * FROM system_schema.columns WHERE keyspace_name = ? AND table_name = ?",
       Source::Columns, true, false, "?", "?"},
      {"SELECT \"kind\", keyspace_name FROM system_schema.columns", Source::Columns, true, false,
       nullptr, nullptr},
      // Bare names: candidates, settled by the result metadata.
      {"SELECT * FROM columns", Source::Columns, false, false, nullptr, nullptr},
      {"SELECT * FROM tables WHERE keyspace_name = 'a'", Source::Tables, false, false, "a", nullptr},
  };
  for (const Case& c : cases) {
    const Classification r = classifyStatement(c.cql);
    CHECK_MSG(r.kind == Kind::SchemaRead, c.cql);
    CHECK_MSG(r.source == c.source && r.qualified == c.qualified && r.is_virtual == c.is_virtual, c.cql);
    const auto check = [&](const FilterTerm& term, const char* want) {
      if (!want) {
        CHECK_MSG(term.kind == FilterTerm::Kind::None, c.cql);
      } else if (std::string_view(want) == "?") {
        CHECK_MSG(term.kind == FilterTerm::Kind::Marker, c.cql);
      } else {
        CHECK_MSG(term.kind == FilterTerm::Kind::Literal && term.literal == want, c.cql);
      }
    };
    check(r.keyspace, c.keyspace);
    check(r.name, c.name);
  }
  // Markers are numbered in statement order, whichever column they belong to.
  const Classification m =
      classifyStatement("SELECT * FROM system_schema.columns WHERE table_name = ? AND keyspace_name = ?");
  CHECK(m.name.marker == 0 && m.keyspace.marker == 1);
}

// Shapes whose result would not be "all rows of the named scope, each column meaning what
// its name says". None of them may be learned from.
TEST(classifier_hostile_shapes_rejected) {
  const char* rejected[] = {
      // rows missing
      "SELECT * FROM system_schema.columns LIMIT 1",
      "SELECT * FROM system_schema.columns WHERE keyspace_name = 'k' LIMIT 1",
      "SELECT * FROM system_schema.columns PER PARTITION LIMIT 1",
      "SELECT * FROM system_schema.columns WHERE kind = 'partition_key' ALLOW FILTERING",
      "SELECT * FROM system_schema.columns WHERE keyspace_name = 'k' AND kind = 'regular' ALLOW FILTERING",
      "SELECT * FROM system_schema.columns WHERE position = 0 ALLOW FILTERING",
      "SELECT * FROM system_schema.columns ALLOW FILTERING",
      "SELECT * FROM system_schema.columns WHERE keyspace_name = 'k' AND table_name = 't' AND column_name = 'c'",
      "SELECT * FROM system_schema.columns WHERE keyspace_name = 'k' AND table_name = 't' AND column_name > 'c'",
      "SELECT * FROM system_schema.columns WHERE keyspace_name = 'k' AND table_name > 't'",
      "SELECT * FROM system_schema.columns WHERE keyspace_name IN ('a', 'b')",
      "SELECT * FROM system_schema.columns WHERE table_name = 't'",
      "SELECT * FROM system_schema.columns WHERE keyspace_name = 'a' AND keyspace_name = 'b'",
      "SELECT * FROM system_schema.columns WHERE token(keyspace_name) > 0",
      "SELECT * FROM system_schema.columns WHERE keyspace_name = 'k' ORDER BY table_name DESC",
      "SELECT * FROM system_schema.columns GROUP BY keyspace_name",
      "SELECT DISTINCT keyspace_name FROM system_schema.columns",
      "SELECT * FROM system_schema.views WHERE keyspace_name = 'k' AND table_name = 't'",
      "SELECT * FROM system_schema.tables WHERE keyspace_name = 'k' AND view_name = 't'",
      // columns that do not mean what they are called
      "SELECT keyspace_name, table_name, column_name AS kind, kind AS column_name, position, type "
      "FROM system_schema.columns",
      "SELECT keyspace_name, table_name, column_name, kind, position, clustering_order AS type "
      "FROM system_schema.columns",
      "SELECT JSON * FROM system_schema.columns",
      "SELECT JSON keyspace_name, table_name FROM system_schema.tables",
      "SELECT keyspace_name, table_name, column_name, kind, position, CAST(position AS text) AS type "
      "FROM system_schema.columns",
      "SELECT keyspace_name, table_name, column_name, kind, max(position) AS position, type "
      "FROM system_schema.columns",
      "SELECT keyspace_name, table_name, column_name, kind, position, (text)'int' AS type "
      "FROM system_schema.columns",
      "SELECT count(*) FROM system_schema.columns",
      "SELECT * , keyspace_name FROM system_schema.columns",
      // filter values the tracker could not know
      "SELECT * FROM system_schema.columns WHERE keyspace_name = :ks",
      "SELECT * FROM system_schema.columns WHERE keyspace_name = textAsBlob('k')",
      "SELECT * FROM system_schema.columns WHERE keyspace_name = 1",
      // not the schema tables
      "SELECT * FROM evil.columns",
      "SELECT * FROM system_schema.keyspaces",
      "SELECT * FROM system_schema.types",
      "SELECT * FROM \"System_Schema\".columns",
      "SELECT * FROM system_schema.\"Columns\"",
      "SELECT * FROM system_virtual_schema.views",
      "SELECT * FROM system_virtual_schema.indexes",
      "SELECT * FROM system_schema.columns.x",
      "SELECT * FROM system_schema . columns x",
      "SELECT * FROM users",
      // a table name hidden in a literal or a comment
      "SELECT 'x FROM system_schema.columns' FROM users",
      "SELECT * FROM users /* FROM system_schema.columns */",
      "SELECT * FROM users -- FROM system_schema.columns\n",
      // trailing statements and junk
      "SELECT * FROM system_schema.columns; SELECT * FROM x",
      "SELECT * FROM system_schema.columns;;",
      "SELECT * FROM system_schema.columns /* unterminated",
      "SELECT * FROM system_schema.columns WHERE keyspace_name = 'unterminated",
      "SELECT",
      "SELECT *",
      "SELECT * FROM",
      "SELECT FROM system_schema.columns",
      "SELECT , FROM system_schema.columns",
      "",
      "   ",
      "USE system_schema",
      "INSERT INTO system_schema.columns (keyspace_name) VALUES ('x')",
      "TRUNCATE system_schema.columns",
      "BEGIN BATCH DROP TABLE t APPLY BATCH",
  };
  for (const char* cql : rejected) {
    CHECK_MSG(classifyStatement(cql).kind == Kind::None, "classified: " << cql);
  }
}

TEST(classifier_ddl) {
  const char* ddl[] = {
      "CREATE TABLE t (a int PRIMARY KEY)",
      "create keyspace k with replication = {'class': 'SimpleStrategy'}",
      "DROP TABLE IF EXISTS t",
      "ALTER TABLE t RENAME a TO b",
      "/* hidden */ DROP TABLE t",
      "-- c\nALTER TYPE x ADD y int",
      "  CREATE INDEX i ON t (a)",
      "CREATE MATERIALIZED VIEW v AS SELECT * FROM t WHERE a IS NOT NULL PRIMARY KEY (a)",
      "DROP KEYSPACE k;",
  };
  for (const char* cql : ddl) {
    CHECK_MSG(classifyStatement(cql).kind == Kind::Ddl, cql);
  }
  CHECK(classifyStatement("GRANT SELECT ON t TO r").kind == Kind::None);
  CHECK(classifyStatement("\"DROP\" TABLE t").kind == Kind::None);
  CHECK(classifyStatement("'DROP TABLE t'").kind == Kind::None);
}

TEST(classifier_metadata_names) {
  bool v = true;
  CHECK(sourceFromMetadata("system_schema", "columns", v) == Source::Columns && !v);
  CHECK(sourceFromMetadata("system_virtual_schema", "tables", v) == Source::Tables && v);
  CHECK(sourceFromMetadata("system_virtual_schema", "views", v) == Source::None);
  CHECK(sourceFromMetadata("System_Schema", "columns", v) == Source::None);
  CHECK(sourceFromMetadata("evil", "columns", v) == Source::None);
  CHECK(sourceFromMetadata("system_schema", "keyspaces", v) == Source::None);
}
