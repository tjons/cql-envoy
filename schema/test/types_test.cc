#include "cql_schema/types.h"
#include "test.h"

using namespace cql;
using namespace cql::schema;

TEST(types_parse_and_print) {
  // Input as Cassandra prints it (or close to it), and the canonical form.
  const std::pair<const char*, const char*> cases[] = {
      {"text", "text"},
      {"varchar", "text"},
      {"INT", "int"},
      {" uuid ", "uuid"},
      {"timeuuid", "timeuuid"},
      {"counter", "counter"},
      {"duration", "duration"},
      {"empty", "empty"},
      {"list<text>", "list<text>"},
      {"set<int>", "set<int>"},
      {"map<text, int>", "map<text, int>"},
      {"map<text,frozen<list<int>>>", "map<text, frozen<list<int>>>"},
      {"frozen<map<text, int>>", "frozen<map<text, int>>"},
      {"frozen<tuple<int, text, frozen<set<uuid>>>>", "frozen<tuple<int, text, frozen<set<uuid>>>>"},
      {"tuple<int>", "tuple<int>"},
      {"vector<float, 3>", "vector<float, 3>"},
      {"vector<frozen<list<int>>,1536>", "vector<frozen<list<int>>, 1536>"},
      {"address", "address"},
      {"frozen<address>", "frozen<address>"},
      {"\"MyType\"", "\"MyType\""},
      {"frozen<\"My \"\"T\"\"\">", "frozen<\"My \"\"T\"\"\">"},
      {"\"text\"", "\"text\""},     // a UDT that is named like a native type
      {"\"frozen\"", "\"frozen\""}, // or like a parameterized one
      {"ks.address", "ks.address"},
      {"\"Ks\".\"Addr\"", "\"Ks\".\"Addr\""},
      {"'org.apache.cassandra.db.marshal.DynamicCompositeType(a=>org.apache.cassandra.db.marshal.BytesType)'",
       "'org.apache.cassandra.db.marshal.DynamicCompositeType(a=>org.apache.cassandra.db.marshal.BytesType)'"},
      {"'it''s'", "'it''s'"},
      {"map<frozen<address>, list<frozen<tuple<int, \"T\">>>>",
       "map<frozen<address>, list<frozen<tuple<int, \"T\">>>>"},
  };
  for (const auto& [in, canonical] : cases) {
    const auto t = parseCqlType(in);
    CHECK_MSG(t.has_value(), in);
    if (!t) {
      continue;
    }
    CHECK_EQ(t->toString(), std::string(canonical));
    // The canonical form reads back as the same type.
    const auto again = parseCqlType(t->toString());
    CHECK_MSG(again && *again == *t, in);
  }
}

TEST(types_structure) {
  const auto t = parseCqlType("frozen<map<text, list<address>>>");
  CHECK(t.has_value());
  CHECK(t->frozen && t->kind == CqlType::Kind::Map && t->params.size() == 2);
  CHECK(t->params[0].kind == CqlType::Kind::Native && t->params[0].name == "text");
  CHECK(t->params[1].kind == CqlType::Kind::List && !t->params[1].frozen);
  CHECK(t->params[1].params[0].kind == CqlType::Kind::Udt && t->params[1].params[0].name == "address");
  const auto v = parseCqlType("vector<float, 3>");
  CHECK(v && v->kind == CqlType::Kind::Vector && v->dimension == 3 && v->params[0].name == "float");
  const auto c = parseCqlType("'a.b.C'");
  CHECK(c && c->kind == CqlType::Kind::Custom && c->name == "a.b.C");
  const auto q = parseCqlType("\"Int\"");
  CHECK(q && q->kind == CqlType::Kind::Udt && q->name == "Int");
}

TEST(types_rejected) {
  const char* bad[] = {
      "",          " ",           "<",           "text>",        "list<text",    "list<>",
      "list<text, int>", "map<text>", "map<text, int, int>", "tuple<>", "frozen<>", "frozen<text, int>",
      "vector<float>", "vector<float, 0>", "vector<float, x>", "vector<float, 3, 4>",
      "vector<float, 99999999999>", "int<text>", "address<text>", "text int", "text,", "list<text>>",
      "'unterminated", "''", "\"unterminated", "\"\"", "ks.", ".t", "1int", "frozen<list<text>> x",
      "text; DROP", "list<te xt>",
  };
  for (const char* in : bad) {
    CHECK_MSG(!parseCqlType(in).has_value(), "accepted: " << in);
  }
}

TEST(types_limits) {
  std::string deep, close;
  for (int i = 0; i < 20; i++) {
    deep += "list<";
    close += ">";
  }
  CHECK(parseCqlType(deep + "int" + close).has_value());
  TypeLimits shallow;
  shallow.max_depth = 8;
  CHECK(!parseCqlType(deep + "int" + close, shallow).has_value());
  std::string huge = deep;
  for (int i = 0; i < 2000; i++) {
    huge += "list<";
    close += ">";
  }
  CHECK(!parseCqlType(huge + "int" + close).has_value()); // too long, and too deep
  TypeLimits tiny;
  tiny.max_length = 3;
  CHECK(parseCqlType("int", tiny).has_value());
  CHECK(!parseCqlType("text", tiny).has_value());
}

TEST(types_from_protocol) {
  ColumnType text;
  text.id = 0x000D;
  CHECK_EQ(typeFromProtocol(text).toString(), std::string("text"));
  ColumnType uuid;
  uuid.id = 0x000C;
  ColumnType map;
  map.id = TypeId::Map;
  map.params = {text, uuid};
  CHECK_EQ(typeFromProtocol(map).toString(), std::string("map<text, uuid>"));
  ColumnType udt;
  udt.id = TypeId::Udt;
  udt.udt_keyspace = "ks";
  udt.udt_name = "Addr";
  CHECK_EQ(typeFromProtocol(udt).toString(), std::string("ks.\"Addr\""));
  ColumnType custom;
  custom.id = TypeId::Custom;
  custom.custom = "org.apache.cassandra.db.marshal.VectorType(org.apache.cassandra.db.marshal.FloatType , 3)";
  CHECK(typeFromProtocol(custom).kind == CqlType::Kind::Custom);
  ColumnType unknown;
  unknown.id = 0x0077;
  CHECK(typeFromProtocol(unknown).kind == CqlType::Kind::Custom);
  ColumnType empty_id;
  empty_id.id = 0xFFFF;
  CHECK(typeFromProtocol(empty_id).kind == CqlType::Kind::Custom);

  // Comparing what the schema says with what the protocol says.
  CHECK(sameColumnType(*parseCqlType("frozen<map<text, uuid>>"), typeFromProtocol(map)));
  CHECK(!sameColumnType(*parseCqlType("map<text, int>"), typeFromProtocol(map)));
  CHECK(sameColumnType(*parseCqlType("frozen<\"Addr\">"), typeFromProtocol(udt)));
  CHECK(!sameColumnType(*parseCqlType("frozen<addr>"), typeFromProtocol(udt)));
  CHECK(sameColumnType(*parseCqlType("vector<float, 3>"), typeFromProtocol(custom)));
  CHECK(sameColumnType(*parseCqlType("varchar"), typeFromProtocol(text)));
  CHECK(!sameColumnType(*parseCqlType("ascii"), typeFromProtocol(text)));
}
