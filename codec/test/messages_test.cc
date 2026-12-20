// Typed body parsers/serializers, on hand-built bodies. Covers the shapes the captured
// fixtures do not contain (named and unset values, v5-only fields, every ERROR code,
// topology/status events, nested column types).
#include <cstring>

#include "cql_codec/decoder.h"
#include "cql_codec/messages.h"
#include "test.h"

using namespace cql;

namespace {

FrameHeader hdr(uint8_t version, Opcode op, bool response = false, uint8_t flags = 0) {
  FrameHeader h;
  h.version = version;
  h.response = response;
  h.flags = flags;
  h.opcode = static_cast<uint8_t>(op);
  return h;
}

// Parses `body` as opcode `op`; checks it serializes back identically, that every proper
// prefix is rejected, and that one trailing byte is rejected. Returns the parsed message.
Message roundTrip(uint8_t version, Opcode op, const Buffer& body, int line) {
  const FrameHeader h = hdr(version, op, opcodeValidFor(static_cast<uint8_t>(op), Direction::Response));
  Message m;
  if (!parseMessage(h, body, m)) {
    testing::fail(__FILE__, line, "body did not parse");
    return m;
  }
  Buffer again;
  serializeMessage(h, m, again);
  if (again != body) {
    testing::fail(__FILE__, line, "serialized body differs");
  }
  for (size_t n = 0; n < body.size(); n++) {
    Message t;
    if (parseMessage(h, Bytes(body).first(n), t)) {
      testing::fail(__FILE__, line, "truncated body (" + std::to_string(n) + " bytes) parsed");
      break;
    }
  }
  Buffer longer = body;
  longer.push_back(0);
  Message t;
  if (parseMessage(h, longer, t)) {
    testing::fail(__FILE__, line, "body with a trailing byte parsed");
  }
  return m;
}
#define ROUND_TRIP(version, op, body) roundTrip(version, op, body, __LINE__)

bool parses(uint8_t version, Opcode op, const Buffer& body) {
  Message m;
  return parseMessage(
      hdr(version, op, opcodeValidFor(static_cast<uint8_t>(op), Direction::Response)), body, m);
}

Bytes B(std::string_view s) { return asBytes(s); }
// Literals with embedded NULs need an explicit length.
constexpr std::string_view kIp1("\x0a\x00\x00\x01", 4);
constexpr std::string_view kIp2("\x0a\x00\x00\x02", 4);
constexpr std::string_view kInt42("\x00\x00\x00\x2a", 4);

} // namespace

TEST(startup_supported_auth) {
  Buffer b;
  putStringMap(b, {{"CQL_VERSION", "3.0.0"}, {"COMPRESSION", "lz4"}});
  auto m = ROUND_TRIP(4, Opcode::Startup, b);
  const auto& s = std::get<Startup>(m);
  CHECK(s.option("COMPRESSION") == std::string_view("lz4"));
  CHECK(!s.option("NOPE"));

  b.clear();
  putU16(b, 2);
  putString(b, "COMPRESSION");
  putStringList(b, {"snappy", "lz4"});
  putString(b, "PROTOCOL_VERSIONS");
  putStringList(b, {"3/v3", "4/v4", "5/v5"});
  m = ROUND_TRIP(5, Opcode::Supported, b);
  CHECK_EQ(std::get<Supported>(m).options[1].second.size(), size_t{3});

  b.clear();
  putString(b, "org.apache.cassandra.auth.PasswordAuthenticator");
  m = ROUND_TRIP(4, Opcode::Authenticate, b);
  CHECK(std::get<Authenticate>(m).authenticator.ends_with("PasswordAuthenticator"));

  b.clear();
  const std::string_view token("\0app_rw\0app_rw_pw", 17);
  putValue(b, Value::of(B(token)));
  m = ROUND_TRIP(4, Opcode::AuthResponse, b);
  PlainCredentials creds;
  CHECK(parsePlainCredentials(std::get<AuthToken>(m).token.data, creds));
  CHECK(creds.username == "app_rw");
  CHECK(creds.password == "app_rw_pw");
  CHECK(creds.authorization_id.empty());
  CHECK(!parsePlainCredentials(B("no-nul-here"), creds));
  CHECK(!parsePlainCredentials(B(std::string_view("\0only-one", 9)), creds));

  b.clear();
  putValue(b, Value::null());
  m = ROUND_TRIP(4, Opcode::AuthSuccess, b);
  CHECK(std::get<AuthToken>(m).token.isNull());
  ROUND_TRIP(4, Opcode::AuthChallenge, b);

  CHECK(parses(4, Opcode::Ready, {}));
  CHECK(parses(4, Opcode::Options, {}));
  CHECK(!parses(4, Opcode::Ready, {0}));

  b.clear();
  putStringList(b, {"TOPOLOGY_CHANGE", "STATUS_CHANGE", "SCHEMA_CHANGE"});
  m = ROUND_TRIP(4, Opcode::Register, b);
  CHECK_EQ(std::get<Register>(m).event_types.size(), size_t{3});
}

TEST(query_positional_values_v4) {
  using namespace QueryFlags;
  Buffer b;
  putLongString(b, "SELECT * FROM ks.t WHERE a = ? AND b = ? AND c = ?");
  putU16(b, 0x0006); // LOCAL_QUORUM
  putU8(b, Values | SkipMetadata | PageSize | PagingState | SerialConsistency | DefaultTimestamp);
  putU16(b, 3);
  putValue(b, Value::of(B("abc")));
  putValue(b, Value::null());
  putValue(b, Value::unset());
  putI32(b, 5000);
  putValue(b, Value::of(B("page-state")));
  putU16(b, 0x0009);
  putI64(b, 1700000000123456);
  const auto m = ROUND_TRIP(4, Opcode::Query, b);
  const auto& q = std::get<Query>(m);
  CHECK(q.query.starts_with("SELECT"));
  CHECK_EQ(q.params.consistency, 6);
  CHECK_EQ(q.params.values.size(), size_t{3});
  CHECK(asStringView(q.params.values[0].data) == "abc");
  CHECK(q.params.values[1].isNull());
  CHECK(q.params.values[2].isUnset());
  CHECK(q.params.names.empty());
  CHECK_EQ(q.params.page_size, 5000);
  CHECK(asStringView(q.params.paging_state.data) == "page-state");
  CHECK_EQ(q.params.serial_consistency, 9);
  CHECK_EQ(q.params.timestamp, int64_t{1700000000123456});
}

TEST(query_named_values) {
  using namespace QueryFlags;
  Buffer b;
  putLongString(b, "INSERT INTO t (a, b) VALUES (:a, :b)");
  putU16(b, 1);
  putU8(b, Values | NamesForValues);
  putU16(b, 2);
  putString(b, "a");
  putValue(b, Value::of(B(kInt42)));
  putString(b, "b");
  putValue(b, Value::unset());
  const auto m = ROUND_TRIP(4, Opcode::Query, b);
  const auto& p = std::get<Query>(m).params;
  CHECK_EQ(p.names.size(), size_t{2});
  CHECK(p.names[0] == "a" && p.names[1] == "b");
  CHECK(p.values[1].isUnset());
}

TEST(query_v5_fields) {
  using namespace QueryFlags;
  Buffer b;
  putLongString(b, "SELECT now() FROM system.local");
  putU16(b, 1);
  putI32(b, PageSize | Keyspace | NowInSeconds); // flags are an [int] in v5
  putI32(b, 100);
  putString(b, "ks1");
  putI32(b, 1765000000);
  const auto m = ROUND_TRIP(5, Opcode::Query, b);
  const auto& p = std::get<Query>(m).params;
  CHECK(p.keyspace == "ks1");
  CHECK_EQ(p.now_in_seconds, 1765000000);
  CHECK_EQ(p.flags, uint32_t{PageSize | Keyspace | NowInSeconds});
  // The same bytes are not a valid v4 body (flags there are one byte).
  CHECK(!parses(4, Opcode::Query, b));
}

TEST(query_rejects_what_it_does_not_understand) {
  auto body = [](uint8_t version, uint32_t flags, int32_t value_len = 0) {
    Buffer b;
    putLongString(b, "SELECT 1");
    putU16(b, 1);
    if (version >= 5) {
      putI32(b, static_cast<int32_t>(flags));
    } else {
      putU8(b, static_cast<uint8_t>(flags));
    }
    if (flags & QueryFlags::Values) {
      putU16(b, 1);
      putI32(b, value_len);
    }
    return b;
  };
  CHECK(parses(4, Opcode::Query, body(4, 0)));
  CHECK(!parses(4, Opcode::Query, body(4, 0x80)));   // keyspace flag is v5 only
  CHECK(parses(5, Opcode::Query, body(5, 0x02)));
  CHECK(!parses(5, Opcode::Query, body(5, 0x200)));  // unknown flag bit
  CHECK(parses(4, Opcode::Query, body(4, 1, -2)));   // unset
  CHECK(!parses(4, Opcode::Query, body(4, 1, -3)));  // no such [value] length
  CHECK(parses(3, Opcode::Query, body(3, 1, -1)));
  Buffer neg;
  putI32(neg, -1); // negative [long string] length
  CHECK(!parses(4, Opcode::Query, neg));
}

TEST(execute_and_prepare) {
  using namespace QueryFlags;
  const Buffer id = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  Buffer b;
  putShortBytes(b, id);
  putU16(b, 4);
  putU8(b, Values);
  putU16(b, 1);
  putValue(b, Value::of(B("k")));
  auto m = ROUND_TRIP(4, Opcode::Execute, b);
  CHECK(std::get<Execute>(m).id.size() == 16);
  CHECK(std::get<Execute>(m).result_metadata_id.empty());

  b.clear();
  putShortBytes(b, id);
  putShortBytes(b, B("result-metadata-id"));
  putU16(b, 4);
  putI32(b, Values | SkipMetadata);
  putU16(b, 1);
  putValue(b, Value::of(B("k")));
  m = ROUND_TRIP(5, Opcode::Execute, b);
  CHECK(asStringView(std::get<Execute>(m).result_metadata_id) == "result-metadata-id");
  CHECK_EQ(std::get<Execute>(m).params.values.size(), size_t{1});

  b.clear();
  putLongString(b, "SELECT * FROM t WHERE k = ?");
  m = ROUND_TRIP(4, Opcode::Prepare, b);
  CHECK(std::get<Prepare>(m).query.ends_with("k = ?"));

  putI32(b, 0);
  ROUND_TRIP(5, Opcode::Prepare, b);
  b.resize(b.size() - 4);
  putI32(b, PrepareFlags::Keyspace);
  putString(b, "ks2");
  m = ROUND_TRIP(5, Opcode::Prepare, b);
  CHECK(std::get<Prepare>(m).keyspace == "ks2");
  b.resize(b.size() - 9);
  putI32(b, 2); // unknown PREPARE flag
  CHECK(!parses(5, Opcode::Prepare, b));
}

TEST(batch) {
  using namespace QueryFlags;
  auto statements = [](Buffer& b) {
    putU8(b, 1); // UNLOGGED
    putU16(b, 2);
    putU8(b, 0);
    putLongString(b, "INSERT INTO t (k, v) VALUES (?, ?)");
    putU16(b, 2);
    putValue(b, Value::of(B("k1")));
    putValue(b, Value::null());
    putU8(b, 1);
    putShortBytes(b, B("0123456789abcdef"));
    putU16(b, 1);
    putValue(b, Value::unset());
  };
  Buffer b;
  statements(b);
  putU16(b, 6);
  putU8(b, SerialConsistency | DefaultTimestamp);
  putU16(b, 8);
  putI64(b, -5);
  auto m = ROUND_TRIP(4, Opcode::Batch, b);
  const auto& batch = std::get<Batch>(m);
  CHECK_EQ(int{batch.type}, 1);
  CHECK_EQ(batch.statements.size(), size_t{2});
  CHECK_EQ(int{batch.statements[0].kind}, 0);
  CHECK(batch.statements[0].query.starts_with("INSERT"));
  CHECK_EQ(batch.statements[0].values.size(), size_t{2});
  CHECK_EQ(int{batch.statements[1].kind}, 1);
  CHECK(asStringView(batch.statements[1].id) == "0123456789abcdef");
  CHECK(batch.statements[1].values[0].isUnset());
  CHECK_EQ(batch.timestamp, int64_t{-5});

  b.clear();
  statements(b);
  putU16(b, 6);
  putI32(b, Keyspace | NowInSeconds);
  putString(b, "ks");
  putI32(b, 42);
  m = ROUND_TRIP(5, Opcode::Batch, b);
  CHECK(std::get<Batch>(m).keyspace == "ks");

  // Names-for-values in BATCH is unusable by design and refused.
  b.clear();
  statements(b);
  putU16(b, 6);
  putU8(b, NamesForValues);
  CHECK(!parses(4, Opcode::Batch, b));
  // Unknown statement kind.
  b.clear();
  putU8(b, 0);
  putU16(b, 1);
  putU8(b, 2);
  CHECK(!parses(4, Opcode::Batch, b));
}

namespace {

void putColumn(Buffer& b, std::string_view name, uint16_t type) {
  putString(b, name);
  putU16(b, type);
}

} // namespace

TEST(result_rows_with_nested_types) {
  Buffer b;
  putI32(b, ResultKind::Rows);
  putI32(b, RowsFlags::HasMorePages); // no global table spec: ks/table per column
  putI32(b, 5);
  putValue(b, Value::of(B("next-page")));
  auto col = [&](std::string_view name) {
    putString(b, "ks");
    putString(b, "tbl");
    putString(b, name);
  };
  col("id");
  putU16(b, 0x000C); // uuid
  col("tags");
  putU16(b, TypeId::Set);
  putU16(b, 0x000D); // varchar
  col("attrs");
  putU16(b, TypeId::Map);
  putU16(b, 0x000D);
  putU16(b, TypeId::Udt); // map<text, frozen<address>>
  putString(b, "ks");
  putString(b, "address");
  putU16(b, 2);
  putString(b, "street");
  putU16(b, 0x000D);
  putString(b, "geo");
  putU16(b, TypeId::Tuple); // tuple<double, list<int>>
  putU16(b, 2);
  putU16(b, 0x0007);
  putU16(b, TypeId::List);
  putU16(b, 0x0009);
  col("vec");
  putU16(b, TypeId::Custom);
  putString(b, "org.apache.cassandra.db.marshal.VectorType(FloatType, 3)");
  col("n");
  putU16(b, 0x0009);
  putI32(b, 2); // rows
  for (int row = 0; row < 2; row++) {
    for (int c = 0; c < 5; c++) {
      if (c == 3) {
        putValue(b, Value::null());
      } else {
        putValue(b, Value::of(B(row == 0 ? "r0" : "row1")));
      }
    }
  }
  const auto m = ROUND_TRIP(4, Opcode::Result, b);
  const auto& rows = std::get<Result>(m).rows;
  CHECK_EQ(rows.metadata.column_count, 5);
  CHECK_EQ(rows.metadata.columns.size(), size_t{5});
  CHECK(asStringView(rows.metadata.paging_state.data) == "next-page");
  CHECK(rows.metadata.columns[0].keyspace == "ks");
  CHECK(rows.metadata.columns[0].table == "tbl");
  const ColumnType& attrs = rows.metadata.columns[2].type;
  CHECK_EQ(attrs.id, TypeId::Map);
  CHECK_EQ(attrs.params.size(), size_t{2});
  const ColumnType& udt = attrs.params[1];
  CHECK_EQ(udt.id, TypeId::Udt);
  CHECK(udt.udt_name == "address");
  CHECK(udt.udt_field_names[1] == "geo");
  CHECK_EQ(udt.params[1].id, TypeId::Tuple);
  CHECK_EQ(udt.params[1].params[1].id, TypeId::List);
  CHECK_EQ(udt.params[1].params[1].params[0].id, 0x0009);
  CHECK(rows.metadata.columns[3].type.custom.starts_with("org.apache"));
  CHECK_EQ(rows.row_count, 2);
  RowReader rr(rows.row_data);
  Value cell;
  int cells = 0, nulls = 0;
  while (rr.next(cell)) {
    cells++;
    nulls += cell.isNull() ? 1 : 0;
  }
  CHECK_EQ(cells, 10);
  CHECK_EQ(nulls, 2);

  // One cell too few / too many for row_count * column_count.
  Buffer fewer(b.begin(), b.end() - 8); // drop the last cell ("row1")
  CHECK(!parses(4, Opcode::Result, fewer));
}

TEST(result_rows_global_spec_and_v5_metadata_id) {
  Buffer b;
  putI32(b, ResultKind::Rows);
  putI32(b, RowsFlags::GlobalTablesSpec | RowsFlags::MetadataChanged);
  putI32(b, 2);
  putShortBytes(b, B("new-metadata-id!"));
  putString(b, "system");
  putString(b, "peers_v2");
  putColumn(b, "peer", 0x0010);        // inet
  putColumn(b, "native_port", 0x0009); // int
  putI32(b, 1);
  putValue(b, Value::of(B(kIp1)));
  putValue(b, Value::of(B(std::string_view("\x00\x00\x23\x52", 4))));
  auto m = ROUND_TRIP(5, Opcode::Result, b);
  const auto& md = std::get<Result>(m).rows.metadata;
  CHECK(md.keyspace == "system" && md.table == "peers_v2");
  CHECK(asStringView(md.new_metadata_id) == "new-metadata-id!");
  CHECK(md.columns[1].name == "native_port");
  CHECK(md.columns[1].keyspace.empty());
  CHECK(!parses(4, Opcode::Result, b)); // MetadataChanged does not exist in v4

  // NO_METADATA (reply to an EXECUTE with skip_metadata): only the column count.
  b.clear();
  putI32(b, ResultKind::Rows);
  putI32(b, RowsFlags::NoMetadata);
  putI32(b, 3);
  putI32(b, 1);
  for (int i = 0; i < 3; i++) {
    putValue(b, Value::of(B("x")));
  }
  m = ROUND_TRIP(4, Opcode::Result, b);
  CHECK(std::get<Result>(m).rows.metadata.columns.empty());
  CHECK_EQ(std::get<Result>(m).rows.metadata.column_count, 3);
}

TEST(result_rows_rewrite) {
  // The topology-rewrite use case: parse, replace one cell, serialize.
  Buffer b;
  putI32(b, ResultKind::Rows);
  putI32(b, RowsFlags::GlobalTablesSpec);
  putI32(b, 2);
  putString(b, "system");
  putString(b, "peers_v2");
  putColumn(b, "native_address", 0x0010);
  putColumn(b, "native_port", 0x0009);
  putI32(b, 2);
  const uint8_t ip1[] = {10, 0, 0, 1}, ip2[] = {10, 0, 0, 2}, port[] = {0, 0, 0x23, 0x52};
  putValue(b, Value::of(ip1));
  putValue(b, Value::of(port));
  putValue(b, Value::of(ip2));
  putValue(b, Value::of(port));
  Message m;
  CHECK(parseMessage(hdr(4, Opcode::Result, true), b, m));
  Result r = std::get<Result>(m);
  const uint8_t vip[] = {192, 0, 2, 10};
  Buffer cells;
  RowReader rr(r.rows.row_data);
  Value cell;
  for (int i = 0; rr.next(cell); i++) {
    if (i % 2 == 0) {
      putValue(cells, Value::of(vip));
    } else {
      const uint8_t mapped[] = {0, 0, 0x4a, static_cast<uint8_t>(0x39 + i / 2)};
      putValue(cells, Value::of(mapped));
    }
  }
  r.rows.row_data = cells;
  Buffer out;
  serializeResult(r, 4, out);
  CHECK_EQ(out.size(), b.size());
  Message back;
  CHECK(parseMessage(hdr(4, Opcode::Result, true), out, back));
  RowReader rr2(std::get<Result>(back).rows.row_data);
  CHECK(rr2.next(cell));
  CHECK(std::memcmp(cell.data.data(), vip, 4) == 0);
}

TEST(result_prepared) {
  auto build = [](uint8_t version) {
    Buffer b;
    putI32(b, ResultKind::Prepared);
    putShortBytes(b, B("0123456789abcdef"));
    if (version >= 5) {
      putShortBytes(b, B("fedcba9876543210"));
    }
    putI32(b, RowsFlags::GlobalTablesSpec);
    putI32(b, 3);
    if (version >= 4) {
      putI32(b, 2);
      putU16(b, 2); // partition key is (bind 2, bind 0)
      putU16(b, 0);
    }
    putString(b, "orders");
    putString(b, "line_items");
    putColumn(b, "order_id", 0x000C);
    putColumn(b, "qty", 0x0009);
    putColumn(b, "tenant_id", 0x000D);
    // result metadata: a SELECT returning one column
    putI32(b, RowsFlags::GlobalTablesSpec);
    putI32(b, 1);
    putString(b, "orders");
    putString(b, "line_items");
    putColumn(b, "sku", 0x000D);
    return b;
  };
  for (uint8_t v : {uint8_t{3}, uint8_t{4}, uint8_t{5}}) {
    const Buffer b = build(v);
    const auto m = ROUND_TRIP(v, Opcode::Result, b);
    const auto& p = std::get<Result>(m).prepared;
    CHECK(asStringView(p.id) == "0123456789abcdef");
    CHECK_EQ(p.metadata.columns.size(), size_t{3});
    CHECK(p.metadata.keyspace == "orders" && p.metadata.table == "line_items");
    CHECK(p.metadata.columns[2].name == "tenant_id");
    CHECK_EQ(p.result_metadata.columns.size(), size_t{1});
    if (v >= 4) {
      CHECK_EQ(p.metadata.pk_indexes.size(), size_t{2});
      CHECK_EQ(p.metadata.pk_indexes[0], 2);
      CHECK_EQ(p.metadata.pk_indexes[1], 0);
    } else {
      CHECK(p.metadata.pk_indexes.empty());
    }
    CHECK_EQ(asStringView(p.result_metadata_id) == "fedcba9876543210", v >= 5);
  }
  // An INSERT: bind columns, empty result metadata flagged NO_METADATA.
  Buffer b;
  putI32(b, ResultKind::Prepared);
  putShortBytes(b, B("id"));
  putI32(b, 0);
  putI32(b, 1);
  putI32(b, 1);
  putU16(b, 0);
  putString(b, "ks");
  putString(b, "t");
  putColumn(b, "k", 0x0009);
  putI32(b, RowsFlags::NoMetadata);
  putI32(b, 0);
  ROUND_TRIP(4, Opcode::Result, b);
}

TEST(result_other_kinds) {
  Buffer b;
  putI32(b, ResultKind::Void);
  ROUND_TRIP(4, Opcode::Result, b);

  b.clear();
  putI32(b, ResultKind::SetKeyspace);
  putString(b, "orders");
  auto m = ROUND_TRIP(4, Opcode::Result, b);
  CHECK(std::get<Result>(m).keyspace == "orders");

  b.clear();
  putI32(b, ResultKind::SchemaChange);
  putString(b, "CREATED");
  putString(b, "TABLE");
  putString(b, "ks");
  putString(b, "t");
  m = ROUND_TRIP(4, Opcode::Result, b);
  CHECK(std::get<Result>(m).schema_change.name == "t");

  b.clear();
  putI32(b, ResultKind::SchemaChange);
  putString(b, "DROPPED");
  putString(b, "KEYSPACE");
  putString(b, "ks");
  ROUND_TRIP(4, Opcode::Result, b);

  b.clear();
  putI32(b, 6); // no such kind
  CHECK(!parses(4, Opcode::Result, b));

  // Types nested deeper than the parser allows are refused instead of recursing forever.
  b.clear();
  putI32(b, ResultKind::Rows);
  putI32(b, RowsFlags::GlobalTablesSpec);
  putI32(b, 1);
  putString(b, "ks");
  putString(b, "t");
  putString(b, "c");
  for (int i = 0; i < 100000; i++) {
    putU16(b, TypeId::List);
  }
  putU16(b, 0x0009);
  putI32(b, 0);
  CHECK(!parses(4, Opcode::Result, b));
}

TEST(events) {
  Buffer b;
  putString(b, "STATUS_CHANGE");
  putString(b, "UP");
  putU8(b, 4);
  putBytes(b, B("\x0a\x01\x02\x03"));
  putI32(b, 9042);
  auto m = ROUND_TRIP(4, Opcode::Event, b);
  const auto& e = std::get<Event>(m);
  CHECK(e.change == "UP");
  CHECK_EQ(e.node.address.size(), size_t{4});
  CHECK_EQ(e.node.port, 9042);

  b.clear();
  putString(b, "TOPOLOGY_CHANGE");
  putString(b, "NEW_NODE");
  putU8(b, 16);
  putBytes(b, B("0123456789abcdef"));
  putI32(b, 9042);
  m = ROUND_TRIP(5, Opcode::Event, b);
  CHECK_EQ(std::get<Event>(m).node.address.size(), size_t{16});

  b.clear();
  putString(b, "SCHEMA_CHANGE");
  putString(b, "UPDATED");
  putString(b, "FUNCTION");
  putString(b, "ks");
  putString(b, "fn");
  putStringList(b, {"int", "text"});
  m = ROUND_TRIP(4, Opcode::Event, b);
  CHECK_EQ(std::get<Event>(m).schema_change.arg_types.size(), size_t{2});

  b.clear();
  putString(b, "STATUS_CHANGE");
  putString(b, "DOWN");
  putU8(b, 5); // not an address size
  putBytes(b, B("12345"));
  putI32(b, 9042);
  CHECK(!parses(4, Opcode::Event, b));

  b.clear();
  putString(b, "SOMETHING_ELSE");
  CHECK(!parses(4, Opcode::Event, b));
}

TEST(error_bodies_by_code) {
  using namespace ErrorCodes;
  auto start = [](int32_t code, std::string_view msg) {
    Buffer b;
    putI32(b, code);
    putString(b, msg);
    return b;
  };
  for (int32_t code : {ServerError, ProtocolError, BadCredentials, Overloaded, IsBootstrapping,
                       TruncateError, CdcWriteFailure, SyntaxError, Unauthorized, Invalid,
                       ConfigError}) {
    const Buffer body = start(code, "message only"); // parsed messages are views into it
    const auto m = ROUND_TRIP(4, Opcode::Error, body);
    CHECK_EQ(std::get<Error>(m).code, code);
    CHECK(std::get<Error>(m).message == "message only");
  }

  Buffer b = start(Unavailable, "unavailable");
  putU16(b, 4);
  putI32(b, 2);
  putI32(b, 1);
  auto m = ROUND_TRIP(4, Opcode::Error, b);
  CHECK_EQ(std::get<Error>(m).required, 2);
  CHECK_EQ(std::get<Error>(m).alive, 1);

  b = start(WriteTimeout, "write timeout");
  putU16(b, 6);
  putI32(b, 1);
  putI32(b, 2);
  putString(b, "SIMPLE");
  m = ROUND_TRIP(4, Opcode::Error, b);
  CHECK(std::get<Error>(m).write_type == "SIMPLE");
  ROUND_TRIP(5, Opcode::Error, b); // no contentions unless the write type is CAS

  b = start(WriteTimeout, "cas timeout");
  putU16(b, 8);
  putI32(b, 1);
  putI32(b, 2);
  putString(b, "CAS");
  ROUND_TRIP(4, Opcode::Error, b);
  putU16(b, 3); // v5 adds <contentions> for CAS
  m = ROUND_TRIP(5, Opcode::Error, b);
  CHECK_EQ(std::get<Error>(m).contentions, 3);
  CHECK(!parses(4, Opcode::Error, b));

  b = start(ReadTimeout, "read timeout");
  putU16(b, 6);
  putI32(b, 1);
  putI32(b, 2);
  putU8(b, 1);
  m = ROUND_TRIP(4, Opcode::Error, b);
  CHECK_EQ(int{std::get<Error>(m).data_present}, 1);

  b = start(ReadFailure, "read failure");
  putU16(b, 6);
  putI32(b, 1);
  putI32(b, 2);
  putI32(b, 1); // v4: number of failures
  putU8(b, 0);
  m = ROUND_TRIP(4, Opcode::Error, b);
  CHECK_EQ(std::get<Error>(m).num_failures, 1);
  CHECK(std::get<Error>(m).failures.empty());

  b = start(ReadFailure, "read failure");
  putU16(b, 6);
  putI32(b, 1);
  putI32(b, 2);
  putI32(b, 2); // v5: reason map
  putU8(b, 4);
  putBytes(b, B(kIp1));
  putU16(b, 0x0001);
  putU8(b, 16);
  putBytes(b, B("0123456789abcdef"));
  putU16(b, 0x0003);
  putU8(b, 1);
  m = ROUND_TRIP(5, Opcode::Error, b);
  CHECK_EQ(std::get<Error>(m).failures.size(), size_t{2});
  CHECK_EQ(std::get<Error>(m).failures[1].code, 3);
  CHECK_EQ(std::get<Error>(m).failures[1].endpoint.size(), size_t{16});

  b = start(WriteFailure, "write failure");
  putU16(b, 6);
  putI32(b, 0);
  putI32(b, 2);
  putI32(b, 1);
  putString(b, "BATCH");
  ROUND_TRIP(4, Opcode::Error, b);

  b = start(WriteFailure, "write failure");
  putU16(b, 6);
  putI32(b, 0);
  putI32(b, 2);
  putI32(b, 1);
  putU8(b, 4);
  putBytes(b, B(kIp2));
  putU16(b, 0x0000);
  putString(b, "BATCH");
  m = ROUND_TRIP(5, Opcode::Error, b);
  CHECK(std::get<Error>(m).write_type == "BATCH");

  b = start(FunctionFailure, "function failure");
  putString(b, "ks");
  putString(b, "fn");
  putStringList(b, {"int"});
  m = ROUND_TRIP(4, Opcode::Error, b);
  CHECK(std::get<Error>(m).name == "fn");

  b = start(CasWriteUnknown, "cas unknown");
  putU16(b, 8);
  putI32(b, 1);
  putI32(b, 2);
  ROUND_TRIP(5, Opcode::Error, b);

  b = start(AlreadyExists, "exists");
  putString(b, "ks");
  putString(b, "t");
  m = ROUND_TRIP(4, Opcode::Error, b);
  CHECK(std::get<Error>(m).keyspace == "ks" && std::get<Error>(m).name == "t");

  b = start(Unprepared, "unprepared");
  putShortBytes(b, B("0123456789abcdef"));
  m = ROUND_TRIP(4, Opcode::Error, b);
  CHECK(asStringView(std::get<Error>(m).unprepared_id) == "0123456789abcdef");

  // A code this library does not know keeps its payload opaque and still round-trips.
  b = start(0x7777, "from the future");
  putBytes(b, B("opaque"));
  Message unknown;
  CHECK(parseMessage(hdr(4, Opcode::Error, true), b, unknown));
  CHECK(asStringView(std::get<Error>(unknown).extra) == "opaque");
  Buffer again;
  serializeMessage(hdr(4, Opcode::Error, true), unknown, again);
  CHECK(again == b);
}

TEST(body_prefix_from_frame_flags) {
  // Response with tracing id, warnings and custom payload, in that order.
  FrameHeader h = hdr(4, Opcode::Result, true,
                      FrameFlags::Tracing | FrameFlags::Warning | FrameFlags::CustomPayload);
  Buffer b;
  putBytes(b, B("0123456789abcdef"));
  putStringList(b, {"`USE <keyspace>` with prepared statements is considered to be an anti-pattern"});
  putU16(b, 2);
  putString(b, "k1");
  putValue(b, Value::of(B("v1")));
  putString(b, "k2");
  putValue(b, Value::null());
  const size_t prefix_size = b.size();
  putI32(b, ResultKind::Void);
  BodyPrefix p;
  Bytes message;
  CHECK(parseBodyPrefix(h, b, p, message));
  CHECK(p.tracing_id && asStringView(*p.tracing_id) == "0123456789abcdef");
  CHECK_EQ(p.warnings.size(), size_t{1});
  CHECK(p.warnings[0].starts_with("`USE"));
  CHECK_EQ(p.custom_payload.size(), size_t{2});
  CHECK(p.custom_payload[1].second.isNull());
  CHECK_EQ(message.size(), size_t{4});
  Buffer again;
  serializeBodyPrefix(h, p, again);
  CHECK(again == Buffer(b.begin(), b.begin() + static_cast<ptrdiff_t>(prefix_size)));
  for (size_t n = 0; n < prefix_size; n++) {
    BodyPrefix t;
    Bytes rest;
    CHECK(!parseBodyPrefix(h, Bytes(b).first(n), t, rest));
  }

  // On a request the tracing flag asks for tracing and adds nothing to the body; only
  // the custom payload is present.
  FrameHeader rq = hdr(4, Opcode::Query, false, FrameFlags::Tracing | FrameFlags::CustomPayload);
  Buffer rb;
  putU16(rb, 1);
  putString(rb, "tenant");
  putValue(rb, Value::of(B("acme")));
  putLongString(rb, "SELECT 1");
  BodyPrefix rp;
  CHECK(parseBodyPrefix(rq, rb, rp, message));
  CHECK(!rp.tracing_id);
  CHECK(rp.custom_payload[0].first == "tenant");
  CHECK(asStringView(message).ends_with("SELECT 1"));

  // No flags: the whole body is the message.
  BodyPrefix none;
  CHECK(parseBodyPrefix(hdr(4, Opcode::Query), rb, none, message));
  CHECK_EQ(message.size(), rb.size());
}

TEST(build_unauthorized_error_frame) {
  // What the proxy does to deny a request: an ERROR 0x2100 frame on the request's stream.
  Error e;
  e.code = ErrorCodes::Unauthorized;
  e.message = "denied by proxy policy";
  Buffer body;
  serializeError(e, 4, body);
  FrameHeader h = hdr(4, Opcode::Error, true);
  h.stream = 1234;
  Buffer wire;
  appendFrame(wire, h, body);

  struct Sink : FrameSink {
    void onFrame(const Frame& f) override {
      seen++;
      Message m;
      ok = f.header.stream == 1234 && parseMessage(f.header, f.body, m) &&
           std::get<Error>(m).code == ErrorCodes::Unauthorized &&
           std::get<Error>(m).message == "denied by proxy policy";
    }
    int seen = 0;
    bool ok = false;
  } sink;
  FrameDecoder d(Direction::Response);
  CHECK(d.decode(wire, sink).ok());
  CHECK_EQ(sink.seen, 1);
  CHECK(sink.ok);
}
