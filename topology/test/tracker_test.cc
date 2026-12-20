// Tracker and rewriter on hand-built frames: column subsets, IPv4 / IPv6, prepared
// statements, events, bounds.
#include <deque>

#include "cql_topology/tracker.h"
#include "test.h"

using namespace cql;
using namespace cql::topology;

namespace {

constexpr uint16_t kInt = 0x09, kUuid = 0x0c, kVarchar = 0x0d, kInet = 0x10;

IpAddress ip(const char* s) { return *IpAddress::parse(s); }
HostId hid(uint8_t n) {
  HostId h;
  h.bytes.fill(n);
  return h;
}

// A cell: nullopt is null.
using Cell = std::optional<Buffer>;
Cell inet(const char* s) {
  const IpAddress a = ip(s);
  return Buffer(a.bytes().begin(), a.bytes().end());
}
Cell int32(int32_t v) {
  Buffer b;
  putI32(b, v);
  return b;
}
Cell uuid(uint8_t n) { return Buffer(16, n); }
Cell text(std::string_view s) { return Buffer(s.begin(), s.end()); }
const Cell kNull = std::nullopt;

struct Col {
  const char* name;
  uint16_t type;
};

FrameHeader header(uint8_t version, Opcode op, int16_t stream, bool response, uint8_t flags = 0) {
  FrameHeader h;
  h.version = version;
  h.response = response;
  h.flags = flags;
  h.stream = stream;
  h.opcode = static_cast<uint8_t>(op);
  return h;
}

Buffer queryBody(std::string_view cql, uint8_t version, uint32_t flags = 0) {
  Query q;
  q.query = cql;
  q.params.consistency = 1;
  q.params.flags = flags;
  Buffer b;
  serializeQuery(q, version, b);
  return b;
}

Buffer prepareBody(std::string_view cql, uint8_t version) {
  Prepare p;
  p.query = cql;
  Buffer b;
  serializePrepare(p, version, b);
  return b;
}

Buffer executeBody(Bytes id, uint8_t version, uint32_t flags = 0) {
  Execute e;
  e.id = id;
  static const uint8_t md_id[16] = {9};
  e.result_metadata_id = md_id;
  e.params.consistency = 1;
  e.params.flags = flags;
  Buffer b;
  serializeExecute(e, version, b);
  return b;
}

struct RowsSpec {
  std::string_view keyspace = "system";
  std::string_view table;
  std::vector<Col> columns;
  std::vector<std::vector<Cell>> rows;
  bool no_metadata = false;
  bool global_spec = true;
  Buffer paging_state;     // non-empty: HasMorePages
  Buffer new_metadata_id;  // non-empty: MetadataChanged (v5)
};

ResultMetadata metadataOf(const RowsSpec& s) {
  ResultMetadata md;
  md.column_count = static_cast<int32_t>(s.columns.size());
  if (!s.paging_state.empty()) {
    md.flags |= RowsFlags::HasMorePages;
    md.paging_state = Value::of(s.paging_state);
  }
  if (!s.new_metadata_id.empty()) {
    md.flags |= RowsFlags::MetadataChanged;
    md.new_metadata_id = s.new_metadata_id;
  }
  if (s.no_metadata) {
    md.flags |= RowsFlags::NoMetadata;
    return md;
  }
  if (s.global_spec) {
    md.flags |= RowsFlags::GlobalTablesSpec;
    md.keyspace = s.keyspace;
    md.table = s.table;
  }
  for (const Col& c : s.columns) {
    ColumnSpec cs;
    if (!s.global_spec) {
      cs.keyspace = s.keyspace;
      cs.table = s.table;
    }
    cs.name = c.name;
    cs.type.id = c.type;
    md.columns.push_back(cs);
  }
  return md;
}

// Message part of a RESULT Rows body.
Buffer rowsMessage(const RowsSpec& s, uint8_t version) {
  Result r;
  r.kind = ResultKind::Rows;
  r.rows.metadata = metadataOf(s);
  Buffer cells;
  for (const auto& row : s.rows) {
    for (const Cell& c : row) {
      putValue(cells, c ? Value::of(*c) : Value::null());
    }
  }
  r.rows.row_count = static_cast<int32_t>(s.rows.size());
  r.rows.row_data = cells;
  Buffer b;
  serializeResult(r, version, b);
  return b;
}

Buffer preparedMessage(Bytes id, const RowsSpec& result, uint8_t version) {
  Result r;
  r.kind = ResultKind::Prepared;
  r.prepared.id = id;
  static const uint8_t md_id[16] = {9};
  r.prepared.result_metadata_id = md_id;
  r.prepared.result_metadata = metadataOf(result);
  Buffer b;
  serializeResult(r, version, b);
  return b;
}

Buffer eventMessage(std::string_view type, std::string_view change, const char* address, int32_t port) {
  Event e;
  e.type = type;
  e.change = change;
  const IpAddress a = ip(address);
  e.node.address = a.bytes();
  e.node.port = port;
  Buffer b;
  serializeEvent(e, b);
  return b;
}

// What came out of a rewritten Rows body.
struct Out {
  Buffer body; // owns everything below
  BodyPrefix prefix;
  Result result;
  std::vector<std::vector<Value>> rows;
};
void parseRows(const FrameHeader& h, const Buffer& body, Out& out) {
  out.body = body;
  Bytes message;
  CHECK(parseBodyPrefix(h, out.body, out.prefix, message));
  CHECK(parseResult(message, h.version, out.result));
  CHECK_EQ(out.result.kind, ResultKind::Rows);
  RowReader rr(out.result.rows.row_data);
  const size_t n = static_cast<size_t>(out.result.rows.metadata.column_count);
  for (int32_t i = 0; i < out.result.rows.row_count; i++) {
    std::vector<Value> row(n);
    for (auto& c : row) {
      CHECK(rr.next(c));
    }
    out.rows.push_back(std::move(row));
  }
}

bool cellIs(const Value& v, const Cell& want) {
  if (!want) {
    return v.isNull();
  }
  return v.length == static_cast<int32_t>(want->size()) &&
         (want->empty() || std::memcmp(v.data.data(), want->data(), want->size()) == 0);
}

// Port-per-node on one address (still supported). Three nodes; node 3 is not in the map.
//   host 1: native 10.1.0.1:9042, internode 10.2.0.1 -> VIP port 19001
//   host 2: native 10.1.0.2:9042, internode 10.2.0.2 -> VIP port 19002
//   host 3: native 10.1.0.3:9042, internode 10.2.0.3 -> hidden
std::shared_ptr<TopologyState> makeState(const char* vip = "192.0.2.10", StateLimits limits = {}) {
  auto s = TopologySnapshot::make(ip(vip), 9042,
                                  {{hid(1), {19001, {}, {}}}, {hid(2), {19002, {}, {}}}});
  return std::make_shared<TopologyState>(s, limits);
}

const std::vector<Col> kPeersV2Columns = {
    {"peer", kInet},        {"peer_port", kInt},   {"data_center", kVarchar}, {"host_id", kUuid},
    {"native_address", kInet}, {"native_port", kInt}, {"rack", kVarchar}};

std::vector<Cell> peersV2Row(uint8_t n) {
  const std::string native = "10.1.0." + std::to_string(n), peer = "10.2.0." + std::to_string(n);
  return {inet(peer.c_str()), int32(7000), text("dc1"), uuid(n), inet(native.c_str()), int32(9042),
          text("rack" + std::to_string(n))};
}

RowsSpec peersV2(std::initializer_list<uint8_t> nodes) {
  RowsSpec s;
  s.table = "peers_v2";
  s.columns = kPeersV2Columns;
  for (uint8_t n : nodes) {
    s.rows.push_back(peersV2Row(n));
  }
  return s;
}

// One QUERY and its Rows response through a tracker.
struct Exchange {
  Outcome outcome;
  Out out; // parsed only for Replace
  Buffer new_body;
};
Exchange query(ConnectionTracker& t, std::string_view cql, const RowsSpec& rows, uint8_t version = 4,
               int16_t stream = 1) {
  Exchange x;
  CHECK(t.onRequest(header(version, Opcode::Query, stream, false), queryBody(cql, version)) ==
        RequestAction::Track);
  const FrameHeader h = header(version, Opcode::Result, stream, true);
  CHECK(t.wantsResponse(h));
  x.outcome = t.onResponse(h, rowsMessage(rows, version), x.new_body);
  CHECK(!t.wantsResponse(h));
  if (x.outcome.action == Action::Replace) {
    parseRows(ConnectionTracker::outputHeader(h, x.new_body), x.new_body, x.out);
  }
  return x;
}

// Teaches the shared directory the three nodes, through a full peers_v2 read.
void learnAll(const std::shared_ptr<TopologyState>& state) {
  ConnectionTracker t(state);
  query(t, "SELECT * FROM system.peers_v2", peersV2({1, 2, 3}));
}

} // namespace

TEST(tracker_peers_v2_rewrite) {
  for (const uint8_t version : {uint8_t{3}, uint8_t{4}, uint8_t{5}}) {
    auto state = makeState();
    ConnectionTracker t(state);
    const RowsSpec in = peersV2({1, 2, 3});
    const Exchange x = query(t, "SELECT * FROM system.peers_v2", in, version);
    CHECK(x.outcome.action == Action::Replace);
    CHECK(x.outcome.table == Table::PeersV2);
    CHECK_EQ(x.outcome.rows_in, 3u);
    CHECK_EQ(x.outcome.rows_dropped_hidden, 1u);
    CHECK_EQ(x.outcome.rows_dropped_unknown, 0u);
    CHECK_EQ(x.outcome.cells_rewritten, 4u);
    CHECK(!x.outcome.port_not_conveyed);
    CHECK(t.sawPeersV2() && !t.sawLegacyPeers());
    CHECK_EQ(x.out.rows.size(), size_t{2});
    for (size_t r = 0; r < x.out.rows.size(); r++) {
      const auto& row = x.out.rows[r];
      const auto& before = in.rows[r];
      CHECK(cellIs(row[0], before[0])); // peer stays: the node's internode address
      CHECK(cellIs(row[1], before[1])); // peer_port
      CHECK(cellIs(row[2], before[2]));
      CHECK(cellIs(row[3], before[3])); // host_id
      CHECK(cellIs(row[4], inet("192.0.2.10")));
      CHECK(cellIs(row[5], int32(19001 + static_cast<int32_t>(r))));
      CHECK(cellIs(row[6], before[6]));
    }
    // The directory learned all three, the hidden one included.
    CHECK(state->lookupNative(ip("10.1.0.3"), 9042) == hid(3));
    CHECK(state->lookupInternode(ip("10.2.0.1")) == hid(1));
  }
}

TEST(tracker_ipv6) {
  // IPv6 VIP in front of IPv4 nodes, and an IPv4 VIP in front of IPv6 nodes: the cell
  // changes size and the frame stays well-formed.
  {
    auto state = makeState("2001:db8::10");
    ConnectionTracker t(state);
    const Exchange x = query(t, "SELECT * FROM system.peers_v2", peersV2({1, 2}));
    CHECK(x.outcome.action == Action::Replace);
    CHECK_EQ(x.out.rows.size(), size_t{2});
    CHECK(cellIs(x.out.rows[0][4], inet("2001:db8::10")));
    CHECK_EQ(x.out.rows[0][4].length, 16);
    CHECK(cellIs(x.out.rows[1][5], int32(19002)));
  }
  {
    auto state = makeState("192.0.2.10");
    ConnectionTracker t(state);
    RowsSpec in;
    in.table = "peers_v2";
    in.columns = {{"host_id", kUuid}, {"native_address", kInet}, {"native_port", kInt}};
    in.rows = {{uuid(1), inet("2001:db8:1::1"), int32(9042)}, {uuid(2), inet("2001:db8:1::2"), int32(9042)}};
    const Exchange x = query(t, "SELECT host_id, native_address, native_port FROM system.peers_v2", in);
    CHECK(x.outcome.action == Action::Replace);
    CHECK_EQ(x.out.rows[0][1].length, 4);
    CHECK(cellIs(x.out.rows[1][1], inet("192.0.2.10")));
    CHECK(state->lookupNative(ip("2001:db8:1::2"), 9042) == hid(2));
  }
}

TEST(tracker_legacy_peers) {
  auto state = makeState();
  ConnectionTracker t(state);
  RowsSpec in;
  in.table = "peers";
  in.columns = {{"peer", kInet}, {"host_id", kUuid}, {"rpc_address", kInet}, {"schema_version", kUuid}};
  in.rows = {{inet("10.2.0.1"), uuid(1), inet("10.1.0.1"), uuid(0xaa)},
             {inet("10.2.0.3"), uuid(3), inet("10.1.0.3"), uuid(0xaa)},
             {inet("10.2.0.2"), uuid(2), inet("10.1.0.2"), uuid(0xaa)}};
  const Exchange x = query(t, "SELECT * FROM system.peers", in);
  CHECK(x.outcome.action == Action::Replace);
  CHECK(x.outcome.table == Table::Peers);
  // Same filtering as peers_v2; the address moves to the VIP; no port can be given.
  CHECK(x.outcome.port_not_conveyed);
  CHECK_EQ(x.outcome.rows_dropped_hidden, 1u);
  CHECK_EQ(x.out.rows.size(), size_t{2});
  CHECK(cellIs(x.out.rows[0][0], inet("10.2.0.1")));
  CHECK(cellIs(x.out.rows[0][2], inet("192.0.2.10")));
  CHECK(cellIs(x.out.rows[1][1], uuid(2)));
  CHECK(cellIs(x.out.rows[1][2], inet("192.0.2.10")));
  CHECK(cellIs(x.out.rows[1][3], uuid(0xaa)));
  CHECK(t.sawLegacyPeers() && !t.sawPeersV2());
  // Learned without a port: an event from that address resolves whatever its port.
  CHECK(state->lookupNative(ip("10.1.0.1"), 9042) == hid(1));
}

TEST(tracker_local) {
  auto state = makeState();
  ConnectionTracker t(state);
  RowsSpec in;
  in.table = "local";
  in.columns = {{"key", kVarchar},      {"broadcast_address", kInet}, {"host_id", kUuid},
                {"listen_address", kInet}, {"rpc_address", kInet},       {"rpc_port", kInt}};
  in.rows = {{text("local"), inet("10.2.0.2"), uuid(2), inet("10.2.0.2"), inet("10.1.0.2"), int32(9042)}};
  Exchange x = query(t, "SELECT * FROM system.local WHERE key='local'", in);
  CHECK(x.outcome.action == Action::Replace);
  CHECK(!x.outcome.local_unmapped);
  CHECK_EQ(x.outcome.cells_rewritten, 2u);
  // The row advertises this node the way every other connection's peers_v2 does.
  CHECK(cellIs(x.out.rows[0][1], inet("10.2.0.2")));
  CHECK(cellIs(x.out.rows[0][3], inet("10.2.0.2")));
  CHECK(cellIs(x.out.rows[0][4], inet("192.0.2.10")));
  CHECK(cellIs(x.out.rows[0][5], int32(19002)));
  CHECK(t.localHostId() == hid(2));
  CHECK(state->lookupNative(ip("10.1.0.2"), 9042) == hid(2));
  CHECK(state->lookupInternode(ip("10.2.0.2")) == hid(2));

  // A later query without host_id on the same connection uses what the connection knows.
  RowsSpec narrow;
  narrow.table = "local";
  narrow.columns = {{"rpc_address", kInet}, {"rpc_port", kInt}};
  narrow.rows = {{inet("10.1.0.2"), int32(9042)}};
  x = query(t, "SELECT rpc_address, rpc_port FROM system.local", narrow);
  CHECK(x.outcome.action == Action::Replace);
  CHECK(cellIs(x.out.rows[0][1], int32(19002)));

  // Nothing to rewrite: passes untouched.
  RowsSpec schema;
  schema.table = "local";
  schema.columns = {{"schema_version", kUuid}};
  schema.rows = {{uuid(0xaa)}};
  x = query(t, "SELECT schema_version FROM system.local WHERE key='local'", schema);
  CHECK(x.outcome.action == Action::Pass);
  CHECK(x.outcome.table == Table::Local);
}

TEST(tracker_local_fallbacks) {
  auto state = makeState();
  RowsSpec narrow;
  narrow.table = "local";
  narrow.columns = {{"rpc_address", kInet}, {"rpc_port", kInt}};
  narrow.rows = {{inet("10.1.0.1"), int32(9042)}};
  {
    // Nothing known about the node: the row is kept, moved to the VIP and the contact port.
    ConnectionTracker t(state);
    const Exchange x = query(t, "SELECT rpc_address, rpc_port FROM system.local", narrow);
    CHECK(x.outcome.action == Action::Replace);
    CHECK(x.outcome.local_unmapped);
    CHECK(cellIs(x.out.rows[0][0], inet("192.0.2.10")));
    CHECK(cellIs(x.out.rows[0][1], int32(9042)));
  }
  {
    // The filter knows which node the connection is bound to.
    ConnectionTracker t(state);
    t.setLocalHostId(hid(1));
    const Exchange x = query(t, "SELECT rpc_address, rpc_port FROM system.local", narrow);
    CHECK(!x.outcome.local_unmapped);
    CHECK(cellIs(x.out.rows[0][1], int32(19001)));
  }
  {
    // The address is known from another connection's peers rows.
    learnAll(state);
    ConnectionTracker t(state);
    const Exchange x = query(t, "SELECT rpc_address, rpc_port FROM system.local", narrow);
    CHECK(!x.outcome.local_unmapped);
    CHECK(cellIs(x.out.rows[0][1], int32(19001)));
    CHECK(t.localHostId() == hid(1));
  }
  {
    // The bound node is not in the map: still one row, on the contact port.
    ConnectionTracker t(state);
    RowsSpec in;
    in.table = "local";
    in.columns = {{"host_id", kUuid}, {"rpc_address", kInet}, {"rpc_port", kInt}};
    in.rows = {{uuid(3), inet("10.1.0.3"), int32(9042)}};
    const Exchange x = query(t, "SELECT * FROM system.local", in);
    CHECK(x.outcome.local_unmapped);
    CHECK_EQ(x.out.rows.size(), size_t{1});
    CHECK(cellIs(x.out.rows[0][1], inet("192.0.2.10")));
    CHECK(cellIs(x.out.rows[0][2], int32(9042)));
  }
}

TEST(tracker_missing_columns) {
  auto state = makeState();
  RowsSpec no_id;
  no_id.table = "peers_v2";
  no_id.columns = {{"native_address", kInet}, {"native_port", kInt}, {"rack", kVarchar}};
  no_id.rows = {{inet("10.1.0.1"), int32(9042), text("r1")},
                {inet("10.1.0.3"), int32(9042), text("r3")},
                {inet("10.1.0.2"), int32(9042), text("r2")}};
  const char* cql = "SELECT native_address, native_port, rack FROM system.peers_v2";
  {
    // No host_id and addresses nobody has seen: no row can be shown to be visible.
    ConnectionTracker t(state);
    const Exchange x = query(t, cql, no_id);
    CHECK(x.outcome.action == Action::Replace);
    CHECK_EQ(x.outcome.rows_dropped_unknown, 3u);
    CHECK_EQ(x.out.rows.size(), size_t{0});
  }
  learnAll(state);
  {
    // Once the directory knows the addresses the rows resolve by address.
    ConnectionTracker t(state);
    const Exchange x = query(t, cql, no_id);
    CHECK_EQ(x.outcome.rows_dropped_unknown, 0u);
    CHECK_EQ(x.outcome.rows_dropped_hidden, 1u);
    CHECK_EQ(x.out.rows.size(), size_t{2});
    CHECK(cellIs(x.out.rows[0][0], inet("192.0.2.10")));
    CHECK(cellIs(x.out.rows[0][1], int32(19001)));
    CHECK(cellIs(x.out.rows[1][1], int32(19002)));
    CHECK(cellIs(x.out.rows[1][2], text("r2")));
  }
  {
    // Only the internode address is selected: resolved through `peer`, nothing to rewrite
    // in the visible rows, the hidden one goes.
    ConnectionTracker t(state);
    RowsSpec in;
    in.table = "peers";
    in.columns = {{"peer", kInet}, {"schema_version", kUuid}};
    in.rows = {{inet("10.2.0.1"), uuid(0xaa)}, {inet("10.2.0.3"), uuid(0xaa)}};
    const Exchange x = query(t, "SELECT peer, schema_version FROM system.peers", in);
    CHECK(x.outcome.action == Action::Replace);
    CHECK_EQ(x.outcome.rows_dropped_hidden, 1u);
    CHECK_EQ(x.outcome.cells_rewritten, 0u);
    CHECK(!x.outcome.port_not_conveyed);
    CHECK_EQ(x.out.rows.size(), size_t{1});
    CHECK(cellIs(x.out.rows[0][0], inet("10.2.0.1")));
  }
  {
    // host_id without addresses: filtered, nothing rewritten.
    ConnectionTracker t(state);
    RowsSpec in;
    in.table = "peers_v2";
    in.columns = {{"host_id", kUuid}, {"schema_version", kUuid}};
    in.rows = {{uuid(1), uuid(0xaa)}, {uuid(2), uuid(0xaa)}, {uuid(3), uuid(0xbb)}};
    const Exchange x = query(t, "SELECT host_id, schema_version FROM system.peers_v2", in);
    CHECK_EQ(x.outcome.rows_dropped_hidden, 1u);
    CHECK_EQ(x.out.rows.size(), size_t{2});
  }
  {
    // Neither host_id nor an address: rows cannot be attributed, all pass, and it is said.
    ConnectionTracker t(state);
    RowsSpec in;
    in.table = "peers";
    in.columns = {{"schema_version", kUuid}};
    in.rows = {{uuid(0xaa)}, {uuid(0xaa)}, {uuid(0xbb)}};
    const Exchange x = query(t, "SELECT schema_version FROM system.peers", in);
    CHECK(x.outcome.action == Action::Pass);
    CHECK(x.outcome.unfiltered);
  }
  {
    // A null host_id (a node still joining) cannot be shown to be visible.
    ConnectionTracker t(state);
    RowsSpec in = peersV2({1});
    in.rows.push_back({inet("10.2.0.9"), int32(7000), kNull, kNull, kNull, kNull, kNull});
    const Exchange x = query(t, "SELECT * FROM system.peers_v2", in);
    CHECK_EQ(x.outcome.rows_dropped_unknown, 1u);
    CHECK_EQ(x.out.rows.size(), size_t{1});
  }
  {
    // Null address and port cells of a visible node stay null.
    ConnectionTracker t(state);
    RowsSpec in = peersV2({1, 2});
    in.rows[1][4] = kNull;
    in.rows[1][5] = kNull;
    const Exchange x = query(t, "SELECT * FROM system.peers_v2", in);
    CHECK_EQ(x.out.rows.size(), size_t{2});
    CHECK(x.out.rows[1][4].isNull() && x.out.rows[1][5].isNull());
  }
  {
    // A column with a topology name but another type is left alone.
    ConnectionTracker t(state);
    RowsSpec in;
    in.table = "peers_v2";
    in.columns = {{"host_id", kUuid}, {"native_address", kVarchar}, {"native_port", kVarchar}};
    in.rows = {{uuid(1), text("10.1.0.1"), text("9042")}};
    const Exchange x = query(t, "SELECT * FROM system.peers_v2", in);
    CHECK(x.outcome.action == Action::Pass);
  }
}

TEST(tracker_frame_fields_preserved) {
  auto state = makeState();
  ConnectionTracker t(state);
  // v5 result with tracing id, warnings and custom payload in front, a paging state and a
  // new metadata id inside, and per-column table specs.
  RowsSpec in = peersV2({1, 3, 2});
  in.global_spec = false;
  in.paging_state = {1, 2, 3, 4, 5};
  in.new_metadata_id = Buffer(16, 0x77);
  const uint8_t flags = FrameFlags::Tracing | FrameFlags::Warning | FrameFlags::CustomPayload;
  const FrameHeader h = header(5, Opcode::Result, 77, true, flags);
  const Buffer tracing(16, 0x55), payload_value = {9, 9, 9};
  BodyPrefix prefix;
  prefix.tracing_id = Bytes(tracing);
  prefix.warnings = {"first warning", "second warning"};
  prefix.custom_payload = {{"k", Value::of(payload_value)}, {"n", Value::null()}};
  Buffer body, prefix_bytes;
  serializeBodyPrefix(h, prefix, body);
  prefix_bytes = body;
  const Buffer message = rowsMessage(in, 5);
  body.insert(body.end(), message.begin(), message.end());

  CHECK(t.onRequest(header(5, Opcode::Query, 77, false, FrameFlags::Tracing),
                    queryBody("SELECT * FROM system.peers_v2", 5)) == RequestAction::Track);
  Buffer new_body;
  const Outcome o = t.onResponse(h, body, new_body);
  CHECK(o.action == Action::Replace);
  const FrameHeader nh = ConnectionTracker::outputHeader(h, new_body);
  CHECK_EQ(int{nh.flags}, int{flags});
  CHECK_EQ(nh.stream, 77);
  CHECK_EQ(size_t{nh.length}, new_body.size());
  // One row less (27 + 2*4 ... bytes): the frame shrank, the prefix is byte-identical.
  CHECK(new_body.size() < body.size());
  CHECK(new_body.size() > prefix_bytes.size());
  CHECK(std::equal(prefix_bytes.begin(), prefix_bytes.end(), new_body.begin()));
  Out out;
  parseRows(nh, new_body, out);
  CHECK_EQ(out.prefix.warnings.size(), size_t{2});
  const ResultMetadata& md = out.result.rows.metadata;
  CHECK_EQ(md.flags, RowsFlags::HasMorePages | RowsFlags::MetadataChanged);
  CHECK(cellIs(md.paging_state, Cell(in.paging_state)));
  CHECK(md.new_metadata_id.size() == 16 && md.new_metadata_id[0] == 0x77);
  CHECK_EQ(md.columns.size(), kPeersV2Columns.size());
  CHECK(md.columns[4].keyspace == "system" && md.columns[4].table == "peers_v2");
  CHECK_EQ(out.rows.size(), size_t{2});
  CHECK(cellIs(out.rows[1][3], uuid(2)));
  CHECK(cellIs(out.rows[1][5], int32(19002)));
}

TEST(tracker_bare_table_names) {
  auto state = makeState();
  ConnectionTracker t(state);
  // After USE system, `peers_v2` is the system table: the metadata says so.
  Exchange x = query(t, "SELECT * FROM peers_v2", peersV2({1, 2, 3}));
  CHECK(x.outcome.action == Action::Replace);
  CHECK_EQ(x.out.rows.size(), size_t{2});
  // In another keyspace the same statement reads a user table: untouched.
  RowsSpec user = peersV2({1, 2, 3});
  user.keyspace = "app";
  x = query(t, "SELECT * FROM peers_v2", user);
  CHECK(x.outcome.action == Action::Pass);
  CHECK(x.outcome.table == Table::None);
  CHECK(!x.outcome.metadata_mismatch);
  // The metadata also overrides a qualified name, and that is reported.
  x = query(t, "SELECT * FROM system.peers_v2", user);
  CHECK(x.outcome.action == Action::Pass);
  CHECK(x.outcome.metadata_mismatch);
  // ... including which of the three tables it is.
  RowsSpec legacy;
  legacy.table = "peers";
  legacy.columns = {{"host_id", kUuid}, {"rpc_address", kInet}};
  legacy.rows = {{uuid(1), inet("10.1.0.1")}};
  x = query(t, "SELECT * FROM system.peers_v2", legacy);
  CHECK(x.outcome.table == Table::Peers);
  CHECK(x.outcome.port_not_conveyed);
}

TEST(tracker_untracked_and_other_responses) {
  auto state = makeState();
  ConnectionTracker t(state);
  // Not a topology statement: not tracked, response not wanted, and left alone if given.
  CHECK(t.onRequest(header(4, Opcode::Query, 5, false), queryBody("SELECT * FROM app.users", 4)) ==
        RequestAction::Ignore);
  const FrameHeader h = header(4, Opcode::Result, 5, true);
  CHECK(!t.wantsResponse(h));
  Buffer new_body;
  CHECK(t.onResponse(h, rowsMessage(peersV2({1, 2, 3}), 4), new_body).action == Action::Pass);
  CHECK(new_body.empty());
  for (const Opcode op : {Opcode::Options, Opcode::Batch, Opcode::Register, Opcode::Startup}) {
    CHECK(t.onRequest(header(4, op, 6, false), {}) == RequestAction::Ignore);
  }
  // Versions the codec does not parse are ignored.
  CHECK(t.onRequest(header(6, Opcode::Query, 7, false), queryBody("SELECT * FROM system.peers", 4)) ==
        RequestAction::Ignore);
  // A truncated request is ignored (the server rejects it).
  const uint8_t junk[] = {0, 0, 1};
  CHECK(t.onRequest(header(4, Opcode::Query, 8, false), junk) == RequestAction::Ignore);

  // A tracked request answered with ERROR: passes, and the stream is free again.
  CHECK(t.onRequest(header(4, Opcode::Query, 9, false), queryBody("SELECT * FROM system.peers", 4)) ==
        RequestAction::Track);
  CHECK_EQ(t.pendingCount(), size_t{1});
  Error e;
  e.code = ErrorCodes::Invalid;
  e.message = "nope";
  Buffer eb;
  serializeError(e, 4, eb);
  CHECK(t.onResponse(header(4, Opcode::Error, 9, true), eb, new_body).action == Action::Pass);
  CHECK_EQ(t.pendingCount(), size_t{0});

  // A tracked request whose result cannot be parsed must not go out as it is.
  CHECK(t.onRequest(header(4, Opcode::Query, 10, false), queryBody("SELECT * FROM system.peers", 4)) ==
        RequestAction::Track);
  const uint8_t garbage[] = {0, 0, 0, 2, 0xff};
  CHECK(t.onResponse(header(4, Opcode::Result, 10, true), garbage, new_body).action == Action::Fail);
  // Rows without metadata for a plain QUERY cannot be interpreted.
  CHECK(t.onRequest(header(4, Opcode::Query, 11, false),
                    queryBody("SELECT * FROM system.peers_v2", 4, QueryFlags::SkipMetadata)) ==
        RequestAction::Track);
  RowsSpec bare = peersV2({1});
  bare.no_metadata = true;
  CHECK(t.onResponse(header(4, Opcode::Result, 11, true), rowsMessage(bare, 4), new_body).action ==
        Action::Fail);
  // A compressed body without a negotiated algorithm cannot be read either.
  CHECK(t.onRequest(header(4, Opcode::Query, 12, false), queryBody("SELECT * FROM system.peers_v2", 4)) ==
        RequestAction::Track);
  CHECK(t.onResponse(header(4, Opcode::Result, 12, true, FrameFlags::Compression),
                     rowsMessage(peersV2({1}), 4), new_body).action == Action::Fail);
  CHECK_EQ(t.pendingCount(), size_t{0});
}

TEST(tracker_prepared_statements) {
  for (const uint8_t version : {uint8_t{4}, uint8_t{5}}) {
    auto state = makeState();
    ConnectionTracker a(state), b(state);
    const Buffer id(16, 0x42), other_id(16, 0x43);
    // Nothing prepared yet: EXECUTE is ignored without a lookup.
    CHECK(b.onRequest(header(version, Opcode::Execute, 1, false), executeBody(id, version)) ==
          RequestAction::Ignore);

    // PREPARE on connection A.
    CHECK(a.onRequest(header(version, Opcode::Prepare, 3, false),
                      prepareBody("SELECT * FROM system.peers_v2", version)) == RequestAction::Track);
    Buffer new_body;
    RowsSpec shape = peersV2({});
    Outcome o = a.onResponse(header(version, Opcode::Result, 3, true), preparedMessage(id, shape, version),
                             new_body);
    CHECK(o.action == Action::Pass); // the PREPARED result itself carries no addresses
    CHECK(o.table == Table::PeersV2);
    CHECK_EQ(state->preparedCount(), size_t{1});

    // EXECUTE on connection B (same host pool, another connection), metadata skipped.
    CHECK(b.onRequest(header(version, Opcode::Execute, 4, false),
                      executeBody(id, version, QueryFlags::SkipMetadata)) == RequestAction::Track);
    RowsSpec rows = peersV2({1, 2, 3});
    rows.no_metadata = true;
    const FrameHeader h = header(version, Opcode::Result, 4, true);
    CHECK(b.wantsResponse(h));
    o = b.onResponse(h, rowsMessage(rows, version), new_body);
    CHECK(o.action == Action::Replace);
    CHECK_EQ(o.rows_dropped_hidden, 1u);
    Out out;
    parseRows(h, new_body, out);
    CHECK_EQ(out.result.rows.metadata.flags, RowsFlags::NoMetadata);
    CHECK(out.result.rows.metadata.columns.empty());
    CHECK_EQ(out.rows.size(), size_t{2});
    CHECK(cellIs(out.rows[1][4], inet("192.0.2.10")));
    CHECK(cellIs(out.rows[1][5], int32(19002)));
    CHECK(b.sawPeersV2());

    // EXECUTE with metadata in the response.
    CHECK(b.onRequest(header(version, Opcode::Execute, 5, false), executeBody(id, version)) ==
          RequestAction::Track);
    o = b.onResponse(header(version, Opcode::Result, 5, true), rowsMessage(peersV2({1, 2, 3}), version),
                     new_body);
    CHECK(o.action == Action::Replace);

    // Another prepared statement is none of our business.
    CHECK(b.onRequest(header(version, Opcode::Execute, 6, false), executeBody(other_id, version)) ==
          RequestAction::Ignore);
    CHECK(!b.wantsResponse(header(version, Opcode::Result, 6, true)));

    // A bare table name is settled by the PREPARED result metadata.
    const Buffer user_id(16, 0x50), sys_id(16, 0x51);
    RowsSpec user_shape = peersV2({});
    user_shape.keyspace = "app";
    CHECK(a.onRequest(header(version, Opcode::Prepare, 7, false), prepareBody("SELECT * FROM peers_v2", version)) ==
          RequestAction::Track);
    o = a.onResponse(header(version, Opcode::Result, 7, true), preparedMessage(user_id, user_shape, version),
                     new_body);
    CHECK(o.action == Action::Pass && o.table == Table::None);
    CHECK(state->findPrepared(user_id) == nullptr);
    CHECK(a.onRequest(header(version, Opcode::Prepare, 8, false), prepareBody("SELECT * FROM peers_v2", version)) ==
          RequestAction::Track);
    a.onResponse(header(version, Opcode::Result, 8, true), preparedMessage(sys_id, shape, version), new_body);
    CHECK(state->findPrepared(sys_id) != nullptr);

    // A failed PREPARE registers nothing.
    CHECK(a.onRequest(header(version, Opcode::Prepare, 9, false),
                      prepareBody("SELECT * FROM system.peers", version)) == RequestAction::Track);
    Error e;
    e.code = ErrorCodes::Unauthorized;
    e.message = "no";
    Buffer eb;
    serializeError(e, version, eb);
    CHECK(a.onResponse(header(version, Opcode::Error, 9, true), eb, new_body).action == Action::Pass);
    CHECK_EQ(state->preparedCount(), size_t{2});
  }
}

TEST(tracker_prepared_registry_full) {
  StateLimits limits;
  limits.max_prepared = 1;
  auto state = makeState("192.0.2.10", limits);
  ConnectionTracker t(state);
  Buffer new_body;
  const Buffer id1(16, 1), id2(16, 2);
  const RowsSpec shape = peersV2({});
  CHECK(t.onRequest(header(4, Opcode::Prepare, 1, false), prepareBody("SELECT * FROM system.peers_v2", 4)) ==
        RequestAction::Track);
  CHECK(t.onResponse(header(4, Opcode::Result, 1, true), preparedMessage(id1, shape, 4), new_body).action ==
        Action::Pass);
  // A second distinct statement does not fit: the client must not get a prepared id whose
  // results would go out unrewritten.
  CHECK(t.onRequest(header(4, Opcode::Prepare, 2, false), prepareBody("SELECT  * FROM system.peers_v2", 4)) ==
        RequestAction::Track);
  const Outcome o = t.onResponse(header(4, Opcode::Result, 2, true), preparedMessage(id2, shape, 4), new_body);
  CHECK(o.action == Action::Fail);
  CHECK(std::string(o.reason).find("prepared") != std::string::npos);
}

TEST(tracker_pending_bound) {
  auto state = makeState();
  TrackerOptions options;
  options.max_pending = 4;
  ConnectionTracker t(state, options);
  const Buffer q = queryBody("SELECT * FROM system.peers_v2", 4);
  for (int16_t s = 0; s < 4; s++) {
    CHECK(t.onRequest(header(4, Opcode::Query, s, false), q) == RequestAction::Track);
  }
  CHECK_EQ(t.pendingCount(), size_t{4});
  // Full: the request must not be forwarded, because its result could not be rewritten.
  CHECK(t.onRequest(header(4, Opcode::Query, 4, false), q) == RequestAction::Reject);
  CHECK(!t.wantsResponse(header(4, Opcode::Result, 4, true)));
  CHECK_EQ(t.pendingCount(), size_t{4});
  // Requests that are not topology queries are unaffected by a full table.
  CHECK(t.onRequest(header(4, Opcode::Query, 5, false), queryBody("SELECT * FROM app.t", 4)) ==
        RequestAction::Ignore);
  // Re-using a tracked stream id replaces the entry and takes no extra slot.
  CHECK(t.onRequest(header(4, Opcode::Query, 2, false), q) == RequestAction::Track);
  CHECK_EQ(t.pendingCount(), size_t{4});
  // A plain request on a tracked stream id drops the stale entry.
  CHECK(t.onRequest(header(4, Opcode::Query, 3, false), queryBody("SELECT * FROM app.t", 4)) ==
        RequestAction::Ignore);
  CHECK_EQ(t.pendingCount(), size_t{3});
  // A response frees its slot; so does forget().
  Buffer new_body;
  CHECK(t.onResponse(header(4, Opcode::Result, 0, true), rowsMessage(peersV2({1}), 4), new_body).action ==
        Action::Replace);
  t.forget(1);
  CHECK_EQ(t.pendingCount(), size_t{1});
  CHECK(t.onRequest(header(4, Opcode::Query, 4, false), q) == RequestAction::Track);
  // Many sequential queries never accumulate.
  for (int n = 0; n < 1000; n++) {
    const int16_t s = static_cast<int16_t>(100 + n % 50);
    CHECK(t.onRequest(header(4, Opcode::Query, s, false), q) == RequestAction::Track);
    t.onResponse(header(4, Opcode::Result, s, true), rowsMessage(peersV2({1}), 4), new_body);
  }
  CHECK_EQ(t.pendingCount(), size_t{2});
}

namespace {

struct EventResult {
  Outcome outcome;
  Event event;
  Buffer body;
};
EventResult sendEvent(ConnectionTracker& t, std::string_view type, std::string_view change,
                      const char* address, int32_t port, uint8_t version = 4) {
  EventResult r;
  const FrameHeader h = header(version, Opcode::Event, -1, true);
  CHECK(t.wantsResponse(h));
  r.outcome = t.onResponse(h, eventMessage(type, change, address, port), r.body);
  if (r.outcome.action == Action::Replace) {
    const FrameHeader nh = ConnectionTracker::outputHeader(h, r.body);
    CHECK_EQ(size_t{nh.length}, r.body.size());
    CHECK_EQ(nh.stream, -1);
    CHECK(parseEvent(r.body, r.event));
  }
  return r;
}

} // namespace

TEST(tracker_events) {
  for (const uint8_t version : {uint8_t{3}, uint8_t{4}, uint8_t{5}}) {
    auto state = makeState();
    ConnectionTracker t(state);
    // Before any peers row has been seen the address means nothing: dropped.
    EventResult r = sendEvent(t, "STATUS_CHANGE", "UP", "10.1.0.1", 9042, version);
    CHECK(r.outcome.action == Action::Drop);
    learnAll(state); // on another connection
    r = sendEvent(t, "STATUS_CHANGE", "UP", "10.1.0.1", 9042, version);
    CHECK(r.outcome.action == Action::Replace);
    CHECK(r.event.type == "STATUS_CHANGE" && r.event.change == "UP");
    CHECK(IpAddress::fromBytes(r.event.node.address) == ip("192.0.2.10"));
    CHECK_EQ(r.event.node.port, 19001);
    r = sendEvent(t, "STATUS_CHANGE", "DOWN", "10.1.0.2", 9042, version);
    CHECK(r.outcome.action == Action::Replace);
    CHECK(r.event.change == "DOWN");
    CHECK_EQ(r.event.node.port, 19002);
    r = sendEvent(t, "TOPOLOGY_CHANGE", "REMOVED_NODE", "10.1.0.2", 9042, version);
    CHECK(r.outcome.action == Action::Replace);
    CHECK(r.event.type == "TOPOLOGY_CHANGE" && r.event.change == "REMOVED_NODE");
    CHECK_EQ(r.event.node.port, 19002);
    // A node that is not in the map.
    r = sendEvent(t, "STATUS_CHANGE", "DOWN", "10.1.0.3", 9042, version);
    CHECK(r.outcome.action == Action::Drop);
    // An address nobody has seen (a node that just joined).
    r = sendEvent(t, "TOPOLOGY_CHANGE", "NEW_NODE", "10.1.0.4", 9042, version);
    CHECK(r.outcome.action == Action::Drop);
    // A known address on another port is another node.
    r = sendEvent(t, "STATUS_CHANGE", "UP", "10.1.0.1", 9999, version);
    CHECK(r.outcome.action == Action::Drop);
    // Schema events pass untouched.
    Event schema;
    schema.type = "SCHEMA_CHANGE";
    schema.schema_change.change_type = "CREATED";
    schema.schema_change.target = "KEYSPACE";
    schema.schema_change.keyspace = "ks";
    Buffer sb, nb;
    serializeEvent(schema, sb);
    CHECK(t.onResponse(header(version, Opcode::Event, -1, true), sb, nb).action == Action::Pass);
    // A malformed event is not forwarded.
    const uint8_t junk[] = {0, 3, 'a'};
    CHECK(t.onResponse(header(version, Opcode::Event, -1, true), junk, nb).action == Action::Fail);
  }
}

TEST(tracker_events_ipv6_and_configured_addresses) {
  // The snapshot itself names the nodes' native endpoints (as EDS can): events are
  // rewritten before any peers row has been seen, here onto an IPv6 VIP.
  auto snapshot = TopologySnapshot::make(
      ip("2001:db8::10"), 9042,
      {{hid(1), {19001, Endpoint{ip("10.1.0.1"), 9042}, {}}},
       {hid(2), {19002, Endpoint{ip("2001:db8:1::2"), 9042}, {}}}});
  auto state = std::make_shared<TopologyState>(snapshot);
  ConnectionTracker t(state);
  EventResult r = sendEvent(t, "TOPOLOGY_CHANGE", "NEW_NODE", "10.1.0.1", 9042);
  CHECK(r.outcome.action == Action::Replace);
  CHECK_EQ(r.event.node.address.size(), size_t{16});
  CHECK(IpAddress::fromBytes(r.event.node.address) == ip("2001:db8::10"));
  CHECK_EQ(r.event.node.port, 19001);
  r = sendEvent(t, "STATUS_CHANGE", "UP", "2001:db8:1::2", 9042);
  CHECK(r.outcome.action == Action::Replace);
  CHECK_EQ(r.event.node.port, 19002);
  r = sendEvent(t, "STATUS_CHANGE", "UP", "2001:db8:1::3", 9042);
  CHECK(r.outcome.action == Action::Drop);
}

TEST(tracker_events_keep_original) {
  auto state = makeState();
  learnAll(state);
  TrackerOptions options;
  options.event_addresses = EventAddressMode::KeepOriginal;
  ConnectionTracker t(state, options);
  // Visible node: forwarded as Cassandra sent it. Hidden or unknown: still dropped.
  CHECK(sendEvent(t, "STATUS_CHANGE", "DOWN", "10.1.0.1", 9042).outcome.action == Action::Pass);
  CHECK(sendEvent(t, "STATUS_CHANGE", "DOWN", "10.1.0.3", 9042).outcome.action == Action::Drop);
  CHECK(sendEvent(t, "STATUS_CHANGE", "DOWN", "10.1.0.4", 9042).outcome.action == Action::Drop);
}

TEST(tracker_snapshot_swap) {
  auto state = makeState();
  ConnectionTracker t(state);
  Exchange x = query(t, "SELECT * FROM system.peers_v2", peersV2({1, 2, 3}));
  CHECK_EQ(x.out.rows.size(), size_t{2});
  CHECK(sendEvent(t, "STATUS_CHANGE", "UP", "10.1.0.3", 9042).outcome.action == Action::Drop);
  // Service discovery now lists node 3, drops node 1 and moves node 2 to another port.
  state->setSnapshot(TopologySnapshot::make(ip("192.0.2.10"), 9042,
                                            {{hid(2), {19102, {}, {}}}, {hid(3), {19103, {}, {}}}}));
  x = query(t, "SELECT * FROM system.peers_v2", peersV2({1, 2, 3}));
  CHECK_EQ(x.outcome.rows_dropped_hidden, 1u);
  CHECK_EQ(x.out.rows.size(), size_t{2});
  CHECK(cellIs(x.out.rows[0][3], uuid(2)));
  CHECK(cellIs(x.out.rows[0][5], int32(19102)));
  CHECK(cellIs(x.out.rows[1][3], uuid(3)));
  CHECK(cellIs(x.out.rows[1][5], int32(19103)));
  const EventResult r = sendEvent(t, "STATUS_CHANGE", "UP", "10.1.0.3", 9042);
  CHECK(r.outcome.action == Action::Replace);
  CHECK_EQ(r.event.node.port, 19103);
  CHECK(sendEvent(t, "STATUS_CHANGE", "UP", "10.1.0.1", 9042).outcome.action == Action::Drop);
}

TEST(tracker_identity_is_pass) {
  // A snapshot that advertises a node at the address and port it already has changes
  // nothing, and then the original bytes are forwarded.
  auto snapshot = TopologySnapshot::make(ip("10.9.9.9"), 9042, {{hid(1), {9042, {}, ip("10.1.0.1")}}});
  auto state = std::make_shared<TopologyState>(snapshot);
  ConnectionTracker t(state);
  const Exchange x = query(t, "SELECT * FROM system.peers_v2", peersV2({1}));
  CHECK(x.outcome.action == Action::Pass);
  CHECK_EQ(x.outcome.cells_rewritten, 0u);
  CHECK(sendEvent(t, "STATUS_CHANGE", "UP", "10.1.0.1", 9042).outcome.action == Action::Pass);
}

// ---- address-per-node: each node on an address of its own, one shared port ----

namespace {

// Contact 192.0.2.10:9042; host 1 -> 192.0.2.11:9042, host 2 -> 192.0.2.12:9042; host 3 hidden.
std::shared_ptr<TopologyState> makePerNodeState() {
  return std::make_shared<TopologyState>(TopologySnapshot::make(
      ip("192.0.2.10"), 9042, {{hid(1), {9042, {}, ip("192.0.2.11")}}, {hid(2), {9042, {}, ip("192.0.2.12")}}}));
}

RowsSpec legacyPeers(std::initializer_list<uint8_t> nodes) {
  RowsSpec in;
  in.table = "peers";
  in.columns = {{"peer", kInet}, {"host_id", kUuid}, {"rpc_address", kInet}, {"schema_version", kUuid}};
  for (uint8_t n : nodes) {
    const std::string native = "10.1.0." + std::to_string(n), peer = "10.2.0." + std::to_string(n);
    in.rows.push_back({inet(peer.c_str()), uuid(n), inet(native.c_str()), uuid(0xaa)});
  }
  return in;
}

RowsSpec localRow(uint8_t n) {
  RowsSpec in;
  in.table = "local";
  in.columns = {{"key", kVarchar}, {"broadcast_address", kInet}, {"host_id", kUuid},
                {"rpc_address", kInet}, {"rpc_port", kInt}};
  const std::string native = "10.1.0." + std::to_string(n), peer = "10.2.0." + std::to_string(n);
  in.rows = {{text("local"), inet(peer.c_str()), uuid(n), inet(native.c_str()), int32(9042)}};
  return in;
}

} // namespace

TEST(per_node_peers_v2) {
  for (const uint8_t version : {uint8_t{3}, uint8_t{4}, uint8_t{5}}) {
    auto state = makePerNodeState();
    ConnectionTracker t(state);
    const RowsSpec in = peersV2({1, 3, 2});
    const Exchange x = query(t, "SELECT * FROM system.peers_v2", in, version);
    CHECK(x.outcome.action == Action::Replace);
    CHECK_EQ(x.outcome.rows_dropped_hidden, 1u);
    // Only the addresses change: the nodes' port already is the shared one.
    CHECK_EQ(x.outcome.cells_rewritten, 2u);
    CHECK_EQ(x.out.rows.size(), size_t{2});
    CHECK(cellIs(x.out.rows[0][0], inet("10.2.0.1"))); // peer untouched
    CHECK(cellIs(x.out.rows[0][3], uuid(1)));
    CHECK(cellIs(x.out.rows[0][4], inet("192.0.2.11")));
    CHECK(cellIs(x.out.rows[0][5], int32(9042)));
    CHECK(cellIs(x.out.rows[1][0], inet("10.2.0.2")));
    CHECK(cellIs(x.out.rows[1][3], uuid(2)));
    CHECK(cellIs(x.out.rows[1][4], inet("192.0.2.12")));
    CHECK(cellIs(x.out.rows[1][5], int32(9042)));
  }
}

TEST(per_node_legacy_peers_conveys_the_node) {
  auto state = makePerNodeState();
  ConnectionTracker t(state);
  // The legacy table has no port column, but with an address per node on the contact port
  // the address is all a legacy-only client (the Node driver) needs.
  Exchange x = query(t, "SELECT * FROM system.peers", legacyPeers({1, 2, 3}));
  CHECK(x.outcome.action == Action::Replace);
  CHECK(!x.outcome.port_not_conveyed);
  CHECK_EQ(x.outcome.rows_dropped_hidden, 1u);
  CHECK_EQ(x.out.rows.size(), size_t{2});
  CHECK(cellIs(x.out.rows[0][0], inet("10.2.0.1")));
  CHECK(cellIs(x.out.rows[0][2], inet("192.0.2.11")));
  CHECK(cellIs(x.out.rows[1][2], inet("192.0.2.12")));
  CHECK(t.sawLegacyPeers() && !t.sawPeersV2());
  CHECK(state->snapshot()->allOnContactPort());

  // An address per node on a port that is not the contact port: such a client would dial
  // the contact port on the node's address, and that is reported.
  state->setSnapshot(TopologySnapshot::make(
      ip("192.0.2.10"), 9042, {{hid(1), {9142, {}, ip("192.0.2.11")}}, {hid(2), {9042, {}, ip("192.0.2.12")}}}));
  x = query(t, "SELECT * FROM system.peers", legacyPeers({2}));
  CHECK(!x.outcome.port_not_conveyed); // this result only holds a node on the contact port
  x = query(t, "SELECT * FROM system.peers", legacyPeers({1, 2}));
  CHECK(x.outcome.port_not_conveyed);
  CHECK(cellIs(x.out.rows[0][2], inet("192.0.2.11")));
  // A result without the address column tells the client nothing about where to connect.
  RowsSpec ids;
  ids.table = "peers";
  ids.columns = {{"host_id", kUuid}, {"schema_version", kUuid}};
  ids.rows = {{uuid(1), uuid(0xaa)}, {uuid(3), uuid(0xaa)}};
  x = query(t, "SELECT host_id, schema_version FROM system.peers", ids);
  CHECK(!x.outcome.port_not_conveyed);
  CHECK_EQ(x.outcome.rows_dropped_hidden, 1u);
}

TEST(per_node_local) {
  auto state = makePerNodeState();
  {
    // The bound node's own advertised endpoint, not the contact endpoint.
    ConnectionTracker t(state);
    const Exchange x = query(t, "SELECT * FROM system.local", localRow(2));
    CHECK(x.outcome.action == Action::Replace);
    CHECK(!x.outcome.local_unmapped);
    CHECK(cellIs(x.out.rows[0][1], inet("10.2.0.2"))); // broadcast_address untouched
    CHECK(cellIs(x.out.rows[0][3], inet("192.0.2.12")));
    CHECK(cellIs(x.out.rows[0][4], int32(9042)));
  }
  {
    // A node that is not in the map: the contact endpoint.
    ConnectionTracker t(state);
    const Exchange x = query(t, "SELECT * FROM system.local", localRow(3));
    CHECK(x.outcome.local_unmapped);
    CHECK(cellIs(x.out.rows[0][3], inet("192.0.2.10")));
    CHECK(cellIs(x.out.rows[0][4], int32(9042)));
  }
}

TEST(per_node_ipv6_and_mixed) {
  // IPv6 advertised addresses in front of IPv4 nodes.
  {
    auto state = std::make_shared<TopologyState>(TopologySnapshot::make(
        ip("2001:db8::10"), 9042,
        {{hid(1), {9042, {}, ip("2001:db8::11")}}, {hid(2), {9042, {}, ip("2001:db8::12")}}}));
    ConnectionTracker t(state);
    Exchange x = query(t, "SELECT * FROM system.peers_v2", peersV2({1, 2, 3}));
    CHECK_EQ(x.out.rows.size(), size_t{2});
    CHECK_EQ(x.out.rows[0][4].length, 16);
    CHECK(cellIs(x.out.rows[0][4], inet("2001:db8::11")));
    CHECK(cellIs(x.out.rows[1][4], inet("2001:db8::12")));
    x = query(t, "SELECT * FROM system.peers", legacyPeers({1, 2}));
    CHECK(cellIs(x.out.rows[1][2], inet("2001:db8::12")));
    CHECK(!x.outcome.port_not_conveyed);
    const EventResult r = sendEvent(t, "STATUS_CHANGE", "DOWN", "10.1.0.2", 9042);
    CHECK(r.outcome.action == Action::Replace);
    CHECK(IpAddress::fromBytes(r.event.node.address) == ip("2001:db8::12"));
    CHECK_EQ(r.event.node.port, 9042);
  }
  // A mixed map: an IPv4 address of its own, an IPv6 address of its own on another port,
  // and a node on the contact address with a port of its own.
  {
    auto snapshot = TopologySnapshot::make(ip("192.0.2.10"), 9042,
                                           {{hid(1), {9042, {}, ip("192.0.2.11")}},
                                            {hid(2), {9142, {}, ip("2001:db8::12")}},
                                            {hid(3), {19003, {}, {}}}});
    CHECK(!snapshot->addressPerNode());
    auto state = std::make_shared<TopologyState>(snapshot);
    ConnectionTracker t(state);
    Exchange x = query(t, "SELECT * FROM system.peers_v2", peersV2({1, 2, 3}));
    CHECK_EQ(x.outcome.rows_dropped_hidden, 0u);
    CHECK(cellIs(x.out.rows[0][4], inet("192.0.2.11")));
    CHECK(cellIs(x.out.rows[0][5], int32(9042)));
    CHECK(cellIs(x.out.rows[1][4], inet("2001:db8::12")));
    CHECK(cellIs(x.out.rows[1][5], int32(9142)));
    CHECK(cellIs(x.out.rows[2][4], inet("192.0.2.10")));
    CHECK(cellIs(x.out.rows[2][5], int32(19003)));
    x = query(t, "SELECT * FROM system.peers", legacyPeers({1}));
    CHECK(!x.outcome.port_not_conveyed);
    x = query(t, "SELECT * FROM system.peers", legacyPeers({1, 3}));
    CHECK(x.outcome.port_not_conveyed);
  }
}

TEST(per_node_events) {
  auto state = makePerNodeState();
  learnAll(state);
  {
    // Rewrite (Python, Java, Node): the advertised endpoint the peers rows carry.
    ConnectionTracker t(state);
    EventResult r = sendEvent(t, "STATUS_CHANGE", "DOWN", "10.1.0.2", 9042);
    CHECK(r.outcome.action == Action::Replace);
    CHECK(IpAddress::fromBytes(r.event.node.address) == ip("192.0.2.12"));
    CHECK_EQ(r.event.node.port, 9042);
    r = sendEvent(t, "TOPOLOGY_CHANGE", "NEW_NODE", "10.1.0.1", 9042);
    CHECK(r.outcome.action == Action::Replace);
    CHECK(IpAddress::fromBytes(r.event.node.address) == ip("192.0.2.11"));
    CHECK(sendEvent(t, "STATUS_CHANGE", "DOWN", "10.1.0.3", 9042).outcome.action == Action::Drop);
    CHECK(sendEvent(t, "STATUS_CHANGE", "UP", "10.1.0.9", 9042).outcome.action == Action::Drop);
  }
  {
    // KeepOriginal (gocql): visible nodes' events untouched, the rest still dropped.
    TrackerOptions options;
    options.event_addresses = EventAddressMode::KeepOriginal;
    ConnectionTracker t(state, options);
    CHECK(sendEvent(t, "STATUS_CHANGE", "DOWN", "10.1.0.2", 9042).outcome.action == Action::Pass);
    CHECK(sendEvent(t, "TOPOLOGY_CHANGE", "REMOVED_NODE", "10.1.0.1", 9042).outcome.action == Action::Pass);
    CHECK(sendEvent(t, "STATUS_CHANGE", "DOWN", "10.1.0.3", 9042).outcome.action == Action::Drop);
    CHECK(sendEvent(t, "STATUS_CHANGE", "UP", "10.1.0.9", 9042).outcome.action == Action::Drop);
  }
}

TEST(per_node_snapshot_swap_between_maps) {
  // From port-per-node to address-per-node at runtime.
  auto state = makeState();
  ConnectionTracker t(state);
  Exchange x = query(t, "SELECT * FROM system.peers_v2", peersV2({1, 2}));
  CHECK(cellIs(x.out.rows[1][4], inet("192.0.2.10")));
  CHECK(cellIs(x.out.rows[1][5], int32(19002)));
  state->setSnapshot(makePerNodeState()->snapshot());
  x = query(t, "SELECT * FROM system.peers_v2", peersV2({1, 2}));
  CHECK(cellIs(x.out.rows[1][4], inet("192.0.2.12")));
  CHECK(cellIs(x.out.rows[1][5], int32(9042)));
}

// ---- InternodeAddressMode::Advertise: peer / broadcast_address for gocql connections ----

namespace {

TrackerOptions gocqlOptions() {
  TrackerOptions o;
  o.event_addresses = EventAddressMode::KeepOriginal;
  o.internode_addresses = InternodeAddressMode::Advertise;
  return o;
}

// A local row with every address column Cassandra 5 has.
RowsSpec fullLocalRow(uint8_t n) {
  RowsSpec in;
  in.table = "local";
  in.columns = {{"key", kVarchar},          {"broadcast_address", kInet}, {"broadcast_port", kInt},
                {"host_id", kUuid},         {"listen_address", kInet},    {"listen_port", kInt},
                {"rpc_address", kInet},     {"rpc_port", kInt}};
  const std::string native = "10.1.0." + std::to_string(n), peer = "10.2.0." + std::to_string(n);
  in.rows = {{text("local"), inet(peer.c_str()), int32(7000), uuid(n), inet(peer.c_str()), int32(7000),
              inet(native.c_str()), int32(9042)}};
  return in;
}

RowsSpec fullPeersV2(std::initializer_list<uint8_t> nodes) {
  RowsSpec in;
  in.table = "peers_v2";
  in.columns = {{"peer", kInet},           {"peer_port", kInt},   {"host_id", kUuid}, {"native_address", kInet},
                {"native_port", kInt},     {"preferred_ip", kInet}, {"preferred_port", kInt}};
  for (uint8_t n : nodes) {
    const std::string native = "10.1.0." + std::to_string(n), peer = "10.2.0." + std::to_string(n);
    in.rows.push_back({inet(peer.c_str()), int32(7000), uuid(n), inet(native.c_str()), int32(9042),
                       inet(peer.c_str()), int32(7000)});
  }
  return in;
}

} // namespace

TEST(internode_advertise_peers) {
  for (const uint8_t version : {uint8_t{3}, uint8_t{4}, uint8_t{5}}) {
    auto state = makePerNodeState();
    ConnectionTracker t(state, gocqlOptions());
    Exchange x = query(t, "SELECT * FROM system.peers_v2", fullPeersV2({1, 3, 2}), version);
    CHECK(x.outcome.action == Action::Replace);
    CHECK_EQ(x.outcome.rows_dropped_hidden, 1u);
    CHECK_EQ(x.outcome.cells_rewritten, 4u); // peer and native_address of two rows
    CHECK_EQ(x.out.rows.size(), size_t{2});
    // peer carries the address the client connects to, like native_address ...
    CHECK(cellIs(x.out.rows[0][0], inet("192.0.2.11")));
    CHECK(cellIs(x.out.rows[0][3], inet("192.0.2.11")));
    CHECK(cellIs(x.out.rows[1][0], inet("192.0.2.12")));
    CHECK(cellIs(x.out.rows[1][3], inet("192.0.2.12")));
    // ... and nothing else moves: peer_port, host_id, preferred_ip, preferred_port.
    CHECK(cellIs(x.out.rows[1][1], int32(7000)));
    CHECK(cellIs(x.out.rows[1][2], uuid(2)));
    CHECK(cellIs(x.out.rows[1][4], int32(9042)));
    CHECK(cellIs(x.out.rows[1][5], inet("10.2.0.2")));
    CHECK(cellIs(x.out.rows[1][6], int32(7000)));
    // The directory still learns the real addresses.
    CHECK(state->lookupInternode(ip("10.2.0.2")) == hid(2));
    CHECK(state->lookupNative(ip("10.1.0.3"), 9042) == hid(3));

    // The legacy table (gocql reads it for schema agreement) gets the same treatment.
    x = query(t, "SELECT * FROM system.peers", legacyPeers({1, 2, 3}), version);
    CHECK_EQ(x.out.rows.size(), size_t{2});
    CHECK(cellIs(x.out.rows[0][0], inet("192.0.2.11")));
    CHECK(cellIs(x.out.rows[0][2], inet("192.0.2.11")));
    CHECK(cellIs(x.out.rows[1][0], inet("192.0.2.12")));
    CHECK(!x.outcome.port_not_conveyed);
  }
}

TEST(internode_advertise_local) {
  auto state = makePerNodeState();
  {
    // broadcast_address becomes the bound node's advertised address, the same value its
    // peer column has on every other connection. listen_address is not touched.
    ConnectionTracker t(state, gocqlOptions());
    const Exchange x = query(t, "SELECT * FROM system.local WHERE key='local'", fullLocalRow(2));
    CHECK(x.outcome.action == Action::Replace);
    CHECK(!x.outcome.local_unmapped);
    CHECK(cellIs(x.out.rows[0][1], inet("192.0.2.12")));
    CHECK(cellIs(x.out.rows[0][2], int32(7000)));
    CHECK(cellIs(x.out.rows[0][4], inet("10.2.0.2")));
    CHECK(cellIs(x.out.rows[0][6], inet("192.0.2.12")));
    CHECK(cellIs(x.out.rows[0][7], int32(9042)));
    CHECK(state->lookupInternode(ip("10.2.0.2")) == hid(2));
  }
  {
    // A node that is not in the map: the contact address in both columns.
    ConnectionTracker t(state, gocqlOptions());
    const Exchange x = query(t, "SELECT * FROM system.local", fullLocalRow(3));
    CHECK(x.outcome.local_unmapped);
    CHECK(cellIs(x.out.rows[0][1], inet("192.0.2.10")));
    CHECK(cellIs(x.out.rows[0][6], inet("192.0.2.10")));
  }
  {
    // Default options on the same state: untouched internode columns.
    ConnectionTracker t(state);
    const Exchange x = query(t, "SELECT * FROM system.local", fullLocalRow(2));
    CHECK(cellIs(x.out.rows[0][1], inet("10.2.0.2")));
    CHECK(cellIs(x.out.rows[0][6], inet("192.0.2.12")));
  }
}

TEST(internode_advertise_rows_without_host_id) {
  // Rows are still attributed by their real addresses before anything is rewritten.
  auto state = makePerNodeState();
  learnAll(state);
  ConnectionTracker t(state, gocqlOptions());
  RowsSpec in;
  in.table = "peers";
  in.columns = {{"peer", kInet}, {"schema_version", kUuid}};
  in.rows = {{inet("10.2.0.1"), uuid(0xaa)}, {inet("10.2.0.3"), uuid(0xaa)}, {inet("10.2.0.2"), uuid(0xaa)}};
  const Exchange x = query(t, "SELECT peer, schema_version FROM system.peers", in);
  CHECK_EQ(x.outcome.rows_dropped_hidden, 1u);
  CHECK_EQ(x.out.rows.size(), size_t{2});
  CHECK(cellIs(x.out.rows[0][0], inet("192.0.2.11")));
  CHECK(cellIs(x.out.rows[1][0], inet("192.0.2.12")));
  CHECK(!x.outcome.port_not_conveyed);
}

TEST(internode_advertise_events) {
  auto state = makePerNodeState();
  learnAll(state);
  // A gocql connection is configured {KeepOriginal, Advertise}. With an address per node the
  // internode columns are advertised, so events are rewritten to match them.
  ConnectionTracker t(state, gocqlOptions());
  EventResult r = sendEvent(t, "STATUS_CHANGE", "DOWN", "10.1.0.2", 9042);
  CHECK(r.outcome.action == Action::Replace);
  CHECK(IpAddress::fromBytes(r.event.node.address) == ip("192.0.2.12"));
  CHECK_EQ(r.event.node.port, 9042);
  r = sendEvent(t, "STATUS_CHANGE", "UP", "10.1.0.1", 9042);
  CHECK(IpAddress::fromBytes(r.event.node.address) == ip("192.0.2.11"));
  CHECK(sendEvent(t, "STATUS_CHANGE", "DOWN", "10.1.0.3", 9042).outcome.action == Action::Drop);
}

TEST(internode_advertise_needs_address_per_node) {
  // Port-per-node: one address for every node. Advertising it in `peer` would give every
  // host the same key, so the mode is not in effect: columns kept, events original.
  auto state = makeState();
  learnAll(state);
  ConnectionTracker t(state, gocqlOptions());
  Exchange x = query(t, "SELECT * FROM system.peers_v2", fullPeersV2({1, 2}));
  CHECK(cellIs(x.out.rows[0][0], inet("10.2.0.1")));
  CHECK(cellIs(x.out.rows[0][3], inet("192.0.2.10")));
  CHECK(cellIs(x.out.rows[0][4], int32(19001)));
  x = query(t, "SELECT * FROM system.local", fullLocalRow(2));
  CHECK(cellIs(x.out.rows[0][1], inet("10.2.0.2")));
  CHECK(sendEvent(t, "STATUS_CHANGE", "DOWN", "10.1.0.1", 9042).outcome.action == Action::Pass);
  // Restricted peers reads are not refused either.
  CHECK(t.onRequest(header(4, Opcode::Query, 9, false),
                    queryBody("SELECT * FROM system.peers WHERE peer = '10.2.0.1'", 4)) == RequestAction::Track);

  // The snapshot changes to address-per-node: from the next result on the mode applies.
  state->setSnapshot(makePerNodeState()->snapshot());
  x = query(t, "SELECT * FROM system.peers_v2", fullPeersV2({1, 2}));
  CHECK(cellIs(x.out.rows[0][0], inet("192.0.2.11")));
  CHECK(sendEvent(t, "STATUS_CHANGE", "DOWN", "10.1.0.1", 9042).outcome.action == Action::Replace);
}

TEST(internode_advertise_refuses_peer_lookups) {
  auto state = makePerNodeState();
  ConnectionTracker gocql(state, gocqlOptions()), other(state);
  const char* lookup_v2 = "SELECT * FROM system.peers_v2 WHERE peer = :address and peer_port = :port";
  const char* lookup = "SELECT * FROM system.peers WHERE peer = :address";
  // What Java's refreshNode sends. On a connection with advertised peers the value in it
  // would be an advertised address, which Cassandra has no row for: refused, with a reason.
  CHECK(gocql.lastReject() == RejectReason::None);
  CHECK(gocql.onRequest(header(4, Opcode::Query, 1, false), queryBody(lookup_v2, 4)) == RequestAction::Reject);
  CHECK(gocql.lastReject() == RejectReason::PeerLookup);
  CHECK(gocql.onRequest(header(4, Opcode::Query, 2, false), queryBody(lookup, 4)) == RequestAction::Reject);
  CHECK(gocql.onRequest(header(4, Opcode::Prepare, 3, false), prepareBody(lookup, 4)) == RequestAction::Reject);
  CHECK_EQ(gocql.pendingCount(), size_t{0});
  // What gocql does send is not affected: full reads, and system.local by its key.
  CHECK(gocql.onRequest(header(4, Opcode::Query, 4, false), queryBody("SELECT * FROM system.peers_v2", 4)) ==
        RequestAction::Track);
  CHECK(gocql.onRequest(header(4, Opcode::Query, 5, false), queryBody("SELECT * FROM system.peers", 4)) ==
        RequestAction::Track);
  CHECK(gocql.onRequest(header(4, Opcode::Query, 6, false),
                        queryBody("SELECT * FROM system.local WHERE key='local'", 4)) == RequestAction::Track);
  // A bare table name may be a user table: let through.
  CHECK(gocql.onRequest(header(4, Opcode::Query, 7, false), queryBody("SELECT * FROM peers WHERE peer = ?", 4)) ==
        RequestAction::Track);

  // With the default mode the lookup works as before: `peer` was never rewritten, so the
  // value the client sends is the one Cassandra knows.
  CHECK(other.onRequest(header(4, Opcode::Query, 1, false), queryBody(lookup_v2, 4)) == RequestAction::Track);
  Buffer new_body;
  Outcome o = other.onResponse(header(4, Opcode::Result, 1, true), rowsMessage(fullPeersV2({2}), 4), new_body);
  CHECK(o.action == Action::Replace);
  Out out;
  parseRows(header(4, Opcode::Result, 1, true), new_body, out);
  CHECK(cellIs(out.rows[0][0], inet("10.2.0.2")));
  CHECK(cellIs(out.rows[0][3], inet("192.0.2.12")));

  // A lookup prepared on a default-mode connection cannot be executed on a gocql one.
  const Buffer id(16, 0x61);
  CHECK(other.onRequest(header(4, Opcode::Prepare, 2, false), prepareBody(lookup_v2, 4)) == RequestAction::Track);
  o = other.onResponse(header(4, Opcode::Result, 2, true), preparedMessage(id, fullPeersV2({}), 4), new_body);
  CHECK(o.table == Table::PeersV2);
  CHECK(other.onRequest(header(4, Opcode::Execute, 3, false), executeBody(id, 4)) == RequestAction::Track);
  CHECK(gocql.onRequest(header(4, Opcode::Execute, 8, false), executeBody(id, 4)) == RequestAction::Reject);
  CHECK(gocql.lastReject() == RejectReason::PeerLookup);
}

TEST(tracker_reject_reason_pending_full) {
  auto state = makeState();
  TrackerOptions options;
  options.max_pending = 1;
  ConnectionTracker t(state, options);
  const Buffer q = queryBody("SELECT * FROM system.peers_v2", 4);
  CHECK(t.onRequest(header(4, Opcode::Query, 1, false), q) == RequestAction::Track);
  CHECK(t.lastReject() == RejectReason::None);
  CHECK(t.onRequest(header(4, Opcode::Query, 2, false), q) == RequestAction::Reject);
  CHECK(t.lastReject() == RejectReason::PendingFull);
}
