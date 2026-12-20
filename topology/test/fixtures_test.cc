// Runs every captured connection in fixtures/ through recognition and rewriting.
//
// Requests and responses are replayed in a causally valid order through a
// ConnectionTracker, the response stream is re-framed (v3/v4 frames, v5 segments) and
// decoded again with the codec. What must have been rewritten is decided by an oracle that
// does not look at requests at all: it parses every RESULT in the capture and goes by the
// keyspace and table in the result metadata. So a topology query the classifier misses
// shows up as a result the oracle expects to change and the tracker passed.
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>

#include "cql_codec/connection.h"
#include "cql_topology/tracker.h"
#include "test.h"

namespace fs = std::filesystem;
using namespace cql;
using namespace cql::topology;

namespace {

Buffer readFile(const fs::path& p) {
  std::ifstream f(p, std::ios::binary);
  return Buffer(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
}

struct Rec {
  FrameHeader header;
  Buffer body;
  Framing framing = Framing::Legacy;
  bool segment_end = false; // last frame of a v5 segment
};

class Recorder : public FrameSink {
public:
  explicit Recorder(FrameDecoder& d) : decoder_(d) {}
  bool onUnsupportedVersion(const FrameHeader&) override { return true; }
  void onFrame(const Frame& f) override {
    frames.push_back({f.header, Buffer(f.body.begin(), f.body.end()), decoder_.framing(), false});
  }
  void onSegmentEnd(const SegmentInfo&) override {
    if (!frames.empty()) {
      frames.back().segment_end = true;
    }
  }
  std::vector<Rec> frames;

private:
  FrameDecoder& decoder_;
};

struct Conn {
  std::string set;    // fixture directory name
  std::string name;   // connNN
  std::string driver; // directory name up to the first '-'
  Buffer request_raw, response_raw;
  std::vector<Rec> requests, responses;
  Compression compression = Compression::None;
  bool decoded = false;
};

// Decodes both directions of one captured connection.
bool decodeStreams(Bytes request, Bytes response, std::vector<Rec>& requests,
                   std::vector<Rec>& responses, Compression& compression, std::string& error) {
  ConnectionCodec codec;
  Recorder req(codec.request()), resp(codec.response());
  // The request decoder pauses itself at a v5 STARTUP until the reply is seen, so feeding
  // whole streams one after the other is enough to follow the framing switch.
  Status s = codec.onRequestData(request, req);
  if (s.ok()) {
    s = codec.onResponseData(response, resp);
  }
  if (s.ok()) {
    s = codec.onRequestData({}, req);
  }
  if (!s.ok()) {
    error = s.message;
    return false;
  }
  requests = std::move(req.frames);
  responses = std::move(resp.frames);
  compression = codec.compression();
  return true;
}

std::vector<Conn>& connections() {
  static std::vector<Conn> all;
  static bool loaded = false;
  if (loaded) {
    return all;
  }
  loaded = true;
  std::vector<fs::path> dirs;
  for (const auto& d : fs::directory_iterator(g_fixtures_dir)) {
    if (d.is_directory()) {
      dirs.push_back(d.path());
    }
  }
  std::sort(dirs.begin(), dirs.end());
  for (const auto& dir : dirs) {
    std::vector<fs::path> files;
    for (const auto& f : fs::directory_iterator(dir)) {
      const std::string fn = f.path().filename().string();
      if (fn.size() > 12 && fn.ends_with(".request.bin")) {
        files.push_back(f.path());
      }
    }
    std::sort(files.begin(), files.end());
    for (const auto& reqp : files) {
      Conn c;
      c.set = dir.filename().string();
      const std::string fn = reqp.filename().string();
      c.name = fn.substr(0, fn.size() - 12);
      c.driver = c.set.substr(0, c.set.find('-'));
      const fs::path respp = dir / (c.name + ".response.bin");
      if (!fs::exists(respp)) {
        continue;
      }
      c.request_raw = readFile(reqp);
      c.response_raw = readFile(respp);
      std::string error;
      c.decoded = decodeStreams(c.request_raw, c.response_raw, c.requests, c.responses,
                                c.compression, error);
      CHECK_MSG(c.decoded, c.set << "/" << c.name << ": " << error);
      all.push_back(std::move(c));
    }
  }
  return all;
}

// ---- parsed view of a response frame, independent of the tracker ----

struct ParsedResult {
  Buffer plain; // uncompressed body; everything below points into it
  BodyPrefix prefix;
  Result result;
  bool ok = false;
};

bool parseResultFrame(const FrameHeader& h, Bytes body, Compression compression, ParsedResult& out) {
  Bytes plain = body;
  FrameHeader ph = h;
  if ((h.flags & FrameFlags::Compression) && h.version < 5) {
    if (!decompressBody(compression, body, 64 << 20, out.plain)) {
      return false;
    }
    ph.flags = static_cast<uint8_t>(ph.flags & ~FrameFlags::Compression);
  } else {
    out.plain.assign(body.begin(), body.end());
  }
  plain = out.plain;
  Bytes message;
  out.ok = parseBodyPrefix(ph, plain, out.prefix, message) && parseResult(message, h.version, out.result);
  return out.ok;
}

Table rowsTable(const Rows& rows) {
  const ResultMetadata& md = rows.metadata;
  if (md.flags & RowsFlags::GlobalTablesSpec) {
    return tableFromMetadata(md.keyspace, md.table);
  }
  return md.columns.empty() ? Table::None
                            : tableFromMetadata(md.columns[0].keyspace, md.columns[0].table);
}

int columnIndex(const Rows& rows, std::string_view name) {
  for (size_t i = 0; i < rows.metadata.columns.size(); i++) {
    if (rows.metadata.columns[i].name == name) {
      return static_cast<int>(i);
    }
  }
  return -1;
}

std::vector<std::vector<Value>> cellsOf(const Rows& rows) {
  std::vector<std::vector<Value>> out;
  RowReader rr(rows.row_data);
  const size_t n = static_cast<size_t>(rows.metadata.column_count);
  for (int32_t i = 0; i < rows.row_count; i++) {
    std::vector<Value> row(n);
    for (auto& cell : row) {
      rr.next(cell);
    }
    out.push_back(std::move(row));
  }
  return out;
}

bool sameValue(const Value& a, const Value& b) {
  return a.length == b.length &&
         (a.length <= 0 || std::memcmp(a.data.data(), b.data.data(), a.data.size()) == 0);
}

bool isAddressColumn(std::string_view n) { return n == "rpc_address" || n == "native_address"; }
bool isPortColumn(std::string_view n) { return n == "rpc_port" || n == "native_port"; }
bool isInternodeColumn(std::string_view n) { return n == "peer" || n == "broadcast_address"; }

// ---- the test bed's nodes, read out of the captures ----

struct Inventory {
  std::map<HostId, IpAddress> hosts; // host_id -> native address
};

const Inventory& inventory() {
  static Inventory inv;
  static bool done = false;
  if (done) {
    return inv;
  }
  done = true;
  for (const Conn& c : connections()) {
    for (const Rec& r : c.responses) {
      if (!r.header.is(Opcode::Result) || r.header.version > kMaxVersion) {
        continue;
      }
      ParsedResult p;
      if (!parseResultFrame(r.header, r.body, c.compression, p) ||
          p.result.kind != ResultKind::Rows || rowsTable(p.result.rows) == Table::None) {
        continue;
      }
      const int hid = columnIndex(p.result.rows, "host_id");
      int addr = columnIndex(p.result.rows, "rpc_address");
      if (addr < 0) {
        addr = columnIndex(p.result.rows, "native_address");
      }
      if (hid < 0 || addr < 0) {
        continue;
      }
      for (const auto& row : cellsOf(p.result.rows)) {
        const auto h = HostId::fromBytes(row[hid].data);
        const auto a = IpAddress::fromBytes(row[addr].data);
        if (h && a) {
          inv.hosts[*h] = *a;
        }
      }
    }
  }
  return inv;
}

enum class Layout {
  AddressPerNode,   // 10.200.1.<n>:9042 per node, the default deployment
  AddressPerNode6,  // 2001:db8:1::<n>, port 9042
  PortPerNode,      // the contact address, port 19000 + n
};

// host_id -> advertised endpoint. n is the last octet of the node's real address, plus 100
// per further host_id seen at that address (captures taken from rebuilt clusters).
TopologySnapshot::Nodes nodeMap(Layout layout, const std::set<std::string>& hidden_addresses = {}) {
  TopologySnapshot::Nodes nodes;
  std::map<std::string, int> seen;
  for (const auto& [id, address] : inventory().hosts) {
    const std::string a = address.toString();
    const int n = address.bytes().back() + 100 * seen[a]++;
    if (hidden_addresses.count(a)) {
      continue;
    }
    NodeConfig node;
    switch (layout) {
    case Layout::AddressPerNode:
      node.port = 9042;
      node.address = *IpAddress::parse("10.200.1." + std::to_string(n));
      break;
    case Layout::AddressPerNode6:
      node.port = 9042;
      node.address = *IpAddress::parse("2001:db8:1::" + std::to_string(n));
      break;
    case Layout::PortPerNode:
      node.port = static_cast<uint16_t>(19000 + n);
      break;
    }
    nodes[id] = node;
  }
  return nodes;
}

// ---- replay ----

struct Stats {
  int connections = 0, frames = 0, replaced = 0, rows_dropped = 0, cells = 0, local_unmapped = 0;
  int compressed_bodies = 0, lz4_segment_conns = 0, unsupported_version_frames = 0;
  int port_not_conveyed = 0; // legacy peers results flagged
  int internode_cells = 0;   // peer / broadcast_address cells checked to hold the advertised address
  std::map<std::string, int> by_key; // "driver v4 system.peers_v2" -> replaced results
  std::map<std::string, int> dropped_by_table;
  std::set<std::string> sets; // fixture sets replayed
  std::map<std::string, std::set<std::string>> queries; // driver -> matched statements
};

struct Replay {
  std::vector<Outcome> outcomes;   // per response frame
  std::vector<Buffer> new_bodies;  // per response frame, for Replace
  Buffer out;                      // re-framed response stream
};

// Feeds requests and responses to the tracker in an order consistent with the capture:
// responses in order, and before each one every request up to the one it answers.
Replay replay(const Conn& c, const std::shared_ptr<TopologyState>& state, Stats& stats,
              const TrackerOptions& options = {}) {
  Replay rp;
  ConnectionTracker tracker(state, options);
  tracker.setCompression(c.compression);
  size_t next_request = 0;
  std::set<int16_t> outstanding;
  auto feedRequest = [&]() {
    const Rec& q = c.requests[next_request++];
    if (q.header.version > kMaxVersion) {
      return;
    }
    const RequestAction a = tracker.onRequest(q.header, q.body);
    CHECK(a != RequestAction::Reject);
    outstanding.insert(q.header.stream);
    if (a == RequestAction::Track && (q.header.is(Opcode::Query) || q.header.is(Opcode::Prepare))) {
      Buffer plain;
      Bytes body = q.body;
      if ((q.header.flags & FrameFlags::Compression) && q.header.version < 5) {
        CHECK(decompressBody(c.compression, body, 64 << 20, plain));
        body = plain;
      }
      Reader r(body);
      stats.queries[c.driver].insert(std::string(r.longString()));
    }
  };
  std::optional<SegmentEncoder> encoder;
  for (const Rec& r : c.responses) {
    stats.frames++;
    Outcome o;
    Buffer new_body;
    if (r.header.version > kMaxVersion) {
      stats.unsupported_version_frames++;
    } else {
      if (!r.header.is(Opcode::Event)) {
        while (!outstanding.count(r.header.stream) && next_request < c.requests.size()) {
          feedRequest();
        }
        outstanding.erase(r.header.stream);
      }
      const bool wanted = tracker.wantsResponse(r.header);
      o = tracker.onResponse(r.header, r.body, new_body);
      // A filter only buffers what wantsResponse() asks for; nothing else may be touched.
      CHECK(wanted || o.action == Action::Pass);
      if ((r.header.flags & FrameFlags::Compression) && r.header.version < 5) {
        stats.compressed_bodies++;
      }
    }
    CHECK_MSG(o.action == Action::Pass || o.action == Action::Replace,
              c.set << "/" << c.name << " stream " << r.header.stream << ": " << o.reason);
    const bool replace = o.action == Action::Replace;
    const FrameHeader h = replace ? ConnectionTracker::outputHeader(r.header, new_body) : r.header;
    const Bytes body = replace ? Bytes(new_body) : Bytes(r.body);
    if (r.framing == Framing::Legacy) {
      appendFrame(rp.out, h, body);
    } else {
      if (!encoder) {
        encoder.emplace(rp.out, r.framing);
      }
      encoder->addFrame(h, body);
      if (r.segment_end) {
        encoder->flush();
      }
    }
    rp.outcomes.push_back(o);
    rp.new_bodies.push_back(std::move(new_body));
  }
  if (encoder) {
    encoder->flush();
  }
  CHECK_EQ(tracker.pendingCount() <= c.requests.size(), true);
  return rp;
}

std::string where(const Conn& c, const Rec& r) {
  return c.set + "/" + c.name + " stream " + std::to_string(r.header.stream);
}

// Checks one connection's replay against the oracle. `snapshot` is what the tracker used.
// `advertise`: the internode columns (peer, broadcast_address) are expected to carry the
// advertised address too.
void verify(const Conn& c, const Replay& rp, const TopologySnapshot& snapshot, Stats& stats,
            bool advertise = false) {
  const auto isAddress = [advertise](std::string_view name) {
    return isAddressColumn(name) || (advertise && isInternodeColumn(name));
  };
  std::vector<Rec> expected; // frames the rewritten stream must decode to
  for (size_t i = 0; i < c.responses.size(); i++) {
    const Rec& r = c.responses[i];
    const Outcome& o = rp.outcomes[i];
    // What should have happened, from the result metadata alone.
    ParsedResult orig;
    bool must_change = false;
    Table table = Table::None;
    std::vector<std::vector<Value>> rows;
    std::vector<int> keep; // indexes into rows
    std::vector<int32_t> ports;
    std::vector<IpAddress> addresses; // advertised address expected in each kept row
    bool legacy_port_lost = false;
    if (r.header.is(Opcode::Result) && r.header.version <= kMaxVersion) {
      CHECK_MSG(parseResultFrame(r.header, r.body, c.compression, orig), where(c, r));
      if (orig.ok && orig.result.kind == ResultKind::Rows) {
        table = rowsTable(orig.result.rows);
      }
    }
    if (table != Table::None) {
      const Rows& in = orig.result.rows;
      rows = cellsOf(in);
      const int hid = columnIndex(in, "host_id");
      bool has_rewritable = false;
      for (const ColumnSpec& col : in.metadata.columns) {
        has_rewritable |= isAddress(col.name) || isPortColumn(col.name);
      }
      // Every topology result in the captures that has an address also has host_id.
      CHECK_MSG(hid >= 0 || !has_rewritable, where(c, r) << ": address without host_id");
      for (size_t n = 0; n < rows.size(); n++) {
        const NodeConfig* node = nullptr;
        if (hid >= 0) {
          const auto id = HostId::fromBytes(rows[n][hid].data);
          CHECK(id.has_value());
          node = id ? snapshot.find(*id) : nullptr;
        }
        if (table != Table::Local && hid >= 0 && node == nullptr) {
          must_change = true; // row of a hidden node
          continue;
        }
        keep.push_back(static_cast<int>(n));
        ports.push_back(node ? node->port : snapshot.contactPort());
        addresses.push_back(node ? node->address : snapshot.contactAddress());
        for (size_t col = 0; col < rows[n].size(); col++) {
          const std::string_view name = in.metadata.columns[col].name;
          must_change |= rows[n][col].hasData() && (isAddress(name) || isPortColumn(name));
          legacy_port_lost |= table == Table::Peers && rows[n][col].hasData() && isAddressColumn(name) &&
                              ports.back() != snapshot.contactPort();
        }
      }
    }

    CHECK_MSG((o.action == Action::Replace) == must_change,
              where(c, r) << ": action " << static_cast<int>(o.action) << ", table "
                          << tableName(table) << ", expected change " << must_change);
    if (o.action != Action::Replace) {
      expected.push_back(r);
      continue;
    }
    stats.replaced++;
    stats.rows_dropped += static_cast<int>(o.rows_dropped_hidden + o.rows_dropped_unknown);
    stats.dropped_by_table[tableName(table)] += static_cast<int>(o.rows_dropped_hidden);
    stats.cells += static_cast<int>(o.cells_rewritten);
    stats.local_unmapped += o.local_unmapped ? 1 : 0;
    stats.by_key[c.driver + " v" + std::to_string(r.header.version) + " " + tableName(table)]++;
    CHECK(o.table == table);
    CHECK_EQ(o.rows_dropped_unknown, 0u);
    CHECK_EQ(size_t{o.rows_dropped_hidden}, rows.size() - keep.size());
    CHECK_EQ(o.port_not_conveyed, legacy_port_lost);
    stats.port_not_conveyed += o.port_not_conveyed ? 1 : 0;

    // The new frame: same header but for length and the compression flag.
    const FrameHeader nh = ConnectionTracker::outputHeader(r.header, rp.new_bodies[i]);
    CHECK_EQ(int{nh.version}, int{r.header.version});
    CHECK_EQ(nh.stream, r.header.stream);
    CHECK_EQ(int{nh.opcode}, int{r.header.opcode});
    CHECK_EQ(int{nh.flags}, int{r.header.flags} & ~(r.header.version < 5 ? FrameFlags::Compression : 0));
    ParsedResult now;
    CHECK_MSG(parseResultFrame(nh, rp.new_bodies[i], Compression::None, now), where(c, r));
    if (!now.ok) {
      continue;
    }
    // Prefix (tracing id, warnings, custom payload) and metadata (including paging state
    // and v5 metadata id) are byte-identical.
    Buffer p0, p1, m0, m1;
    serializeBodyPrefix(nh, orig.prefix, p0);
    serializeBodyPrefix(nh, now.prefix, p1);
    CHECK(p0 == p1);
    Result a = orig.result, b = now.result;
    a.rows.row_data = {};
    a.rows.row_count = 0;
    b.rows.row_data = {};
    b.rows.row_count = 0;
    serializeResult(a, nh.version, m0);
    serializeResult(b, nh.version, m1);
    CHECK(m0 == m1);
    // Rows: the kept ones, in order; only address and port cells differ.
    const auto out_rows = cellsOf(now.result.rows);
    CHECK_EQ(out_rows.size(), keep.size());
    for (size_t k = 0; k < keep.size() && k < out_rows.size(); k++) {
      const auto& before = rows[keep[k]];
      const auto& after = out_rows[k];
      for (size_t col = 0; col < before.size(); col++) {
        const std::string_view name = orig.result.rows.metadata.columns[col].name;
        if (before[col].hasData() && isAddress(name)) {
          stats.internode_cells += isInternodeColumn(name) ? 1 : 0;
          CHECK_MSG(sameValue(after[col], Value::of(addresses[k].bytes())),
                    where(c, r) << " column " << name);
        } else if (before[col].hasData() && isPortColumn(name)) {
          const uint32_t p = static_cast<uint32_t>(ports[k]);
          const uint8_t want[4] = {static_cast<uint8_t>(p >> 24), static_cast<uint8_t>(p >> 16),
                                   static_cast<uint8_t>(p >> 8), static_cast<uint8_t>(p)};
          CHECK_MSG(sameValue(after[col], Value::of(want)), where(c, r) << " column " << name);
        } else {
          CHECK_MSG(sameValue(after[col], before[col]), where(c, r) << " column " << name);
        }
      }
    }
    Rec e = r;
    e.header = nh;
    e.body = rp.new_bodies[i];
    expected.push_back(std::move(e));
  }

  // The rewritten stream decodes, to exactly the expected frames.
  std::vector<Rec> requests, responses;
  Compression compression;
  std::string error;
  const bool ok = decodeStreams(c.request_raw, rp.out, requests, responses, compression, error);
  CHECK_MSG(ok, c.set << "/" << c.name << ": rewritten stream: " << error);
  CHECK_EQ(responses.size(), expected.size());
  for (size_t i = 0; ok && i < responses.size() && i < expected.size(); i++) {
    const FrameHeader& x = responses[i].header;
    const FrameHeader& y = expected[i].header;
    const bool same = x.version == y.version && x.flags == y.flags && x.stream == y.stream &&
                      x.opcode == y.opcode && x.length == expected[i].body.size() &&
                      responses[i].body == expected[i].body;
    CHECK_MSG(same, c.set << "/" << c.name << " response frame " << i);
  }
}

struct RunResult {
  Stats stats;
  size_t in_bytes = 0, out_bytes = 0;
};

// Replays every capture against one snapshot. Each connection gets a tracker of its own;
// the state is shared across all of them, as it would be across a listener's connections.
//
// `drivers`: "" for all captures, "gocql" for gocql's only, "!gocql" for all the others.
// `outputs`, if given, collects each connection's rewritten stream.
RunResult runAll(const std::shared_ptr<const TopologySnapshot>& snapshot, bool same_size,
                 const TrackerOptions& options = {}, std::string_view drivers = "",
                 std::map<std::string, Buffer>* outputs = nullptr) {
  RunResult rr;
  auto state = std::make_shared<TopologyState>(snapshot);
  const bool advertise =
      options.internode_addresses == InternodeAddressMode::Advertise && snapshot->addressPerNode();
  for (const Conn& c : connections()) {
    if (!c.decoded) {
      continue;
    }
    if (!drivers.empty() && (drivers[0] == '!' ? c.driver == drivers.substr(1) : c.driver != drivers)) {
      continue;
    }
    rr.stats.connections++;
    rr.stats.sets.insert(c.set);
    const Replay rp = replay(c, state, rr.stats, options);
    verify(c, rp, *snapshot, rr.stats, advertise);
    if (outputs != nullptr) {
      (*outputs)[c.set + "/" + c.name] = rp.out;
    }
    const bool lz4_segments = std::any_of(c.responses.begin(), c.responses.end(), [](const Rec& r) {
      return r.framing == Framing::SegmentsLz4;
    });
    rr.stats.lz4_segment_conns += lz4_segments ? 1 : 0;
    const bool compressed = lz4_segments || std::any_of(c.responses.begin(), c.responses.end(), [](const Rec& r) {
      return (r.header.flags & FrameFlags::Compression) != 0 && r.header.version < 5;
    });
    const bool any_replaced = std::any_of(rp.outcomes.begin(), rp.outcomes.end(), [](const Outcome& o) {
      return o.action == Action::Replace;
    });
    if (!compressed) {
      // An IPv4 VIP and no dropped rows keep every cell's size, so the stream keeps its
      // length; with nothing replaced at all it is the capture byte for byte.
      if (same_size) {
        CHECK_MSG(rp.out.size() == c.response_raw.size(), c.set << "/" << c.name);
      }
      if (!any_replaced) {
        CHECK_MSG(rp.out == c.response_raw, c.set << "/" << c.name);
      }
    }
    rr.in_bytes += c.response_raw.size();
    rr.out_bytes += rp.out.size();
  }
  return rr;
}

void report(const char* title, const RunResult& rr) {
  const Stats& s = rr.stats;
  std::printf("  %s: %d connections, %d response frames, %d results rewritten, %d cells, "
              "%d rows dropped, %d local rows unmapped, %d legacy peers results with a port not "
              "conveyed; %d compressed v3/v4 bodies, %d connections in v5 LZ4 segments, %d frames "
              "of unsupported versions passed\n",
              title, s.connections, s.frames, s.replaced, s.cells, s.rows_dropped, s.local_unmapped,
              s.port_not_conveyed, s.compressed_bodies, s.lz4_segment_conns,
              s.unsupported_version_frames);
  for (const auto& [k, n] : s.by_key) {
    std::printf("    %-32s %d\n", k.c_str(), n);
  }
}

std::shared_ptr<const TopologySnapshot> snapshotFor(const char* contact, TopologySnapshot::Nodes nodes) {
  std::string error;
  auto s = TopologySnapshot::make(*IpAddress::parse(contact), 9042, std::move(nodes), &error);
  CHECK_MSG(s != nullptr, error);
  return s;
}

// Every driver, on every protocol version, had local and peers results rewritten.
void checkCoverage(const Stats& stats) {
  for (const char* driver : {"gocql", "java", "python"}) {
    for (const char* version : {"v3", "v4", "v5"}) {
      for (const char* table : {"system.local", "system.peers_v2"}) {
        const std::string key = std::string(driver) + " " + version + " " + table;
        CHECK_MSG(stats.by_key.count(key), "no rewritten result for " << key);
      }
    }
  }
  // Java (schema agreement) and gocql read the legacy table as well.
  CHECK(stats.by_key.count("java v4 system.peers"));
  CHECK(stats.by_key.count("gocql v4 system.peers"));
  CHECK(stats.compressed_bodies > 0);
  CHECK(stats.lz4_segment_conns > 0);
}

} // namespace

TEST(fixtures_inventory) {
  // The test bed has three nodes, 172.30.42.11 to .13.
  std::set<std::string> addresses;
  for (const auto& [id, a] : inventory().hosts) {
    addresses.insert(a.toString());
  }
  CHECK_EQ(addresses.size(), size_t{3});
  CHECK(addresses.count("172.30.42.11") && addresses.count("172.30.42.12") &&
        addresses.count("172.30.42.13"));
  std::printf("  %zu host ids over %zu addresses, %zu connections\n", inventory().hosts.size(),
              addresses.size(), connections().size());
}

TEST(fixtures_address_per_node) {
  // The default deployment: every node on an address of its own, all on the contact port.
  const auto snapshot = snapshotFor("10.200.0.1", nodeMap(Layout::AddressPerNode));
  CHECK(snapshot->addressPerNode() && snapshot->allOnContactPort());
  const RunResult rr = runAll(snapshot, true);
  report("address per node (IPv4), all nodes visible", rr);
  CHECK_EQ(rr.stats.rows_dropped, 0);
  CHECK_EQ(rr.stats.local_unmapped, 0);
  // The legacy table is enough to reach every node.
  CHECK_EQ(rr.stats.port_not_conveyed, 0);
  checkCoverage(rr.stats);
  for (const auto& [driver, queries] : rr.stats.queries) {
    for (const auto& q : queries) {
      std::printf("    %-7s %s\n", driver.c_str(), q.c_str());
    }
  }
}

TEST(fixtures_address_per_node_hidden) {
  // 172.30.42.13 is not in the map: its rows disappear from both peers tables.
  const auto snapshot = snapshotFor("10.200.0.1", nodeMap(Layout::AddressPerNode, {"172.30.42.13"}));
  const RunResult rr = runAll(snapshot, false);
  report("address per node (IPv4), 172.30.42.13 hidden", rr);
  CHECK(rr.stats.rows_dropped > 0);
  int dropped_tables = 0;
  for (const auto& [key, n] : rr.stats.dropped_by_table) {
    dropped_tables += n > 0 ? 1 : 0;
    std::printf("    rows dropped from %-16s %d\n", key.c_str(), n);
  }
  CHECK_EQ(dropped_tables, 2); // system.peers and system.peers_v2
}

TEST(fixtures_address_per_node_contact_node_hidden) {
  // Every control connection in the captures goes to 172.30.42.11. With that node out of
  // the map its own system.local row is kept and carries the contact endpoint.
  const auto snapshot = snapshotFor("10.200.0.1", nodeMap(Layout::AddressPerNode, {"172.30.42.11"}));
  const RunResult rr = runAll(snapshot, false);
  report("address per node (IPv4), 172.30.42.11 hidden", rr);
  CHECK(rr.stats.local_unmapped > 0);
}

TEST(fixtures_address_per_node_ipv6) {
  const auto snapshot = snapshotFor("2001:db8::42", nodeMap(Layout::AddressPerNode6));
  CHECK(snapshot->addressPerNode());
  const RunResult rr = runAll(snapshot, false);
  report("address per node (IPv6), all nodes visible", rr);
  CHECK_EQ(rr.stats.rows_dropped, 0);
  CHECK_EQ(rr.stats.port_not_conveyed, 0);
  checkCoverage(rr.stats);
}

TEST(fixtures_port_per_node) {
  // One address, a port per node: still supported, for fleets of Python and Java clients.
  const auto snapshot = snapshotFor("10.200.0.1", nodeMap(Layout::PortPerNode));
  CHECK(!snapshot->addressPerNode() && !snapshot->allOnContactPort());
  const RunResult rr = runAll(snapshot, true);
  report("port per node (IPv4 contact address), all nodes visible", rr);
  CHECK_EQ(rr.stats.rows_dropped, 0);
  CHECK_EQ(rr.stats.local_unmapped, 0);
  // Every legacy peers result that names a node is flagged: its port cannot be told.
  CHECK(rr.stats.port_not_conveyed > 0);
  checkCoverage(rr.stats);
}

TEST(fixtures_port_per_node_hidden_and_ipv6) {
  const auto snapshot = snapshotFor("2001:db8::42", nodeMap(Layout::PortPerNode, {"172.30.42.13"}));
  const RunResult rr = runAll(snapshot, false);
  report("port per node (IPv6 contact address), 172.30.42.13 hidden", rr);
  CHECK(rr.stats.rows_dropped > 0);
  CHECK(rr.stats.replaced > 0);
}

// ---- InternodeAddressMode::Advertise (gocql connections) ----

namespace {

TrackerOptions gocqlOptions() {
  TrackerOptions o;
  o.event_addresses = EventAddressMode::KeepOriginal;
  o.internode_addresses = InternodeAddressMode::Advertise;
  return o;
}

void printSets(const Stats& stats) {
  std::string all;
  for (const auto& set : stats.sets) {
    all += " " + set;
  }
  std::printf("    sets:%s\n", all.c_str());
}

} // namespace

TEST(fixtures_gocql_internode_advertised) {
  // Every gocql capture, replayed as the filter would for a gocql connection: peer and
  // broadcast_address carry the node's advertised address as well. No request is rejected
  // (replay() checks), so gocql sends nothing that carries `peer` back.
  for (const Layout layout : {Layout::AddressPerNode, Layout::AddressPerNode6}) {
    const bool v6 = layout == Layout::AddressPerNode6;
    const auto snapshot = snapshotFor(v6 ? "2001:db8::42" : "10.200.0.1", nodeMap(layout));
    const RunResult rr = runAll(snapshot, !v6, gocqlOptions(), "gocql");
    report(v6 ? "gocql, internode advertised, address per node (IPv6)"
              : "gocql, internode advertised, address per node (IPv4)",
           rr);
    printSets(rr.stats);
    CHECK(rr.stats.internode_cells > 0);
    CHECK_EQ(rr.stats.rows_dropped, 0);
    for (const char* version : {"v3", "v4", "v5"}) {
      for (const char* table : {"system.local", "system.peers_v2", "system.peers"}) {
        const std::string key = std::string("gocql ") + version + " " + table;
        CHECK_MSG(rr.stats.by_key.count(key), "no rewritten result for " << key);
      }
    }
    for (const char* set : {"gocql-v3", "gocql-v4", "gocql-v5", "gocql-v4-lz4", "gocql-v4-snappy", "gocql-v5-lz4",
                            "gocql-v4-contact-alias", "gocql-v5-contact-alias"}) {
      CHECK_MSG(rr.stats.sets.count(set), "fixture set " << set << " not replayed");
    }
  }
  // With a node hidden the same filtering applies.
  const auto hidden = snapshotFor("10.200.0.1", nodeMap(Layout::AddressPerNode, {"172.30.42.13"}));
  const RunResult rr = runAll(hidden, false, gocqlOptions(), "gocql");
  CHECK(rr.stats.rows_dropped > 0);
  CHECK(rr.stats.internode_cells > 0);
}

TEST(fixtures_gocql_internode_port_per_node_is_keep) {
  // With a port-per-node map the mode is not in effect: the output is byte for byte what
  // the default options give.
  const auto snapshot = snapshotFor("10.200.0.1", nodeMap(Layout::PortPerNode));
  std::map<std::string, Buffer> with, without;
  const RunResult a = runAll(snapshot, true, gocqlOptions(), "gocql", &with);
  runAll(snapshot, true, {}, "gocql", &without);
  CHECK_EQ(a.stats.internode_cells, 0);
  CHECK(!with.empty());
  CHECK(with == without);
}

TEST(fixtures_other_drivers_unaffected_by_default) {
  // Java, Python and Node captures with default options: peer and broadcast_address are
  // checked cell by cell to be the captured bytes (verify() with advertise off), in the
  // layout the proxy runs in.
  const auto snapshot = snapshotFor("10.200.0.1", nodeMap(Layout::AddressPerNode));
  const RunResult rr = runAll(snapshot, true, {}, "!gocql");
  report("java, python, node with default options", rr);
  printSets(rr.stats);
  CHECK_EQ(rr.stats.internode_cells, 0);
  CHECK(rr.stats.replaced > 0);
}

TEST(fixtures_other_drivers_with_internode_advertised_by_mistake) {
  // The mode switched on for connections that are not gocql. In these captures no driver
  // sends a restricted peers read, so nothing is rejected (replay() checks) and the streams
  // stay well-formed; the only difference is that peer / broadcast_address are advertised.
  const auto snapshot = snapshotFor("10.200.0.1", nodeMap(Layout::AddressPerNode));
  const RunResult rr = runAll(snapshot, true, gocqlOptions(), "!gocql");
  report("java, python, node with internode advertised", rr);
  CHECK(rr.stats.internode_cells > 0);
}
