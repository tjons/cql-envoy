// Replays every capture under fixtures/ through the learner, in the order the packets
// were seen on the wire.
//
// The per-connection .bin files have no timing, and the order in which connections'
// frames interleave decides what the shared cache knows when (a DDL result on one
// connection, the event on another, the driver's re-read on a third). So the replay takes
// the order from capture.pcap: TCP payloads are reassembled per connection and direction,
// checked byte for byte against connNN.request.bin / connNN.response.bin, and fed to one
// ConnectionCodec + ConnectionTracker per connection in packet order, all sharing one
// SchemaCache per capture.
#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>

#include "cql_codec/connection.h"
#include "cql_schema/tracker.h"
#include "test.h"

#ifdef CQL_SCHEMA_WITH_ANALYZER
#include "cql_analyzer/analysis.h"
#include "cql_analyzer/partition_key.h"
#endif
#ifdef CQL_SCHEMA_WITH_AUTHZ
#include "cql_authz/config.h"
#include "cql_authz/engine.h"
#include "cql_schema/authz_source.h"
#endif

namespace fs = std::filesystem;
using namespace cql;
using namespace cql::schema;

namespace {

Buffer readFile(const fs::path& p) {
  std::ifstream f(p, std::ios::binary);
  return Buffer(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
}

uint32_t le32(const uint8_t* p) {
  return uint32_t{p[0]} | uint32_t{p[1]} << 8 | uint32_t{p[2]} << 16 | uint32_t{p[3]} << 24;
}
uint32_t be32(const uint8_t* p) {
  return uint32_t{p[0]} << 24 | uint32_t{p[1]} << 16 | uint32_t{p[2]} << 8 | uint32_t{p[3]};
}
uint16_t be16(const uint8_t* p) { return static_cast<uint16_t>(p[0] << 8 | p[1]); }

struct Chunk {
  double ts = 0;
  size_t conn = 0;
  bool response = false;
  Buffer data;
};

struct Capture {
  std::string set, driver;
  std::vector<std::string> conn_names;
  std::vector<Chunk> chunks; // in wire order, reassembled
  double t0 = 0;
  bool ok = false;
};

// One direction of one TCP connection.
struct Stream {
  bool started = false;
  uint32_t base = 0;
  uint64_t delivered = 0;
  std::map<uint64_t, Buffer> stash; // out-of-order segments by offset
  Buffer all;
};

// "client": "ip:port" for each connNN of manifest.json, in order.
std::vector<std::pair<std::string, std::string>> manifestClients(const fs::path& manifest) {
  const Buffer raw = readFile(manifest);
  const std::string s(raw.begin(), raw.end());
  std::vector<std::pair<std::string, std::string>> out;
  size_t p = 0;
  const auto field = [&](const char* key, size_t from, std::string& value) {
    const std::string k = std::string("\"") + key + "\": \"";
    const size_t at = s.find(k, from);
    if (at == std::string::npos) {
      return std::string::npos;
    }
    const size_t end = s.find('"', at + k.size());
    value = s.substr(at + k.size(), end - at - k.size());
    return end;
  };
  for (;;) {
    std::string name, client;
    p = field("name", p, name);
    if (p == std::string::npos) {
      break;
    }
    p = field("client", p, client);
    if (p == std::string::npos) {
      break;
    }
    out.emplace_back(name, client);
  }
  return out;
}

std::string ipPort(const uint8_t* ip, uint16_t port) {
  return std::to_string(ip[0]) + "." + std::to_string(ip[1]) + "." + std::to_string(ip[2]) + "." +
         std::to_string(ip[3]) + ":" + std::to_string(port);
}

// Classic little-endian pcap, Ethernet, IPv4, TCP to or from port 9042.
bool loadCapture(const fs::path& dir, Capture& cap, std::string& error) {
  const auto clients = manifestClients(dir / "manifest.json");
  std::map<std::string, size_t> conn_of;
  for (const auto& [name, client] : clients) {
    conn_of[client] = cap.conn_names.size();
    cap.conn_names.push_back(name);
  }
  const Buffer pcap = readFile(dir / "capture.pcap");
  if (pcap.size() < 24 || le32(pcap.data()) != 0xa1b2c3d4 || le32(pcap.data() + 20) != 1) {
    error = "not a little-endian Ethernet pcap";
    return false;
  }
  std::vector<Stream> streams(cap.conn_names.size() * 2);
  size_t p = 24;
  bool first = true;
  while (p + 16 <= pcap.size()) {
    const double ts = le32(&pcap[p]) + le32(&pcap[p + 4]) / 1e6;
    const uint32_t incl = le32(&pcap[p + 8]);
    p += 16;
    if (p + incl > pcap.size()) {
      break;
    }
    const uint8_t* pkt = &pcap[p];
    p += incl;
    if (first) {
      cap.t0 = ts;
      first = false;
    }
    if (incl < 14 + 20 || be16(pkt + 12) != 0x0800) {
      continue;
    }
    const uint8_t* ip = pkt + 14;
    const size_t ihl = (ip[0] & 0x0f) * 4u;
    const size_t total = be16(ip + 2);
    if ((ip[0] >> 4) != 4 || ip[9] != 6 || total < ihl + 20 || 14 + total > incl) {
      continue;
    }
    const uint8_t* tcp = ip + ihl;
    const uint16_t sport = be16(tcp), dport = be16(tcp + 2);
    const size_t doff = (tcp[12] >> 4) * 4u;
    if (total < ihl + doff || (sport != 9042 && dport != 9042)) {
      continue;
    }
    const size_t len = total - ihl - doff;
    if (len == 0) {
      continue;
    }
    const bool response = sport == 9042;
    const std::string client = response ? ipPort(ip + 16, dport) : ipPort(ip + 12, sport);
    const auto c = conn_of.find(client);
    if (c == conn_of.end()) {
      continue;
    }
    Stream& st = streams[c->second * 2 + (response ? 1 : 0)];
    const uint32_t seq = be32(tcp + 4);
    if (!st.started) {
      st.started = true;
      st.base = seq;
    }
    const uint64_t offset = static_cast<uint32_t>(seq - st.base);
    st.stash[offset] = Buffer(tcp + doff, tcp + doff + len);
    // Deliver whatever is now contiguous; retransmitted bytes are skipped.
    while (!st.stash.empty() && st.stash.begin()->first <= st.delivered) {
      const uint64_t at = st.stash.begin()->first;
      Buffer data = std::move(st.stash.begin()->second);
      st.stash.erase(st.stash.begin());
      if (at + data.size() <= st.delivered) {
        continue;
      }
      data.erase(data.begin(), data.begin() + static_cast<long>(st.delivered - at));
      st.delivered += data.size();
      st.all.insert(st.all.end(), data.begin(), data.end());
      cap.chunks.push_back({ts, c->second, response, std::move(data)});
    }
  }
  for (size_t i = 0; i < cap.conn_names.size(); i++) {
    if (streams[i * 2].all != readFile(dir / (cap.conn_names[i] + ".request.bin")) ||
        streams[i * 2 + 1].all != readFile(dir / (cap.conn_names[i] + ".response.bin"))) {
      error = cap.conn_names[i] + ": reassembled pcap differs from the .bin files";
      return false;
    }
  }
  return true;
}

std::vector<Capture>& captures() {
  static std::vector<Capture> all;
  static bool loaded = false;
  if (loaded) {
    return all;
  }
  loaded = true;
  std::vector<fs::path> dirs;
  for (const auto& d : fs::directory_iterator(g_fixtures_dir)) {
    if (d.is_directory() && fs::exists(d.path() / "capture.pcap")) {
      dirs.push_back(d.path());
    }
  }
  std::sort(dirs.begin(), dirs.end());
  for (const auto& dir : dirs) {
    Capture cap;
    cap.set = dir.filename().string();
    cap.driver = cap.set.substr(0, cap.set.find('-'));
    std::string error;
    cap.ok = loadCapture(dir, cap, error);
    CHECK_MSG(cap.ok, cap.set << ": " << error);
    all.push_back(std::move(cap));
  }
  return all;
}

// ---- the test bed's schema (testbed/init/init.cql plus the workloads' DDL) ----

struct Expected {
  const char* table;
  const char* partition_key; // "name type, ..."
  const char* clustering;
};
const Expected kTables[] = {
    {"users", "id uuid", ""},
    {"line_items", "tenant_id text, order_id uuid", "line int"},
    {"page_views", "tenant_id text", "day date"},
};

std::string keyString(const std::vector<KeyColumn>& key) {
  std::string out;
  for (const KeyColumn& c : key) {
    out += (out.empty() ? "" : ", ") + c.name + " " + c.type.toString();
  }
  return out;
}

std::string describe(const Lookup& l) {
  if (l.status == LookupStatus::Unknown) {
    return "unknown";
  }
  if (l.status == LookupStatus::Absent) {
    return "absent";
  }
  const TableInfo& t = *l.table;
  std::string out = t.kind == RelationKind::Table ? "table" : t.kind == RelationKind::View ? "view" : "relation";
  if (!t.keyKnown()) {
    return out + " (key unknown)";
  }
  out += " pk(" + keyString(t.partition_key) + ")";
  if (t.clustering_known) {
    out += " ck(" + keyString(t.clustering) + ")";
  }
  out += t.key_source == KeySource::Schema ? " [schema]" : " [prepared]";
  for (const IndexInfo& i : t.indexes) {
    out += " index " + i.name + "(" + i.target + ")";
  }
  return out;
}

// ---- replay ----

std::string oneLine(const std::string& in);

struct Milestone {
  double t = 0;
  std::string table, state, trigger;
};

// A window is a stretch during which the table exists as far as the cache can tell (it is
// not Absent) but its key is not known: what a constrained principal experiences as denials
// after a schema change, until some driver reads the schema again.
struct TableTimeline {
  bool keyed = false, ever_keyed = false;
  double first_keyed = -1;
  std::string first_trigger;
  bool waiting = false; // a window is open
  double since = 0;
  int windows = 0;    // windows that closed with the key known
  double longest = 0; // the longest of them
};

// The workload's own statements on the three tables, and how many of them were sent at a
// moment when the policy engine's schema source would have had no answer for the table.
struct Availability {
  int total = 0, not_known = 0;
  std::map<std::string, int> why; // cache state at that moment -> count
};

struct ReplayResult {
  std::shared_ptr<SchemaCache> cache;
  Availability queries, executes; // unprepared QUERY; EXECUTE of a prepared statement
  std::vector<Milestone> milestones;
  std::map<std::string, TableTimeline> timelines;
  std::map<std::string, int> outcomes; // "applied columns" -> count
  std::set<std::string> read_statements;
  int wrong_keys = 0, prepared_keys = 0, events = 0, ddl_results = 0;
  double duration = 0;
};

Bytes plainOf(const FrameHeader& h, Bytes body, Compression c, Buffer& scratch) {
  if ((h.flags & FrameFlags::Compression) && h.version < 5) {
    if (!decompressBody(c, body, 64u << 20, scratch)) {
      return {};
    }
    return scratch;
  }
  return body;
}

struct ConnState {
  explicit ConnState(std::shared_ptr<SchemaCache> cache) : tracker(std::move(cache)) {}
  ConnectionCodec codec;
  ConnectionTracker tracker;
  std::map<int16_t, std::string> request_text; // stream -> what was asked
  std::map<int16_t, std::string> prepare_cql;  // stream -> PREPARE statement
  std::map<std::string, std::string> prepared; // id -> statement
};

class Replayer {
public:
  Replayer(const Capture& cap, ReplayResult& out) : cap_(cap), out_(out) {
    out_.cache = std::make_shared<SchemaCache>();
    for (size_t i = 0; i < cap.conn_names.size(); i++) {
      conns_.push_back(std::make_unique<ConnState>(out_.cache));
    }
  }

  void run() {
    for (const Chunk& chunk : cap_.chunks) {
      now_ = chunk.ts - cap_.t0;
      conn_ = chunk.conn;
      ConnState& c = *conns_[conn_];
      Sink sink(*this, chunk.response);
      Status s = chunk.response ? c.codec.onResponseData(chunk.data, sink)
                                : c.codec.onRequestData(chunk.data, sink);
      if (s.ok() && chunk.response) {
        Sink flush(*this, false);
        s = c.codec.onRequestData({}, flush);
      }
      CHECK_MSG(s.ok(), cap_.set << "/" << cap_.conn_names[conn_] << ": " << s.message);
    }
    out_.duration = now_;
  }

private:
  class Sink : public FrameSink {
  public:
    Sink(Replayer& r, bool response) : r_(r), response_(response) {}
    bool onUnsupportedVersion(const FrameHeader&) override { return true; }
    void onFrame(const Frame& f) override {
      if (f.header.version > kMaxVersion) {
        return;
      }
      response_ ? r_.onResponse(f.header, f.body) : r_.onRequest(f.header, f.body);
    }

  private:
    Replayer& r_;
    bool response_;
  };

  void onRequest(const FrameHeader& h, Bytes body) {
    ConnState& c = *conns_[conn_];
    c.tracker.setCompression(c.codec.compression());
    const RequestAction action = c.tracker.onRequest(h, body);
    Buffer scratch;
    const Bytes plain = plainOf(h, body, c.codec.compression(), scratch);
    Reader r(plain);
    std::string text = opcodeName(h.opcode) ? opcodeName(h.opcode) : "?";
    if (h.is(Opcode::Query) || h.is(Opcode::Prepare)) {
      const std::string cql(r.longString());
      text += " " + oneLine(cql);
      if (h.is(Opcode::Prepare)) {
        c.prepare_cql[h.stream] = cql;
      }
      if (action == RequestAction::Track && h.is(Opcode::Query) &&
          classifyStatement(cql).kind == Classification::Kind::SchemaRead) {
        out_.read_statements.insert(oneLine(cql));
      }
      if (h.is(Opcode::Query)) {
        tally(cql, out_.queries);
      }
    } else if (h.is(Opcode::Execute)) {
      const Bytes id = r.shortBytes();
      const auto it = c.prepared.find(std::string(asStringView(id)));
      if (it != c.prepared.end()) {
        tally(it->second, out_.executes);
        text += " " + oneLine(it->second);
        if (action == RequestAction::Track &&
            classifyStatement(it->second).kind == Classification::Kind::SchemaRead) {
          out_.read_statements.insert("(prepared) " + oneLine(it->second));
        }
      }
    }
    c.request_text[h.stream] = text;
  }

  void onResponse(const FrameHeader& h, Bytes body) {
    ConnState& c = *conns_[conn_];
    c.tracker.setCompression(c.codec.compression());
    std::string trigger = cap_.conn_names[conn_] + " ";
    if (h.is(Opcode::Event)) {
      trigger += "EVENT";
    } else {
      const auto it = c.request_text.find(h.stream);
      trigger += "answer to " + (it != c.request_text.end() ? it->second : std::string("?"));
    }
    // A filter buffers only what the tracker asks for; nothing else reaches it.
    if (!c.tracker.wantsResponse(h)) {
      return;
    }
    Buffer scratch;
    const Bytes plain = plainOf(h, body, c.codec.compression(), scratch);
    FrameHeader ph = h;
    if (h.version < 5) {
      ph.flags = static_cast<uint8_t>(ph.flags & ~FrameFlags::Compression);
    }
    BodyPrefix prefix;
    Bytes message;
    Result result;
    const bool is_result = h.is(Opcode::Result) && parseBodyPrefix(ph, plain, prefix, message) &&
                           parseResult(message, h.version, result);
    const Outcome o = c.tracker.onResponse(h, body);
    switch (o.kind) {
    case Outcome::Kind::Applied:
      out_.outcomes[std::string("applied ") + sourceName(o.source)]++;
      break;
    case Outcome::Kind::Page:
      out_.outcomes[std::string("page ") + sourceName(o.source)]++;
      break;
    case Outcome::Kind::Skipped:
      out_.outcomes[std::string("skipped ") + sourceName(o.source) + ": " + o.reason]++;
      break;
    case Outcome::Kind::SchemaChange:
      (h.is(Opcode::Event) ? out_.events : out_.ddl_results)++;
      if (is_result) {
        trigger += " -> " + std::string(result.schema_change.change_type) + " " +
                   std::string(result.schema_change.target) + " " +
                   std::string(result.schema_change.name);
      }
      break;
    case Outcome::Kind::Prepared:
      CHECK(is_result && result.kind == ResultKind::Prepared);
      if (is_result && result.kind == ResultKind::Prepared) {
        onPrepared(c, h, result.prepared, o.ticket);
      }
      break;
    case Outcome::Kind::None:
      break;
    }
    observe(trigger);
  }

  // Counts a workload statement on one of the three tables, and whether the engine's
  // schema source could describe the table at the moment the request passes the proxy.
  void tally(const std::string& cql, Availability& out) {
#ifdef CQL_SCHEMA_WITH_AUTHZ
    const analyzer::Analysis a = analyzer::analyze(cql);
    using analyzer::StatementKind;
    if (!a.parseable || (a.statement.keyspace && *a.statement.keyspace != "testbed") ||
        (a.statement.kind != StatementKind::Select && a.statement.kind != StatementKind::Insert &&
         a.statement.kind != StatementKind::Update && a.statement.kind != StatementKind::Delete)) {
      return;
    }
    for (const Expected& e : kTables) {
      if (a.statement.table != e.table) {
        continue;
      }
      const Lookup l = reader().find("testbed", e.table);
      out.total++;
      if (!toAuthzTable(l)) {
        out.not_known++;
        out.why[l.status == LookupStatus::Absent    ? "absent"
                : l.status == LookupStatus::Unknown ? "unknown (invalidated or never read)"
                : !l.hasKey()                       ? "listed, key not read yet"
                                                    : "key known, table or view not confirmed"]++;
      }
    }
#else
    (void)cql;
    (void)out;
#endif
  }

  // What the filter does with a PREPARED result: name the key columns from the statement
  // analysis and hand them to the cache.
  void onPrepared(ConnState& c, const FrameHeader& h, const Prepared& prepared, uint64_t ticket) {
    const std::string cql = c.prepare_cql[h.stream];
    c.prepared[std::string(asStringView(prepared.id))] = cql;
    std::vector<std::string> names;
    bool written = false;
#ifdef CQL_SCHEMA_WITH_ANALYZER
    const analyzer::Analysis a = analyzer::analyze(cql);
    if (!a.parseable) {
      return;
    }
    const auto key = analyzer::partitionKeyFromPrepared(a.statement, prepared.metadata);
    if (!key) {
      return;
    }
    for (const analyzer::KeyColumn& k : *key) {
      names.push_back(k.name);
    }
    written = a.statement.kind == analyzer::StatementKind::Insert ||
              a.statement.kind == analyzer::StatementKind::Update ||
              a.statement.kind == analyzer::StatementKind::Delete;
#else
    // Without the analyzer: the bind spec's name, which is the column for `?` markers
    // (all the workloads use).
    for (const uint16_t index : prepared.metadata.pk_indexes) {
      if (index < prepared.metadata.columns.size()) {
        names.emplace_back(prepared.metadata.columns[index].name);
      }
    }
#endif
    const std::vector<std::string_view> views(names.begin(), names.end());
    if (auto key2 = keyFromPrepared(prepared.metadata, views)) {
      out_.prepared_keys++;
      key2->written = written;
      out_.cache->learnPrepared(*key2, ticket);
    }
  }

  // Records every change in what the cache says about the workload tables.
  void observe(const std::string& trigger) {
    const uint64_t g = out_.cache->generation();
    if (g == seen_generation_) {
      return;
    }
    seen_generation_ = g;
    for (const Expected& e : kTables) {
      const Lookup l = reader().find("testbed", e.table);
      const std::string state = describe(l);
      std::string& last = last_state_[e.table];
      if (state == last) {
        continue;
      }
      last = state;
      out_.milestones.push_back({now_, e.table, state, trigger});
      TableTimeline& tl = out_.timelines[e.table];
      const bool keyed = l.hasKey();
      if (keyed) {
        // Whatever the cache claims to know must be the real key.
        const bool right = keyString(l.table->partition_key) == e.partition_key &&
                           (!l.table->clustering_known ||
                            keyString(l.table->clustering) == e.clustering);
        CHECK_MSG(right, cap_.set << " " << e.table << ": " << state);
        out_.wrong_keys += right ? 0 : 1;
      }
      if (keyed) {
        if (!tl.ever_keyed) {
          tl.ever_keyed = true;
          tl.first_keyed = now_;
          tl.first_trigger = trigger;
        }
        if (tl.waiting) {
          tl.windows++;
          tl.longest = std::max(tl.longest, now_ - tl.since);
        }
        tl.waiting = false;
      } else if (l.status == LookupStatus::Absent) {
        tl.waiting = false;
      } else if (!tl.waiting && tl.ever_keyed) {
        tl.waiting = true;
        tl.since = now_;
      }
      tl.keyed = keyed;
    }
  }

  SchemaReader& reader() {
    if (!reader_) {
      reader_ = std::make_unique<SchemaReader>(out_.cache);
    }
    return *reader_;
  }

  const Capture& cap_;
  ReplayResult& out_;
  std::vector<std::unique_ptr<ConnState>> conns_;
  std::unique_ptr<SchemaReader> reader_;
  std::map<std::string, std::string> last_state_;
  uint64_t seen_generation_ = ~uint64_t{0};
  double now_ = 0;
  size_t conn_ = 0;
};

std::map<std::string, ReplayResult>& replays() {
  static std::map<std::string, ReplayResult> all;
  static bool done = false;
  if (!done) {
    done = true;
    for (const Capture& cap : captures()) {
      if (cap.ok) {
        Replayer(cap, all[cap.set]).run();
      }
    }
  }
  return all;
}

// Collapses runs of whitespace (gocql's statements span lines).
std::string oneLine(const std::string& in) {
  std::string out;
  for (const char c : in) {
    const bool space = c == ' ' || c == '\t' || c == '\n' || c == '\r';
    if (!space) {
      out.push_back(c);
    } else if (!out.empty() && out.back() != ' ') {
      out.push_back(' ');
    }
  }
  return out;
}

bool has(const std::string& s, const char* part) { return s.find(part) != std::string::npos; }

} // namespace

TEST(fixtures_pcap_matches_streams) {
  CHECK(!captures().empty());
  size_t chunks = 0;
  for (const Capture& cap : captures()) {
    CHECK_MSG(cap.ok, cap.set);
    chunks += cap.chunks.size();
  }
  std::printf("  %zu captures, %zu TCP payload chunks replayed in wire order\n", captures().size(),
              chunks);
}

// Nothing false is ever recorded, in any capture, at any point (checked inside observe()),
// and the final state of every capture is what the driver's own traffic can support.
TEST(fixtures_final_schema) {
  for (const auto& [set, rp] : replays()) {
    CHECK_EQ(rp.wrong_keys, 0);
    // Every key row of the real schema (system keyspaces included) formed a valid key and
    // every type string parsed; PREPARED results never disagreed with the schema tables;
    // no key ever changed without the change having been announced; nothing hit a bound.
    const CacheStats stats = rp.cache->stats();
    CHECK_MSG(stats.keys_rejected == 0 && stats.prepared_conflicts == 0 && stats.key_changes == 0 &&
                  stats.overflows == 0,
              set << ": rejected " << stats.keys_rejected << ", conflicts " << stats.prepared_conflicts
                  << ", unannounced changes " << stats.key_changes << ", overflows " << stats.overflows);
    for (const auto& [what, n] : rp.outcomes) {
      // The only reads recognised and not used: gocql's name-only read of the views table.
      CHECK_MSG(!has(what, "skipped") || has(what, "skipped views: needed columns"), set << ": " << what);
    }
    const std::string driver = set.substr(0, set.find('-'));
    const bool badcreds = has(set, "badcreds");
    const bool v3 = has(set, "-v3");
    // Captures of a bare connect and disconnect: the workload did not run, and the tables
    // may or may not exist at that moment.
    const bool handshake_only = has(set, "negotiate") || has(set, "contact-alias");
    const SchemaReader reader(rp.cache);
    for (const Expected& e : kTables) {
      const Lookup l = reader.find("testbed", e.table);
      const std::string where = set + " testbed." + e.table + ": " + describe(l);
      const auto it = rp.timelines.find(e.table);
      CHECK_MSG(it == rp.timelines.end() || !it->second.waiting, where);
      if (badcreds) {
        CHECK_MSG(l.status == LookupStatus::Unknown, where);
        continue;
      }
      if (handshake_only && !l.hasKey()) {
        continue;
      }
      if (driver == "node" && !handshake_only) {
        if (v3) {
          // No pk_indexes in v3, so the driver itself reads the three schema tables for
          // each table it routes to, and that is enough.
          CHECK_MSG(l.hasKey() && l.table->key_source == KeySource::Schema &&
                        l.table->kind == RelationKind::Table &&
                        keyString(l.table->partition_key) == e.partition_key &&
                        keyString(l.table->clustering) == e.clustering,
                    where);
        } else {
          // v4: Node reads no schema tables at all. PREPARED results are the only source:
          // the partition key, no clustering columns, and "this is a table" only because
          // the workload prepares a write to each table (needs the analyzer to tell).
          CHECK_MSG(l.hasKey() && l.table->key_source == KeySource::Prepared &&
                        !l.table->clustering_known &&
                        keyString(l.table->partition_key) == e.partition_key,
                    where);
#ifdef CQL_SCHEMA_WITH_ANALYZER
          CHECK_MSG(l.table->kind == RelationKind::Table, where);
#else
          CHECK_MSG(l.table->kind == RelationKind::Unknown, where);
#endif
        }
        continue;
      }
      // gocql, Python, Java: the whole key from the schema tables, confirmed as a table.
      CHECK_MSG(l.hasKey() && l.table->key_source == KeySource::Schema, where);
      if (!l.hasKey()) {
        continue;
      }
      CHECK_MSG(l.table->kind == RelationKind::Table, where);
      CHECK_MSG(keyString(l.table->partition_key) == e.partition_key, where);
      CHECK_MSG(l.table->clustering_known && keyString(l.table->clustering) == e.clustering, where);
    }
    if (badcreds || driver == "node") {
      continue;
    }
    // The schema tables describe themselves.
    const Lookup columns = reader.find("system_schema", "columns");
    CHECK_MSG(columns.hasKey() && keyString(columns.table->partition_key) == "keyspace_name text" &&
                  keyString(columns.table->clustering) == "table_name text, column_name text",
              set << ": " << describe(columns));
    CHECK_MSG(reader.find("testbed", "no_such_table").status != LookupStatus::Known, set);
    if (driver == "python" || driver == "java") {
      // These two also read indexes and the virtual schema.
      const IndexLookup index = reader.findIndex("testbed", "users_email_idx");
      CHECK_MSG(index.found && index.table == "users" && index.index.target == "email", set);
      const Lookup vcolumns = reader.find("system_virtual_schema", "columns");
      CHECK_MSG(vcolumns.hasKey() && vcolumns.table->is_virtual, set << ": " << describe(vcolumns));
      CHECK_MSG(reader.find("testbed", "no_such_table").status == LookupStatus::Absent ||
                    (handshake_only && !reader.find("testbed", "users").hasKey()),
                set);
      CHECK_MSG(reader.find("no_such_keyspace", "t").status == LookupStatus::Absent, set);
    }
  }
}

// Prints what each driver's own traffic gives the cache: when the workload tables' keys
// first became known, and for how long a table that exists had no known key after a schema
// change (CREATED or UPDATED seen, schema not read again yet). CQL_SCHEMA_TRACE=1 prints
// every capture and every state change.
TEST(fixtures_report) {
  const bool trace = std::getenv("CQL_SCHEMA_TRACE") != nullptr;
  struct Summary {
    Availability queries, executes;
    int captures = 0, windows = 0, tables_from_schema = 0, tables_from_prepared = 0, tables_unknown = 0;
    double first_min = 1e9, first_max = 0, longest = 0, total = 0;
    std::set<std::string> statements;
  };
  std::map<std::string, Summary> summaries; // "driver vN"
  for (const auto& [set, rp] : replays()) {
    const std::string driver = set.substr(0, set.find('-'));
    if (trace) {
      std::printf("  %s (%.1fs): %d events, %d DDL results, %d keys from PREPARED", set.c_str(),
                  rp.duration, rp.events, rp.ddl_results, rp.prepared_keys);
      for (const auto& [what, n] : rp.outcomes) {
        std::printf(", %d %s", n, what.c_str());
      }
      std::printf("\n");
      for (const Milestone& m : rp.milestones) {
        std::printf("      %8.3fs %-10s %s  <- %.110s\n", m.t, m.table.c_str(), m.state.c_str(),
                    m.trigger.c_str());
      }
    }
    if (has(set, "badcreds") || has(set, "negotiate") || has(set, "contact-alias")) {
      continue; // no workload ran
    }
    const size_t v = set.find("-v");
    Summary& sum = summaries[driver + " " + set.substr(v + 1, 2)];
    sum.captures++;
    sum.statements.insert(rp.read_statements.begin(), rp.read_statements.end());
    for (const auto& [from, to] : {std::pair{&rp.queries, &sum.queries}, std::pair{&rp.executes, &sum.executes}}) {
      to->total += from->total;
      to->not_known += from->not_known;
      for (const auto& [why, n] : from->why) {
        to->why[why] += n;
      }
    }
    for (const Expected& e : kTables) {
      const Lookup l = rp.cache->find("testbed", e.table);
      (!l.hasKey() ? sum.tables_unknown
                   : l.table->key_source == KeySource::Schema ? sum.tables_from_schema
                                                              : sum.tables_from_prepared)++;
      const auto it = rp.timelines.find(e.table);
      if (it == rp.timelines.end() || !it->second.ever_keyed) {
        continue;
      }
      const TableTimeline& tl = it->second;
      sum.first_min = std::min(sum.first_min, tl.first_keyed);
      sum.first_max = std::max(sum.first_max, tl.first_keyed);
      sum.windows += tl.windows;
      sum.longest = std::max(sum.longest, tl.longest);
    }
  }
  for (const auto& [name, sum] : summaries) {
    std::printf("  %-9s %d capture(s): keys at end from schema tables %d, from PREPARED %d, unknown %d;"
                " first known %.2f-%.2fs after connect; %d unknown window(s) after schema changes,"
                " longest %.2fs\n",
                name.c_str(), sum.captures, sum.tables_from_schema, sum.tables_from_prepared,
                sum.tables_unknown, sum.first_min, sum.first_max, sum.windows, sum.longest);
#ifdef CQL_SCHEMA_WITH_AUTHZ
    // What the policy engine's SchemaSource would have answered for the workload's own
    // statements at the moment each was sent.
    for (const auto& [label, av] : {std::pair{"unprepared QUERY", &sum.queries}, std::pair{"EXECUTE", &sum.executes}}) {
      std::printf("            %s on the workload tables: %d, table not fully known when sent: %d", label,
                  av->total, av->not_known);
      for (const auto& [why, n] : av->why) {
        std::printf(" [%d %s]", n, why.c_str());
      }
      std::printf("\n");
    }
#endif
    if (trace) {
      for (const std::string& st : sum.statements) {
        std::printf("      learned from: %s\n", st.c_str());
      }
    }
  }
}

#ifdef CQL_SCHEMA_WITH_AUTHZ
// The policy engine deciding unprepared statements with nothing but what a driver's own
// traffic taught the cache, through the adapter. Runs last: it changes the replayed caches
// and puts them back.
TEST(fixtures_zz_authz_engine_decides_from_replayed_cache) {
  using namespace cql::authz;
  const LoadResult loaded = loadAuthorization(R"(
authorization:
  default_action: ALLOW
  policies:
    tenant-acme:
      principals:
        - cql_role: { exact: app_rw }
      constraints:
        - keyspace: testbed
          table: line_items
          operations: [SELECT, INSERT, UPDATE, DELETE]
          partition_key:
            tenant_id: { exact: acme }
          require_partition_key: true
)");
  CHECK_MSG(loaded.ok(), (loaded.errors.empty() ? std::string() : loaded.errors[0]));
  std::vector<std::string> errors;
  const auto policy = PolicySnapshot::create(loaded.authorization, &errors);
  CHECK(policy != nullptr);
  if (!policy) {
    return;
  }
  const std::string order = "11111111-2222-3333-4444-555555555555";
  const std::string acme = "SELECT * FROM line_items WHERE tenant_id = 'acme' AND order_id = " + order;
  const std::string evil = "SELECT * FROM line_items WHERE tenant_id = 'evil' AND order_id = " + order;
  const auto decide = [](Engine& engine, ConnectionState& conn, const std::string& cql) {
    Query q;
    q.query = cql;
    q.params.consistency = 1;
    return engine.authorize(conn, q);
  };
  int decided = 0;
  // Node over v4 reads no schema tables: what it knows comes from PREPARED results alone.
  // Without them the engine has nothing to go on. (Checked first: the loop below rewrites
  // line_items from schema rows.)
  const auto node = replays().find("node-v4");
  if (node != replays().end()) {
    AuthzSourceOptions strict;
    strict.accept_prepared_keys = false;
    Engine engine(policy, std::make_shared<AuthzSchemaSource>(node->second.cache, strict));
    ConnectionState conn;
    conn.setCqlRole("app_rw");
    conn.setKeyspace("testbed");
    const Decision d = decide(engine, conn, acme);
    CHECK_MSG(!d.allowed() && d.reason == Reason::SchemaUnknown, reasonName(d.reason));
  }
  for (const char* set : {"python-v4", "python-v5-lz4", "java-v5", "java-v3", "gocql-v4", "gocql-v5",
                          "node-v3", "node-v4"}) {
    const auto it = replays().find(set);
    CHECK_MSG(it != replays().end(), set);
    if (it == replays().end()) {
      continue;
    }
    const std::shared_ptr<SchemaCache> cache = it->second.cache;
    Engine engine(policy, std::make_shared<AuthzSchemaSource>(cache));
    ConnectionState conn;
    conn.setCqlRole("app_rw");
    conn.setKeyspace("testbed");
    // The key of line_items, learned passively, is what lets these be told apart.
    Decision d = decide(engine, conn, acme);
    CHECK_MSG(d.allowed(), set << ": " << reasonName(d.reason));
    d = decide(engine, conn, evil);
    CHECK_MSG(!d.allowed() && d.reason == Reason::KeyValueNotAllowed, set << ": " << reasonName(d.reason));
    d = decide(engine, conn, "SELECT * FROM line_items");
    CHECK_MSG(!d.allowed() && d.reason == Reason::KeyNotRestricted, set << ": " << reasonName(d.reason));
    d = decide(engine, conn, "SELECT * FROM line_items WHERE order_id = " + order + " ALLOW FILTERING");
    CHECK_MSG(!d.allowed(), set << ": " << reasonName(d.reason));
    // Another table of the keyspace: allowed because the cache can say it is a table and
    // not a view of line_items. A name it cannot vouch for is refused.
    d = decide(engine, conn, "SELECT * FROM users WHERE id = " + order);
    CHECK_MSG(d.allowed(), set << ": " << reasonName(d.reason));
    d = decide(engine, conn, "SELECT * FROM line_items_by_sku WHERE sku = 'x'");
    CHECK_MSG(!d.allowed() && d.reason == Reason::SchemaUnknown, set << ": " << reasonName(d.reason));

    // A schema change: the plans built above must not outlive it.
    SchemaChange change;
    change.change_type = "UPDATED";
    change.target = "TABLE";
    change.keyspace = "testbed";
    change.name = "line_items";
    cache->onSchemaChange(change);
    d = decide(engine, conn, acme);
    CHECK_MSG(!d.allowed() && d.reason == Reason::SchemaUnknown, set << ": " << reasonName(d.reason));
    d = decide(engine, conn, "SELECT * FROM users WHERE id = " + order);
    CHECK_MSG(d.allowed(), set << ": " << reasonName(d.reason));
    // Recreated with the key columns swapped; a driver reads it again (Python's shape).
    Scan columns;
    columns.source = Source::Columns;
    columns.scope = {std::string("testbed"), std::string("line_items")};
    columns.ticket = cache->ticket();
    columns.columns = {{"testbed", "line_items", "order_id", "uuid", true, 0, false},
                       {"testbed", "line_items", "tenant_id", "text", false, 0, false}};
    cache->apply(columns);
    d = decide(engine, conn, acme);
    CHECK_MSG(!d.allowed() && d.reason == Reason::SchemaUnknown, set << " (columns only): " << reasonName(d.reason));
    Scan tables;
    tables.source = Source::Tables;
    tables.scope = columns.scope;
    tables.ticket = cache->ticket();
    tables.names = {{"testbed", "line_items", ""}};
    cache->apply(tables);
    // tenant_id is no longer a partition-key column: the policy cannot be met, whatever
    // the statement says. Under the old key this statement was allowed.
    d = decide(engine, conn, acme);
    CHECK_MSG(!d.allowed() && d.reason == Reason::PolicyColumnNotInKey, set << ": " << reasonName(d.reason));
    // Put the real table back.
    cache->onSchemaChange(change);
    columns.ticket = cache->ticket();
    columns.columns = {{"testbed", "line_items", "tenant_id", "text", true, 0, false},
                       {"testbed", "line_items", "order_id", "uuid", true, 1, false},
                       {"testbed", "line_items", "line", "int", false, 0, false}};
    cache->apply(columns);
    tables.ticket = cache->ticket();
    cache->apply(tables);
    d = decide(engine, conn, acme);
    CHECK_MSG(d.allowed(), set << ": " << reasonName(d.reason));
    decided++;
  }
  std::printf("  engine decisions checked against %d replayed caches\n", decided);
}
#endif
