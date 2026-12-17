// Runs the analyzer over every statement the drivers sent in the captured connections under
// fixtures/, and cross-checks it against what Cassandra said about the same statements in
// its PREPARED results.
//
//   fixture_corpus          every distinct QUERY / PREPARE / BATCH statement string must
//                           parse, or be on the list of statements known to be refused.
//   fixture_prepared        per PREPARE + PREPARED pair: marker count, the column each
//                           marker is bound to, target table, and pk_indexes.
//   fixture_execute         per EXECUTE / BATCH entry: the partition-key values found
//                           through the analysis equal those found through pk_indexes.
//                           INSERT ... JSON ?: the key read from the bound document is a
//                           key the same capture addresses with ordinary statements.
//
// CQL_ANALYZER_DUMP=1 prints every distinct statement with its analysis.
#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>

#include "cql_analyzer/analysis.h"
#include "cql_analyzer/cache.h"
#include "cql_analyzer/partition_key.h"
#include "cql_codec/connection.h"
#include "cql_codec/messages.h"
#include "test.h"

namespace fs = std::filesystem;
using namespace cql;
using namespace cql::analyzer;

namespace {

Buffer readFile(const fs::path& p) {
  std::ifstream f(p, std::ios::binary);
  return Buffer(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
}

struct FrameRec {
  FrameHeader header;
  Buffer body; // decompressed
  bool usable = true;
};

// Collects the frames of one direction, with v3/v4 body compression undone.
class Collector : public FrameSink {
public:
  explicit Collector(ConnectionCodec& codec) : codec_(codec) {}
  void onFrame(const Frame& f) override {
    FrameRec rec{f.header, {}, true};
    if (f.header.version > kMaxVersion) {
      rec.usable = false; // version probe (DSE / v6-beta), answered with an error
    } else if ((f.header.flags & FrameFlags::Compression) && f.header.version < 5) {
      rec.usable = decompressBody(codec_.compression(), f.body, 64 << 20, rec.body);
    } else {
      rec.body.assign(f.body.begin(), f.body.end());
    }
    frames.push_back(std::move(rec));
  }
  bool onUnsupportedVersion(const FrameHeader&) override { return true; }
  std::vector<FrameRec> frames;

private:
  ConnectionCodec& codec_;
};

struct Connection {
  std::string label; // fixture/connNN
  std::vector<FrameRec> requests, responses;
};

// Same feeding order as the codec's own fixture test: requests first, and responses
// whenever the request decoder waits for the answer to a v5 STARTUP.
bool loadConnection(const fs::path& dir, const std::string& conn, Connection& out) {
  const Buffer req = readFile(dir / (conn + ".request.bin"));
  const Buffer resp = readFile(dir / (conn + ".response.bin"));
  ConnectionCodec codec;
  Collector creq(codec), cresp(codec);
  Status sreq = codec.onRequestData(req, creq), sresp;
  bool resp_fed = false;
  if (sreq.ok() && codec.request().paused()) {
    sresp = codec.onResponseData(resp, cresp);
    resp_fed = true;
    if (sresp.ok() && !codec.request().paused()) {
      sreq = codec.onRequestData({}, creq);
    }
  }
  if (!resp_fed) {
    sresp = codec.onResponseData(resp, cresp);
  }
  out.label = dir.filename().string() + "/" + conn;
  out.requests = std::move(creq.frames);
  out.responses = std::move(cresp.frames);
  return sreq.ok() && sresp.ok();
}

struct Fixture {
  std::string name;
  std::vector<Connection> connections;
};

const std::vector<Fixture>& fixtures() {
  static std::vector<Fixture> all;
  static bool loaded = false;
  if (loaded) {
    return all;
  }
  loaded = true;
  if (g_fixtures_dir.empty() || !fs::is_directory(g_fixtures_dir)) {
    return all;
  }
  std::vector<fs::path> dirs;
  for (const auto& e : fs::directory_iterator(g_fixtures_dir)) {
    if (e.is_directory()) {
      dirs.push_back(e.path());
    }
  }
  std::sort(dirs.begin(), dirs.end());
  for (const fs::path& dir : dirs) {
    std::vector<std::string> conns;
    for (const auto& e : fs::directory_iterator(dir)) {
      const std::string file = e.path().filename().string();
      const std::string suffix = ".request.bin";
      if (file.size() > suffix.size() && file.compare(file.size() - suffix.size(), suffix.size(), suffix) == 0 &&
          fs::exists(dir / (file.substr(0, file.size() - suffix.size()) + ".response.bin"))) {
        conns.push_back(file.substr(0, file.size() - suffix.size()));
      }
    }
    if (conns.empty()) {
      continue; // not a capture directory (or one still being written)
    }
    std::sort(conns.begin(), conns.end());
    Fixture fx;
    fx.name = dir.filename().string();
    for (const std::string& c : conns) {
      Connection conn;
      const bool ok = loadConnection(dir, c, conn);
      CHECK_MSG(ok, fx.name << "/" << c << ": stream does not decode");
      fx.connections.push_back(std::move(conn));
    }
    all.push_back(std::move(fx));
  }
  return all;
}

bool parseBody(const FrameRec& f, BodyPrefix& prefix, Message& msg) {
  Bytes message;
  return f.usable && parseBodyPrefix(f.header, f.body, prefix, message) &&
         parseMessage(f.header, message, msg);
}

// The response to each request: the k-th request on a stream id is answered by the k-th
// response on that stream id (events use stream -1 and are skipped).
std::vector<const FrameRec*> matchResponses(const Connection& c) {
  std::map<int, std::vector<const FrameRec*>> by_stream;
  for (const FrameRec& r : c.responses) {
    if (!r.header.is(Opcode::Event)) {
      by_stream[r.header.stream].push_back(&r);
    }
  }
  std::map<int, size_t> next;
  std::vector<const FrameRec*> out;
  for (const FrameRec& q : c.requests) {
    auto& list = by_stream[q.header.stream];
    size_t& i = next[q.header.stream];
    out.push_back(i < list.size() ? list[i++] : nullptr);
  }
  return out;
}

// The testbed schema (workloads/): table -> partition key. Used where Cassandra's
// pk_indexes says nothing (it is empty unless every key column is bound to a marker).
const std::map<std::string, std::vector<KeyColumn>>& testbedSchema() {
  static const std::map<std::string, std::vector<KeyColumn>> schema = {
      {"users", {{"id", ValueType::Uuid}}},
      {"line_items", {{"tenant_id", ValueType::Text}, {"order_id", ValueType::Uuid}}},
      {"page_views", {{"tenant_id", ValueType::Text}}},
  };
  return schema;
}

bool dump() { return std::getenv("CQL_ANALYZER_DUMP") != nullptr; }

} // namespace

TEST(fixture_corpus) {
  if (fixtures().empty()) {
    std::printf("  (no fixtures directory given; skipped)\n");
    return;
  }
  struct Seen {
    int count = 0;
    std::set<std::string> sources; // QUERY / PREPARE / BATCH
    std::set<std::string> drivers;
  };
  std::map<std::string, Seen> statements;
  size_t total = 0;
  for (const Fixture& fx : fixtures()) {
    const std::string driver = fx.name.substr(0, fx.name.find('-'));
    for (const Connection& c : fx.connections) {
      for (const FrameRec& f : c.requests) {
        BodyPrefix prefix;
        Message msg;
        const bool wanted = f.header.is(Opcode::Query) || f.header.is(Opcode::Prepare) ||
                            f.header.is(Opcode::Batch);
        if (!wanted || !f.usable) {
          continue;
        }
        const bool parsed = parseBody(f, prefix, msg);
        CHECK_MSG(parsed, c.label << ": request body does not parse");
        if (!parsed) {
          continue;
        }
        auto add = [&](std::string_view text, const char* source) {
          Seen& s = statements[std::string(text)];
          s.count++;
          s.sources.insert(source);
          s.drivers.insert(driver);
          total++;
        };
        if (const auto* q = std::get_if<Query>(&msg)) {
          add(q->query, "QUERY");
        } else if (const auto* p = std::get_if<Prepare>(&msg)) {
          add(p->query, "PREPARE");
        } else if (const auto* b = std::get_if<Batch>(&msg)) {
          for (const BatchStatement& bs : b->statements) {
            if (bs.kind == 0) {
              add(bs.query, "BATCH");
            }
          }
        }
      }
    }
  }

  // Statements the analyzer is expected to refuse, with the reason.
  const std::map<std::string, std::string> expected_unparseable = {
      {"SELEC * FROM users", "deliberate typo the workloads send to provoke a SyntaxError"},
  };

  std::map<std::string, int> kinds;
  size_t parsed = 0;
  std::vector<std::string> unparseable;
  for (const auto& [text, seen] : statements) {
    const Analysis a = analyze(text);
    if (dump()) {
      std::string tags;
      for (const auto& s : seen.sources) {
        tags += s + " ";
      }
      for (const auto& d : seen.drivers) {
        tags += d + " ";
      }
      std::printf("  %5dx [%s] %s\n         => %s\n", seen.count, tags.c_str(), text.c_str(),
                  describe(a).c_str());
    }
    if (!a.parseable) {
      unparseable.push_back(text + "  -- " + a.error);
      CHECK_MSG(expected_unparseable.count(text) != 0, "unexpectedly unparseable: " << text << " ("
                                                                                     << a.error << ")");
      continue;
    }
    parsed++;
    kinds[statementKindName(a.statement.kind)]++;
    CHECK_MSG(expected_unparseable.count(text) == 0, "expected to be unparseable: " << text);
    // Sanity of what came out.
    for (const Statement& s : a) {
      CHECK_MSG(s.target_known, text);
      if (isDml(s.kind) || s.kind == StatementKind::Truncate) {
        CHECK_MSG(!s.table.empty(), "no table: " << text);
      }
    }
    // The same text always gives the same answer.
    CHECK(describe(analyze(text)) == describe(a));
  }
  std::printf("  %zu statements in %zu fixtures, %zu distinct: %zu parsed, %zu unparseable\n", total,
              fixtures().size(), statements.size(), parsed, unparseable.size());
  std::printf("  by kind:");
  for (const auto& [k, n] : kinds) {
    std::printf(" %s=%d", k.c_str(), n);
  }
  std::printf("\n");
  for (const std::string& u : unparseable) {
    std::printf("  unparseable: %s\n", u.c_str());
  }
  CHECK(!statements.empty());
}

namespace {

struct PreparedRec {
  std::string query;
  std::string current_keyspace; // of the preparing connection, as far as USE tells
  uint8_t version = 0;
  Buffer body; // the RESULT body; `prepared` points into it
  Prepared prepared;
  std::shared_ptr<const Analysis> analysis;
};

// Every PREPARE of a fixture that got a PREPARED result, by prepared id.
std::map<std::string, std::unique_ptr<PreparedRec>> collectPrepared(const Fixture& fx) {
  std::map<std::string, std::unique_ptr<PreparedRec>> out;
  for (const Connection& c : fx.connections) {
    const auto responses = matchResponses(c);
    std::string keyspace;
    for (size_t i = 0; i < c.requests.size(); i++) {
      const FrameRec& q = c.requests[i];
      BodyPrefix prefix, rprefix;
      Message msg, rmsg;
      if (!parseBody(q, prefix, msg) || responses[i] == nullptr) {
        continue;
      }
      if (const auto* query = std::get_if<Query>(&msg)) {
        const Analysis a = analyze(query->query);
        if (a.parseable && a.statement.kind == StatementKind::Use && parseBody(*responses[i], rprefix, rmsg)) {
          if (const auto* r = std::get_if<Result>(&rmsg); r && r->kind == ResultKind::SetKeyspace) {
            keyspace = std::string(r->keyspace);
          }
        }
        continue;
      }
      const auto* prepare = std::get_if<Prepare>(&msg);
      if (prepare == nullptr) {
        continue;
      }
      auto rec = std::make_unique<PreparedRec>();
      rec->query = std::string(prepare->query);
      rec->current_keyspace = (prepare->flags & PrepareFlags::Keyspace) ? std::string(prepare->keyspace) : keyspace;
      rec->version = q.header.version;
      rec->body = responses[i]->body;
      Bytes message;
      Message stored;
      if (!responses[i]->usable || !parseBodyPrefix(responses[i]->header, rec->body, rprefix, message) ||
          !parseMessage(responses[i]->header, message, stored)) {
        continue;
      }
      const auto* result = std::get_if<Result>(&stored);
      if (result == nullptr || result->kind != ResultKind::Prepared) {
        continue; // e.g. PREPARE of a statement on a missing table: ERROR
      }
      rec->prepared = result->prepared;
      rec->analysis = std::make_shared<const Analysis>(analyze(rec->query));
      out[std::string(asStringView(rec->prepared.id))] = std::move(rec);
    }
  }
  return out;
}

} // namespace

TEST(fixture_prepared) {
  if (fixtures().empty()) {
    std::printf("  (no fixtures directory given; skipped)\n");
    return;
  }
  size_t pairs = 0, markers_checked = 0, with_pk = 0, without_pk = 0, without_pk_known = 0,
         targets = 0, v3 = 0;
  std::set<std::string> distinct, multi_marker_keys;
  for (const Fixture& fx : fixtures()) {
    const auto prepared = collectPrepared(fx);
    for (const auto& [id, rec] : prepared) {
      pairs++;
      distinct.insert(rec->query);
      const Analysis& a = *rec->analysis;
      const PreparedMetadata& m = rec->prepared.metadata;
      const std::string what = fx.name + ": " + rec->query;
      CHECK_MSG(a.parseable, what << ": " << a.error);
      if (!a.parseable || a.isBatch()) {
        continue;
      }
      const Statement& s = a.statement;
      // One bind-variable spec per marker.
      CHECK_MSG(a.marker_count == m.columns.size(),
                what << ": " << a.marker_count << " markers, server says " << m.columns.size());
      // Each marker the analysis ties to a column is bound to that column on the server.
      for (const Restriction& r : s.restrictions) {
        for (const Operand& op : r.operands) {
          if (!op.is_marker || op.marker_index >= m.columns.size()) {
            continue;
          }
          const std::string expected = !op.marker_name.empty() ? op.marker_name
                                       : r.kind == RestrictionKind::InMarker ? "in(" + r.column + ")"
                                                                             : r.column;
          CHECK_MSG(m.columns[op.marker_index].name == expected,
                    what << ": marker " << op.marker_index << " is '"
                         << m.columns[op.marker_index].name << "' on the server, analysis says '"
                         << expected << "'");
          markers_checked++;
        }
      }
      // The marker of INSERT ... JSON ? is a text value the server calls "[json]".
      if (s.json_value && s.json_value->is_marker && s.json_value->marker_index < m.columns.size()) {
        const ColumnSpec& spec = m.columns[s.json_value->marker_index];
        CHECK_MSG(spec.name == (s.json_value->marker_name.empty() ? "[json]" : s.json_value->marker_name),
                  what << ": the document's marker is '" << spec.name << "' on the server");
        CHECK_MSG(valueTypeFromProtocol(spec.type) == ValueType::Text, what);
        CHECK_MSG(m.pk_indexes.empty(), what << ": pk_indexes for a JSON insert");
        markers_checked++;
      }
      // Target table, when the server names one.
      if (!m.table.empty()) {
        CHECK_MSG(m.table == s.table, what << ": table " << m.table << " vs " << s.table);
        const std::string ks = s.keyspace ? *s.keyspace : rec->current_keyspace;
        if (!ks.empty()) {
          CHECK_MSG(m.keyspace == ks, what << ": keyspace " << m.keyspace << " vs " << ks);
        }
        targets++;
      }
      if (rec->version < 4) {
        v3++; // no pk_indexes before v4
        continue;
      }
      // Cassandra sends pk_indexes when every partition-key column is the receiver of at
      // least one bind marker, and then gives the LAST such marker of each column.
      auto markersOf = [&](const std::string& column) {
        std::vector<uint16_t> out;
        for (const Restriction& r : s.restrictions) {
          if (r.column == column && (r.kind == RestrictionKind::Eq || r.kind == RestrictionKind::In)) {
            for (const Operand& op : r.operands) {
              if (op.is_marker) {
                out.push_back(op.marker_index);
              }
            }
          }
        }
        return out;
      };
      const auto known = testbedSchema().find(s.table);
      if (!m.pk_indexes.empty()) {
        const auto key = partitionKeyFromPrepared(s, m);
        CHECK_MSG(key.has_value(), what << ": cannot map pk_indexes to columns");
        if (!key) {
          continue;
        }
        const KeyRestriction r = restrictPartitionKey(s, *key);
        CHECK_MSG(r.restricted, what << ": " << r.reason);
        for (size_t i = 0; i < key->size(); i++) {
          const auto markers = markersOf((*key)[i].name);
          CHECK_MSG(!markers.empty() && markers.back() == m.pk_indexes[i],
                    what << ": pk_indexes[" << i << "] = " << m.pk_indexes[i]
                         << " is not the last marker of " << (*key)[i].name);
          if (markers.size() > 1) {
            multi_marker_keys.insert(rec->query);
          }
        }
        // The key learned from the server is the key of the testbed schema.
        if (known != testbedSchema().end()) {
          CHECK_MSG(known->second.size() == key->size(), what);
          for (size_t i = 0; i < std::min(key->size(), known->second.size()); i++) {
            CHECK_MSG(known->second[i].name == (*key)[i].name && known->second[i].type == (*key)[i].type,
                      what << ": key column " << i);
          }
        }
        with_pk++;
      } else {
        without_pk++;
        CHECK_MSG(!partitionKeyFromPrepared(s, m).has_value(), what);
        if (known != testbedSchema().end()) {
          bool every_column_has_marker = true;
          for (const KeyColumn& k : known->second) {
            every_column_has_marker = every_column_has_marker && !markersOf(k.name).empty();
          }
          CHECK_MSG(!every_column_has_marker, what << ": every key column has a marker, yet the "
                                                      "server sent no pk_indexes");
          without_pk_known++;
        }
      }
    }
  }
  std::printf("  %zu PREPARE/PREPARED pairs (%zu distinct statements): %zu marker bindings and %zu "
              "targets agree with the server\n",
              pairs, distinct.size(), markers_checked, targets);
  std::printf("  pk_indexes: %zu present and matched, %zu absent (%zu of those on testbed tables, "
              "analysis agrees), %zu v3 pairs without pk_indexes\n",
              with_pk, without_pk, without_pk_known, v3);
  for (const std::string& q : multi_marker_keys) {
    std::printf("  pk_indexes names only the last of several markers of a key column: %s\n", q.c_str());
  }
  CHECK(pairs > 0);
}

TEST(fixture_execute) {
  if (fixtures().empty()) {
    std::printf("  (no fixtures directory given; skipped)\n");
    return;
  }
  size_t executes = 0, unknown_id = 0, via_pk_indexes = 0, via_schema = 0, not_restricted = 0,
         unprepared_queries = 0, unprepared_restricted = 0, batch_entries = 0, server_only = 0,
         json_inserts = 0, json_matched = 0;
  std::map<std::string, std::set<std::string>> keys_seen; // table -> rendered key values
  for (const Fixture& fx : fixtures()) {
    const auto prepared = collectPrepared(fx);
    // table -> keys written by INSERT ... JSON, and keys addressed by every other statement.
    std::map<std::string, std::set<std::string>> json_keys, plain_keys;

    // One statement with its bound values, prepared or not.
    auto check = [&](const std::string& what, const Analysis& a, const Statement& s,
                     const PreparedRec* rec, const BoundValues& bound) {
      KeyValues from_server;
      bool have_server = false;
      if (rec != nullptr && rec->version >= 4 && !rec->prepared.metadata.pk_indexes.empty()) {
        // Path 1: key columns and types as revealed by the PREPARED result.
        const auto prepared_stmt = makePreparedStatement(rec->analysis, rec->prepared);
        CHECK_MSG(prepared_stmt->key.restricted, what << ": " << prepared_stmt->key.reason);
        from_server = evaluatePartitionKey(prepared_stmt->key, bound);
        CHECK_MSG(from_server.ok, what << ": " << from_server.reason);
        have_server = from_server.ok;
        via_pk_indexes += have_server ? 1 : 0;
      }
      // Path 2: the analysis plus the key columns from the schema.
      const auto schema = testbedSchema().find(s.table);
      if (schema == testbedSchema().end()) {
        server_only += have_server ? 1 : 0; // e.g. the drivers' system_traces queries
        return;
      }
      const KeyRestriction r = restrictPartitionKey(s, schema->second);
      const bool json_insert = s.kind == StatementKind::Insert && s.json;
      if (json_insert) {
        // The key is in the document: a literal one, or (all the drivers' workloads) bound.
        json_inserts++;
        CHECK_MSG(r.restricted, what << ": " << r.reason);
        CHECK_MSG(r.json_document == s.json_value->is_marker, what);
      }
      if (!r.restricted) {
        CHECK_MSG(!have_server, what << ": " << r.reason);
        not_restricted++;
        return;
      }
      const KeyValues from_analysis = evaluatePartitionKey(r, bound);
      CHECK_MSG(from_analysis.ok, what << ": " << from_analysis.reason);
      if (!from_analysis.ok) {
        return;
      }
      via_schema++;
      if (have_server) {
        CHECK_MSG(from_analysis.columns == from_server.columns,
                  what << ": key values differ between the analysis and pk_indexes");
      }
      std::string rendered;
      for (const auto& column : from_analysis.columns) {
        rendered += "(";
        for (const auto& v : column) {
          rendered += toString(v) + " ";
        }
        rendered += ")";
      }
      keys_seen[s.table].insert(rendered);
      (json_insert ? json_keys : plain_keys)[s.table].insert(rendered);
      (void)a;
    };

    for (const Connection& c : fx.connections) {
      for (const FrameRec& f : c.requests) {
        BodyPrefix prefix;
        Message msg;
        if (!parseBody(f, prefix, msg)) {
          continue;
        }
        if (const auto* e = std::get_if<Execute>(&msg)) {
          executes++;
          const auto it = prepared.find(std::string(asStringView(e->id)));
          if (it == prepared.end()) {
            unknown_id++; // prepared before the capture began, or the PREPARE failed
            continue;
          }
          const PreparedRec& rec = *it->second;
          if (!rec.analysis->parseable || rec.analysis->isBatch()) {
            continue;
          }
          const BoundValues bound{e->params.values, e->params.names};
          check(c.label + " EXECUTE " + rec.query, *rec.analysis, rec.analysis->statement, &rec, bound);
        } else if (const auto* q = std::get_if<Query>(&msg)) {
          const Analysis a = analyze(q->query);
          if (!a.parseable || a.isBatch() || !isDml(a.statement.kind) ||
              testbedSchema().count(a.statement.table) == 0 ||
              (a.statement.keyspace && *a.statement.keyspace != "testbed")) {
            continue;
          }
          unprepared_queries++;
          const size_t before = via_schema;
          const BoundValues bound{q->params.values, q->params.names};
          check(c.label + " QUERY " + std::string(q->query), a, a.statement, nullptr, bound);
          unprepared_restricted += via_schema - before;
        } else if (const auto* b = std::get_if<Batch>(&msg)) {
          for (const BatchStatement& bs : b->statements) {
            batch_entries++;
            const BoundValues bound{bs.values, {}};
            if (bs.kind == 0) {
              const Analysis a = analyze(bs.query);
              CHECK_MSG(a.parseable && !a.isBatch(), c.label << " BATCH " << bs.query);
              if (a.parseable && !a.isBatch()) {
                check(c.label + " BATCH " + std::string(bs.query), a, a.statement, nullptr, bound);
              }
            } else {
              const auto it = prepared.find(std::string(asStringView(bs.id)));
              if (it == prepared.end()) {
                unknown_id++;
                continue;
              }
              const PreparedRec& rec = *it->second;
              if (rec.analysis->parseable && !rec.analysis->isBatch()) {
                check(c.label + " BATCH " + rec.query, *rec.analysis, rec.analysis->statement, &rec, bound);
              }
            }
          }
        }
      }
    }
    // The workloads insert a user as JSON and then read and change that user by id.
    for (const auto& [table, keys] : json_keys) {
      for (const std::string& key : keys) {
        const bool known = plain_keys[table].count(key) != 0;
        CHECK_MSG(known, fx.name << ": INSERT JSON into " << table << " writes key " << key
                                 << ", which no other statement of the capture addresses");
        json_matched += known ? 1 : 0;
      }
    }
  }
  std::printf("  INSERT ... JSON: %zu executions, key read from the document every time; %zu distinct "
              "keys per capture, all also addressed by ordinary statements\n",
              json_inserts, json_matched);
  CHECK(json_inserts > 0 && json_matched > 0);
  std::printf("  %zu EXECUTE frames, %zu BATCH entries, %zu unprepared DML QUERYs on testbed tables; "
              "%zu with an id not prepared in the capture\n",
              executes, batch_entries, unprepared_queries, unknown_id);
  std::printf("  partition key resolved through the PREPARED metadata: %zu; through analysis + schema: %zu "
              "(equal wherever both exist; %zu on tables outside the testbed schema have "
              "pk_indexes only); key not restricted: %zu; unprepared QUERYs with a resolved "
              "key: %zu\n",
              via_pk_indexes, via_schema, server_only, not_restricted, unprepared_restricted);
  for (const auto& [table, keys] : keys_seen) {
    std::printf("  %s: %zu distinct partition-key value sets", table.c_str(), keys.size());
    if (dump()) {
      for (const auto& k : keys) {
        std::printf("\n      %s", k.c_str());
      }
    }
    std::printf("\n");
  }
  CHECK(executes > 0);
}
