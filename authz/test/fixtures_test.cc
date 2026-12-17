// Runs the engine over the captured driver connections under fixtures/ (four drivers,
// protocol v3 to v5, the workloads/ scenario against the test bed), under a few policies.
//
//   fixture_allow_all       policies that constrain nobody deny nothing.
//   fixture_tenant_policy   app_rw limited to tenant "acme" on testbed.line_items, app_ro
//                           read-only on testbed, everyone else unconstrained. Every decision
//                           is compared with an oracle written against the analyzer's
//                           full-key API (not the engine's code path), and the totals are
//                           pinned.
//   fixture_no_schema       the same without a schema source: prepared statements whose
//                           PREPARED result reveals the key are still decided.
//
// CQL_AUTHZ_DUMP=1 prints every distinct denied statement.
#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>

#include "cql_codec/connection.h"
#include "helpers.h"

namespace fs = std::filesystem;
using namespace authz_test;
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
      continue;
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

bool parseBody(const FrameRec& f, Message& msg) {
  BodyPrefix prefix;
  Bytes message;
  return f.usable && parseBodyPrefix(f.header, f.body, prefix, message) && parseMessage(f.header, message, msg);
}

// The k-th request on a stream id is answered by the k-th response on that stream id.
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

// The test-bed schema (workloads/): what a schema cache would have learned.
const std::map<std::string, std::vector<KeyColumn>>& testbedTables() {
  static const std::map<std::string, std::vector<KeyColumn>> tables = {
      {"users", {{"id", ValueType::Uuid}}},
      {"line_items", {{"tenant_id", ValueType::Text}, {"order_id", ValueType::Uuid}}},
      {"page_views", {{"tenant_id", ValueType::Text}}},
  };
  return tables;
}

std::shared_ptr<MapSchema> testbedSchema() {
  auto schema = std::make_shared<MapSchema>();
  for (const auto& [table, key] : testbedTables()) {
    schema->set("testbed", table, TableSchema{key, ""});
  }
  return schema;
}

const char kTenantPolicy[] = R"(
authorization:
  default_action: ALLOW
  policies:
    app-rw-tenant-acme:
      principals:
        - cql_role: { exact: app_rw }
      constraints:
        - keyspace: testbed
          table: line_items
          operations: [SELECT, INSERT, UPDATE, DELETE]
          partition_key:
            tenant_id: { exact: acme }
          require_partition_key: true
    app-ro-read-only:
      principals:
        - cql_role: { exact: app_ro }
      constraints:
        - keyspace: testbed
          operations: [SELECT]
)";

// A policy that mentions every role and still constrains nobody.
const char kExplicitAllowAll[] = R"(
default_action: DENY
policies:
  everyone:
    principals:
      - cql_role: { any: true }
    constraints:
      - keyspace: "*"
        operations: [ALL]
)";

struct Tally {
  size_t requests = 0, allowed = 0, denied = 0, unprepared = 0;
  size_t queries = 0, executes = 0, batches = 0;
  std::map<std::string, size_t> by_reason;
  std::map<std::string, size_t> denied_by_role, requests_by_role;
  std::map<std::string, size_t> denied_statements; // "role: statement => reason"
  size_t oracle_checked = 0, oracle_mismatches = 0;
  std::vector<Verdict> verdicts; // one per request, in replay order
};

// fixture_tenant_policy, for the fixtures as committed.
constexpr size_t kExpectedRequests = 4670;
constexpr size_t kExpectedAllowed = 4462;
constexpr size_t kExpectedDenied = 208;
constexpr size_t kExpectedUnprepared = 0;

// What the tenant policy must decide for one statement, derived independently of the
// engine: the analyzer's whole-key restriction and evaluation, and the policy read by eye.
// nullopt: no opinion (the engine may answer UNPREPARED).
bool oracleStatement(const std::string& role, const Analysis& a, const Statement& s, const BoundValues& bound,
                     const std::string& keyspace) {
  if (role != "app_rw" && role != "app_ro") {
    return true;
  }
  if (!a.parseable && (a.isBatch() || !s.target_known)) {
    return false; // unknown target, constrained principal
  }
  if (s.kind == StatementKind::Use) {
    return true;
  }
  const std::string ks = s.keyspace ? *s.keyspace : keyspace;
  const bool has_keyspace = s.keyspace.has_value() || !s.table.empty() ||
                            (s.kind >= StatementKind::CreateKeyspace && s.kind <= StatementKind::DropTrigger);
  if (!has_keyspace) {
    return true; // roles, LIST, ...
  }
  if (ks.empty()) {
    return false;
  }
  if (ks != "testbed") {
    return true;
  }
  if (role == "app_ro") {
    return s.kind == StatementKind::Select;
  }
  // app_rw
  if (s.table != "line_items") {
    // Unknown to the schema: could be a view of line_items.
    return !(s.kind == StatementKind::Select && testbedTables().count(s.table) == 0);
  }
  if (s.kind != StatementKind::Select && s.kind != StatementKind::Insert && s.kind != StatementKind::Update &&
      s.kind != StatementKind::Delete) {
    return false;
  }
  if (!a.parseable) {
    return false;
  }
  const KeyRestriction r = restrictPartitionKey(s, testbedTables().at("line_items"));
  if (!r.restricted) {
    return false;
  }
  const KeyValues v = evaluatePartitionKey(r, bound);
  if (!v.ok) {
    return false;
  }
  for (const CanonicalValue& tenant : v.columns[0]) {
    if (tenant != *parsePlainText(ValueType::Text, "acme")) {
      return false;
    }
  }
  return true;
}

struct PreparedInfo {
  std::string query;
  std::string keyspace;
  std::shared_ptr<const Analysis> analysis;
};

// Replays one fixture through a fresh engine (prepared ids belong to one cluster).
void replay(const Fixture& fx, const std::shared_ptr<const PolicySnapshot>& policy,
            const std::shared_ptr<const SchemaSource>& schema, bool with_oracle, Tally& tally) {
  Engine engine(policy, schema);
  std::map<std::string, PreparedInfo> prepared; // for the oracle

  // Drivers prepare on one connection and execute on others, so every PREPARED result of
  // the capture is registered first. The keyspace of a PREPARE is the connection's at
  // that point (from the Set_keyspace results) or the request's own.
  for (const Connection& c : fx.connections) {
    const auto responses = matchResponses(c);
    std::string keyspace;
    for (size_t i = 0; i < c.requests.size(); i++) {
      Message msg, rmsg;
      if (responses[i] == nullptr || !parseBody(c.requests[i], msg) || !parseBody(*responses[i], rmsg)) {
        continue;
      }
      const auto* result = std::get_if<Result>(&rmsg);
      if (result == nullptr) {
        continue;
      }
      if (result->kind == ResultKind::SetKeyspace) {
        keyspace = std::string(result->keyspace);
      }
      const auto* prepare = std::get_if<Prepare>(&msg);
      if (prepare != nullptr && result->kind == ResultKind::Prepared) {
        const std::string ks = (prepare->flags & PrepareFlags::Keyspace) ? std::string(prepare->keyspace) : keyspace;
        engine.onPrepared(prepare->query, ks, result->prepared);
        prepared[std::string(asStringView(result->prepared.id))] =
            PreparedInfo{std::string(prepare->query), ks, std::make_shared<const Analysis>(analyze(prepare->query))};
      }
    }
  }

  for (const Connection& c : fx.connections) {
    const auto responses = matchResponses(c);
    ConnectionState state;
    std::string role = "(none)", pending_role;
    std::string keyspace;
    for (size_t i = 0; i < c.requests.size(); i++) {
      const FrameRec& f = c.requests[i];
      Message msg, rmsg;
      if (!parseBody(f, msg)) {
        continue;
      }
      const bool have_response = responses[i] != nullptr && parseBody(*responses[i], rmsg);

      if (const auto* token = std::get_if<AuthToken>(&msg); token != nullptr && f.header.is(Opcode::AuthResponse)) {
        // The role is trusted only once the server says AUTH_SUCCESS (PLAN.md §4.7).
        PlainCredentials creds;
        if (token->token.hasData() && parsePlainCredentials(token->token.data, creds) && responses[i] != nullptr &&
            responses[i]->header.is(Opcode::AuthSuccess)) {
          role = std::string(creds.username);
          state.setCqlRole(role);
        }
        continue;
      }

      Decision d;
      bool oracle = true, oracle_applies = with_oracle;
      std::string shown;
      auto judge = [&](const Analysis& a, const BoundValues& bound, const std::string& ks) {
        for (const Statement& s : a) {
          oracle = oracle && oracleStatement(role, a, s, bound, ks);
        }
        if (!a.parseable && a.isBatch()) {
          oracle = oracle && oracleStatement(role, a, a.statement, bound, ks);
        }
      };
      if (const auto* q = std::get_if<Query>(&msg)) {
        tally.queries++;
        d = engine.authorize(state, *q);
        shown = std::string(q->query);
        const std::string ks = (q->params.flags & QueryFlags::Keyspace) ? std::string(q->params.keyspace) : keyspace;
        judge(analyze(q->query), BoundValues{q->params.values, q->params.names}, ks);
      } else if (const auto* e = std::get_if<Execute>(&msg)) {
        tally.executes++;
        d = engine.authorize(state, *e);
        const auto it = prepared.find(std::string(asStringView(e->id)));
        if (it == prepared.end()) {
          oracle_applies = false;
          shown = "(unknown prepared id)";
          CHECK_MSG(d.verdict == (engine.rulesFor(state)->unrestricted() ? Verdict::Allow : Verdict::Unprepared),
                    c.label << ": unknown id => " << d);
        } else {
          shown = it->second.query;
          judge(*it->second.analysis, BoundValues{e->params.values, e->params.names}, it->second.keyspace);
        }
      } else if (const auto* b = std::get_if<Batch>(&msg)) {
        tally.batches++;
        d = engine.authorize(state, *b);
        shown = "BATCH";
        const std::string ks = (b->flags & QueryFlags::Keyspace) ? std::string(b->keyspace) : keyspace;
        for (const BatchStatement& bs : b->statements) {
          if (bs.kind == 0) {
            shown += " [" + std::string(bs.query) + "]";
            judge(analyze(bs.query), BoundValues{bs.values, {}}, ks);
          } else if (const auto it = prepared.find(std::string(asStringView(bs.id))); it != prepared.end()) {
            shown += " [" + it->second.query + "]";
            judge(*it->second.analysis, BoundValues{bs.values, {}}, it->second.keyspace);
          } else {
            oracle_applies = false;
          }
        }
      } else {
        // Not a request the engine decides. Follow the keyspace for the ones that are.
        continue;
      }

      tally.requests++;
      tally.verdicts.push_back(d.verdict);
      tally.requests_by_role[role]++;
      switch (d.verdict) {
      case Verdict::Allow:
        tally.allowed++;
        break;
      case Verdict::Deny:
        tally.denied++;
        tally.by_reason[reasonName(d.reason)]++;
        tally.denied_by_role[role]++;
        tally.denied_statements[role + ": " + shown + "  => " + reasonName(d.reason)]++;
        CHECK_MSG(d.message.find("cql-proxy authorization: ") == 0, d.message);
        break;
      case Verdict::Unprepared:
        tally.unprepared++;
        break;
      }
      if (oracle_applies && d.verdict != Verdict::Unprepared) {
        tally.oracle_checked++;
        if (oracle != d.allowed()) {
          tally.oracle_mismatches++;
          CHECK_MSG(false, c.label << " [" << role << "] " << shown << ": engine says " << d << ", oracle says "
                                   << (oracle ? "allow" : "deny"));
        }
      }
      // The connection's keyspace follows the server's Set_keyspace results.
      if (have_response) {
        if (const auto* result = std::get_if<Result>(&rmsg); result != nullptr && result->kind == ResultKind::SetKeyspace) {
          keyspace = std::string(result->keyspace);
          state.setKeyspace(keyspace);
        }
      }
    }
  }
}

Tally replayAll(const std::shared_ptr<const PolicySnapshot>& policy, const std::shared_ptr<const SchemaSource>& schema,
                bool with_oracle) {
  Tally tally;
  for (const Fixture& fx : fixtures()) {
    replay(fx, policy, schema, with_oracle, tally);
  }
  return tally;
}

void print(const char* what, const Tally& t) {
  std::printf("  %s: %zu requests (%zu QUERY, %zu EXECUTE, %zu BATCH): %zu allowed, %zu denied, %zu unprepared\n", what,
              t.requests, t.queries, t.executes, t.batches, t.allowed, t.denied, t.unprepared);
  if (!t.by_reason.empty()) {
    std::printf("    denied by reason:");
    for (const auto& [reason, n] : t.by_reason) {
      std::printf(" %s=%zu", reason.c_str(), n);
    }
    std::printf("\n    denied by role:");
    for (const auto& [role, n] : t.denied_by_role) {
      std::printf(" %s=%zu/%zu", role.c_str(), n, t.requests_by_role.at(role));
    }
    std::printf("\n");
  }
  if (std::getenv("CQL_AUTHZ_DUMP") != nullptr) {
    for (const auto& [statement, n] : t.denied_statements) {
      std::printf("    %4zux %s\n", n, statement.c_str());
    }
  }
}

bool skip() {
  if (fixtures().empty()) {
    std::printf("  (no fixtures directory given; skipped)\n");
    return true;
  }
  return false;
}

} // namespace

TEST(fixture_allow_all) {
  if (skip()) {
    return;
  }
  for (const auto& [name, policy] :
       {std::pair<const char*, std::shared_ptr<const PolicySnapshot>>{"no policies", PolicySnapshot::allowAll()},
        {"explicit ALL for everyone under default DENY", policyFromYaml(kExplicitAllowAll)}}) {
    const Tally t = replayAll(policy, testbedSchema(), false);
    print(name, t);
    CHECK(t.requests > 1000);
    CHECK_EQ(t.denied, 0u);
    CHECK_EQ(t.unprepared, 0u);
    CHECK_EQ(t.allowed, t.requests);
  }
}

TEST(fixture_tenant_policy) {
  if (skip()) {
    return;
  }
  const Tally t = replayAll(policyFromYaml(kTenantPolicy), testbedSchema(), true);
  print("app_rw limited to tenant acme, app_ro read-only", t);
  std::printf("    %zu decisions compared with the oracle, %zu differ\n", t.oracle_checked, t.oracle_mismatches);
  CHECK_EQ(t.oracle_mismatches, 0u);
  CHECK(t.oracle_checked > 1000);
  CHECK_EQ(t.allowed + t.denied + t.unprepared, t.requests);
  // The superuser and connections that never authenticated are not mentioned by a policy.
  for (const auto& [role, n] : t.denied_by_role) {
    CHECK_MSG(role == "app_rw" || role == "app_ro", "denied for " << role);
  }
  // Pinned totals for the fixtures as committed. A change here means the engine decides
  // some captured request differently: look at CQL_AUTHZ_DUMP=1 before updating.
  CHECK_EQ(t.requests, kExpectedRequests);
  CHECK_EQ(t.allowed, kExpectedAllowed);
  CHECK_EQ(t.denied, kExpectedDenied);
  CHECK_EQ(t.unprepared, kExpectedUnprepared);
}

TEST(fixture_no_schema) {
  if (skip()) {
    return;
  }
  // Without a schema source the engine knows only what PREPARED results reveal. It may
  // deny more (schema_unknown) but must never allow what the full-schema run denies.
  const Tally with = replayAll(policyFromYaml(kTenantPolicy), testbedSchema(), false);
  const Tally without = replayAll(policyFromYaml(kTenantPolicy), nullptr, false);
  print("the same policy without a schema source", without);
  CHECK_EQ(without.requests, with.requests);
  CHECK(without.allowed <= with.allowed);
  size_t wrongly_allowed = 0;
  for (size_t i = 0; i < std::min(with.verdicts.size(), without.verdicts.size()); i++) {
    wrongly_allowed += without.verdicts[i] == Verdict::Allow && with.verdicts[i] != Verdict::Allow ? 1 : 0;
  }
  CHECK_EQ(wrongly_allowed, 0u);
  CHECK(without.by_reason.count("schema_unknown") != 0);
  // Statements denied for their key values are denied for the same reason either way,
  // unless the key itself is unknown now.
  CHECK(without.by_reason.count("key_value_not_allowed") != 0);
  CHECK(without.by_reason.at("key_value_not_allowed") <= with.by_reason.at("key_value_not_allowed"));
}
