#include <string>
#include <vector>

#include "test/test_common/environment.h"
#include "test/test_common/network_utility.h"
#include "test/test_common/utility.h"

#include "contrib/cql_proxy/filters/network/test/cql_integration.h"
#include "contrib/cql_proxy/filters/network/test/cql_test_utils.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"

using testing::Eq;

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {
namespace {

// Mirrored mode through a real listener and tcp_proxy: the fake upstream plays one Cassandra
// node and serves canned system.local and system.peers_v2 results and events; the client has to
// receive them rewritten, and everything else untouched.

constexpr uint8_t OpStartup = 0x01;
constexpr uint8_t OpReady = 0x02;
constexpr uint8_t OpQuery = 0x07;
constexpr uint8_t OpResult = 0x08;
constexpr uint8_t OpRegister = 0x0B;
constexpr uint8_t OpEvent = 0x0C;

// Where node A and node B are advertised: an address each, on the contact port.
const char AddressA[] = "192.0.2.11";
const char AddressB[] = "192.0.2.12";
// The node the fake upstream plays, a peer that is configured and one that is not.
const char HostA[] = "11111111-1111-1111-1111-111111111111";
const char HostB[] = "22222222-2222-2222-2222-222222222222";
const char HostC[] = "33333333-3333-3333-3333-333333333333";

class CqlTopologyIntegrationTest : public testing::TestWithParam<Network::Address::IpVersion>,
                                   public CqlIntegrationTestBase {
public:
  CqlTopologyIntegrationTest() : CqlIntegrationTestBase(GetParam()) {}

  void SetUp() override {
    // Node A is known by its native address, which is where the fake upstream listens (any
    // port). That is how the filter finds out which node a connection reached.
    initializeFilter(absl::StrCat(R"EOF(
  topology:
    mode: MIRRORED
    contact_address: 192.0.2.10
    contact_port: 9042
    static_nodes:
      nodes:
      - host_id: 11111111-1111-1111-1111-111111111111
        address: 192.0.2.11
        port: 9042
        native_address: ")EOF",
                                  Network::Test::getLoopbackAddressString(GetParam()), R"EOF("
      - host_id: 22222222-2222-2222-2222-222222222222
        address: 192.0.2.12
        port: 9042
        native_address: 10.0.0.2
        native_port: 9042
)EOF"));
  }

  // After the handshake a v5 connection carries segments.
  static std::string wrap(uint8_t version, const std::vector<std::string>& frames) {
    if (version >= 5) {
      return segment(frames);
    }
    std::string out;
    for (const std::string& frame : frames) {
      out += frame;
    }
    return out;
  }
  static std::string query(uint8_t version, int16_t stream, const std::string& statement) {
    return legacyFrame(version, false, stream, OpQuery, queryBody(version, statement));
  }
  static std::string result(uint8_t version, int16_t stream, const std::string& body) {
    return legacyFrame(version, true, stream, OpResult, body);
  }
  static std::string event(uint8_t version, const std::string& body) {
    return wrap(version, {legacyFrame(version, true, -1, OpEvent, body)});
  }

  void connectAndHandshake(uint8_t version) {
    upstream_expected_.clear();
    downstream_expected_.clear();
    connect();
    roundTrip(legacyFrame(version, false, 0, OpStartup, startupBody("A driver")),
              legacyFrame(version, true, 0, OpReady, ""));
  }

  // What node A returns for system.peers_v2, and what a client must see of it.
  static std::vector<PeerRow> peers() {
    return {{HostB, "10.1.0.2", "10.0.0.2", 9042}, {HostC, "10.1.0.3", "10.0.0.3", 9042}};
  }
  static std::vector<PeerRow> rewrittenPeers() { return {{HostB, "10.1.0.2", AddressB, 9042}}; }
};

INSTANTIATE_TEST_SUITE_P(IpVersions, CqlTopologyIntegrationTest,
                         testing::ValuesIn(TestEnvironment::getIpVersionsForTest()),
                         TestUtility::ipTestParamsToString);

TEST_P(CqlTopologyIntegrationTest, RewritesLocalAndPeers) {
  uint64_t connections = 0;
  for (const uint8_t version : {uint8_t{4}, uint8_t{5}}) {
    SCOPED_TRACE(static_cast<int>(version));
    connectAndHandshake(version);
    connections++;
    // Ordinary traffic is not touched.
    roundTrip(wrap(version, {query(version, 1, "SELECT * FROM ks.t")}),
              wrap(version, {result(version, 1, voidResultBody())}));

    // system.local without a host_id: only the upstream host can say which node this is. Its
    // row has to carry node A's advertised endpoint.
    const std::string read_local = wrap(version, {query(version, 2, "SELECT * FROM system.local")});
    clientSends(read_local);
    serverReceives(read_local);
    serverSends(wrap(version, {result(version, 2,
                                      peersResultBody(version, "local",
                                                      {{"", "10.1.0.1", "10.0.0.1", 9042}}))}));
    clientReceives(wrap(
        version, {result(version, 2,
                         peersResultBody(version, "local", {{"", "10.1.0.1", AddressA, 9042}}))}));

    // system.peers_v2: node B at its advertised endpoint, node C gone.
    const std::string read_peers =
        wrap(version, {query(version, 3, "SELECT * FROM system.peers_v2")});
    clientSends(read_peers);
    serverReceives(read_peers);
    serverSends(wrap(version, {result(version, 3, peersResultBody(version, "peers_v2", peers()))}));
    clientReceives(wrap(
        version, {result(version, 3, peersResultBody(version, "peers_v2", rewrittenPeers()))}));

    roundTrip(wrap(version, {query(version, 4, "SELECT * FROM ks.t")}),
              wrap(version, {result(version, 4, voidResultBody())}));
    disconnect();
  }
  EXPECT_EQ(2 * connections, counterValue("cql.cql_stats.topology_results_rewritten"));
  EXPECT_EQ(connections, counterValue("cql.cql_stats.topology_rows_dropped_hidden"));
  EXPECT_EQ(0, counterValue("cql.cql_stats.topology_local_unmapped"));
  EXPECT_EQ(0, counterValue("cql.cql_stats.topology_rewrite_failed"));
  // Only the buffers with the two topology results were taken over (a result could arrive in
  // more than one read; it is small, so that is not expected).
  EXPECT_GE(counterValue("cql.cql_stats.response_buffers_owned"), 2 * connections);
  EXPECT_LE(counterValue("cql.cql_stats.response_buffers_owned"), 4 * connections);
  EXPECT_EQ(0, counterValue("cql.cql_stats.decoder_error"));
}

TEST_P(CqlTopologyIntegrationTest, EventsOnARegisteredConnection) {
  for (const uint8_t version : {uint8_t{4}, uint8_t{5}}) {
    SCOPED_TRACE(static_cast<int>(version));
    connectAndHandshake(version);
    roundTrip(wrap(version, {legacyFrame(version, false, 1, OpRegister, registerBody())}),
              wrap(version, {legacyFrame(version, true, 1, OpReady, "")}));

    // An event for a node that is not configured is dropped; the client only sees the next one.
    serverSends(event(version, nodeEventBody("STATUS_CHANGE", "UP", "10.0.0.3", 9042)));
    serverSends(event(version, nodeEventBody("STATUS_CHANGE", "DOWN", "10.0.0.2", 9042)));
    clientReceives(event(version, nodeEventBody("STATUS_CHANGE", "DOWN", AddressB, 9042)));
    serverSends(event(version, schemaEventBody("ks1")));
    clientReceives(event(version, schemaEventBody("ks1")));

    // Requests still round-trip on the connection that is now owned for good.
    roundTrip(wrap(version, {query(version, 2, "SELECT * FROM ks.t")}),
              wrap(version, {result(version, 2, voidResultBody())}));
    disconnect();
  }
  test_server_->waitForCounter("cql.cql_stats.topology_events_rewritten", Eq(2));
  EXPECT_EQ(2, counterValue("cql.cql_stats.topology_events_dropped"));
}

// A topology read is sent while a large result is half delivered. The result has to arrive
// intact and the topology result behind it rewritten, although both reach the filter in one
// stream of buffers that tcp_proxy cuts wherever the reads end.
TEST_P(CqlTopologyIntegrationTest, TopologyReadWhileAResultIsInFlight) {
  for (const uint8_t version : {uint8_t{4}, uint8_t{5}}) {
    SCOPED_TRACE(static_cast<int>(version));
    connectAndHandshake(version);
    const std::string first = wrap(version, {query(version, 1, "SELECT * FROM ks.t")});
    clientSends(first);
    serverReceives(first);

    const std::string body = voidResultBody() + std::string(400000, 'r');
    const std::string large =
        version >= 5 ? segmentedFrame(version, true, 1, OpResult, body) : result(version, 1, body);
    const size_t half = large.size() / 2;
    serverSends(large.substr(0, half));
    clientReceives(large.substr(0, half));

    const std::string read_peers =
        wrap(version, {query(version, 2, "SELECT * FROM system.peers_v2")});
    clientSends(read_peers);
    serverReceives(read_peers);
    serverSends(large.substr(half) +
                wrap(version, {result(version, 2, peersResultBody(version, "peers_v2", peers()))}));
    clientReceives(large.substr(half) +
                   wrap(version, {result(version, 2,
                                         peersResultBody(version, "peers_v2", rewrittenPeers()))}));

    roundTrip(wrap(version, {query(version, 3, "SELECT * FROM ks.t")}),
              wrap(version, {result(version, 3, voidResultBody())}));
    disconnect();
  }
  EXPECT_EQ(2, counterValue("cql.cql_stats.topology_results_rewritten"));
  EXPECT_EQ(0, counterValue("cql.cql_stats.decoder_error"));
  EXPECT_EQ(0, counterValue("cql.cql_stats.topology_rewrite_failed"));
}

} // namespace
} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
