#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "contrib/cql_proxy/filters/network/source/cql_filter.h"
#include "contrib/cql_proxy/filters/network/source/cql_topology_config.h"
#include "contrib/cql_proxy/filters/network/test/cql_filter_harness.h"
#include "contrib/cql_proxy/filters/network/test/cql_test_utils.h"
#include "gtest/gtest.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {
namespace {

// Topology rewriting for mirrored mode (PLAN.md sections 4.4 and 4.5 of the cql-envoy
// repository), from the filter's point of view: which buffers it takes over, what the client
// receives, what is counted, and what happens when a result cannot be rewritten.

constexpr uint8_t OpError = 0x00;
constexpr uint8_t OpStartup = 0x01;
constexpr uint8_t OpReady = 0x02;
constexpr uint8_t OpQuery = 0x07;
constexpr uint8_t OpResult = 0x08;
constexpr uint8_t OpPrepare = 0x09;
constexpr uint8_t OpExecute = 0x0A;
constexpr uint8_t OpRegister = 0x0B;
constexpr uint8_t OpEvent = 0x0C;

// The contact endpoint clients configure.
const char ContactAddress[] = "192.0.2.10";
constexpr uint32_t ContactPort = 9042;

// A three-node cluster for the hand-built exchanges. Its nodes listen on 10.0.0.1 to .3 and talk
// to each other on 10.1.0.1 to .3.
const char HostA[] = "11111111-1111-1111-1111-111111111111";
const char HostB[] = "22222222-2222-2222-2222-222222222222";
const char HostC[] = "33333333-3333-3333-3333-333333333333";

// How the three nodes are advertised to clients.
struct Layout {
  const char* name_;
  // Nodes A, B and C.
  std::vector<TopologyNode> nodes_;

  const std::string& address(size_t node) const { return nodes_[node].address_; }
  int32_t port(size_t node) const { return static_cast<int32_t>(nodes_[node].port_); }
};

// The default (PLAN.md section 4.4): an address per node, all on the contact port.
Layout addressPerNode() {
  return {"an address per node",
          {
              {HostA, "192.0.2.11", 9042, "10.0.0.1", 9042},
              {HostB, "192.0.2.12", 9042, "10.0.0.2", 9042},
              {HostC, "192.0.2.13", 9042, "10.0.0.3", 9042},
          }};
}

// One address, a port per node. Works for the Python and Java drivers only.
Layout portPerNode() {
  return {"a port per node",
          {
              {HostA, ContactAddress, 19001, "10.0.0.1", 9042},
              {HostB, ContactAddress, 19002, "10.0.0.2", 9042},
              {HostC, ContactAddress, 19003, "10.0.0.3", 9042},
          }};
}

std::vector<Layout> layouts() { return {addressPerNode(), portPerNode()}; }

// The rows Cassandra node A returns for system.peers_v2: its two peers.
std::vector<PeerRow> peersOfA() {
  return {{HostB, "10.1.0.2", "10.0.0.2", 9042}, {HostC, "10.1.0.3", "10.0.0.3", 9042}};
}

SessionOptions mirrored(const std::vector<TopologyNode>& nodes) {
  std::string error;
  SessionOptions options;
  options.topology_state_ = std::make_shared<cql::topology::TopologyState>(
      makeTopologySnapshot(ContactAddress, ContactPort, nodes, error));
  EXPECT_EQ("", error);
  return options;
}

// The layout without node C: clients must not learn of it.
SessionOptions mirroredWithoutC(const Layout& layout) {
  std::vector<TopologyNode> nodes = layout.nodes_;
  nodes.pop_back();
  return mirrored(nodes);
}

// After the handshake a v5 connection carries segments.
std::string wrap(uint8_t version, const std::vector<std::string>& frames) {
  if (version >= 5) {
    return segment(frames);
  }
  std::string out;
  for (const std::string& frame : frames) {
    out += frame;
  }
  return out;
}

std::string query(uint8_t version, int16_t stream, const std::string& statement) {
  return legacyFrame(version, false, stream, OpQuery, queryBody(version, statement));
}

std::string result(uint8_t version, int16_t stream, const std::string& body) {
  return legacyFrame(version, true, stream, OpResult, body);
}

// STARTUP and READY. Returns what the client has received so far.
std::string handshake(FilterHarness& harness, uint8_t version,
                      const std::string& driver_name = "A driver") {
  harness.fromClient(legacyFrame(version, false, 0, OpStartup, startupBody(driver_name)));
  const std::string ready = legacyFrame(version, true, 0, OpReady, "");
  harness.fromServer(ready);
  return ready;
}

// ---- results ----

TEST(CqlTopologyTest, RewritesPeersV2) {
  for (const Layout& layout : layouts()) {
    for (const uint8_t version : {uint8_t{4}, uint8_t{5}}) {
      SCOPED_TRACE(layout.name_);
      SCOPED_TRACE(static_cast<int>(version));
      FilterHarness harness(mirroredWithoutC(layout));
      harness.setUpstreamHost("10.0.0.1", 9042);
      std::string expected = handshake(harness, version);

      // Ordinary traffic passes through untouched.
      harness.fromClient(wrap(version, {query(version, 1, "SELECT * FROM ks.t")}));
      const std::string ordinary = wrap(version, {result(version, 1, voidResultBody())});
      EXPECT_EQ(Network::FilterStatus::Continue, harness.fromServer(ordinary));
      expected += ordinary;
      EXPECT_EQ(0, harness.stopped_);

      // The topology read. The request itself is forwarded as it is.
      const std::string read = wrap(version, {query(version, 2, "SELECT * FROM system.peers_v2")});
      EXPECT_EQ(Network::FilterStatus::Continue, harness.fromClient(read));
      // Its result is replaced: node B appears at its advertised address and port, and the row
      // of the node that is not configured is gone. `peer` stays.
      EXPECT_EQ(
          Network::FilterStatus::StopIteration,
          harness.fromServer(wrap(
              version, {result(version, 2, peersResultBody(version, "peers_v2", peersOfA()))})));
      expected +=
          wrap(version,
               {result(version, 2,
                       peersResultBody(version, "peers_v2",
                                       {{HostB, "10.1.0.2", layout.address(1), layout.port(1)}}))});
      EXPECT_TRUE(expected == harness.downstream_);
      EXPECT_EQ(1, harness.stats().topology_results_rewritten_.value());
      EXPECT_EQ(1, harness.stats().topology_rows_dropped_hidden_.value());
      EXPECT_EQ(0, harness.stats().topology_rows_dropped_unknown_.value());
      EXPECT_EQ(0, harness.stats().topology_rewrite_failed_.value());

      // With the result delivered, the next buffers pass through again.
      harness.fromClient(wrap(version, {query(version, 3, "SELECT * FROM ks.t")}));
      const std::string after = wrap(version, {result(version, 3, voidResultBody())});
      EXPECT_EQ(Network::FilterStatus::Continue, harness.fromServer(after));
      expected += after;
      EXPECT_TRUE(expected == harness.downstream_);
      EXPECT_EQ(1, harness.stopped_);
      EXPECT_EQ(1, harness.stats().response_buffers_owned_.value());
      EXPECT_EQ(0, harness.closes_);
    }
  }
}

// system.local describes the node the connection reached. It must carry the advertised endpoint
// of that very node, whichever listener the client came in on.
TEST(CqlTopologyTest, LocalRowCarriesTheEndpointOfTheConnectionsNode) {
  const uint8_t version = 4;
  // What node B says about itself, without a host_id (a driver may not select it).
  const std::vector<PeerRow> local = {{"", "10.1.0.2", "10.0.0.2", 9042}};
  const std::string read = query(version, 1, "SELECT * FROM system.local");
  for (const Layout& layout : layouts()) {
    SCOPED_TRACE(layout.name_);
    const auto local_at = [&](size_t node) {
      return result(version, 1,
                    peersResultBody(version, "local",
                                    {{"", "10.1.0.2", layout.address(node), layout.port(node)}}));
    };
    {
      // The upstream host tcp_proxy picked is node B: that settles it, even for a client that
      // came in on the contact address.
      FilterHarness harness(mirrored(layout.nodes_), ContactAddress, ContactPort);
      harness.setUpstreamHost("10.0.0.2", 9042);
      const std::string ready = handshake(harness, version);
      harness.fromClient(read);
      harness.fromServer(result(version, 1, peersResultBody(version, "local", local)));
      EXPECT_TRUE(ready + local_at(1) == harness.downstream_);
      EXPECT_EQ(0, harness.stats().topology_local_unmapped_.value());
    }
    {
      // The upstream host is not a configured native address (say, a service address in front
      // of the node), but the client connected to node B's advertised endpoint.
      FilterHarness harness(mirrored(layout.nodes_), layout.address(1),
                            static_cast<uint32_t>(layout.port(1)));
      harness.setUpstreamHost("10.9.9.9", 9042);
      const std::string ready = handshake(harness, version);
      harness.fromClient(read);
      harness.fromServer(result(version, 1, peersResultBody(version, "local", local)));
      EXPECT_TRUE(ready + local_at(1) == harness.downstream_);
      EXPECT_EQ(0, harness.stats().topology_local_unmapped_.value());
    }
    {
      // The two disagree: the listener for node A's endpoint routed to node B. The row is node
      // B's, so it gets node B's endpoint.
      FilterHarness harness(mirrored(layout.nodes_), layout.address(0),
                            static_cast<uint32_t>(layout.port(0)));
      harness.setUpstreamHost("10.0.0.2", 9042);
      const std::string ready = handshake(harness, version);
      harness.fromClient(read);
      harness.fromServer(result(version, 1, peersResultBody(version, "local", local)));
      EXPECT_TRUE(ready + local_at(1) == harness.downstream_);
    }
    {
      // Neither says anything (the contact address, and an upstream that is no node's native
      // address). The node is then learned from the first system.local row with a host_id.
      FilterHarness harness(mirrored(layout.nodes_), ContactAddress, ContactPort);
      harness.setUpstreamHost("10.9.9.9", 9042);
      const std::string ready = handshake(harness, version);
      harness.fromClient(read);
      harness.fromServer(result(
          version, 1, peersResultBody(version, "local", {{HostC, "10.1.0.3", "10.0.0.3", 9042}})));
      harness.fromClient(query(version, 2, "SELECT * FROM system.local"));
      harness.fromServer(result(
          version, 2, peersResultBody(version, "local", {{"", "10.1.0.3", "10.0.0.3", 9042}})));
      const std::string with_host_id =
          result(version, 1,
                 peersResultBody(version, "local",
                                 {{HostC, "10.1.0.3", layout.address(2), layout.port(2)}}));
      const std::string without_host_id = result(
          version, 2,
          peersResultBody(version, "local", {{"", "10.1.0.3", layout.address(2), layout.port(2)}}));
      EXPECT_TRUE(ready + with_host_id + without_host_id == harness.downstream_);
      EXPECT_EQ(0, harness.stats().topology_local_unmapped_.value());
    }
    {
      // Nothing identifies the node: the row gets the contact endpoint, and that is counted.
      FilterHarness harness(mirrored(layout.nodes_));
      const std::string ready = handshake(harness, version);
      harness.fromClient(read);
      harness.fromServer(result(version, 1, peersResultBody(version, "local", local)));
      const std::string unmapped = result(
          version, 1,
          peersResultBody(version, "local",
                          {{"", "10.1.0.2", ContactAddress, static_cast<int32_t>(ContactPort)}}));
      EXPECT_TRUE(ready + unmapped == harness.downstream_);
      EXPECT_EQ(1, harness.stats().topology_local_unmapped_.value());
    }
  }
}

// Without a topology the filter does not look at these results at all.
TEST(CqlTopologyTest, PassthroughModeLeavesTopologyAlone) {
  FilterHarness harness(SessionOptions{}, "192.0.2.11", 9042);
  harness.setUpstreamHost("10.0.0.1", 9042);
  const uint8_t version = 5;
  std::string expected = handshake(harness, version);
  harness.fromClient(wrap(version, {query(version, 1, "SELECT * FROM system.peers_v2")}));
  const std::string peers =
      wrap(version, {result(version, 1, peersResultBody(version, "peers_v2", peersOfA()))});
  EXPECT_EQ(Network::FilterStatus::Continue, harness.fromServer(peers));
  EXPECT_TRUE(expected + peers == harness.downstream_);
  EXPECT_EQ(0, harness.stats().topology_results_rewritten_.value());
  EXPECT_EQ(0, harness.stopped_);
}

// The legacy system.peers has no port column, so a client that reads only that table (the
// Node.js driver) dials every node on the port it was configured with. With an address per node
// on the contact port that works. With a port per node it cannot reach the nodes, and that is
// counted when the connection ends.
TEST(CqlTopologyTest, LegacyPeersOnlyClients) {
  const uint8_t version = 4;
  for (const Layout& layout : layouts()) {
    SCOPED_TRACE(layout.name_);
    const bool ports = layout.port(0) != static_cast<int32_t>(ContactPort);
    ConfigHolder config(mirrored(layout.nodes_));
    {
      FilterHarness harness(config);
      harness.setUpstreamHost("10.0.0.1", 9042);
      handshake(harness, version);
      harness.fromClient(query(version, 1, "SELECT * FROM system.peers"));
      harness.fromServer(result(version, 1, peersResultBody(version, "peers", peersOfA())));
      EXPECT_EQ(1, harness.stats().topology_results_rewritten_.value());
      EXPECT_EQ(ports ? 1 : 0, harness.stats().topology_port_not_conveyed_.value());
      EXPECT_TRUE(harness.session().legacyPeersOnly());
      EXPECT_EQ(ports, harness.session().legacyClientMissesNodes());
      EXPECT_EQ(0, harness.stats().topology_legacy_peers_only_.value());
      harness.destroyFilter();
    }
    EXPECT_EQ(1, config.config_->stats().topology_legacy_peers_only_.value());
    EXPECT_EQ(ports ? 1 : 0, config.config_->stats().topology_legacy_peers_unreachable_.value());
    {
      // A client that reads both tables, as gocql and Java do, is not one of them.
      FilterHarness harness(config);
      handshake(harness, version);
      harness.fromClient(query(version, 1, "SELECT * FROM system.peers"));
      harness.fromServer(result(version, 1, peersResultBody(version, "peers", peersOfA())));
      harness.fromClient(query(version, 2, "SELECT * FROM system.peers_v2"));
      harness.fromServer(result(version, 2, peersResultBody(version, "peers_v2", peersOfA())));
      EXPECT_FALSE(harness.session().legacyPeersOnly());
      harness.destroyFilter();
    }
    EXPECT_EQ(1, config.config_->stats().topology_legacy_peers_only_.value());
  }
}

// ---- events ----

TEST(CqlTopologyTest, EventsAreRewrittenOrDropped) {
  for (const Layout& layout : layouts()) {
    for (const uint8_t version : {uint8_t{4}, uint8_t{5}}) {
      SCOPED_TRACE(layout.name_);
      SCOPED_TRACE(static_cast<int>(version));
      FilterHarness harness(mirroredWithoutC(layout));
      harness.setUpstreamHost("10.0.0.1", 9042);
      std::string expected = handshake(harness, version);

      harness.fromClient(
          wrap(version, {legacyFrame(version, false, 1, OpRegister, registerBody())}));
      // From REGISTER on an event can arrive at any time, so every buffer from the server is
      // the filter's. What needs no change still comes out byte for byte.
      const std::string registered = wrap(version, {legacyFrame(version, true, 1, OpReady, "")});
      EXPECT_EQ(Network::FilterStatus::StopIteration, harness.fromServer(registered));
      expected += registered;

      const auto event = [&](const std::string& body) {
        return wrap(version, {legacyFrame(version, true, -1, OpEvent, body)});
      };
      // A node that is configured: the event names it the way system.peers_v2 does.
      harness.fromServer(event(nodeEventBody("STATUS_CHANGE", "DOWN", "10.0.0.2", 9042)));
      expected += event(nodeEventBody("STATUS_CHANGE", "DOWN", layout.address(1), layout.port(1)));
      // A node that is not configured, and an address nothing is known about: dropped.
      harness.fromServer(event(nodeEventBody("STATUS_CHANGE", "UP", "10.0.0.3", 9042)));
      harness.fromServer(event(nodeEventBody("TOPOLOGY_CHANGE", "NEW_NODE", "10.7.7.7", 9042)));
      // Schema events have no addresses.
      harness.fromServer(event(schemaEventBody("ks1")));
      expected += event(schemaEventBody("ks1"));
      // An ordinary response on the owned stream.
      harness.fromClient(wrap(version, {query(version, 2, "SELECT * FROM ks.t")}));
      const std::string ordinary = wrap(version, {result(version, 2, voidResultBody())});
      EXPECT_EQ(Network::FilterStatus::StopIteration, harness.fromServer(ordinary));
      expected += ordinary;

      EXPECT_TRUE(expected == harness.downstream_);
      EXPECT_EQ(1, harness.stats().topology_events_rewritten_.value());
      EXPECT_EQ(2, harness.stats().topology_events_dropped_.value());
      EXPECT_EQ(0, harness.stats().topology_rewrite_failed_.value());
      EXPECT_EQ(0, harness.closes_);
    }
  }
}

// gocql matches events against the internode address, which mirrored mode does not rewrite, so
// it gets the address Cassandra sent. Events for hidden nodes are dropped for every driver. The
// DRIVER_NAME is only a hint (a client can send anything, and a fork reports another name), so
// a configured mode goes first.
TEST(CqlTopologyTest, EventAddressesFollowTheConfigurationThenTheDriver) {
  EXPECT_TRUE(cql::topology::EventAddressMode::KeepOriginal ==
              eventAddressModeForDriver("github.com/apache/cassandra-gocql-driver"));
  EXPECT_TRUE(cql::topology::EventAddressMode::KeepOriginal ==
              eventAddressModeForDriver("github.com/gocql/gocql"));
  EXPECT_TRUE(cql::topology::EventAddressMode::Rewrite ==
              eventAddressModeForDriver("Apache Cassandra Java Driver"));
  EXPECT_TRUE(cql::topology::EventAddressMode::Rewrite ==
              eventAddressModeForDriver("DataStax Python Driver"));
  EXPECT_TRUE(cql::topology::EventAddressMode::Rewrite == eventAddressModeForDriver(""));

  EXPECT_TRUE(cql::topology::InternodeAddressMode::Advertise ==
              internodeAddressModeForDriver("github.com/apache/cassandra-gocql-driver"));
  EXPECT_TRUE(cql::topology::InternodeAddressMode::Keep ==
              internodeAddressModeForDriver("Apache Cassandra Java Driver"));
  EXPECT_TRUE(cql::topology::InternodeAddressMode::Keep == internodeAddressModeForDriver(""));

  struct Case {
    const char* driver_;
    // Events. 0: by driver, 1: rewrite, 2: keep.
    int configured_;
    // Internode address columns. 0: by driver, 1: keep, 2: advertise.
    int internode_;
    bool rewritten_;
  };
  const Case cases[] = {
      // gocql gets its internode columns advertised, and then events follow them.
      {"github.com/apache/cassandra-gocql-driver", 0, 0, true},
      // With the columns kept it needs the address the node sent.
      {"github.com/apache/cassandra-gocql-driver", 0, 1, false},
      {"Apache Cassandra Java Driver", 0, 0, true},
      {"github.com/apache/cassandra-gocql-driver", 1, 1, true},
      {"Apache Cassandra Java Driver", 2, 0, false},
      {"Apache Cassandra Java Driver", 2, 2, true},
  };
  const uint8_t version = 5;
  const Layout layout = addressPerNode();
  for (const Case& c : cases) {
    SCOPED_TRACE(c.driver_);
    SCOPED_TRACE(c.configured_);
    SCOPED_TRACE(c.internode_);
    SessionOptions options = mirroredWithoutC(layout);
    if (c.configured_ == 1) {
      options.event_addresses_ = cql::topology::EventAddressMode::Rewrite;
    } else if (c.configured_ == 2) {
      options.event_addresses_ = cql::topology::EventAddressMode::KeepOriginal;
    }
    if (c.internode_ == 1) {
      options.internode_addresses_ = cql::topology::InternodeAddressMode::Keep;
    } else if (c.internode_ == 2) {
      options.internode_addresses_ = cql::topology::InternodeAddressMode::Advertise;
    }
    FilterHarness harness(options);
    std::string expected = handshake(harness, version, c.driver_);
    harness.fromClient(segment({legacyFrame(version, false, 1, OpRegister, registerBody())}));
    const std::string registered = segment({legacyFrame(version, true, 1, OpReady, "")});
    harness.fromServer(registered);
    expected += registered;

    const std::string original = segment({legacyFrame(
        version, true, -1, OpEvent, nodeEventBody("STATUS_CHANGE", "UP", "10.0.0.2", 9042))});
    harness.fromServer(original);
    expected += c.rewritten_
                    ? segment({legacyFrame(
                          version, true, -1, OpEvent,
                          nodeEventBody("STATUS_CHANGE", "UP", layout.address(1), layout.port(1)))})
                    : original;
    // The node that is not configured.
    harness.fromServer(segment({legacyFrame(
        version, true, -1, OpEvent, nodeEventBody("STATUS_CHANGE", "UP", "10.0.0.3", 9042))}));
    EXPECT_TRUE(expected == harness.downstream_);
    EXPECT_EQ(1, harness.stats().topology_events_dropped_.value());
    EXPECT_EQ(c.rewritten_ ? 1 : 0, harness.stats().topology_events_rewritten_.value());
  }
}

// ---- taking and giving up the response stream ----

// The topology read is sent while a response is half delivered. That response has to arrive
// intact, and the filter has to take over exactly behind it, inside one buffer.
TEST(CqlTopologyTest, OwnershipStartsBehindAResponseInFlight) {
  for (const uint8_t version : {uint8_t{4}, uint8_t{5}}) {
    // A large result (streamed through, in v5 spanning segments) and a small error (buffered
    // by the filter for its statistics): the two ways a frame can be in flight.
    for (const bool large : {true, false}) {
      // The rest of the frame in flight and the topology result arrive in one buffer, or the
      // server's bytes arrive one at a time.
      for (const bool single_buffer : {true, false}) {
        SCOPED_TRACE(static_cast<int>(version));
        SCOPED_TRACE(large ? "large streamed result" : "small buffered error");
        SCOPED_TRACE(single_buffer ? "one buffer" : "byte at a time");
        FilterHarness harness(mirrored(addressPerNode().nodes_));
        harness.setUpstreamHost("10.0.0.1", 9042);
        std::string expected = handshake(harness, version);

        harness.fromClient(wrap(version, {query(version, 1, "SELECT * FROM ks.t")}));
        const std::string in_flight =
            large ? (version >= 5 ? segmentedFrame(version, true, 1, OpResult,
                                                   voidResultBody() + std::string(300000, 'r'))
                                  : result(version, 1, voidResultBody() + std::string(300000, 'r')))
                  : wrap(version, {legacyFrame(version, true, 1, OpError,
                                               errorBody(version, 0x2200, "invalid"))});
        const size_t cut = in_flight.size() / 2;
        EXPECT_EQ(Network::FilterStatus::Continue, harness.fromServer(in_flight.substr(0, cut)));

        harness.fromClient(wrap(version, {query(version, 2, "SELECT * FROM system.peers_v2")}));
        const std::string rest =
            in_flight.substr(cut) +
            wrap(version, {result(version, 2, peersResultBody(version, "peers_v2", peersOfA()))});
        if (single_buffer) {
          EXPECT_EQ(Network::FilterStatus::StopIteration, harness.fromServer(rest));
        } else {
          harness.serverInPieces(rest, 1);
        }
        expected +=
            in_flight +
            wrap(version, {result(version, 2,
                                  peersResultBody(version, "peers_v2",
                                                  {{HostB, "10.1.0.2", "192.0.2.12", 9042},
                                                   {HostC, "10.1.0.3", "192.0.2.13", 9042}}))});
        EXPECT_TRUE(expected == harness.downstream_);
        EXPECT_EQ(1, harness.stats().topology_results_rewritten_.value());
        EXPECT_EQ(0, harness.closes_);

        // And back to passing through.
        harness.fromClient(wrap(version, {query(version, 3, "SELECT * FROM ks.t")}));
        const std::string after = wrap(version, {result(version, 3, voidResultBody())});
        EXPECT_EQ(Network::FilterStatus::Continue, harness.fromServer(after));
        EXPECT_TRUE(expected + after == harness.downstream_);
      }
    }
  }
}

// The frame in flight does not end in the buffer that follows the topology read: that buffer
// still passes through, and the filter takes over in a later one.
TEST(CqlTopologyTest, OwnershipWaitsForTheEndOfAResponseInFlight) {
  const uint8_t version = 4;
  FilterHarness harness(mirrored(addressPerNode().nodes_));
  harness.setUpstreamHost("10.0.0.1", 9042);
  std::string expected = handshake(harness, version);
  harness.fromClient(query(version, 1, "SELECT * FROM ks.t"));
  const std::string in_flight = result(version, 1, voidResultBody() + std::string(90000, 'r'));
  harness.fromServer(in_flight.substr(0, 30000));
  harness.fromClient(query(version, 2, "SELECT * FROM system.peers_v2"));
  EXPECT_EQ(Network::FilterStatus::Continue, harness.fromServer(in_flight.substr(30000, 30000)));
  EXPECT_EQ(Network::FilterStatus::StopIteration,
            harness.fromServer(in_flight.substr(60000) +
                               result(version, 2, peersResultBody(version, "peers_v2", {}))));
  expected += in_flight + result(version, 2, peersResultBody(version, "peers_v2", {}));
  EXPECT_TRUE(expected == harness.downstream_);
  EXPECT_EQ(0, harness.stats().topology_results_rewritten_.value());
}

// ---- prepared statements ----

// Drivers prepare a statement on one connection and execute it on others, which may be on other
// listeners. Connections of one configuration share what was prepared.
TEST(CqlTopologyTest, PreparedTopologyStatementAcrossConnections) {
  for (const uint8_t version : {uint8_t{4}, uint8_t{5}}) {
    // With SKIP_METADATA the rows come without column names; the filter has to remember them
    // from the PREPARED result.
    for (const bool with_metadata : {true, false}) {
      SCOPED_TRACE(static_cast<int>(version));
      SCOPED_TRACE(with_metadata ? "rows with metadata" : "rows without metadata");
      ConfigHolder config(mirrored(addressPerNode().nodes_));
      const std::string id = "0123456789abcdef";

      FilterHarness preparer(config);
      preparer.setUpstreamHost("10.0.0.1", 9042);
      std::string expected = handshake(preparer, version);
      preparer.fromClient(
          wrap(version, {legacyFrame(version, false, 1, OpPrepare,
                                     prepareBody(version, "SELECT * FROM system.peers_v2"))}));
      const std::string prepared =
          wrap(version, {result(version, 1, preparedResultBody(version, id, "peers_v2"))});
      preparer.fromServer(prepared);
      // The PREPARED result itself has nothing to rewrite.
      EXPECT_TRUE(expected + prepared == preparer.downstream_);

      // Another connection, to another node.
      FilterHarness executor(config);
      executor.setUpstreamHost("10.0.0.2", 9042);
      expected = handshake(executor, version);
      executor.fromClient(
          wrap(version, {legacyFrame(version, false, 7, OpExecute, executeBody(version, id))}));
      const std::vector<PeerRow> peers_of_b = {{HostA, "10.1.0.1", "10.0.0.1", 9042},
                                               {HostC, "10.1.0.3", "10.0.0.3", 9042}};
      EXPECT_EQ(
          Network::FilterStatus::StopIteration,
          executor.fromServer(wrap(
              version, {result(version, 7,
                               peersResultBody(version, "peers_v2", peers_of_b, with_metadata))})));
      expected += wrap(version, {result(version, 7,
                                        peersResultBody(version, "peers_v2",
                                                        {{HostA, "10.1.0.1", "192.0.2.11", 9042},
                                                         {HostC, "10.1.0.3", "192.0.2.13", 9042}},
                                                        with_metadata))});
      EXPECT_TRUE(expected == executor.downstream_);
      EXPECT_EQ(1, executor.stats().topology_results_rewritten_.value());

      // An EXECUTE of some other statement stays on the fast path.
      executor.fromClient(wrap(version, {legacyFrame(version, false, 8, OpExecute,
                                                     executeBody(version, "another-statement"))}));
      const std::string other = wrap(version, {result(version, 8, voidResultBody())});
      EXPECT_EQ(Network::FilterStatus::Continue, executor.fromServer(other));
      EXPECT_TRUE(expected + other == executor.downstream_);
    }
  }
}

// ---- failures ----

// A topology result the filter cannot read must not reach the client: it may carry addresses
// the client cannot use. The request fails with an error; the connection and the other
// requests on it are unaffected.
TEST(CqlTopologyTest, UnreadableTopologyResultBecomesAnError) {
  for (const uint8_t version : {uint8_t{4}, uint8_t{5}}) {
    SCOPED_TRACE(static_cast<int>(version));
    FilterHarness harness(mirrored(addressPerNode().nodes_));
    harness.setUpstreamHost("10.0.0.1", 9042);
    std::string expected = handshake(harness, version);
    harness.fromClient(wrap(version, {query(version, 1, "SELECT * FROM system.peers_v2"),
                                      query(version, 2, "SELECT * FROM ks.t")}));
    // A Rows result that ends in the middle of its metadata, and the answer to the other
    // request behind it in the same buffer.
    const std::string broken = peersResultBody(version, "peers_v2", peersOfA()).substr(0, 20);
    const std::string other = result(version, 2, voidResultBody());
    harness.fromServer(wrap(version, {result(version, 1, broken), other}));

    expected += wrap(
        version,
        {legacyFrame(version, true, 1, OpError,
                     errorBody(version, 0x0000,
                               "cql_proxy: a topology result could not be rewritten: cannot parse "
                               "a topology result")),
         other});
    EXPECT_TRUE(expected == harness.downstream_);
    EXPECT_EQ(1, harness.stats().topology_rewrite_failed_.value());
    EXPECT_EQ(0, harness.stats().topology_results_rewritten_.value());
    EXPECT_EQ(0, harness.closes_);

    // The connection is as good as before.
    harness.fromClient(wrap(version, {query(version, 3, "SELECT * FROM system.peers_v2")}));
    harness.fromServer(
        wrap(version, {result(version, 3, peersResultBody(version, "peers_v2", peersOfA()))}));
    EXPECT_EQ(1, harness.stats().topology_results_rewritten_.value());
  }
}

// The filter follows a bounded number of topology reads per connection. One more cannot be
// followed, its result could not be rewritten, and the request cannot be held back because the
// request stream is not the filter's: the connection is closed.
TEST(CqlTopologyTest, TooManyTopologyReadsInFlightCloseTheConnection) {
  const uint8_t version = 4;
  FilterHarness harness(mirrored(addressPerNode().nodes_));
  handshake(harness, version);
  std::string forwarded = harness.upstream_;
  for (int16_t stream = 1; stream <= 256; stream++) {
    const std::string read = query(version, stream, "SELECT * FROM system.peers_v2");
    EXPECT_EQ(Network::FilterStatus::Continue, harness.fromClient(read));
    forwarded += read;
  }
  EXPECT_EQ(0, harness.closes_);
  EXPECT_EQ(Network::FilterStatus::StopIteration,
            harness.fromClient(query(version, 257, "SELECT * FROM system.peers_v2")));
  EXPECT_EQ(1, harness.closes_);
  EXPECT_EQ("cql_proxy_topology_overflow", harness.termination_details_);
  EXPECT_EQ(1, harness.stats().topology_request_overflow_.value());
  EXPECT_EQ(0, harness.stats().decoder_error_.value());
  // The request that went over the limit was not forwarded, and nothing is after it.
  EXPECT_TRUE(forwarded == harness.upstream_);
  EXPECT_EQ(Network::FilterStatus::StopIteration,
            harness.fromServer(result(version, 1, peersResultBody(version, "peers_v2", {}))));
  EXPECT_EQ(1, harness.closes_);
}

// ---- configuration ----

TEST(CqlTopologyTest, SnapshotValidation) {
  std::string error;
  const std::shared_ptr<const cql::topology::TopologySnapshot> per_address =
      makeTopologySnapshot(ContactAddress, ContactPort, addressPerNode().nodes_, error);
  ASSERT_TRUE(per_address != nullptr) << error;
  EXPECT_TRUE(per_address->addressPerNode());
  EXPECT_TRUE(per_address->allOnContactPort());
  // The node advertised at an endpoint can be found by it.
  const auto node_b = findNodeByAdvertisedEndpoint(*per_address, "192.0.2.12", 9042);
  ASSERT_TRUE(node_b.has_value());
  EXPECT_EQ(HostB, node_b->toString());
  EXPECT_FALSE(findNodeByAdvertisedEndpoint(*per_address, "192.0.2.12", 9043).has_value());
  EXPECT_FALSE(findNodeByAdvertisedEndpoint(*per_address, ContactAddress, 9042).has_value());
  EXPECT_FALSE(findNodeByAdvertisedEndpoint(*per_address, "not an address", 9042).has_value());

  // A port per node on the contact address is accepted and reported: gocql and the Node.js
  // driver cannot use it.
  const std::shared_ptr<const cql::topology::TopologySnapshot> per_port =
      makeTopologySnapshot(ContactAddress, ContactPort, portPerNode().nodes_, error);
  ASSERT_TRUE(per_port != nullptr) << error;
  EXPECT_FALSE(per_port->addressPerNode());
  EXPECT_FALSE(per_port->allOnContactPort());
  const auto node_c = findNodeByAdvertisedEndpoint(*per_port, ContactAddress, 19003);
  ASSERT_TRUE(node_c.has_value());
  EXPECT_EQ(HostC, node_c->toString());

  // IPv6, and a node without a native address.
  EXPECT_TRUE(makeTopologySnapshot("2001:db8::10", ContactPort,
                                   {{HostA, "2001:db8::11", 9042, "2001:db8:1::1", 0},
                                    {HostB, "2001:db8::12", 9042, "", 0}},
                                   error) != nullptr);
  // A node may use the contact port on its own address, or the contact address on its own port.
  EXPECT_TRUE(makeTopologySnapshot(ContactAddress, ContactPort,
                                   {{HostA, "192.0.2.11", ContactPort, "", 0},
                                    {HostB, ContactAddress, 19002, "", 0}},
                                   error) != nullptr);

  struct Case {
    const char* what_;
    const char* contact_address_;
    uint32_t contact_port_;
    std::vector<TopologyNode> nodes_;
    const char* error_;
  };
  const std::vector<TopologyNode> nodes = addressPerNode().nodes_;
  const Case cases[] = {
      {"host name as contact address", "cassandra.example.com", ContactPort, nodes,
       "contact_address"},
      {"no contact address", "", ContactPort, nodes, "contact_address"},
      {"unspecified contact address", "0.0.0.0", ContactPort, nodes, "contact_address"},
      {"no contact port", ContactAddress, 0, nodes, "contact_port"},
      {"contact port too large", ContactAddress, 70000, nodes, "contact_port"},
      {"no nodes", ContactAddress, ContactPort, {}, "no nodes"},
      {"bad host_id",
       ContactAddress,
       ContactPort,
       {{"not-a-uuid", "192.0.2.11", 9042, "", 0}},
       "is not a UUID"},
      {"host_id twice",
       ContactAddress,
       ContactPort,
       {{HostA, "192.0.2.11", 9042, "", 0}, {HostA, "192.0.2.12", 9042, "", 0}},
       "listed twice"},
      {"no node address",
       ContactAddress,
       ContactPort,
       {{HostA, "", 9042, "", 0}},
       "is not an IPv4 or IPv6 address"},
      {"host name as node address",
       ContactAddress,
       ContactPort,
       {{HostA, "node-a.example.com", 9042, "", 0}},
       "is not an IPv4 or IPv6 address"},
      {"node port 0",
       ContactAddress,
       ContactPort,
       {{HostA, "192.0.2.11", 0, "", 0}},
       "port must be between"},
      {"node port too large",
       ContactAddress,
       ContactPort,
       {{HostA, "192.0.2.11", 65536, "", 0}},
       "port must be between"},
      // PLAN.md section 4.4: the Java driver drops a peer whose address and port equal its
      // control connection's.
      {"node at the contact endpoint",
       ContactAddress,
       ContactPort,
       {{HostA, ContactAddress, ContactPort, "", 0}},
       "is the contact endpoint"},
      // Drivers key hosts by endpoint.
      {"two nodes at one endpoint",
       ContactAddress,
       ContactPort,
       {{HostA, "192.0.2.11", 9042, "", 0}, {HostB, "192.0.2.11", 9042, "", 0}},
       "more than one node"},
      {"two spellings of one endpoint",
       "2001:db8::10",
       ContactPort,
       {{HostA, "2001:db8::11", 9042, "", 0}, {HostB, "2001:DB8:0::11", 9042, "", 0}},
       "more than one node"},
      {"bad native address",
       ContactAddress,
       ContactPort,
       {{HostA, "192.0.2.11", 9042, "node-a", 9042}},
       "native_address"},
      {"native port without address",
       ContactAddress,
       ContactPort,
       {{HostA, "192.0.2.11", 9042, "", 9042}},
       "native_port is set without"},
      {"native port too large",
       ContactAddress,
       ContactPort,
       {{HostA, "192.0.2.11", 9042, "10.0.0.1", 65536}},
       "native_port must be"},
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.what_);
    error.clear();
    EXPECT_TRUE(makeTopologySnapshot(c.contact_address_, c.contact_port_, c.nodes_, error) ==
                nullptr);
    EXPECT_TRUE(error.find(c.error_) != std::string::npos) << error;
  }
}

// ---- captured driver connections ----

// How the nodes of a captured connection's cluster are advertised.
enum class CapturedLayout {
  // An address per node, all on the contact port.
  Addresses,
  // The same, with the node at 172.30.42.13 left out of the configuration.
  AddressesOneHidden,
  // One address, a port per node.
  Ports,
};

// The two clusters the captures were taken from (the test bed was rebuilt in between, which
// gave its nodes new host ids). The nodes listen on 172.30.42.11 to .13, port 9042.
std::vector<TopologyNode> capturedCluster(bool rebuilt, CapturedLayout layout) {
  const char* const first[] = {"ad553b7d-3a10-47be-a6ee-56903cd4e949",
                               "551e9fd7-9981-4546-ad8d-de97861b5f4e",
                               "429e3868-fca7-44d0-93fa-6a8700ef15f3"};
  const char* const second[] = {"cbdb6f16-e759-4b1d-8cac-5c0513964d9a",
                                "92d54e83-b2fd-4a95-9f95-4ce7542c9ee6",
                                "fafdfaff-fb57-4ce7-8de0-e13808e9b4f0"};
  std::vector<TopologyNode> nodes;
  for (uint32_t i = 0; i < 3; i++) {
    TopologyNode node;
    node.host_id_ = rebuilt ? second[i] : first[i];
    if (layout == CapturedLayout::Ports) {
      node.address_ = ContactAddress;
      node.port_ = 19011 + i;
    } else {
      node.address_ = "192.0.2.1" + std::to_string(i + 1);
      node.port_ = ContactPort;
    }
    node.native_address_ = "172.30.42.1" + std::to_string(i + 1);
    node.native_port_ = 9042;
    nodes.push_back(node);
  }
  if (layout == CapturedLayout::AddressesOneHidden) {
    nodes.pop_back();
  }
  return nodes;
}

struct MirroredCase {
  // Directory and connection below test/fixtures.
  const char* name_;
  // Captured from the rebuilt cluster.
  bool rebuilt_;
  // The node the driver was connected to, from the capture's manifest.
  const char* upstream_;
  // With all three nodes configured, in either layout:
  uint64_t results_rewritten_;
  bool legacy_peers_only_;
  // Rows of system.peers and system.peers_v2 the client receives.
  uint64_t peer_rows_;
  // With the node at 172.30.42.13 left out of the configuration:
  uint64_t hidden_results_rewritten_;
  uint64_t hidden_rows_dropped_;
  uint64_t hidden_local_unmapped_;
  uint64_t hidden_peer_rows_;
  // With a port per node: results of the legacy system.peers, which cannot carry the ports.
  uint64_t port_not_conveyed_;
};

// Numbers from running the captures through the session outside Envoy.
const MirroredCase MirroredCases[] = {
    // No topology read at all: a pool connection.
    {"gocql-v4/conn05", false, "172.30.42.13", 0, false, 0, 0, 0, 0, 0, 0},
    // Pool connections that read system.peers_v2 now and then. They were connected to the node
    // that the second configuration hides, so their own system.local cannot be mapped then.
    {"gocql-v4/conn02", false, "172.30.42.13", 10, false, 20, 10, 0, 10, 20, 0},
    {"gocql-v5/conn03", false, "172.30.42.13", 10, false, 20, 10, 0, 10, 20, 0},
    // Bodies compressed with LZ4 and snappy.
    {"gocql-v4-lz4/conn01", false, "172.30.42.11", 11, false, 22, 11, 11, 0, 11, 0},
    {"gocql-v4-snappy/conn04", false, "172.30.42.11", 4, false, 4, 4, 2, 0, 2, 1},
    // Control connections: REGISTER, system.local, system.peers_v2 and the legacy system.peers.
    {"gocql-v5/conn00", false, "172.30.42.11", 7, false, 10, 7, 5, 0, 5, 4},
    {"java-negotiate/conn02", false, "172.30.42.11", 3, false, 4, 3, 2, 0, 2, 1},
    // LZ4 segments.
    {"java-v5-lz4/conn04", false, "172.30.42.11", 3, false, 4, 3, 2, 0, 2, 1},
    // The Node driver reads only the legacy system.peers.
    {"node-negotiate/conn01", true, "172.30.42.11", 2, true, 2, 2, 1, 0, 1, 1},
    {"gocql-v5-contact-alias/conn01", true, "172.30.42.11", 4, false, 4, 4, 2, 0, 2, 1},
    // Connected through an address that is not a node's own: the node is learned from its
    // system.local row.
    {"gocql-v5-contact-alias/conn00", true, "172.30.42.50", 4, false, 4, 4, 2, 0, 2, 1},
};

TEST(CqlTopologyTest, CapturedConnections) {
  for (const MirroredCase& expected : MirroredCases) {
    const std::string request = readFixture(std::string(expected.name_) + ".request.bin");
    const std::string response = readFixture(std::string(expected.name_) + ".response.bin");
    CapturedConnection capture;
    ASSERT_TRUE(capture.load(request, response)) << capture.error();
    TopologyView original;
    std::string error;
    ASSERT_TRUE(readTopology(request, response, original, error)) << error;

    const std::vector<ReplayUnit> lockstep = capture.lockstep();
    const std::vector<ReplayUnit> pipelined = capture.pipelined();
    const std::vector<std::pair<std::string, std::vector<ReplayUnit>>> chunkings = {
        {"one frame or segment per buffer", lockstep},
        {"one byte per buffer", splitUnits(lockstep, 1)},
        {"7 bytes per buffer", splitUnits(lockstep, 7)},
        {"1000 bytes per buffer", splitUnits(lockstep, 1000)},
        {"many frames per buffer", pipelined},
        {"4096 bytes per buffer", splitUnits(pipelined, 4096)},
    };
    const std::pair<CapturedLayout, const char*> layouts[] = {
        {CapturedLayout::Addresses, "an address per node"},
        {CapturedLayout::AddressesOneHidden, "an address per node, one node hidden"},
        {CapturedLayout::Ports, "a port per node"},
    };
    for (const auto& layout : layouts) {
      const bool hidden = layout.first == CapturedLayout::AddressesOneHidden;
      const std::vector<TopologyNode> nodes = capturedCluster(expected.rebuilt_, layout.first);
      // Where each configured node has to appear.
      std::map<std::string, std::pair<std::string, int32_t>> endpoint_of;
      for (const TopologyNode& node : nodes) {
        endpoint_of[node.host_id_] = {node.address_, static_cast<int32_t>(node.port_)};
      }
      const std::string hidden_host =
          capturedCluster(expected.rebuilt_, CapturedLayout::Addresses).back().host_id_;

      for (const auto& chunking : chunkings) {
        SCOPED_TRACE(expected.name_);
        SCOPED_TRACE(layout.second);
        SCOPED_TRACE(chunking.first);
        FilterHarness harness(mirrored(nodes));
        harness.setUpstreamHost(expected.upstream_, 9042);
        harness.replay(chunking.second);

        ASSERT_EQ(0, harness.closes_);
        // Requests are never touched.
        EXPECT_TRUE(request == harness.upstream_);
        TopologyView seen;
        ASSERT_TRUE(readTopology(harness.upstream_, harness.downstream_, seen, error)) << error;
        // Nothing was lost and nothing failed.
        EXPECT_EQ(original.response_frames_, seen.response_frames_);
        EXPECT_EQ(original.server_errors_, seen.server_errors_);

        uint64_t peer_rows = 0;
        for (const AdvertisedNode& node : seen.nodes_) {
          SCOPED_TRACE(node.table_);
          SCOPED_TRACE(node.host_id_);
          if (node.table_ != "local") {
            peer_rows++;
            EXPECT_TRUE(!hidden || node.host_id_ != hidden_host);
          }
          const auto endpoint = endpoint_of.find(node.host_id_);
          if (endpoint != endpoint_of.end()) {
            // A configured node appears at its advertised address and port, in every table.
            if (!node.address_.empty()) {
              EXPECT_EQ(endpoint->second.first, node.address_);
            }
            if (node.port_ >= 0) {
              EXPECT_EQ(endpoint->second.second, node.port_);
            }
          } else if (!node.address_.empty()) {
            // A row that does not say which node it is about (no host_id selected), or the
            // system.local row of the hidden node: never a real address.
            EXPECT_EQ("192.0.2.", node.address_.substr(0, 8));
          }
        }
        // None of the captures has node events.
        EXPECT_EQ(0, seen.events_.size());

        const CqlProxyStats& stats = harness.stats();
        EXPECT_EQ(hidden ? expected.hidden_peer_rows_ : expected.peer_rows_, peer_rows);
        EXPECT_EQ(hidden ? expected.hidden_results_rewritten_ : expected.results_rewritten_,
                  stats.topology_results_rewritten_.value());
        EXPECT_EQ(hidden ? expected.hidden_rows_dropped_ : 0,
                  stats.topology_rows_dropped_hidden_.value());
        EXPECT_EQ(hidden ? expected.hidden_local_unmapped_ : 0,
                  stats.topology_local_unmapped_.value());
        // An address can be conveyed by the legacy table, a port cannot.
        EXPECT_EQ(layout.first == CapturedLayout::Ports ? expected.port_not_conveyed_ : 0,
                  stats.topology_port_not_conveyed_.value());
        if (!hidden) {
          EXPECT_EQ(expected.legacy_peers_only_, harness.session().legacyPeersOnly());
          EXPECT_EQ(expected.legacy_peers_only_ && layout.first == CapturedLayout::Ports,
                    harness.session().legacyClientMissesNodes());
        }
        EXPECT_EQ(0, stats.topology_rows_dropped_unknown_.value());
        EXPECT_EQ(0, stats.topology_rewrite_failed_.value());
        EXPECT_EQ(0, stats.topology_request_overflow_.value());
        EXPECT_EQ(0, stats.decoder_error_.value());
        if (expected.results_rewritten_ == 0) {
          // A connection without topology traffic is never taken over.
          EXPECT_EQ(0, harness.stopped_);
          EXPECT_TRUE(response == harness.downstream_);
        }
      }
    }
  }
}

} // namespace
} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
