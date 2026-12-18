#include <string>
#include <vector>

#include "envoy/config/bootstrap/v3/bootstrap.pb.h"
#include "envoy/config/cluster/v3/cluster.pb.h"
#include "envoy/config/core/v3/config_source.pb.h"
#include "envoy/config/core/v3/health_check.pb.h"
#include "envoy/config/endpoint/v3/endpoint.pb.h"

#include "test/config/utility.h"
#include "test/test_common/environment.h"
#include "test/test_common/network_utility.h"
#include "test/test_common/utility.h"

#include "contrib/cql_proxy/filters/network/test/cql_integration.h"
#include "contrib/cql_proxy/filters/network/test/cql_test_utils.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {
namespace {

// The node map comes from the endpoints of an EDS cluster, delivered from a file as a control
// plane on any platform would deliver them. Endpoints are added, removed and marked unhealthy
// while a client is connected; the client is told by the filter, and what it reads from the
// system tables follows.

constexpr uint8_t OpStartup = 0x01;
constexpr uint8_t OpReady = 0x02;
constexpr uint8_t OpQuery = 0x07;
constexpr uint8_t OpResult = 0x08;
constexpr uint8_t OpRegister = 0x0B;
constexpr uint8_t OpEvent = 0x0C;

const char HostA[] = "11111111-1111-1111-1111-111111111111";
const char HostB[] = "22222222-2222-2222-2222-222222222222";
const char HostC[] = "33333333-3333-3333-3333-333333333333";

// A fake upstream in the role of a Cassandra node.
struct Node {
  uint32_t upstream_;
  const char* host_id_;
  const char* advertised_;
  bool healthy_;
};

class CqlDiscoveryIntegrationTest : public testing::Test, public CqlIntegrationTestBase {
public:
  CqlDiscoveryIntegrationTest() : CqlIntegrationTestBase(Network::Address::IpVersion::v4) {}

  void SetUp() override {
    setUpstreamCount(3);
    config_helper_.addConfigModifier([this](envoy::config::bootstrap::v3::Bootstrap& bootstrap) {
      auto* cluster = bootstrap.mutable_static_resources()->mutable_clusters(0);
      cluster->clear_load_assignment();
      cluster->set_type(envoy::config::cluster::v3::Cluster::EDS);
      auto* eds_config = cluster->mutable_eds_cluster_config()->mutable_eds_config();
      eds_config->set_resource_api_version(envoy::config::core::v3::ApiVersion::V3);
      eds_config->mutable_path_config_source()->set_path(eds_helper_.edsPath());
      // A health change reaches the threads at once, not merged with the next one.
      cluster->mutable_common_lb_config()->mutable_update_merge_window()->set_seconds(0);
      // No connection to a node that is known to be down.
      cluster->mutable_common_lb_config()->mutable_healthy_panic_threshold()->set_value(0);
    });
    config_helper_.skipPortUsageValidation();
    // The cluster starts without endpoints: the node map starts empty.
    eds_helper_.setEds({assignment({})});
    initializeFilter(R"EOF(
  topology:
    mode: MIRRORED
    contact_address: 192.0.2.10
    contact_port: 9042
    cluster: cluster_0
    endpoint_metadata: {}
    node_events:
      delay: 0.01s
)EOF");
  }

  uint32_t nodePort(uint32_t upstream) {
    return fake_upstreams_[upstream]->localAddress()->ip()->port();
  }

  envoy::config::endpoint::v3::ClusterLoadAssignment assignment(const std::vector<Node>& nodes) {
    envoy::config::endpoint::v3::ClusterLoadAssignment out;
    out.set_cluster_name("cluster_0");
    auto* locality = out.add_endpoints();
    for (const Node& node : nodes) {
      auto* endpoint = locality->add_lb_endpoints();
      setUpstreamAddress(node.upstream_, *endpoint);
      if (!node.healthy_) {
        endpoint->set_health_status(envoy::config::core::v3::UNHEALTHY);
      }
      auto& fields = *(*endpoint->mutable_metadata()
                            ->mutable_filter_metadata())["envoy.filters.network.cql_proxy"]
                          .mutable_fields();
      fields["host_id"].set_string_value(node.host_id_);
      fields["advertised_address"].set_string_value(node.advertised_);
    }
    return out;
  }

  // Delivers the endpoints and waits until the node map has them.
  void setNodes(const std::vector<Node>& nodes) {
    eds_helper_.setEdsAndWait({assignment(nodes)}, *test_server_);
    uint64_t unhealthy = 0;
    for (const Node& node : nodes) {
      unhealthy += node.healthy_ ? 0 : 1;
    }
    test_server_->waitForGauge("cql_topology.cluster_0.nodes", testing::Eq(nodes.size()));
    test_server_->waitForGauge("cql_topology.cluster_0.nodes_unhealthy", testing::Eq(unhealthy));
  }

  static std::string event(const std::string& type, const std::string& change,
                           const std::string& address, int32_t port) {
    return legacyFrame(4, true, -1, OpEvent, nodeEventBody(type, change, address, port));
  }

  EdsHelper eds_helper_;
};

TEST_F(CqlDiscoveryIntegrationTest, EndpointsAreTheNodesAndClientsHearOfChanges) {
  const std::string loopback = Network::Test::getLoopbackAddressString(version_);
  EXPECT_EQ(0, test_server_->gauge("cql_topology.cluster_0.nodes")->value());

  // Two nodes; B is not healthy yet, so the client's connection goes to A.
  setNodes({{0, HostA, "192.0.2.11", true}, {1, HostB, "192.0.2.12", false}});
  connect();
  roundTrip(legacyFrame(4, false, 0, OpStartup, startupBody("A driver")),
            legacyFrame(4, true, 0, OpReady, ""));
  roundTrip(legacyFrame(4, false, 1, OpRegister, registerBody()),
            legacyFrame(4, true, 1, OpReady, ""));

  // What the client reads is what the endpoints say: A's own row with A's advertised address,
  // B at B's.
  const std::string read_local =
      legacyFrame(4, false, 2, OpQuery, queryBody(4, "SELECT * FROM system.local"));
  clientSends(read_local);
  serverReceives(read_local);
  serverSends(legacyFrame(4, true, 2, OpResult,
                          peersResultBody(4, "local", {{HostA, "10.1.0.1", loopback, 9042}})));
  clientReceives(
      legacyFrame(4, true, 2, OpResult,
                  peersResultBody(4, "local", {{HostA, "10.1.0.1", "192.0.2.11", 9042}})));

  // B becomes healthy. It was never announced: the client learns of it as a new node.
  setNodes({{0, HostA, "192.0.2.11", true}, {1, HostB, "192.0.2.12", true}});
  clientReceives(event("TOPOLOGY_CHANGE", "NEW_NODE", "192.0.2.12", 9042));

  // B fails: the client is told without waiting for Cassandra.
  setNodes({{0, HostA, "192.0.2.11", true}, {1, HostB, "192.0.2.12", false}});
  clientReceives(event("STATUS_CHANGE", "DOWN", "192.0.2.12", 9042));
  // When Cassandra says the same later, the client does not hear it twice. The schema event
  // behind it shows that nothing else was held back.
  serverSends(event("STATUS_CHANGE", "DOWN", loopback, static_cast<int32_t>(nodePort(1))));
  const std::string schema_event = legacyFrame(4, true, -1, OpEvent, schemaEventBody("ks2"));
  serverSends(schema_event);
  clientReceives(schema_event);

  // B recovers.
  setNodes({{0, HostA, "192.0.2.11", true}, {1, HostB, "192.0.2.12", true}});
  clientReceives(event("STATUS_CHANGE", "UP", "192.0.2.12", 9042));

  // B leaves the cluster and C joins it.
  setNodes({{0, HostA, "192.0.2.11", true}, {2, HostC, "192.0.2.13", true}});
  clientReceives(event("TOPOLOGY_CHANGE", "REMOVED_NODE", "192.0.2.12", 9042) +
                 event("TOPOLOGY_CHANGE", "NEW_NODE", "192.0.2.13", 9042));

  // The system tables follow: B's row is gone, C is at its advertised address.
  const std::string read_peers =
      legacyFrame(4, false, 3, OpQuery, queryBody(4, "SELECT * FROM system.peers_v2"));
  clientSends(read_peers);
  serverReceives(read_peers);
  serverSends(legacyFrame(
      4, true, 3, OpResult,
      peersResultBody(4, "peers_v2",
                      {{HostB, "10.1.0.2", loopback, static_cast<int32_t>(nodePort(1))},
                       {HostC, "10.1.0.3", loopback, static_cast<int32_t>(nodePort(2))}})));
  clientReceives(
      legacyFrame(4, true, 3, OpResult,
                  peersResultBody(4, "peers_v2", {{HostC, "10.1.0.3", "192.0.2.13", 9042}})));

  disconnect();
  EXPECT_EQ(5, counterValue("cql.cql_stats.topology_events_synthesized"));
  EXPECT_EQ(1, counterValue("cql.cql_stats.topology_events_suppressed"));
  EXPECT_EQ(0, counterValue("cql_topology.cluster_0.update_rejected"));
  EXPECT_LE(3, counterValue("cql_topology.cluster_0.snapshot_updated"));
}

// A set of endpoints that makes no usable map is not applied.
TEST_F(CqlDiscoveryIntegrationTest, AnUnusableSetOfEndpointsIsNotApplied) {
  // B is not healthy, so that the client's connection goes to A.
  setNodes({{0, HostA, "192.0.2.11", true}, {1, HostB, "192.0.2.12", false}});
  // Two endpoints that claim one advertised address.
  eds_helper_.setEdsAndWait({assignment({{0, HostA, "192.0.2.11", true},
                                         {1, HostB, "192.0.2.12", false},
                                         {2, HostC, "192.0.2.12", false}})},
                            *test_server_);
  test_server_->waitForCounter("cql_topology.cluster_0.update_rejected", testing::Ge(1));
  EXPECT_EQ(2, test_server_->gauge("cql_topology.cluster_0.nodes")->value());

  // Clients still read the last map that made sense.
  connect();
  roundTrip(legacyFrame(4, false, 0, OpStartup, startupBody("A driver")),
            legacyFrame(4, true, 0, OpReady, ""));
  const std::string loopback = Network::Test::getLoopbackAddressString(version_);
  const std::string read_peers =
      legacyFrame(4, false, 1, OpQuery, queryBody(4, "SELECT * FROM system.peers_v2"));
  clientSends(read_peers);
  serverReceives(read_peers);
  serverSends(legacyFrame(
      4, true, 1, OpResult,
      peersResultBody(4, "peers_v2",
                      {{HostB, "10.1.0.2", loopback, static_cast<int32_t>(nodePort(1))},
                       {HostC, "10.1.0.3", loopback, static_cast<int32_t>(nodePort(2))}})));
  clientReceives(
      legacyFrame(4, true, 1, OpResult,
                  peersResultBody(4, "peers_v2", {{HostB, "10.1.0.2", "192.0.2.12", 9042}})));
  disconnect();
}

} // namespace
} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
