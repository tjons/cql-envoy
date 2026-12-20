#include <memory>
#include <string>
#include <vector>

#include "envoy/config/core/v3/base.pb.h"
#include "envoy/registry/registry.h"

#include "source/common/buffer/buffer_impl.h"

#include "test/common/upstream/utility.h"
#include "test/mocks/network/mocks.h"
#include "test/mocks/server/factory_context.h"
#include "test/mocks/upstream/cluster_manager.h"
#include "test/test_common/utility.h"

#include "contrib/cql_proxy/filters/network/source/config.h"
#include "contrib/cql_proxy/filters/network/source/cql_filter.h"
#include "contrib/cql_proxy/filters/network/test/cql_test_utils.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"

using testing::_;
using testing::NiceMock;
using testing::StrictMock;

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {
namespace {

using ProtoConfig = envoy::extensions::filters::network::cql_proxy::v3alpha::CqlProxy;

// Runs the factory and returns the filter it adds to a connection.
std::shared_ptr<CqlFilter> createFilter(const std::string& yaml,
                                        Server::Configuration::MockFactoryContext& context) {
  ProtoConfig config;
  TestUtility::loadFromYamlAndValidate(yaml, config);
  CqlProxyConfigFactory factory;
  auto result = factory.createFilterFactoryFromProto(config, context);
  EXPECT_TRUE(result.ok()) << result.status();
  if (!result.ok()) {
    return nullptr;
  }
  StrictMock<Network::MockFilterManager> manager;
  Network::FilterSharedPtr added;
  EXPECT_CALL(manager, addFilter(_)).WillOnce([&](Network::FilterSharedPtr filter) {
    added = std::move(filter);
  });
  (*result)(manager);
  return std::dynamic_pointer_cast<CqlFilter>(added);
}

TEST(CqlProxyConfigTest, Name) {
  CqlProxyConfigFactory factory;
  EXPECT_EQ("envoy.filters.network.cql_proxy", factory.name());
  EXPECT_NE(
      nullptr,
      Registry::FactoryRegistry<Server::Configuration::NamedNetworkFilterConfigFactory>::getFactory(
          "envoy.filters.network.cql_proxy"));
}

TEST(CqlProxyConfigTest, NotTerminal) {
  NiceMock<Server::Configuration::MockFactoryContext> context;
  CqlProxyConfigFactory factory;
  ProtoConfig config;
  config.set_stat_prefix("test");
  EXPECT_FALSE(factory.isTerminalFilterByProto(config, context.serverFactoryContext()));
}

TEST(CqlProxyConfigTest, MinimalConfig) {
  NiceMock<Server::Configuration::MockFactoryContext> context;
  std::shared_ptr<CqlFilter> filter = createFilter("stat_prefix: test", context);
  ASSERT_NE(nullptr, filter);
  // Nothing is owned by default: the filter only observes.
  EXPECT_FALSE(filter->session().ownsRequests());
  EXPECT_FALSE(filter->session().ownsResponses());
  EXPECT_EQ(0, filter->stats().cx_total_.value());
  // The stats live under cql.<stat_prefix>.
  EXPECT_NE(nullptr, TestUtility::findCounter(context.store_, "cql.test.cx_total"));
}

TEST(CqlProxyConfigTest, MaxFrameSize) {
  NiceMock<Server::Configuration::MockFactoryContext> context;
  std::shared_ptr<CqlFilter> filter = createFilter(R"EOF(
stat_prefix: test
max_frame_size: 16
)EOF",
                                                   context);
  ASSERT_NE(nullptr, filter);
  NiceMock<Network::MockReadFilterCallbacks> read_callbacks;
  NiceMock<Network::MockWriteFilterCallbacks> write_callbacks;
  filter->initializeReadFilterCallbacks(read_callbacks);
  filter->initializeWriteFilterCallbacks(write_callbacks);
  EXPECT_CALL(read_callbacks.connection_, close(Network::ConnectionCloseType::NoFlush));
  // A QUERY header announcing more than 16 bytes of body.
  Buffer::OwnedImpl data(legacyFrame(4, false, 1, 0x07, queryBody(4, "SELECT * FROM ks.table")));
  EXPECT_EQ(Network::FilterStatus::StopIteration, filter->onData(data, false));
  EXPECT_EQ(0, data.length());
  EXPECT_EQ(1, filter->stats().decoder_error_request_.value());
}

// Access loggers are made by Envoy's factory with the filter's commands added, and they get one
// entry per request.
TEST(CqlProxyConfigTest, AccessLog) {
  NiceMock<Server::Configuration::MockFactoryContext> context;
  std::vector<std::string> written;
  ON_CALL(*context.server_factory_context_.access_log_manager_.file_, write(_))
      .WillByDefault([&](absl::string_view data) { written.emplace_back(data); });
  std::shared_ptr<CqlFilter> filter = createFilter(R"EOF(
stat_prefix: test
max_tracked_requests: 1
access_log:
- name: envoy.access_loggers.file
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog
    path: /dev/null
    log_format:
      text_format_source:
        inline_string: "%CQL_OPCODE% %CQL_STREAM% %CQL_CONSISTENCY% %CQL_ERROR_NAME% %BYTES_RECEIVED%\n"
access_log_options:
  errors_only: true
)EOF",
                                                   context);
  ASSERT_NE(nullptr, filter);
  NiceMock<Network::MockReadFilterCallbacks> read_callbacks;
  NiceMock<Network::MockWriteFilterCallbacks> write_callbacks;
  filter->initializeReadFilterCallbacks(read_callbacks);
  filter->initializeWriteFilterCallbacks(write_callbacks);

  // Two requests in one buffer: only one is followed.
  Buffer::OwnedImpl requests(legacyFrame(4, false, 1, 0x07, queryBody(4, "SELECT 1")) +
                             legacyFrame(4, false, 2, 0x07, queryBody(4, "SELECT 2")));
  EXPECT_EQ(Network::FilterStatus::Continue, filter->onData(requests, false));
  EXPECT_EQ(1, filter->stats().request_untracked_.value());
  // A result, which errors_only keeps out of the log, and then an error on the same stream.
  Buffer::OwnedImpl result(legacyFrame(4, true, 1, 0x08, voidResultBody()));
  EXPECT_EQ(Network::FilterStatus::Continue, filter->onWrite(result, false));
  EXPECT_EQ(0, written.size());
  Buffer::OwnedImpl again(legacyFrame(4, false, 1, 0x07, queryBody(4, "SELECT 1")));
  EXPECT_EQ(Network::FilterStatus::Continue, filter->onData(again, false));
  Buffer::OwnedImpl error(legacyFrame(4, true, 1, 0x00, errorBody(4, 0x1001, "overloaded")));
  EXPECT_EQ(Network::FilterStatus::Continue, filter->onWrite(error, false));
  ASSERT_EQ(1, written.size());
  // The consistency level is read from requests because there is a logger.
  // %BYTES_RECEIVED% is Envoy's own command and reads the connection.
  EXPECT_EQ("QUERY 1 ONE Overloaded 0\n", written[0]);
}

// A format with a command nobody knows is refused when the configuration is loaded.
TEST(CqlProxyConfigTest, AccessLogWithUnknownCommand) {
  NiceMock<Server::Configuration::MockFactoryContext> context;
  ProtoConfig config;
  TestUtility::loadFromYamlAndValidate(R"EOF(
stat_prefix: test
access_log:
- name: envoy.access_loggers.file
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog
    path: /dev/null
    log_format:
      text_format_source:
        inline_string: "%CQL_QUERY_TEXT%"
)EOF",
                                       config);
  CqlProxyConfigFactory factory;
  EXPECT_THROW(
      {
        auto result = factory.createFilterFactoryFromProto(config, context);
        EXPECT_FALSE(result.ok());
        if (!result.ok()) {
          throw EnvoyException(std::string(result.status().message()));
        }
      },
      EnvoyException);
}

TEST(CqlProxyConfigTest, ExperimentalSwitches) {
  NiceMock<Server::Configuration::MockFactoryContext> context;
  std::shared_ptr<CqlFilter> reject = createFilter(R"EOF(
stat_prefix: reject
experimental:
  reject_query_substring: forbidden
)EOF",
                                                   context);
  ASSERT_NE(nullptr, reject);
  EXPECT_TRUE(reject->session().ownsRequests());
  EXPECT_FALSE(reject->session().ownsResponses());

  std::shared_ptr<CqlFilter> rebuild = createFilter(R"EOF(
stat_prefix: rebuild
experimental:
  rebuild_requests: true
  rebuild_responses: true
)EOF",
                                                    context);
  ASSERT_NE(nullptr, rebuild);
  EXPECT_TRUE(rebuild->session().ownsRequests());
  EXPECT_TRUE(rebuild->session().ownsResponses());
}

TEST(CqlProxyConfigTest, InvalidConfigs) {
  ProtoConfig config;
  EXPECT_THROW(TestUtility::loadFromYamlAndValidate("{}", config), EnvoyException);
  EXPECT_THROW(TestUtility::loadFromYamlAndValidate(R"EOF(
stat_prefix: test
max_frame_size: 0
)EOF",
                                                    config),
               EnvoyException);
  EXPECT_THROW(TestUtility::loadFromYamlAndValidate(R"EOF(
stat_prefix: test
max_frame_size: 268435457
)EOF",
                                                    config),
               EnvoyException);
}

// An address per node on one port, and a contact address.
const char MirroredYaml[] = R"EOF(
topology:
  mode: MIRRORED
  contact_address: 192.0.2.10
  contact_port: 9042
  static_nodes:
    nodes:
    - host_id: 11111111-1111-1111-1111-111111111111
      address: 192.0.2.11
      port: 9042
      native_address: 10.0.0.1
      native_port: 9042
    - host_id: 22222222-2222-2222-2222-222222222222
      address: 192.0.2.12
      port: 9042
)EOF";

TEST(CqlProxyConfigTest, MirroredTopology) {
  NiceMock<Server::Configuration::MockFactoryContext> context;
  std::shared_ptr<CqlFilter> filter =
      createFilter(std::string("stat_prefix: contact") + MirroredYaml, context);
  ASSERT_NE(nullptr, filter);
  const std::shared_ptr<cql::topology::TopologyState> state = filter->config()->topologyState();
  ASSERT_NE(nullptr, state);
  const std::shared_ptr<const cql::topology::TopologySnapshot> snapshot = state->snapshot();
  ASSERT_NE(nullptr, snapshot);
  EXPECT_EQ("192.0.2.10", snapshot->contactAddress().toString());
  EXPECT_EQ(9042, snapshot->contactPort());
  EXPECT_EQ(2, snapshot->nodes().size());
  EXPECT_TRUE(snapshot->addressPerNode());
  EXPECT_TRUE(snapshot->allOnContactPort());
  const auto node = snapshot->findByNative(*cql::topology::IpAddress::parse("10.0.0.1"), 9042);
  ASSERT_TRUE(node.has_value());
  EXPECT_EQ("11111111-1111-1111-1111-111111111111", node->toString());
  EXPECT_EQ("192.0.2.11", snapshot->find(*node)->address.toString());
  EXPECT_EQ(9042, snapshot->find(*node)->port);
  // Nothing is owned up front: the response stream is taken only around topology traffic.
  EXPECT_FALSE(filter->session().ownsRequests());
  EXPECT_FALSE(filter->session().ownsResponses());
  // The event address mode is left to each connection unless it is configured.
  EXPECT_FALSE(filter->config()->sessionOptions().event_addresses_.has_value());

  // Filter chains with an equal topology share one state, whatever else differs: a statement
  // prepared through one listener is known to the others.
  std::shared_ptr<CqlFilter> node_chain = createFilter(
      std::string("stat_prefix: node1\nmax_frame_size: 1048576") + MirroredYaml, context);
  ASSERT_NE(nullptr, node_chain);
  EXPECT_EQ(state, node_chain->config()->topologyState());
  EXPECT_NE(filter->config(), node_chain->config());

  // Another topology is another state.
  std::shared_ptr<CqlFilter> other = createFilter(R"EOF(
stat_prefix: other
topology:
  mode: MIRRORED
  contact_address: 192.0.2.20
  contact_port: 9042
  event_address_mode: KEEP_ORIGINAL
  static_nodes:
    nodes:
    - host_id: 11111111-1111-1111-1111-111111111111
      address: 192.0.2.21
      port: 9042
)EOF",
                                                  context);
  ASSERT_NE(nullptr, other);
  EXPECT_NE(state, other->config()->topologyState());
  ASSERT_TRUE(other->config()->sessionOptions().event_addresses_.has_value());
  EXPECT_TRUE(cql::topology::EventAddressMode::KeepOriginal ==
              *other->config()->sessionOptions().event_addresses_);
}

// The nodes can come from the endpoints of a cluster instead of the configuration.
TEST(CqlProxyConfigTest, NodesFromEndpointMetadata) {
  NiceMock<Server::Configuration::MockFactoryContext> context;
  Upstream::MockClusterManager& cluster_manager = context.server_factory_context_.cluster_manager_;
  cluster_manager.initializeThreadLocalClusters({"cassandra"});
  const auto host = [&](const std::string& address, const std::string& host_id,
                        const std::string& advertised) {
    return Upstream::makeTestHost(
        cluster_manager.thread_local_cluster_.cluster_.info_, "tcp://" + address + ":9042",
        TestUtility::parseYaml<envoy::config::core::v3::Metadata>(
            "filter_metadata: { envoy.lb: { node: " + host_id + ", at: " + advertised + " } }"));
  };
  Upstream::MockPrioritySet& priority_set =
      cluster_manager.thread_local_cluster_.cluster_.priority_set_;
  priority_set.getMockHostSet(0)->hosts_ = {
      host("10.0.0.1", "11111111-1111-1111-1111-111111111111", "192.0.2.11"),
      host("10.0.0.2", "22222222-2222-2222-2222-222222222222", "192.0.2.12")};

  const std::string yaml = R"EOF(
topology:
  mode: MIRRORED
  contact_address: 192.0.2.10
  contact_port: 9042
  cluster: cassandra
  endpoint_metadata:
    metadata_namespace: envoy.lb
    host_id_key: node
    address_key: at
  route_by_local_address: true
  internode_address_mode: INTERNODE_ADVERTISE
  node_events:
    delay: 0.25s
)EOF";
  std::shared_ptr<CqlFilter> filter = createFilter("stat_prefix: contact" + yaml, context);
  ASSERT_NE(nullptr, filter);
  const std::shared_ptr<cql::topology::TopologyState> state = filter->config()->topologyState();
  ASSERT_NE(nullptr, state);
  // The cluster's hosts are the nodes.
  EXPECT_EQ(2, state->snapshot()->nodes().size());
  const auto node =
      state->snapshot()->findByNative(*cql::topology::IpAddress::parse("10.0.0.2"), 9042);
  ASSERT_TRUE(node.has_value());
  EXPECT_EQ("192.0.2.12", state->snapshot()->find(*node)->address.toString());
  EXPECT_EQ(9042, state->snapshot()->find(*node)->port);
  // Connections are routed by the key the hosts carry their host_id under.
  EXPECT_EQ("node", filter->config()->lbMetadataKey());
  ASSERT_TRUE(filter->config()->sessionOptions().internode_addresses_.has_value());
  EXPECT_TRUE(cql::topology::InternodeAddressMode::Advertise ==
              *filter->config()->sessionOptions().internode_addresses_);
  // There is a hub for connections to subscribe to.
  EXPECT_NE(nullptr, filter->config()->nodeEventHub());

  // A second filter chain with the same topology shares the state, and with it the watch.
  std::shared_ptr<CqlFilter> second = createFilter("stat_prefix: node1" + yaml, context);
  ASSERT_NE(nullptr, second);
  EXPECT_EQ(state, second->config()->topologyState());
  EXPECT_EQ(filter->config()->nodeEventHub(), second->config()->nodeEventHub());

  // The cluster changes: so does what both show to clients.
  priority_set.getMockHostSet(0)->hosts_.push_back(
      host("10.0.0.3", "33333333-3333-3333-3333-333333333333", "192.0.2.13"));
  priority_set.runUpdateCallbacks(0, {}, {});
  EXPECT_EQ(3, state->snapshot()->nodes().size());
  EXPECT_NE(nullptr, TestUtility::findCounter(context.server_factory_context_.store_,
                                              "cql_topology.cassandra.snapshot_updated"));

  // Static nodes can name a cluster too, for the health of the nodes only; events can be
  // switched off.
  std::shared_ptr<CqlFilter> listed = createFilter(R"EOF(
stat_prefix: listed
reset_until_upstream_responds: true
topology:
  mode: MIRRORED
  contact_address: 192.0.2.10
  contact_port: 9042
  cluster: cassandra
  node_events: {disabled: true}
  static_nodes:
    nodes:
    - {host_id: 11111111-1111-1111-1111-111111111111, address: 192.0.2.11, port: 9042,
       native_address: 10.0.0.1}
)EOF",
                                                   context);
  ASSERT_NE(nullptr, listed);
  EXPECT_EQ(1, listed->config()->topologyState()->snapshot()->nodes().size());
  EXPECT_EQ(nullptr, listed->config()->nodeEventHub());
  EXPECT_EQ("", listed->config()->lbMetadataKey());
  EXPECT_TRUE(listed->config()->resetUntilUpstreamResponds());
  EXPECT_FALSE(filter->config()->resetUntilUpstreamResponds());
}

// One address with a port per node can be configured too, for fleets of Python and Java
// clients. gocql and the Node.js driver cannot use it, so it can be refused.
TEST(CqlProxyConfigTest, PortPerNodeTopology) {
  const std::string yaml = R"EOF(
stat_prefix: test
topology:
  mode: MIRRORED
  contact_address: 192.0.2.10
  contact_port: 9042
  static_nodes:
    nodes:
    - {host_id: 11111111-1111-1111-1111-111111111111, address: 192.0.2.10, port: 19001}
    - {host_id: 22222222-2222-2222-2222-222222222222, address: 192.0.2.10, port: 19002}
)EOF";
  NiceMock<Server::Configuration::MockFactoryContext> context;
  std::shared_ptr<CqlFilter> filter = createFilter(yaml, context);
  ASSERT_NE(nullptr, filter);
  const std::shared_ptr<const cql::topology::TopologySnapshot> snapshot =
      filter->config()->topologyState()->snapshot();
  EXPECT_FALSE(snapshot->addressPerNode());
  EXPECT_FALSE(snapshot->allOnContactPort());

  ProtoConfig config;
  TestUtility::loadFromYamlAndValidate(yaml + "  require_address_per_node: true\n", config);
  CqlProxyConfigFactory factory;
  const auto result = factory.createFilterFactoryFromProto(config, context);
  EXPECT_EQ(absl::StatusCode::kInvalidArgument, result.status().code());
  EXPECT_THAT(result.status().message(), testing::HasSubstr("require_address_per_node"));

  // The flag does not get in the way of an address per node.
  ProtoConfig per_address;
  TestUtility::loadFromYamlAndValidate(std::string("stat_prefix: test") + MirroredYaml +
                                           "  require_address_per_node: true\n",
                                       per_address);
  EXPECT_TRUE(factory.createFilterFactoryFromProto(per_address, context).ok());
}

// A topology that cannot work is refused when the configuration is loaded.
TEST(CqlProxyConfigTest, InvalidTopologies) {
  struct Case {
    const char* what_;
    const char* topology_;
    const char* error_;
  };
  const Case cases[] = {
      {"no nodes", R"EOF(
  contact_address: 192.0.2.10
  contact_port: 9042
)EOF",
       "static_nodes"},
      {"no contact address", R"EOF(
  contact_port: 9042
  static_nodes:
    nodes: [{host_id: 11111111-1111-1111-1111-111111111111, address: 192.0.2.11, port: 9042}]
)EOF",
       "contact_address"},
      {"no contact port", R"EOF(
  contact_address: 192.0.2.10
  static_nodes:
    nodes: [{host_id: 11111111-1111-1111-1111-111111111111, address: 192.0.2.11, port: 9042}]
)EOF",
       "contact_port"},
      {"bad host_id", R"EOF(
  contact_address: 192.0.2.10
  contact_port: 9042
  static_nodes: {nodes: [{host_id: node-1, address: 192.0.2.11, port: 9042}]}
)EOF",
       "is not a UUID"},
      {"host name as node address", R"EOF(
  contact_address: 192.0.2.10
  contact_port: 9042
  static_nodes:
    nodes: [{host_id: 11111111-1111-1111-1111-111111111111, address: node1.example, port: 9042}]
)EOF",
       "is not an IPv4 or IPv6 address"},
      // PLAN.md section 4.4.
      {"a node at the contact endpoint", R"EOF(
  contact_address: 192.0.2.10
  contact_port: 9042
  static_nodes:
    nodes: [{host_id: 11111111-1111-1111-1111-111111111111, address: 192.0.2.10, port: 9042}]
)EOF",
       "is the contact endpoint"},
      {"two nodes at one endpoint", R"EOF(
  contact_address: 192.0.2.10
  contact_port: 9042
  static_nodes:
    nodes:
    - {host_id: 11111111-1111-1111-1111-111111111111, address: 192.0.2.11, port: 9042}
    - {host_id: 22222222-2222-2222-2222-222222222222, address: 192.0.2.11, port: 9042}
)EOF",
       "more than one node"},
      {"nodes from endpoint metadata without a cluster", R"EOF(
  contact_address: 192.0.2.10
  contact_port: 9042
  endpoint_metadata: {}
)EOF",
       "endpoint_metadata needs cluster"},
      {"no source of nodes", R"EOF(
  contact_address: 192.0.2.10
  contact_port: 9042
)EOF",
       "needs static_nodes or endpoint_metadata"},
      {"nodes from endpoint metadata without a contact address", R"EOF(
  contact_port: 9042
  cluster: cassandra
  endpoint_metadata: {}
)EOF",
       "is not an IPv4 or IPv6 address"},
  };
  NiceMock<Server::Configuration::MockFactoryContext> context;
  CqlProxyConfigFactory factory;
  for (const Case& c : cases) {
    SCOPED_TRACE(c.what_);
    ProtoConfig config;
    TestUtility::loadFromYamlAndValidate(
        std::string("stat_prefix: test\ntopology:\n  mode: MIRRORED") + c.topology_, config);
    const auto result = factory.createFilterFactoryFromProto(config, context);
    EXPECT_EQ(absl::StatusCode::kInvalidArgument, result.status().code());
    EXPECT_THAT(result.status().message(), testing::HasSubstr(c.error_));
  }

  ProtoConfig collapsed;
  TestUtility::loadFromYamlAndValidate("stat_prefix: test\ntopology: {mode: COLLAPSED}", collapsed);
  EXPECT_EQ(absl::StatusCode::kInvalidArgument,
            factory.createFilterFactoryFromProto(collapsed, context).status().code());

  // What the proto itself refuses.
  ProtoConfig config;
  EXPECT_THROW(TestUtility::loadFromYamlAndValidate(R"EOF(
stat_prefix: test
topology:
  mode: MIRRORED
  contact_address: 192.0.2.10
  contact_port: 9042
  static_nodes:
    nodes: [{host_id: 11111111-1111-1111-1111-111111111111, address: 192.0.2.11, port: 0}]
)EOF",
                                                    config),
               EnvoyException);
  EXPECT_THROW(TestUtility::loadFromYamlAndValidate(R"EOF(
stat_prefix: test
topology:
  mode: MIRRORED
  contact_address: 192.0.2.10
  contact_port: 9042
  static_nodes:
    nodes: [{host_id: 11111111-1111-1111-1111-111111111111, port: 9042}]
)EOF",
                                                    config),
               EnvoyException);
  EXPECT_THROW(TestUtility::loadFromYamlAndValidate(R"EOF(
stat_prefix: test
topology:
  mode: MIRRORED
  contact_address: 192.0.2.10
  contact_port: 9042
  static_nodes: {}
)EOF",
                                                    config),
               EnvoyException);
}

// The placeholders for features that do not exist yet are refused instead of ignored.
TEST(CqlProxyConfigTest, UnimplementedFeaturesAreRejected) {
  NiceMock<Server::Configuration::MockFactoryContext> context;
  CqlProxyConfigFactory factory;
  {
    ProtoConfig config;
    TestUtility::loadFromYamlAndValidate(R"EOF(
stat_prefix: test
authorization:
  default_action: ALLOW
  policies:
    orders-tenant-acme:
      principals:
      - cql_role: {exact: orders_svc}
      - authenticated: {principal_name: {exact: "spiffe://prod/ns/orders/sa/orders"}}
      constraints:
      - keyspace: orders
        table: line_items
        operations: [SELECT, INSERT, UPDATE, DELETE]
        partition_key:
          tenant_id: {exact: acme}
        require_partition_key: true
)EOF",
                                         config);
    const auto result = factory.createFilterFactoryFromProto(config, context);
    EXPECT_EQ(absl::StatusCode::kInvalidArgument, result.status().code());
    EXPECT_THAT(result.status().message(), testing::HasSubstr("authorization"));
  }
  {
    // Naming the default mode is not asking for anything.
    ProtoConfig config;
    TestUtility::loadFromYamlAndValidate(R"EOF(
stat_prefix: test
topology:
  mode: PASSTHROUGH
)EOF",
                                         config);
    EXPECT_TRUE(factory.createFilterFactoryFromProto(config, context).ok());
  }
}

} // namespace
} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
