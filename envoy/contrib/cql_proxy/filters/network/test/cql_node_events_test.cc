#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "contrib/cql_proxy/filters/network/source/cql_filter.h"
#include "contrib/cql_proxy/filters/network/source/cql_node_map.h"
#include "contrib/cql_proxy/filters/network/source/cql_session.h"
#include "contrib/cql_proxy/filters/network/source/cql_topology_config.h"
#include "contrib/cql_proxy/filters/network/test/cql_filter_harness.h"
#include "contrib/cql_proxy/filters/network/test/cql_test_utils.h"
#include "gtest/gtest.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {
namespace {

// The node map from service discovery, and the events the filter sends to clients itself when
// a node fails, recovers, comes or goes (PLAN.md sections 4.4 to 4.6 of the cql-envoy
// repository).

constexpr uint8_t OpStartup = 0x01;
constexpr uint8_t OpReady = 0x02;
constexpr uint8_t OpQuery = 0x07;
constexpr uint8_t OpResult = 0x08;
constexpr uint8_t OpRegister = 0x0B;
constexpr uint8_t OpEvent = 0x0C;

const char ContactAddress[] = "192.0.2.10";
constexpr uint32_t ContactPort = 9042;
const char HostA[] = "11111111-1111-1111-1111-111111111111";
const char HostB[] = "22222222-2222-2222-2222-222222222222";
const char HostC[] = "33333333-3333-3333-3333-333333333333";

// ---- the node map ----

// A host of the cluster with the metadata of a node. An empty advertised address: no metadata.
ObservedHost host(const std::string& address, const std::string& host_id,
                  const std::string& advertised, bool healthy = true, uint32_t port = 0) {
  ObservedHost out;
  out.address_ = address;
  out.port_ = 9042;
  out.healthy_ = healthy;
  if (!host_id.empty()) {
    out.host_id_ = host_id;
  }
  if (!advertised.empty()) {
    out.advertised_address_ = advertised;
  }
  out.advertised_port_ = port;
  return out;
}

std::unique_ptr<NodeMap> mapFromHosts(bool require_address_per_node = false) {
  NodeMap::Options options;
  options.contact_address_ = ContactAddress;
  options.contact_port_ = ContactPort;
  options.nodes_from_hosts_ = true;
  options.require_address_per_node_ = require_address_per_node;
  std::string error;
  std::unique_ptr<NodeMap> map = NodeMap::create(options, error);
  EXPECT_NE(nullptr, map) << error;
  return map;
}

std::unique_ptr<NodeMap> staticMap() {
  NodeMap::Options options;
  options.contact_address_ = ContactAddress;
  options.contact_port_ = ContactPort;
  options.static_nodes_ = {{HostA, "192.0.2.11", 9042, "10.0.0.1", 9042},
                           {HostB, "192.0.2.12", 9042, "10.0.0.2", 0},
                           // No native address: the proxy cannot tell which host it is.
                           {HostC, "192.0.2.13", 9042, "", 0}};
  std::string error;
  std::unique_ptr<NodeMap> map = NodeMap::create(options, error);
  EXPECT_NE(nullptr, map) << error;
  return map;
}

// "host_id kind advertised native", one per change.
std::vector<std::string> describe(const std::vector<NodeChange>& changes) {
  std::vector<std::string> out;
  for (const NodeChange& change : changes) {
    out.push_back(change.host_id_.toString().substr(0, 1) + " " + nodeChangeName(change.kind_) +
                  " " + change.advertised_.address.toString() + ":" +
                  std::to_string(change.advertised_.port) + " " +
                  (change.native_.has_value() ? change.native_->address.toString() + ":" +
                                                    std::to_string(change.native_->port)
                                              : "-"));
  }
  return out;
}

using Strings = std::vector<std::string>;

TEST(CqlNodeMapTest, NodesComeFromTheHostsOfTheCluster) {
  std::unique_ptr<NodeMap> map = mapFromHosts();
  // Before the cluster has said anything there is a map without nodes, and nothing to tell.
  EXPECT_EQ(0, map->snapshot()->nodes().size());
  EXPECT_FALSE(map->changesPending());
  EXPECT_EQ(0, map->takeChanges().size());

  // The first set of hosts. One has no metadata, one has metadata that cannot be used; neither
  // is a node.
  NodeMap::UpdateResult result =
      map->update({host("10.0.0.1", HostA, "192.0.2.11"), host("10.0.0.2", HostB, "192.0.2.12"),
                   host("10.0.0.8", "", ""), host("10.0.0.9", "not-a-uuid", "192.0.2.19")});
  ASSERT_NE(nullptr, result.snapshot_);
  EXPECT_FALSE(result.rejected_);
  EXPECT_EQ(2, result.nodes_);
  EXPECT_EQ(0, result.nodes_unhealthy_);
  EXPECT_EQ(1, result.hosts_without_metadata_);
  EXPECT_EQ(1, result.hosts_invalid_);
  const std::vector<NodeView> nodes = listNodes(*result.snapshot_);
  ASSERT_EQ(2, nodes.size());
  EXPECT_EQ(HostA, nodes[0].host_id_.toString());
  EXPECT_EQ("192.0.2.11", nodes[0].advertised_.address.toString());
  // Without a port in the metadata a node is advertised on the contact port.
  EXPECT_EQ(9042, nodes[0].advertised_.port);
  // The host's own address is the node's native endpoint.
  ASSERT_TRUE(nodes[0].native_.has_value());
  EXPECT_EQ("10.0.0.1", nodes[0].native_->address.toString());
  EXPECT_EQ(9042, nodes[0].native_->port);
  EXPECT_TRUE(result.snapshot_->addressPerNode());
  // What is there first is not news: clients that connect read it from the system tables.
  EXPECT_FALSE(map->changesPending());
  EXPECT_EQ(0, map->takeChanges().size());

  // The same hosts again: nothing new.
  result =
      map->update({host("10.0.0.2", HostB, "192.0.2.12"), host("10.0.0.1", HostA, "192.0.2.11")});
  EXPECT_EQ(nullptr, result.snapshot_);
  EXPECT_FALSE(map->changesPending());

  // A host is added.
  result =
      map->update({host("10.0.0.1", HostA, "192.0.2.11"), host("10.0.0.2", HostB, "192.0.2.12"),
                   host("10.0.0.3", HostC, "192.0.2.13", true, 9142)});
  ASSERT_NE(nullptr, result.snapshot_);
  EXPECT_EQ(3, result.nodes_);
  EXPECT_FALSE(result.snapshot_->allOnContactPort());
  EXPECT_EQ((Strings{"3 NEW_NODE 192.0.2.13:9142 10.0.0.3:9042"}), describe(map->takeChanges()));

  // A host is removed.
  result = map->update(
      {host("10.0.0.1", HostA, "192.0.2.11"), host("10.0.0.3", HostC, "192.0.2.13", true, 9142)});
  ASSERT_NE(nullptr, result.snapshot_);
  EXPECT_EQ(nullptr, result.snapshot_->find(*cql::topology::HostId::parse(HostB)));
  EXPECT_EQ((Strings{"2 REMOVED_NODE 192.0.2.12:9042 10.0.0.2:9042"}),
            describe(map->takeChanges()));

  // The metadata of a host changes: the node moves to another advertised address. Clients
  // forget it at the old one and learn it at the new one.
  result = map->update(
      {host("10.0.0.1", HostA, "192.0.2.21"), host("10.0.0.3", HostC, "192.0.2.13", true, 9142)});
  ASSERT_NE(nullptr, result.snapshot_);
  EXPECT_EQ((Strings{"1 REMOVED_NODE 192.0.2.11:9042 10.0.0.1:9042",
                     "1 NEW_NODE 192.0.2.21:9042 10.0.0.1:9042"}),
            describe(map->takeChanges()));

  // The node itself moves to another address of its own: the map changes, clients need not
  // hear of it.
  result = map->update(
      {host("10.0.0.7", HostA, "192.0.2.21"), host("10.0.0.3", HostC, "192.0.2.13", true, 9142)});
  ASSERT_NE(nullptr, result.snapshot_);
  EXPECT_EQ(HostA,
            result.snapshot_->findByNative(*cql::topology::IpAddress::parse("10.0.0.7"), 9042)
                ->toString());
  EXPECT_FALSE(map->changesPending());

  // All hosts go.
  result = map->update({});
  ASSERT_NE(nullptr, result.snapshot_);
  EXPECT_EQ(0, result.nodes_);
  EXPECT_EQ(2, map->takeChanges().size());
}

TEST(CqlNodeMapTest, HealthBecomesStatusChanges) {
  std::unique_ptr<NodeMap> map = mapFromHosts();
  // B is unhealthy from the start. That is the state clients find; no event.
  map->update(
      {host("10.0.0.1", HostA, "192.0.2.11"), host("10.0.0.2", HostB, "192.0.2.12", false)});
  EXPECT_EQ(0, map->takeChanges().size());

  NodeMap::UpdateResult result = map->update(
      {host("10.0.0.1", HostA, "192.0.2.11", false), host("10.0.0.2", HostB, "192.0.2.12", true)});
  // Health is not part of the snapshot.
  EXPECT_EQ(nullptr, result.snapshot_);
  EXPECT_EQ(1, result.nodes_unhealthy_);
  EXPECT_EQ((Strings{"1 DOWN 192.0.2.11:9042 10.0.0.1:9042", "2 UP 192.0.2.12:9042 10.0.0.2:9042"}),
            describe(map->takeChanges()));
  EXPECT_FALSE(map->changesPending());

  // A node that fails and recovers before clients are told causes no event.
  map->update(
      {host("10.0.0.1", HostA, "192.0.2.11", false), host("10.0.0.2", HostB, "192.0.2.12", false)});
  EXPECT_TRUE(map->changesPending());
  map->update(
      {host("10.0.0.1", HostA, "192.0.2.11", false), host("10.0.0.2", HostB, "192.0.2.12", true)});
  EXPECT_FALSE(map->changesPending());
  EXPECT_EQ(0, map->takeChanges().size());

  // A node that appears while it is unhealthy (a new host is unhealthy until its first health
  // check passes) is visible in the map at once and announced when it can be reached.
  result = map->update({host("10.0.0.1", HostA, "192.0.2.11", false),
                        host("10.0.0.2", HostB, "192.0.2.12"),
                        host("10.0.0.3", HostC, "192.0.2.13", false)});
  ASSERT_NE(nullptr, result.snapshot_);
  EXPECT_FALSE(map->changesPending());
  map->update({host("10.0.0.1", HostA, "192.0.2.11", false), host("10.0.0.2", HostB, "192.0.2.12"),
               host("10.0.0.3", HostC, "192.0.2.13", true)});
  EXPECT_EQ((Strings{"3 NEW_NODE 192.0.2.13:9042 10.0.0.3:9042"}), describe(map->takeChanges()));
  // And if it goes before that, clients never hear of it.
  map->update({host("10.0.0.2", HostB, "192.0.2.12"), host("10.0.0.3", HostC, "192.0.2.13")});
  EXPECT_EQ((Strings{"1 REMOVED_NODE 192.0.2.11:9042 10.0.0.1:9042"}),
            describe(map->takeChanges()));
}

// A set of hosts that makes no usable map is not applied; the last usable one stays, and the
// health of its nodes is still followed.
TEST(CqlNodeMapTest, InvalidUpdatesKeepTheLastGoodMap) {
  struct Case {
    const char* what_;
    std::vector<ObservedHost> hosts_;
    const char* error_;
  };
  const std::vector<Case> cases = {
      {"two hosts with one host_id",
       {host("10.0.0.1", HostA, "192.0.2.11", false), host("10.0.0.2", HostB, "192.0.2.12"),
        host("10.0.0.3", HostA, "192.0.2.13")},
       "listed twice"},
      {"two hosts advertised at one endpoint",
       {host("10.0.0.1", HostA, "192.0.2.11", false), host("10.0.0.2", HostB, "192.0.2.12"),
        host("10.0.0.3", HostC, "192.0.2.12")},
       "more than one node is advertised at"},
      {"a host advertised at the contact endpoint",
       {host("10.0.0.1", HostA, "192.0.2.11", false), host("10.0.0.2", HostB, "192.0.2.12"),
        host("10.0.0.3", HostC, ContactAddress)},
       "contact endpoint"},
  };
  for (const Case& test : cases) {
    SCOPED_TRACE(test.what_);
    std::unique_ptr<NodeMap> map = mapFromHosts();
    const NodeMap::UpdateResult good =
        map->update({host("10.0.0.1", HostA, "192.0.2.11"), host("10.0.0.2", HostB, "192.0.2.12")});
    const std::shared_ptr<const cql::topology::TopologySnapshot> snapshot = good.snapshot_;
    ASSERT_NE(nullptr, snapshot);
    map->takeChanges();

    const NodeMap::UpdateResult result = map->update(test.hosts_);
    EXPECT_TRUE(result.rejected_);
    EXPECT_NE(std::string::npos, result.error_.find(test.error_)) << result.error_;
    EXPECT_EQ(nullptr, result.snapshot_);
    EXPECT_EQ(snapshot, map->snapshot());
    EXPECT_EQ(2, result.nodes_);
    // A is unhealthy in every case, and that is still noticed.
    EXPECT_EQ(1, result.nodes_unhealthy_);
    EXPECT_EQ((Strings{"1 DOWN 192.0.2.11:9042 10.0.0.1:9042"}), describe(map->takeChanges()));

    // The next usable set is applied again.
    EXPECT_NE(nullptr, map->update({host("10.0.0.2", HostB, "192.0.2.12")}).snapshot_);
  }

  // Hosts whose own values are wrong are left out one by one; the rest is a map.
  std::unique_ptr<NodeMap> map = mapFromHosts();
  ObservedHost bad_port = host("10.0.0.4", HostC, "192.0.2.14");
  bad_port.advertised_port_invalid_ = true;
  ObservedHost no_address = host("10.0.0.5", HostC, "");
  ObservedHost no_host_id = host("10.0.0.6", "", "192.0.2.16");
  ObservedHost by_name = host("10.0.0.7", HostC, "node-c.example.com");
  const NodeMap::UpdateResult result = map->update(
      {host("10.0.0.1", HostA, "192.0.2.11"), bad_port, no_address, no_host_id, by_name});
  EXPECT_FALSE(result.rejected_);
  EXPECT_EQ(1, result.nodes_);
  EXPECT_EQ(4, result.hosts_invalid_);
}

// Both layouts of PLAN.md section 4.4 can come from metadata: an address per node on one port,
// and one address with a port per node. The second can be refused.
TEST(CqlNodeMapTest, PortPerNodeLayout) {
  const std::vector<ObservedHost> hosts = {host("10.0.0.1", HostA, ContactAddress, true, 19001),
                                           host("10.0.0.2", HostB, ContactAddress, true, 19002)};
  std::unique_ptr<NodeMap> map = mapFromHosts();
  NodeMap::UpdateResult result = map->update(hosts);
  ASSERT_NE(nullptr, result.snapshot_);
  EXPECT_FALSE(result.snapshot_->addressPerNode());
  EXPECT_EQ(19002, result.snapshot_->find(*cql::topology::HostId::parse(HostB))->port);

  map = mapFromHosts(true);
  result = map->update(hosts);
  EXPECT_TRUE(result.rejected_);
  EXPECT_NE(std::string::npos, result.error_.find("require_address_per_node")) << result.error_;
  EXPECT_EQ(0, map->snapshot()->nodes().size());
}

// With listed nodes the cluster only says which of them can be reached.
TEST(CqlNodeMapTest, StaticNodesTakeHealthFromTheHosts) {
  std::unique_ptr<NodeMap> map = staticMap();
  const std::shared_ptr<const cql::topology::TopologySnapshot> snapshot = map->snapshot();
  EXPECT_EQ(3, snapshot->nodes().size());
  EXPECT_FALSE(map->changesPending());

  // Hosts are matched by native address; a native port of 0 matches any port.
  ObservedHost b = host("10.0.0.2", "", "", false);
  b.port_ = 19042;
  NodeMap::UpdateResult result =
      map->update({host("10.0.0.1", "", ""), b, host("10.0.0.99", "", "", false)});
  EXPECT_EQ(nullptr, result.snapshot_);
  EXPECT_EQ(snapshot, map->snapshot());
  EXPECT_EQ(3, result.nodes_);
  EXPECT_EQ(1, result.nodes_unhealthy_);
  EXPECT_EQ(1, result.hosts_unlisted_);
  EXPECT_EQ((Strings{"2 DOWN 192.0.2.12:9042 10.0.0.2:0"}), describe(map->takeChanges()));

  // A host that leaves the cluster says nothing about its node: static nodes stay.
  result = map->update({host("10.0.0.1", "", "", false)});
  EXPECT_EQ(3, result.nodes_);
  EXPECT_EQ((Strings{"1 DOWN 192.0.2.11:9042 10.0.0.1:9042"}), describe(map->takeChanges()));
  b.healthy_ = true;
  map->update({host("10.0.0.1", "", ""), b});
  EXPECT_EQ((Strings{"1 UP 192.0.2.11:9042 10.0.0.1:9042", "2 UP 192.0.2.12:9042 10.0.0.2:0"}),
            describe(map->takeChanges()));
}

// ---- events on a connection ----

NodeChange change(NodeChange::Kind kind, const char* host_id, const std::string& advertised,
                  const std::string& native) {
  NodeChange out;
  out.kind_ = kind;
  out.host_id_ = *cql::topology::HostId::parse(host_id);
  out.advertised_ = cql::topology::Endpoint{*cql::topology::IpAddress::parse(advertised), 9042};
  if (!native.empty()) {
    out.native_ = cql::topology::Endpoint{*cql::topology::IpAddress::parse(native), 9042};
  }
  return out;
}

NodeChange downB() { return change(NodeChange::Kind::Down, HostB, "192.0.2.12", "10.0.0.2"); }
NodeChange upB() { return change(NodeChange::Kind::Up, HostB, "192.0.2.12", "10.0.0.2"); }

HarnessOptions mirrored() {
  HarnessOptions options;
  std::string error;
  options.session_.topology_state_ = std::make_shared<cql::topology::TopologyState>(
      makeTopologySnapshot(ContactAddress, ContactPort,
                           {{HostA, "192.0.2.11", 9042, "10.0.0.1", 9042},
                            {HostB, "192.0.2.12", 9042, "10.0.0.2", 9042}},
                           error));
  options.node_events_ = true;
  return options;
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

std::string event(uint8_t version, const std::string& type, const std::string& what,
                  const std::string& address) {
  return wrap(version,
              {legacyFrame(version, true, -1, OpEvent, nodeEventBody(type, what, address, 9042))});
}

// STARTUP and, if asked, REGISTER, both answered.
void handshake(FilterHarness& harness, uint8_t version, const std::string& driver,
               bool reg = true) {
  harness.fromClient(legacyFrame(version, false, 0, OpStartup, startupBody(driver)));
  harness.fromServer(legacyFrame(version, true, 0, OpReady, ""));
  if (reg) {
    harness.fromClient(wrap(version, {legacyFrame(version, false, 1, OpRegister, registerBody())}));
    harness.fromServer(wrap(version, {legacyFrame(version, true, 1, OpReady, "")}));
  }
  harness.downstream_.clear();
}

TEST(CqlNodeEventsTest, RegisteredClientsAreToldAtOnce) {
  for (const uint8_t version : {uint8_t{4}, uint8_t{5}}) {
    SCOPED_TRACE(static_cast<int>(version));
    HarnessOptions options = mirrored();
    options.log_format_ = "%CQL_OPCODE% %CQL_OUTCOME% %CQL_RESPONSE_BYTES%";
    FilterHarness harness(options);
    handshake(harness, version, "A driver");
    harness.logLines().clear();

    harness.nodeChanges({downB()});
    // The node is named by its advertised endpoint, the one the client read from
    // system.peers_v2, in the framing of the connection.
    const std::string down = event(version, "STATUS_CHANGE", "DOWN", "192.0.2.12");
    EXPECT_TRUE(down == harness.downstream_);
    EXPECT_EQ(1, harness.stats().topology_events_synthesized_.value());
    ASSERT_EQ(1, harness.logLines().size());
    EXPECT_EQ(
        "EVENT proxy_event " +
            std::to_string(9 + nodeEventBody("STATUS_CHANGE", "DOWN", "192.0.2.12", 9042).size()),
        harness.logLines()[0]);

    // The other kinds.
    harness.downstream_.clear();
    harness.nodeChanges({upB(), change(NodeChange::Kind::Removed, HostA, "192.0.2.11", "10.0.0.1"),
                         change(NodeChange::Kind::Added, HostC, "192.0.2.13", "10.0.0.3")});
    EXPECT_TRUE(
        wrap(version,
             {legacyFrame(version, true, -1, OpEvent,
                          nodeEventBody("STATUS_CHANGE", "UP", "192.0.2.12", 9042)),
              legacyFrame(version, true, -1, OpEvent,
                          nodeEventBody("TOPOLOGY_CHANGE", "REMOVED_NODE", "192.0.2.11", 9042)),
              legacyFrame(version, true, -1, OpEvent,
                          nodeEventBody("TOPOLOGY_CHANGE", "NEW_NODE", "192.0.2.13", 9042))}) ==
            harness.downstream_ ||
        // One segment per event is as good as one for all.
        event(version, "STATUS_CHANGE", "UP", "192.0.2.12") +
                event(version, "TOPOLOGY_CHANGE", "REMOVED_NODE", "192.0.2.11") +
                event(version, "TOPOLOGY_CHANGE", "NEW_NODE", "192.0.2.13") ==
            harness.downstream_);
    EXPECT_EQ(4, harness.stats().topology_events_synthesized_.value());
    // The stream is still decodable for the client: a response of the server follows.
    harness.downstream_.clear();
    harness.fromClient(
        wrap(version, {legacyFrame(version, false, 2, OpQuery, queryBody(version, "SELECT 1"))}));
    const std::string result =
        wrap(version, {legacyFrame(version, true, 2, OpResult, voidResultBody())});
    harness.fromServer(result);
    EXPECT_TRUE(result == harness.downstream_);
    EXPECT_EQ(0, harness.closes_);
  }
}

// Only clients that asked are told, and only what they asked for.
TEST(CqlNodeEventsTest, OnlyRegisteredClients) {
  ConfigHolder config(mirrored());
  FilterHarness not_registered(config);
  handshake(not_registered, 4, "A driver", false);
  FilterHarness before_ready(config);
  before_ready.fromClient(legacyFrame(4, false, 0, OpStartup, startupBody("A driver")));
  FilterHarness status_only(config);
  handshake(status_only, 4, "A driver", false);
  cql::Register registration;
  registration.event_types = {"STATUS_CHANGE"};
  cql::Buffer body;
  cql::serializeRegister(registration, body);
  status_only.fromClient(
      legacyFrame(4, false, 1, OpRegister,
                  std::string(reinterpret_cast<const char*>(body.data()), body.size())));
  status_only.fromServer(legacyFrame(4, true, 1, OpReady, ""));
  status_only.downstream_.clear();
  FilterHarness registered(config);
  handshake(registered, 4, "A driver");
  {
    FilterHarness gone(config);
    handshake(gone, 4, "A driver");
    EXPECT_EQ(3, config.node_events_->hub_.subscribers());
  }
  // A connection that has ended is no longer told.
  EXPECT_EQ(2, config.node_events_->hub_.subscribers());

  not_registered.nodeChanges(
      {downB(), change(NodeChange::Kind::Added, HostC, "192.0.2.13", "10.0.0.3")});
  // nodeChanges() of any harness of the configuration tells them all.
  status_only.nodeChanges({});
  registered.nodeChanges({});
  EXPECT_EQ("", not_registered.downstream_);
  EXPECT_EQ("", before_ready.downstream_);
  EXPECT_TRUE(event(4, "STATUS_CHANGE", "DOWN", "192.0.2.12") == status_only.downstream_);
  EXPECT_TRUE(event(4, "STATUS_CHANGE", "DOWN", "192.0.2.12") +
                  event(4, "TOPOLOGY_CHANGE", "NEW_NODE", "192.0.2.13") ==
              registered.downstream_);
  EXPECT_EQ(3, config.config_->stats().topology_events_synthesized_.value());

  // After the connection has closed nothing is written to it.
  registered.downstream_.clear();
  registered.closeConnection();
  EXPECT_EQ(1, config.node_events_->hub_.subscribers());
  registered.nodeChanges({upB()});
  EXPECT_EQ("", registered.downstream_);

  // Without a source of events a configuration has no hub to subscribe to.
  HarnessOptions quiet = mirrored();
  quiet.node_events_ = false;
  FilterHarness harness(quiet);
  handshake(harness, 4, "A driver");
  EXPECT_EQ(0, harness.config_.node_events_->hub_.subscribers());
}

// An event of the proxy names a node the way the tracker makes the server's events name it on
// the same connection.
TEST(CqlNodeEventsTest, EventAddressFollowsTheDriver) {
  // gocql keys its hosts by the internode address columns. By default those carry the
  // advertised address on its connections, and so do events.
  FilterHarness gocql(mirrored());
  handshake(gocql, 4, "github.com/apache/cassandra-gocql-driver");
  EXPECT_EQ(1, gocql.stats().topology_internode_advertised_.value());
  gocql.nodeChanges({downB()});
  EXPECT_TRUE(event(4, "STATUS_CHANGE", "DOWN", "192.0.2.12") == gocql.downstream_);

  // With the columns kept, gocql is told with the node's own address, as Cassandra would. If
  // that is not known, it is not told.
  HarnessOptions kept = mirrored();
  kept.session_.internode_addresses_ = cql::topology::InternodeAddressMode::Keep;
  FilterHarness gocql_kept(kept);
  handshake(gocql_kept, 4, "github.com/apache/cassandra-gocql-driver");
  EXPECT_EQ(0, gocql_kept.stats().topology_internode_advertised_.value());
  gocql_kept.nodeChanges({downB()});
  EXPECT_TRUE(event(4, "STATUS_CHANGE", "DOWN", "10.0.0.2") == gocql_kept.downstream_);
  gocql_kept.downstream_.clear();
  gocql_kept.nodeChanges({change(NodeChange::Kind::Down, HostA, "192.0.2.11", "")});
  EXPECT_EQ("", gocql_kept.downstream_);
  EXPECT_EQ(1, gocql_kept.stats().topology_events_unaddressable_.value());
  EXPECT_EQ(1, gocql_kept.stats().topology_events_synthesized_.value());

  // The configuration can say which it is, whatever the driver calls itself.
  HarnessOptions options = mirrored();
  options.session_.event_addresses_ = cql::topology::EventAddressMode::KeepOriginal;
  FilterHarness configured(options);
  handshake(configured, 4, "A driver");
  configured.nodeChanges({downB()});
  EXPECT_TRUE(event(4, "STATUS_CHANGE", "DOWN", "10.0.0.2") == configured.downstream_);

  // The function that decides.
  using cql::topology::EventAddressMode;
  using cql::topology::InternodeAddressMode;
  const auto address = [](const NodeChange& what, EventAddressMode events,
                          InternodeAddressMode internode, bool address_per_node) {
    const auto endpoint = syntheticEventEndpoint(what, events, internode, address_per_node);
    return endpoint.has_value() ? endpoint->address.toString() : std::string("none");
  };
  EXPECT_EQ("192.0.2.12",
            address(downB(), EventAddressMode::Rewrite, InternodeAddressMode::Keep, true));
  EXPECT_EQ("10.0.0.2",
            address(downB(), EventAddressMode::KeepOriginal, InternodeAddressMode::Keep, true));
  EXPECT_EQ("192.0.2.12", address(downB(), EventAddressMode::KeepOriginal,
                                  InternodeAddressMode::Advertise, true));
  // Without an address per node the columns are not advertised, whatever was asked for.
  EXPECT_EQ("10.0.0.2", address(downB(), EventAddressMode::KeepOriginal,
                                InternodeAddressMode::Advertise, false));
  EXPECT_EQ("none", address(change(NodeChange::Kind::Down, HostA, "192.0.2.11", ""),
                            EventAddressMode::KeepOriginal, InternodeAddressMode::Keep, true));
}

// On a gocql connection `peer` and `broadcast_address` carry the advertised address, so that
// the address gocql connects to is the one it knows the host by.
TEST(CqlNodeEventsTest, InternodeAddressesAreAdvertisedForGocql) {
  struct Case {
    const char* driver_;
    // 0: by driver, 1: keep, 2: advertise.
    int configured_;
    bool advertised_;
  };
  for (const Case& test : {Case{"github.com/apache/cassandra-gocql-driver", 0, true},
                           Case{"Apache Cassandra Java Driver", 0, false},
                           Case{"github.com/apache/cassandra-gocql-driver", 1, false},
                           Case{"Apache Cassandra Java Driver", 2, true}}) {
    SCOPED_TRACE(test.driver_);
    SCOPED_TRACE(test.configured_);
    HarnessOptions options = mirrored();
    if (test.configured_ == 1) {
      options.session_.internode_addresses_ = cql::topology::InternodeAddressMode::Keep;
    } else if (test.configured_ == 2) {
      options.session_.internode_addresses_ = cql::topology::InternodeAddressMode::Advertise;
    }
    FilterHarness harness(options);
    harness.setUpstreamHost("10.0.0.1", 9042);
    handshake(harness, 4, test.driver_, false);
    EXPECT_EQ(test.advertised_ ? 1 : 0, harness.stats().topology_internode_advertised_.value());

    harness.fromClient(
        legacyFrame(4, false, 2, OpQuery, queryBody(4, "SELECT * FROM system.peers_v2")));
    harness.fromServer(
        legacyFrame(4, true, 2, OpResult,
                    peersResultBody(4, "peers_v2", {{HostB, "10.1.0.2", "10.0.0.2", 9042}})));
    EXPECT_TRUE(legacyFrame(4, true, 2, OpResult,
                            peersResultBody(4, "peers_v2",
                                            {{HostB, test.advertised_ ? "192.0.2.12" : "10.1.0.2",
                                              "192.0.2.12", 9042}})) == harness.downstream_);
    harness.downstream_.clear();
    harness.fromClient(
        legacyFrame(4, false, 3, OpQuery, queryBody(4, "SELECT * FROM system.local")));
    harness.fromServer(
        legacyFrame(4, true, 3, OpResult,
                    peersResultBody(4, "local", {{HostA, "10.1.0.1", "10.0.0.1", 9042}})));
    EXPECT_TRUE(legacyFrame(4, true, 3, OpResult,
                            peersResultBody(4, "local",
                                            {{HostA, test.advertised_ ? "192.0.2.11" : "10.1.0.1",
                                              "192.0.2.11", 9042}})) == harness.downstream_);
  }
}

// With advertised internode addresses, a client that reads a peers table by key would ask
// Cassandra for an address Cassandra does not know. gocql never does; the Java driver does when
// a node comes back. Such a request gets an Invalid error on its stream, and the connection
// carries on.
TEST(CqlNodeEventsTest, PeerLookupByKeyIsRefusedWhenInternodeAddressesAreAdvertised) {
  for (const uint8_t version : {uint8_t{4}, uint8_t{5}}) {
    SCOPED_TRACE(static_cast<int>(version));
    HarnessOptions options = mirrored();
    options.session_.internode_addresses_ = cql::topology::InternodeAddressMode::Advertise;
    options.log_format_ = "%CQL_OPCODE% %CQL_STREAM% %CQL_RESPONSE_OPCODE% %CQL_ERROR_NAME%";
    FilterHarness harness(options);
    handshake(harness, version, "Apache Cassandra Java Driver", false);
    harness.logLines().clear();

    const std::string lookup =
        wrap(version, {legacyFrame(version, false, 2, OpQuery,
                                   queryBody(version, "SELECT * FROM system.peers_v2 WHERE peer = "
                                                      "'192.0.2.12' AND peer_port = 7000"))});
    harness.upstream_.clear();
    // The request stream is not the filter's to change: the request goes to the server.
    EXPECT_EQ(Network::FilterStatus::Continue, harness.fromClient(lookup));
    // A request behind it on another stream is not disturbed.
    harness.fromClient(
        wrap(version, {legacyFrame(version, false, 3, OpQuery, queryBody(version, "SELECT 1"))}));
    const std::string other = legacyFrame(version, true, 3, OpResult, voidResultBody());
    // Cassandra finds no such row; what the client gets on that stream is the error.
    harness.fromServer(wrap(version, {other}));
    harness.fromServer(wrap(version, {legacyFrame(version, true, 2, OpResult,
                                                  peersResultBody(version, "peers_v2", {}))}));
    const std::string refused = legacyFrame(
        version, true, 2, 0x00,
        errorBody(version, 0x2200,
                  "cql_proxy: system.peers and system.peers_v2 cannot be read by key on this "
                  "connection: its peer column carries the addresses of the proxy"));
    EXPECT_TRUE(wrap(version, {other}) + wrap(version, {refused}) == harness.downstream_);
    EXPECT_EQ(1, harness.stats().topology_peer_lookups_refused_.value());
    EXPECT_EQ(0, harness.closes_);
    ASSERT_EQ(2, harness.logLines().size());
    EXPECT_EQ("QUERY 2 RESULT Invalid", harness.logLines()[1]);

    // The whole table can still be read, and the response stream is released again.
    harness.downstream_.clear();
    harness.fromClient(wrap(version, {legacyFrame(version, false, 4, OpQuery,
                                                  queryBody(version, "SELECT * FROM ks.t"))}));
    const std::string rows =
        wrap(version, {legacyFrame(version, true, 4, OpResult, voidResultBody())});
    EXPECT_EQ(Network::FilterStatus::Continue, harness.fromServer(rows));
    EXPECT_TRUE(rows == harness.downstream_);
  }

  // With the columns kept the same statement is an ordinary topology read.
  FilterHarness harness(mirrored());
  handshake(harness, 4, "Apache Cassandra Java Driver", false);
  harness.fromClient(legacyFrame(4, false, 2, OpQuery,
                                 queryBody(4, "SELECT * FROM system.peers_v2 WHERE peer = "
                                              "'10.1.0.2' AND peer_port = 7000")));
  harness.fromServer(
      legacyFrame(4, true, 2, OpResult,
                  peersResultBody(4, "peers_v2", {{HostB, "10.1.0.2", "10.0.0.2", 9042}})));
  EXPECT_TRUE(
      legacyFrame(4, true, 2, OpResult,
                  peersResultBody(4, "peers_v2", {{HostB, "10.1.0.2", "192.0.2.12", 9042}})) ==
      harness.downstream_);
  EXPECT_EQ(0, harness.stats().topology_peer_lookups_refused_.value());
}

// A client must see a reset, not an orderly close, when the node it asked for is not there:
// drivers tell the two apart. Until the server has answered, the client's socket is set to
// close with a reset, so that it gets one whoever closes the connection (tcp_proxy does, when
// it has no healthy host or cannot connect).
TEST(CqlNodeEventsTest, ResetUntilTheUpstreamResponds) {
  HarnessOptions options = mirrored();
  options.reset_until_upstream_responds_ = true;
  FilterHarness harness(options, "192.0.2.12", 9042);
  EXPECT_EQ((std::vector<bool>{true}), harness.resetOnClose());
  // The client's bytes change nothing.
  harness.fromClient(legacyFrame(4, false, 0, OpStartup, startupBody("A driver")));
  EXPECT_EQ((std::vector<bool>{true}), harness.resetOnClose());
  // The first bytes of the server: the node is there. From now on a close is orderly, so that
  // what was written last is not lost.
  harness.fromServer(legacyFrame(4, true, 0, OpReady, "").substr(0, 4));
  EXPECT_EQ((std::vector<bool>{true, false}), harness.resetOnClose());
  harness.fromServer(legacyFrame(4, true, 0, OpReady, "").substr(4));
  EXPECT_EQ((std::vector<bool>{true, false}), harness.resetOnClose());

  // Not configured: the socket is left alone.
  FilterHarness plain(mirrored(), "192.0.2.12", 9042);
  plain.fromServer(legacyFrame(4, true, 0, OpReady, ""));
  EXPECT_EQ(0, plain.resetOnClose().size());

  // A connection to an address that is no node's is closed with a reset by the filter itself.
  HarnessOptions routed = mirrored();
  routed.lb_metadata_key_ = "host_id";
  FilterHarness unknown(routed, "192.0.2.13", 9042);
  EXPECT_EQ(1, unknown.closes_);
  EXPECT_TRUE(unknown.closedWithReset());
}

// An event can only go between two frames of the server (v5: between two segments). If the
// server is in the middle of one, the event follows its end.
TEST(CqlNodeEventsTest, EventsWaitForAFrameBoundary) {
  for (const uint8_t version : {uint8_t{4}, uint8_t{5}}) {
    SCOPED_TRACE(static_cast<int>(version));
    FilterHarness harness(mirrored());
    handshake(harness, version, "A driver");
    harness.fromClient(wrap(version, {legacyFrame(version, false, 2, OpQuery,
                                                  queryBody(version, "SELECT * FROM ks.t"))}));
    const std::string body =
        voidResultBody().substr(0, 3) + std::string("\x02", 1) + std::string(200000, 'r');
    const std::string response = version >= 5 ? segmentedFrame(version, true, 2, OpResult, body)
                                              : legacyFrame(version, true, 2, OpResult, body);
    const std::string next =
        wrap(version, {legacyFrame(version, true, -1, OpEvent, schemaEventBody("ks2"))});
    harness.fromServer(response.substr(0, 70000));
    harness.nodeChanges({downB()});
    // Counted when it is queued; nothing is written into the middle of the response.
    EXPECT_EQ(1, harness.stats().topology_events_synthesized_.value());
    EXPECT_EQ(0, response.compare(0, harness.downstream_.size(), harness.downstream_));
    harness.fromServer(response.substr(70000, 100000));
    EXPECT_EQ(0, response.compare(0, harness.downstream_.size(), harness.downstream_));
    // The rest of the response and the start of the next frame in one buffer.
    harness.fromServer(response.substr(170000) + next.substr(0, 5));
    harness.fromServer(next.substr(5));
    const std::string down = event(version, "STATUS_CHANGE", "DOWN", "192.0.2.12");
    // Behind the response; before or behind the frame that followed it, as the buffers fell.
    EXPECT_TRUE(response + down + next == harness.downstream_ ||
                response + next + down == harness.downstream_);
    EXPECT_EQ(0, harness.closes_);
  }
}

// The server's own word about a change the proxy has already told the client is not passed on
// a second time; whatever says something else is.
TEST(CqlNodeEventsTest, TheServersLaterEventIsNotRepeated) {
  struct Case {
    const char* driver_;
    bool keep_internode_;
    // The address the client knows node B by in events.
    const char* address_;
  };
  for (const Case& test : {Case{"A driver", false, "192.0.2.12"},
                           Case{"github.com/apache/cassandra-gocql-driver", false, "192.0.2.12"},
                           Case{"github.com/apache/cassandra-gocql-driver", true, "10.0.0.2"}}) {
    SCOPED_TRACE(test.driver_);
    SCOPED_TRACE(test.keep_internode_);
    HarnessOptions options = mirrored();
    if (test.keep_internode_) {
      options.session_.internode_addresses_ = cql::topology::InternodeAddressMode::Keep;
    }
    FilterHarness harness(options);
    handshake(harness, 4, test.driver_);
    const auto fromServer = [&](const std::string& what) {
      harness.downstream_.clear();
      harness.fromServer(event(4, "STATUS_CHANGE", what, "10.0.0.2"));
      return harness.downstream_;
    };
    const auto fromProxy = [&](const NodeChange& what) {
      harness.downstream_.clear();
      harness.nodeChanges({what});
      return harness.downstream_;
    };
    const std::string down = event(4, "STATUS_CHANGE", "DOWN", test.address_);
    const std::string up = event(4, "STATUS_CHANGE", "UP", test.address_);

    // The proxy sees the node fail; some twenty seconds later so does Cassandra.
    EXPECT_TRUE(down == fromProxy(downB()));
    EXPECT_EQ("", fromServer("DOWN"));
    EXPECT_EQ(1, harness.stats().topology_events_suppressed_.value());
    // And again: still nothing new.
    EXPECT_EQ("", fromServer("DOWN"));
    // The node is back.
    EXPECT_TRUE(up == fromProxy(upB()));
    EXPECT_EQ("", fromServer("UP"));
    EXPECT_EQ(3, harness.stats().topology_events_suppressed_.value());

    // Cassandra says something the proxy has not: passed on, and from then on the client's
    // view is the server's.
    EXPECT_TRUE(down == fromServer("DOWN"));
    EXPECT_TRUE(down == fromServer("DOWN"));
    // The proxy agrees later (a node that was shut down cleanly is announced by Cassandra
    // before its port closes): the client knows.
    EXPECT_EQ("", fromProxy(downB()));
    EXPECT_EQ(1, harness.stats().topology_events_synthesized_redundant_.value());
    EXPECT_TRUE(up == fromServer("UP"));
    EXPECT_EQ("", fromProxy(upB()));
    EXPECT_EQ(3, harness.stats().topology_events_suppressed_.value());
    EXPECT_EQ(2, harness.stats().topology_events_synthesized_.value());

    // The proxy's own repeats are not sent either.
    EXPECT_TRUE(down == fromProxy(downB()));
    EXPECT_EQ("", fromProxy(downB()));

    // Topology changes the same way. A node that comes back starts with no known status.
    harness.downstream_.clear();
    harness.nodeChanges({change(NodeChange::Kind::Removed, HostB, "192.0.2.12", "10.0.0.2")});
    EXPECT_TRUE(event(4, "TOPOLOGY_CHANGE", "REMOVED_NODE", test.address_) == harness.downstream_);
    harness.downstream_.clear();
    harness.fromServer(event(4, "TOPOLOGY_CHANGE", "REMOVED_NODE", "10.0.0.2"));
    EXPECT_EQ("", harness.downstream_);
    harness.nodeChanges({change(NodeChange::Kind::Added, HostB, "192.0.2.12", "10.0.0.2")});
    EXPECT_TRUE(event(4, "TOPOLOGY_CHANGE", "NEW_NODE", test.address_) == harness.downstream_);
    EXPECT_TRUE(down == fromProxy(downB()));
    // Other events of the server are untouched by all this.
    harness.downstream_.clear();
    const std::string schema = legacyFrame(4, true, -1, OpEvent, schemaEventBody("ks2"));
    harness.fromServer(schema);
    EXPECT_TRUE(schema == harness.downstream_);
  }
}

// Without events of the proxy's own nothing is ever held back.
TEST(CqlNodeEventsTest, ServerEventsPassWhenTheProxySaidNothing) {
  FilterHarness harness(mirrored());
  handshake(harness, 4, "A driver");
  const std::string from_server = event(4, "STATUS_CHANGE", "DOWN", "10.0.0.2");
  const std::string to_client = event(4, "STATUS_CHANGE", "DOWN", "192.0.2.12");
  harness.fromServer(from_server + from_server);
  EXPECT_TRUE(to_client + to_client == harness.downstream_);
  EXPECT_EQ(0, harness.stats().topology_events_suppressed_.value());
}

// ---- routing by the address the client connected to ----

TEST(CqlNodeEventsTest, RouteByLocalAddress) {
  HarnessOptions options = mirrored();
  options.lb_metadata_key_ = "host_id";
  {
    // A node's advertised endpoint: the load balancer is asked for that node.
    FilterHarness harness(options, "192.0.2.12", 9042);
    EXPECT_EQ(Network::FilterStatus::Continue, harness.new_connection_status_);
    EXPECT_EQ(HostB, harness.lbMetadata("host_id"));
    EXPECT_EQ(0, harness.closes_);
  }
  {
    // The contact endpoint: any node.
    FilterHarness harness(options, ContactAddress, ContactPort);
    EXPECT_EQ(Network::FilterStatus::Continue, harness.new_connection_status_);
    EXPECT_EQ("", harness.lbMetadata("host_id"));
    EXPECT_EQ(0, harness.closes_);
  }
  {
    // An address that is no node's, a node that has left the map for example: refused, rather
    // than sent to a node the client did not ask for.
    FilterHarness harness(options, "192.0.2.13", 9042);
    EXPECT_EQ(Network::FilterStatus::StopIteration, harness.new_connection_status_);
    EXPECT_EQ("", harness.lbMetadata("host_id"));
    EXPECT_EQ(1, harness.closes_);
    EXPECT_EQ(1, harness.stats().cx_unknown_local_address_.value());
  }
  {
    // A node's address on another port is not its endpoint.
    FilterHarness harness(options, "192.0.2.12", 9043);
    EXPECT_EQ(1, harness.closes_);
  }
  {
    // Not configured: nothing is set and nothing refused.
    FilterHarness harness(mirrored(), "192.0.2.13", 9042);
    EXPECT_EQ("", harness.lbMetadata("host_id"));
    EXPECT_EQ(0, harness.closes_);
  }
}

// tcp_proxy can be told to connect upstream only when the client's TLS handshake is done
// (upstream_connect_mode: ON_DOWNSTREAM_TLS_HANDSHAKE with max_early_data_bytes). The filter
// then sees the client's first frames before there is an upstream host. Which node the
// connection is bound to is settled when the host is there, in time for system.local.
TEST(CqlNodeEventsTest, UpstreamHostKnownOnlyAfterTheFirstClientFrames) {
  FilterHarness harness(mirrored(), ContactAddress, ContactPort);
  const std::string options_frame = legacyFrame(4, false, 0, 0x05, "");
  const std::string startup = legacyFrame(4, false, 1, OpStartup, startupBody("A driver"));
  EXPECT_EQ(Network::FilterStatus::Continue, harness.fromClient(options_frame + startup));
  EXPECT_EQ("", harness.session().boundNode());
  // tcp_proxy has connected; the server answers.
  harness.setUpstreamHost("10.0.0.2", 9042);
  harness.fromServer(legacyFrame(4, true, 0, 0x06, std::string(2, '\0')));
  EXPECT_EQ(HostB, harness.session().boundNode());
  harness.fromServer(legacyFrame(4, true, 1, OpReady, ""));
  harness.downstream_.clear();

  // system.local carries the advertised endpoint of the node that was reached.
  harness.fromClient(legacyFrame(4, false, 2, OpQuery, queryBody(4, "SELECT * FROM system.local")));
  harness.fromServer(legacyFrame(
      4, true, 2, OpResult, peersResultBody(4, "local", {{HostB, "10.1.0.2", "10.0.0.2", 9042}})));
  EXPECT_TRUE(legacyFrame(4, true, 2, OpResult,
                          peersResultBody(4, "local", {{HostB, "10.1.0.2", "192.0.2.12", 9042}})) ==
              harness.downstream_);
  EXPECT_EQ(0, harness.closes_);
}

// Statistics that came with the monitoring assets: the driver mix, connections still in the
// handshake, one counter per error code.
TEST(CqlNodeEventsTest, MonitoringStats) {
  ConfigHolder config;
  FilterHarness gocql(config);
  FilterHarness java(config);
  FilterHarness unnamed(config);
  const CqlProxyStats& stats = config.config_->stats();
  EXPECT_EQ(3, stats.cx_handshaking_.value());
  gocql.fromClient(legacyFrame(4, false, 0, OpStartup, startupBody("github.com/gocql/gocql")));
  gocql.fromServer(legacyFrame(4, true, 0, OpReady, ""));
  EXPECT_EQ(2, stats.cx_handshaking_.value());
  java.fromClient(legacyFrame(4, false, 0, OpStartup, startupBody("Apache Cassandra Java Driver")));
  java.fromServer(legacyFrame(4, true, 0, OpReady, ""));
  unnamed.fromClient(legacyFrame(4, false, 0, OpStartup, startupBody()));
  // A connection that ends in the handshake leaves the gauge too.
  unnamed.closeConnection();
  EXPECT_EQ(0, stats.cx_handshaking_.value());
  EXPECT_EQ(1, stats.driver_gocql_.value());
  EXPECT_EQ(1, stats.driver_java_.value());
  EXPECT_EQ(0, stats.driver_other_.value());
  // A second STARTUP on a connection (after a version probe) is the same driver.
  FilterHarness other(config);
  other.fromClient(legacyFrame(4, false, 0, OpStartup, startupBody("something else")));
  other.fromServer(legacyFrame(4, true, 0, OpReady, ""));
  EXPECT_EQ(1, stats.driver_other_.value());

  // One counter per error code, next to the families.
  java.fromClient(legacyFrame(4, false, 2, OpQuery, queryBody(4, "SELECT 0")));
  java.fromServer(legacyFrame(4, true, 2, 0x00, errorBody(4, 0x000A, "protocol error")));
  EXPECT_EQ(1, stats.error_code_protocol_error_.value());
  EXPECT_EQ(1, stats.error_protocol_.value());
  java.fromClient(legacyFrame(4, false, 3, OpQuery, queryBody(4, "SELECT 1")));
  java.fromServer(legacyFrame(4, true, 3, 0x00, errorBody(4, 0x7777, "?")));
  EXPECT_EQ(1, stats.error_code_other_.value());
  EXPECT_EQ(2, stats.response_error_.value());
}

} // namespace
} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
