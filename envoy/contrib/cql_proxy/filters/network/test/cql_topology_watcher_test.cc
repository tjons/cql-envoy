#include <chrono>
#include <memory>
#include <string>
#include <vector>

#include "envoy/config/core/v3/base.pb.h"

#include "source/common/stats/isolated_store_impl.h"

#include "test/common/upstream/utility.h"
#include "test/mocks/event/mocks.h"
#include "test/mocks/thread_local/mocks.h"
#include "test/mocks/upstream/cluster_manager.h"
#include "test/mocks/upstream/thread_local_cluster.h"
#include "test/test_common/utility.h"

#include "contrib/cql_proxy/filters/network/source/cql_node_map.h"
#include "contrib/cql_proxy/filters/network/source/cql_topology_config.h"
#include "contrib/cql_proxy/filters/network/source/cql_topology_watcher.h"
#include "gmock/gmock.h"
#include "gtest/gtest.h"

using testing::_;
using testing::DoAll;
using testing::NiceMock;
using testing::Return;
using testing::SaveArgAddress;

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {
namespace {

// The watch on the cluster that holds the Cassandra nodes: its hosts become the node map, and
// what happens to them becomes events for the connections of every worker. The map itself is
// covered by cql_node_events_test.cc; here it is fed by Envoy's host objects.

const char Cluster[] = "cassandra";
const char HostA[] = "11111111-1111-1111-1111-111111111111";
const char HostB[] = "22222222-2222-2222-2222-222222222222";
const char HostC[] = "33333333-3333-3333-3333-333333333333";

// Keeps what a connection would be told.
class RecordingSubscriber : public NodeEventSubscriber {
public:
  // NodeEventSubscriber
  void onNodeChanges(const std::vector<NodeChange>& changes) override {
    for (const NodeChange& change : changes) {
      told_.push_back(change.host_id_.toString().substr(0, 1) + " " + nodeChangeName(change.kind_) +
                      " " + change.advertised_.address.toString() + ":" +
                      std::to_string(change.advertised_.port));
    }
  }

  std::vector<std::string> told_;
};

using Strings = std::vector<std::string>;

class CqlTopologyWatcherTest : public testing::Test {
public:
  // `from_hosts`: the nodes come from the hosts' metadata; else A and B are listed.
  void makeWatcher(bool from_hosts, bool cluster_exists = true, bool events = true,
                   const std::string& metadata_namespace = "envoy.filters.network.cql_proxy") {
    NodeMap::Options map_options;
    map_options.contact_address_ = "192.0.2.10";
    map_options.contact_port_ = 9042;
    map_options.nodes_from_hosts_ = from_hosts;
    if (!from_hosts) {
      map_options.static_nodes_ = {{HostA, "192.0.2.11", 9042, "10.0.0.1", 9042},
                                   {HostB, "192.0.2.12", 9042, "10.0.0.2", 9042}};
    }
    std::string error;
    std::unique_ptr<NodeMap> map = NodeMap::create(map_options, error);
    ASSERT_NE(nullptr, map) << error;

    options_.cluster_ = Cluster;
    options_.metadata_namespace_ = metadata_namespace;
    options_.host_id_key_ = "host_id";
    options_.address_key_ = "advertised_address";
    options_.port_key_ = "advertised_port";
    options_.events_enabled_ = events;
    options_.event_delay_ = std::chrono::milliseconds(100);

    if (cluster_exists) {
      cluster_manager_.initializeThreadLocalClusters({Cluster});
    }
    EXPECT_CALL(cluster_manager_, addThreadLocalClusterUpdateCallbacks_(_))
        .WillOnce(DoAll(SaveArgAddress(&cluster_callbacks_), Return(nullptr)));
    // Owned by the watcher once it has asked the dispatcher for a timer.
    timer_ = new NiceMock<Event::MockTimer>(&dispatcher_);
    watcher_ = std::make_unique<TopologyWatcher>(options_, std::move(map), cluster_manager_,
                                                 dispatcher_, tls_, *store_.rootScope());
    if (watcher_->hub() != nullptr) {
      watcher_->hub()->subscribe(subscriber_);
    }
  }

  Upstream::HostSharedPtr host(const std::string& address, const std::string& metadata_yaml) {
    return Upstream::makeTestHost(
        cluster_manager_.thread_local_cluster_.cluster_.info_, "tcp://" + address + ":9042",
        TestUtility::parseYaml<envoy::config::core::v3::Metadata>(metadata_yaml));
  }
  // A host with the metadata of a node in the default namespace.
  Upstream::HostSharedPtr node(const std::string& address, const std::string& host_id,
                               const std::string& advertised) {
    return host(address, "filter_metadata: { envoy.filters.network.cql_proxy: { host_id: " +
                             host_id + ", advertised_address: " + advertised + " } }");
  }

  // The cluster's hosts are now these; it says so.
  void setHosts(const Upstream::HostVector& hosts) {
    Upstream::MockPrioritySet& priority_set =
        cluster_manager_.thread_local_cluster_.cluster_.priority_set_;
    priority_set.getMockHostSet(0)->hosts_ = hosts;
    priority_set.runUpdateCallbacks(0, {}, {});
  }
  // Something about a host changed.
  void hostsChanged() {
    cluster_manager_.thread_local_cluster_.cluster_.priority_set_.runUpdateCallbacks(0, {}, {});
  }
  // The delay has passed.
  void fireTimer() {
    ASSERT_TRUE(timer_->enabled_);
    timer_->invokeCallback();
  }

  uint64_t counter(const std::string& name) {
    return store_.rootScope()->counterFromString("cql_topology.cassandra." + name).value();
  }
  uint64_t gauge(const std::string& name) {
    return store_.rootScope()
        ->gaugeFromString("cql_topology.cassandra." + name, Stats::Gauge::ImportMode::NeverImport)
        .value();
  }
  size_t visibleNodes() { return watcher_->state()->snapshot()->nodes().size(); }

  NiceMock<Upstream::MockClusterManager> cluster_manager_;
  NiceMock<Event::MockDispatcher> dispatcher_;
  NiceMock<ThreadLocal::MockInstance> tls_;
  Stats::IsolatedStoreImpl store_;
  TopologyWatcher::Options options_;
  Upstream::ClusterUpdateCallbacks* cluster_callbacks_{};
  NiceMock<Event::MockTimer>* timer_{};
  RecordingSubscriber subscriber_;
  std::unique_ptr<TopologyWatcher> watcher_;
};

TEST_F(CqlTopologyWatcherTest, HostsBecomeNodes) {
  const Upstream::HostSharedPtr a = node("10.0.0.1", HostA, "192.0.2.11");
  const Upstream::HostSharedPtr b = node("10.0.0.2", HostB, "192.0.2.12");
  cluster_manager_.thread_local_cluster_.cluster_.priority_set_.getMockHostSet(0)->hosts_ = {a, b};
  makeWatcher(true);
  // The hosts that were there are the map from the start.
  EXPECT_EQ(2, visibleNodes());
  EXPECT_EQ(2, gauge("nodes"));
  EXPECT_EQ(1, gauge("cluster_present"));
  EXPECT_EQ(1, counter("snapshot_updated"));
  const auto snapshot = watcher_->state()->snapshot();
  const auto node_a = snapshot->find(*cql::topology::HostId::parse(HostA));
  ASSERT_NE(nullptr, node_a);
  EXPECT_EQ("192.0.2.11", node_a->address.toString());
  EXPECT_EQ(9042, node_a->port);
  EXPECT_EQ(HostB,
            snapshot->findByNative(*cql::topology::IpAddress::parse("10.0.0.2"), 9042)->toString());
  // The first state is nobody's news.
  EXPECT_FALSE(timer_->enabled_);

  // A host is added, with a port of its own; one without metadata and one with a host_id that
  // is none are not nodes.
  const Upstream::HostSharedPtr c =
      host("10.0.0.3",
           "filter_metadata: { envoy.filters.network.cql_proxy: { host_id: " + std::string(HostC) +
               ", advertised_address: 192.0.2.13, advertised_port: 9142 } }");
  setHosts({a, b, c, host("10.0.0.8", "{}"), node("10.0.0.9", "nobody", "192.0.2.19")});
  EXPECT_EQ(3, visibleNodes());
  EXPECT_EQ(1, gauge("hosts_without_metadata"));
  EXPECT_EQ(1, gauge("hosts_invalid"));
  // Clients are told when the delay has passed. The snapshot was there before.
  EXPECT_EQ(0, subscriber_.told_.size());
  fireTimer();
  EXPECT_EQ((Strings{"3 NEW_NODE 192.0.2.13:9142"}), subscriber_.told_);
  EXPECT_EQ(1, counter("node_added"));

  // A host is removed.
  subscriber_.told_.clear();
  setHosts({a, c});
  EXPECT_EQ(2, visibleNodes());
  fireTimer();
  EXPECT_EQ((Strings{"2 REMOVED_NODE 192.0.2.12:9042"}), subscriber_.told_);
  EXPECT_EQ(1, counter("node_removed"));

  // The metadata of a host changes: Envoy replaces the host object.
  subscriber_.told_.clear();
  setHosts({node("10.0.0.1", HostA, "192.0.2.21"), c});
  EXPECT_EQ("192.0.2.21", watcher_->state()
                              ->snapshot()
                              ->find(*cql::topology::HostId::parse(HostA))
                              ->address.toString());
  fireTimer();
  EXPECT_EQ((Strings{"1 REMOVED_NODE 192.0.2.11:9042", "1 NEW_NODE 192.0.2.21:9042"}),
            subscriber_.told_);

  // Two hosts that claim one advertised address: not a map. The last one stays.
  const auto last_good = watcher_->state()->snapshot();
  setHosts({node("10.0.0.1", HostA, "192.0.2.21"), c, node("10.0.0.2", HostB, "192.0.2.21")});
  EXPECT_EQ(1, counter("update_rejected"));
  EXPECT_EQ(last_good, watcher_->state()->snapshot());
  EXPECT_EQ(2, gauge("nodes"));
  EXPECT_FALSE(timer_->enabled_);
}

TEST_F(CqlTopologyWatcherTest, HealthBecomesEvents) {
  const Upstream::HostSharedPtr a = node("10.0.0.1", HostA, "192.0.2.11");
  const Upstream::HostSharedPtr b = node("10.0.0.2", HostB, "192.0.2.12");
  cluster_manager_.thread_local_cluster_.cluster_.priority_set_.getMockHostSet(0)->hosts_ = {a, b};
  makeWatcher(true);

  // A health check fails. The host set says "something changed" without adding or removing.
  b->healthFlagSet(Upstream::Host::HealthFlag::FAILED_ACTIVE_HC);
  hostsChanged();
  EXPECT_EQ(1, gauge("nodes_unhealthy"));
  EXPECT_EQ(1, counter("snapshot_updated"));
  fireTimer();
  EXPECT_EQ((Strings{"2 DOWN 192.0.2.12:9042"}), subscriber_.told_);
  EXPECT_EQ(1, counter("node_down"));

  // More callbacks while nothing has changed for the node map: no timer, no event.
  hostsChanged();
  EXPECT_FALSE(timer_->enabled_);

  // It recovers; an outlier ejection of the other node comes and goes within the delay.
  subscriber_.told_.clear();
  b->healthFlagClear(Upstream::Host::HealthFlag::FAILED_ACTIVE_HC);
  a->healthFlagSet(Upstream::Host::HealthFlag::FAILED_OUTLIER_CHECK);
  hostsChanged();
  a->healthFlagClear(Upstream::Host::HealthFlag::FAILED_OUTLIER_CHECK);
  hostsChanged();
  fireTimer();
  EXPECT_EQ((Strings{"2 UP 192.0.2.12:9042"}), subscriber_.told_);
  EXPECT_EQ(0, gauge("nodes_unhealthy"));

  // The discovery service can say it too.
  subscriber_.told_.clear();
  a->healthFlagSet(Upstream::Host::HealthFlag::FAILED_EDS_HEALTH);
  hostsChanged();
  fireTimer();
  EXPECT_EQ((Strings{"1 DOWN 192.0.2.11:9042"}), subscriber_.told_);
}

// The cluster can come from CDS after the listener, be replaced, and go.
TEST_F(CqlTopologyWatcherTest, ClusterAppearsIsReplacedAndGoes) {
  makeWatcher(true, false);
  EXPECT_EQ(0, visibleNodes());
  EXPECT_EQ(0, gauge("cluster_present"));
  ASSERT_NE(nullptr, cluster_callbacks_);

  const Upstream::HostSharedPtr a = node("10.0.0.1", HostA, "192.0.2.11");
  cluster_manager_.thread_local_cluster_.cluster_.priority_set_.getMockHostSet(0)->hosts_ = {a};
  Upstream::ThreadLocalClusterCommand command = [this]() -> Upstream::ThreadLocalCluster& {
    return cluster_manager_.thread_local_cluster_;
  };
  // Another cluster is none of its business.
  cluster_callbacks_->onClusterAddOrUpdate("other", command);
  EXPECT_EQ(0, visibleNodes());
  cluster_callbacks_->onClusterAddOrUpdate(Cluster, command);
  EXPECT_EQ(1, visibleNodes());
  EXPECT_EQ(1, gauge("cluster_present"));
  EXPECT_FALSE(timer_->enabled_);

  // Replaced by a cluster with other hosts.
  NiceMock<Upstream::MockThreadLocalCluster> replacement;
  replacement.cluster_.priority_set_.getMockHostSet(0)->hosts_ = {
      a, node("10.0.0.2", HostB, "192.0.2.12")};
  Upstream::ThreadLocalClusterCommand replace = [&replacement]() -> Upstream::ThreadLocalCluster& {
    return replacement;
  };
  cluster_callbacks_->onClusterAddOrUpdate(Cluster, replace);
  EXPECT_EQ(2, visibleNodes());
  fireTimer();
  EXPECT_EQ((Strings{"2 NEW_NODE 192.0.2.12:9042"}), subscriber_.told_);
  // The old cluster's host set is no longer listened to.
  setHosts({});
  EXPECT_EQ(2, visibleNodes());

  // Removed: no cluster, no nodes.
  subscriber_.told_.clear();
  cluster_callbacks_->onClusterRemoval("other");
  EXPECT_EQ(2, visibleNodes());
  cluster_callbacks_->onClusterRemoval(Cluster);
  EXPECT_EQ(0, visibleNodes());
  EXPECT_EQ(0, gauge("cluster_present"));
  fireTimer();
  EXPECT_EQ(2, subscriber_.told_.size());
  // Its hosts changing afterwards reaches nobody.
  replacement.cluster_.priority_set_.runUpdateCallbacks(0, {}, {});
  EXPECT_EQ(0, visibleNodes());
}

// The metadata can live where the load balancer reads it, so that one block serves both.
TEST_F(CqlTopologyWatcherTest, MetadataNamespaceAndValueTypes) {
  makeWatcher(true, true, true, "envoy.lb");
  setHosts({
      // The default namespace is not read now.
      node("10.0.0.1", HostA, "192.0.2.11"),
      host("10.0.0.2", "filter_metadata: { envoy.lb: { host_id: " + std::string(HostB) +
                           ", advertised_address: 192.0.2.12, advertised_port: \"9142\" } }"),
      // A port that is none, and a host_id that is not a string.
      host("10.0.0.3", "filter_metadata: { envoy.lb: { host_id: " + std::string(HostC) +
                           ", advertised_address: 192.0.2.13, advertised_port: 70000 } }"),
      host("10.0.0.4", "filter_metadata: { envoy.lb: { host_id: 4, advertised_address: "
                       "192.0.2.14 } }"),
  });
  EXPECT_EQ(1, visibleNodes());
  EXPECT_EQ(9142, watcher_->state()->snapshot()->find(*cql::topology::HostId::parse(HostB))->port);
  EXPECT_EQ(1, gauge("hosts_without_metadata"));
  EXPECT_EQ(2, gauge("hosts_invalid"));

  ObservedHost observed;
  const Upstream::HostSharedPtr with_port =
      host("10.0.0.5", "filter_metadata: { envoy.lb: { advertised_port: 9.5 } }");
  ASSERT_TRUE(TopologyWatcher::observeHost(*with_port, options_, observed));
  EXPECT_EQ("10.0.0.5", observed.address_);
  EXPECT_EQ(9042, observed.port_);
  EXPECT_TRUE(observed.healthy_);
  EXPECT_FALSE(observed.host_id_.has_value());
  EXPECT_TRUE(observed.advertised_port_invalid_);
}

// With listed nodes the cluster only says which of them can be reached.
TEST_F(CqlTopologyWatcherTest, StaticNodesTakeHealthFromTheCluster) {
  const Upstream::HostSharedPtr a = host("10.0.0.1", "{}");
  const Upstream::HostSharedPtr b = host("10.0.0.2", "{}");
  cluster_manager_.thread_local_cluster_.cluster_.priority_set_.getMockHostSet(0)->hosts_ = {
      a, b, host("10.0.0.9", "{}")};
  makeWatcher(false);
  const auto snapshot = watcher_->state()->snapshot();
  EXPECT_EQ(2, visibleNodes());
  EXPECT_EQ(1, gauge("hosts_unlisted"));
  EXPECT_EQ(0, counter("snapshot_updated"));

  a->healthFlagSet(Upstream::Host::HealthFlag::FAILED_ACTIVE_HC);
  hostsChanged();
  fireTimer();
  EXPECT_EQ((Strings{"1 DOWN 192.0.2.11:9042"}), subscriber_.told_);
  // Hosts that go do not take their nodes with them.
  setHosts({});
  EXPECT_EQ(snapshot, watcher_->state()->snapshot());
  EXPECT_FALSE(timer_->enabled_);
}

TEST_F(CqlTopologyWatcherTest, EventsCanBeSwitchedOff) {
  const Upstream::HostSharedPtr a = node("10.0.0.1", HostA, "192.0.2.11");
  cluster_manager_.thread_local_cluster_.cluster_.priority_set_.getMockHostSet(0)->hosts_ = {a};
  makeWatcher(true, true, false);
  // Nowhere to subscribe.
  EXPECT_EQ(nullptr, watcher_->hub());
  // The map and the statistics are kept all the same.
  a->healthFlagSet(Upstream::Host::HealthFlag::FAILED_ACTIVE_HC);
  hostsChanged();
  EXPECT_EQ(1, gauge("nodes_unhealthy"));
  fireTimer();
  EXPECT_EQ(1, counter("node_down"));
  setHosts({a, node("10.0.0.2", HostB, "192.0.2.12")});
  EXPECT_EQ(2, visibleNodes());
}

} // namespace
} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
