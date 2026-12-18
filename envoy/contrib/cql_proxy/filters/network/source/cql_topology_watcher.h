#pragma once

#include <chrono>
#include <memory>
#include <string>
#include <vector>

#include "envoy/common/callback.h"
#include "envoy/event/dispatcher.h"
#include "envoy/event/timer.h"
#include "envoy/stats/scope.h"
#include "envoy/stats/stats_macros.h"
#include "envoy/thread_local/thread_local.h"
#include "envoy/upstream/cluster_manager.h"
#include "envoy/upstream/thread_local_cluster.h"
#include "envoy/upstream/upstream.h"

#include "source/common/common/logger.h"

#include "contrib/cql_proxy/filters/network/source/cql_node_events.h"
#include "contrib/cql_proxy/filters/network/source/cql_node_map.h"
#include "cql_topology/state.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {

/**
 * Statistics of the node map of one cluster, rooted at cql_topology.<cluster>.
 */
#define ALL_CQL_TOPOLOGY_STATS(COUNTER, GAUGE)                                                     \
  COUNTER(node_added)                                                                              \
  COUNTER(node_down)                                                                               \
  COUNTER(node_removed)                                                                            \
  COUNTER(node_up)                                                                                 \
  COUNTER(snapshot_updated)                                                                        \
  COUNTER(update_rejected)                                                                         \
  COUNTER(update_total)                                                                            \
  GAUGE(cluster_present, NeverImport)                                                              \
  GAUGE(hosts_invalid, NeverImport)                                                                \
  GAUGE(hosts_unlisted, NeverImport)                                                               \
  GAUGE(hosts_without_metadata, NeverImport)                                                       \
  GAUGE(nodes, NeverImport)                                                                        \
  GAUGE(nodes_unhealthy, NeverImport)

struct CqlTopologyStats {
  ALL_CQL_TOPOLOGY_STATS(GENERATE_COUNTER_STRUCT, GENERATE_GAUGE_STRUCT)
};

/**
 * The topology shared by every filter chain with an equal configuration: the state the rewriter
 * works from and, if a cluster is named, the watch on that cluster's hosts that keeps it
 * current.
 *
 * Threading. It lives on the main thread, where configuration is loaded: it reads the main
 * thread's view of the cluster (the cluster manager keeps one for every thread, the main thread
 * included, and calls back on that thread when a host is added or removed or its health or
 * metadata changes) and builds the node map there. Two things cross to the workers:
 *   - a new snapshot, through cql::topology::TopologyState::setSnapshot(), which is made for
 *     that: the snapshot is immutable and swapped under a lock, a connection picks it up with
 *     its next topology result or event;
 *   - node changes for registered clients, posted to every worker's NodeEventHub through a
 *     thread-local slot. A filter only ever touches the hub of its own thread.
 * The snapshot is always swapped before the changes it contains are posted.
 */
class TopologyWatcher : public NodeEventSource,
                        public Upstream::ClusterUpdateCallbacks,
                        Logger::Loggable<Logger::Id::filter> {
public:
  struct Options {
    // The cluster to watch. Empty: none; the map is what it was made with.
    std::string cluster_;
    // Where a host's metadata says which node it is. Used when the nodes come from the hosts.
    std::string metadata_namespace_;
    std::string host_id_key_;
    std::string address_key_;
    std::string port_key_;
    // Tell registered clients about node changes.
    bool events_enabled_{true};
    // How long a change has to hold before it is told.
    std::chrono::milliseconds event_delay_{100};
  };

  TopologyWatcher(const Options& options, std::unique_ptr<NodeMap> node_map,
                  Upstream::ClusterManager& cluster_manager, Event::Dispatcher& main_dispatcher,
                  ThreadLocal::SlotAllocator& tls, Stats::Scope& scope);

  const std::shared_ptr<cql::topology::TopologyState>& state() const { return state_; }

  // NodeEventSource
  NodeEventHub* hub() override;

  // Upstream::ClusterUpdateCallbacks
  void onClusterAddOrUpdate(absl::string_view cluster_name,
                            Upstream::ThreadLocalClusterCommand& get_cluster) override;
  void onClusterRemoval(absl::string_view cluster_name) override;

  // What `host` says about itself, read with the configured metadata keys. False if the host
  // has no IP address.
  static bool observeHost(const Upstream::Host& host, const Options& options, ObservedHost& out);

  // Applies a set of hosts as if the cluster had reported it. Public for tests.
  void applyHosts(const std::vector<ObservedHost>& hosts);
  // Tells the workers what changed since they were last told. Public for tests; otherwise the
  // timer calls it.
  void flush();

private:
  static CqlTopologyStats generateStats(const std::string& prefix, Stats::Scope& scope) {
    return CqlTopologyStats{ALL_CQL_TOPOLOGY_STATS(POOL_COUNTER_PREFIX(scope, prefix),
                                                   POOL_GAUGE_PREFIX(scope, prefix))};
  }

  void attach(Upstream::ThreadLocalCluster& cluster);
  void onHostsChanged();

  const Options options_;
  std::unique_ptr<NodeMap> node_map_;
  std::shared_ptr<cql::topology::TopologyState> state_;
  CqlTopologyStats stats_;
  std::unique_ptr<ThreadLocal::TypedSlot<NodeEventHub>> tls_;
  Event::TimerPtr timer_;
  Upstream::ClusterUpdateCallbacksHandlePtr cluster_update_handle_;
  // The main thread's view of the cluster; null while the cluster does not exist.
  Upstream::ThreadLocalCluster* cluster_{};
  Common::CallbackHandlePtr member_update_handle_;
};

using TopologyWatcherSharedPtr = std::shared_ptr<TopologyWatcher>;

} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
