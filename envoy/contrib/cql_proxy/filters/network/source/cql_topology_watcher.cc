#include "contrib/cql_proxy/filters/network/source/cql_topology_watcher.h"

#include <cmath>
#include <utility>

#include "envoy/config/core/v3/base.pb.h"

#include "source/common/protobuf/protobuf.h"

#include "absl/strings/numbers.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {

namespace {

// A port given as a number or as a string of digits. 0 if it is neither or out of range.
uint32_t portOf(const Protobuf::Value& value) {
  if (value.kind_case() == Protobuf::Value::kNumberValue) {
    const double number = value.number_value();
    if (number >= 1 && number <= 65535 && std::floor(number) == number) {
      return static_cast<uint32_t>(number);
    }
    return 0;
  }
  if (value.kind_case() == Protobuf::Value::kStringValue) {
    uint32_t port = 0;
    if (absl::SimpleAtoi(value.string_value(), &port) && port >= 1 && port <= 65535) {
      return port;
    }
  }
  return 0;
}

} // namespace

TopologyWatcher::TopologyWatcher(const Options& options, std::unique_ptr<NodeMap> node_map,
                                 Upstream::ClusterManager& cluster_manager,
                                 Event::Dispatcher& main_dispatcher,
                                 ThreadLocal::SlotAllocator& tls, Stats::Scope& scope)
    : options_(options), node_map_(std::move(node_map)),
      state_(std::make_shared<cql::topology::TopologyState>(node_map_->snapshot())),
      stats_(generateStats(
          "cql_topology." + (options.cluster_.empty() ? std::string("static") : options.cluster_) +
              ".",
          scope)) {
  if (options_.cluster_.empty()) {
    return;
  }
  if (options_.events_enabled_) {
    tls_ = ThreadLocal::TypedSlot<NodeEventHub>::makeUnique(tls);
    tls_->set([](Event::Dispatcher&) { return std::make_shared<NodeEventHub>(); });
  }
  timer_ = main_dispatcher.createTimer([this]() { flush(); });
  // The cluster may not exist yet (it comes from CDS, or is still warming); it is picked up
  // when it appears, and again whenever it is replaced.
  cluster_update_handle_ = cluster_manager.addThreadLocalClusterUpdateCallbacks(*this);
  Upstream::ThreadLocalCluster* cluster = cluster_manager.getThreadLocalCluster(options_.cluster_);
  if (cluster != nullptr) {
    attach(*cluster);
  }
}

NodeEventHub* TopologyWatcher::hub() {
  if (tls_ == nullptr || !tls_->currentThreadRegistered()) {
    return nullptr;
  }
  return tls_->get().ptr();
}

void TopologyWatcher::onClusterAddOrUpdate(absl::string_view cluster_name,
                                           Upstream::ThreadLocalClusterCommand& get_cluster) {
  if (cluster_name != options_.cluster_) {
    return;
  }
  // A replaced cluster has a host set of its own.
  member_update_handle_.reset();
  attach(get_cluster());
}

void TopologyWatcher::onClusterRemoval(absl::string_view cluster_name) {
  if (cluster_name != options_.cluster_) {
    return;
  }
  member_update_handle_.reset();
  cluster_ = nullptr;
  stats_.cluster_present_.set(0);
  // No cluster, no nodes that can be reached through it.
  applyHosts({});
}

void TopologyWatcher::attach(Upstream::ThreadLocalCluster& cluster) {
  cluster_ = &cluster;
  stats_.cluster_present_.set(1);
  // Called for every change to any host of the cluster: added, removed, health, metadata.
  member_update_handle_ = cluster.prioritySet().addMemberUpdateCb(
      [this](const Upstream::HostVector&, const Upstream::HostVector&) { onHostsChanged(); });
  onHostsChanged();
}

bool TopologyWatcher::observeHost(const Upstream::Host& host, const Options& options,
                                  ObservedHost& out) {
  const Network::Address::InstanceConstSharedPtr address = host.address();
  if (address == nullptr || address->ip() == nullptr) {
    return false;
  }
  out.address_ = address->ip()->addressAsString();
  out.port_ = address->ip()->port();
  // A degraded host still takes connections.
  out.healthy_ = host.coarseHealth() != Upstream::Host::Health::Unhealthy;
  const Upstream::MetadataConstSharedPtr metadata = host.metadata();
  if (metadata == nullptr) {
    return true;
  }
  const auto filter_metadata = metadata->filter_metadata().find(options.metadata_namespace_);
  if (filter_metadata == metadata->filter_metadata().end()) {
    return true;
  }
  const auto& fields = filter_metadata->second.fields();
  const auto host_id = fields.find(options.host_id_key_);
  if (host_id != fields.end()) {
    // Not a string: kept, as an id nothing parses, so that the host counts as invalid.
    out.host_id_ = host_id->second.string_value();
  }
  const auto advertised = fields.find(options.address_key_);
  if (advertised != fields.end()) {
    out.advertised_address_ = advertised->second.string_value();
  }
  const auto port = fields.find(options.port_key_);
  if (port != fields.end()) {
    out.advertised_port_ = portOf(port->second);
    out.advertised_port_invalid_ = out.advertised_port_ == 0;
  }
  return true;
}

void TopologyWatcher::onHostsChanged() {
  if (cluster_ == nullptr) {
    return;
  }
  std::vector<ObservedHost> hosts;
  for (const Upstream::HostSetPtr& host_set : cluster_->prioritySet().hostSetsPerPriority()) {
    for (const Upstream::HostSharedPtr& host : host_set->hosts()) {
      ObservedHost observed;
      // A host without an IP address (a pipe) is no Cassandra node.
      if (observeHost(*host, options_, observed)) {
        hosts.push_back(std::move(observed));
      }
    }
  }
  applyHosts(hosts);
}

void TopologyWatcher::applyHosts(const std::vector<ObservedHost>& hosts) {
  stats_.update_total_.inc();
  NodeMap::UpdateResult result = node_map_->update(hosts);
  if (result.rejected_) {
    stats_.update_rejected_.inc();
    ENVOY_LOG(warn,
              "cql_proxy: the endpoints of cluster '{}' do not make a usable node map ({}); "
              "clients keep the last one",
              options_.cluster_, result.error_);
  }
  if (result.snapshot_ != nullptr) {
    stats_.snapshot_updated_.inc();
    ENVOY_LOG(info, "cql_proxy: cluster '{}': {} nodes are visible to clients", options_.cluster_,
              result.nodes_);
    state_->setSnapshot(std::move(result.snapshot_));
  }
  stats_.nodes_.set(result.nodes_);
  stats_.nodes_unhealthy_.set(result.nodes_unhealthy_);
  stats_.hosts_without_metadata_.set(result.hosts_without_metadata_);
  stats_.hosts_invalid_.set(result.hosts_invalid_);
  stats_.hosts_unlisted_.set(result.hosts_unlisted_);
  // Clients are told once the change has held for a while; whatever happens until then is
  // told with it, or not at all if it has undone itself.
  if (timer_ != nullptr && node_map_->changesPending() && !timer_->enabled()) {
    timer_->enableTimer(options_.event_delay_);
  }
}

void TopologyWatcher::flush() {
  std::vector<NodeChange> changes = node_map_->takeChanges();
  if (changes.empty()) {
    return;
  }
  for (const NodeChange& change : changes) {
    ENVOY_LOG(info, "cql_proxy: cluster '{}': node {} {}", options_.cluster_,
              change.host_id_.toString(), nodeChangeName(change.kind_));
    switch (change.kind_) {
    case NodeChange::Kind::Added:
      stats_.node_added_.inc();
      break;
    case NodeChange::Kind::Removed:
      stats_.node_removed_.inc();
      break;
    case NodeChange::Kind::Up:
      stats_.node_up_.inc();
      break;
    case NodeChange::Kind::Down:
      stats_.node_down_.inc();
      break;
    }
  }
  if (tls_ == nullptr || tls_->isShutdown()) {
    return;
  }
  const std::shared_ptr<const std::vector<NodeChange>> shared =
      std::make_shared<const std::vector<NodeChange>>(std::move(changes));
  tls_->runOnAllThreads([shared](OptRef<NodeEventHub> hub) {
    if (hub.has_value()) {
      hub->deliver(*shared);
    }
  });
}

} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
