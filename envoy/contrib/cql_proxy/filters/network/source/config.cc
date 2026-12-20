#include "contrib/cql_proxy/filters/network/source/config.h"

#include <chrono>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "envoy/registry/registry.h"
#include "envoy/singleton/manager.h"

#include "source/common/access_log/access_log_impl.h"
#include "source/common/protobuf/utility.h"

#include "contrib/cql_proxy/filters/network/source/cql_access_log.h"
#include "contrib/cql_proxy/filters/network/source/cql_filter.h"
#include "contrib/cql_proxy/filters/network/source/cql_node_map.h"
#include "contrib/cql_proxy/filters/network/source/cql_topology_config.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {

SINGLETON_MANAGER_REGISTRATION(cql_proxy_topology_registry);

TopologyWatcherSharedPtr TopologyRegistry::find(uint64_t key) {
  // Forget the watchers whose last configuration is gone.
  for (auto it = watchers_.begin(); it != watchers_.end();) {
    if (it->second.expired()) {
      it = watchers_.erase(it);
    } else {
      ++it;
    }
  }
  const auto found = watchers_.find(key);
  return found != watchers_.end() ? found->second.lock() : nullptr;
}

void TopologyRegistry::add(uint64_t key, const TopologyWatcherSharedPtr& watcher) {
  watchers_[key] = watcher;
}

namespace {

// Defaults of Topology.EndpointMetadataNodes.
constexpr char DefaultMetadataNamespace[] = "envoy.filters.network.cql_proxy";
constexpr char DefaultHostIdKey[] = "host_id";
constexpr char DefaultAddressKey[] = "advertised_address";
constexpr char DefaultPortKey[] = "advertised_port";

std::string valueOr(const std::string& value, const char* fallback) {
  return value.empty() ? std::string(fallback) : value;
}

} // namespace

absl::StatusOr<Network::FilterFactoryCb> CqlProxyConfigFactory::createFilterFactoryFromProtoTyped(
    const envoy::extensions::filters::network::cql_proxy::v3alpha::CqlProxy& proto_config,
    Server::Configuration::FactoryContext& context) {
  using Topology = envoy::extensions::filters::network::cql_proxy::v3alpha::Topology;

  // The authorization fields exist so the configuration does not have to be redesigned later.
  // Until the feature exists, accepting them silently would promise something the filter does
  // not do.
  if (proto_config.has_authorization()) {
    return absl::InvalidArgumentError("cql_proxy: authorization is not implemented yet");
  }

  CqlFilterConfig::Options options;
  options.stat_prefix_ = fmt::format("cql.{}", proto_config.stat_prefix());
  options.session_.max_frame_size_ =
      PROTOBUF_GET_WRAPPED_OR_DEFAULT(proto_config, max_frame_size, cql::kDefaultMaxFrameSize);
  const auto& experimental = proto_config.experimental();
  options.session_.reject_query_substring_ = experimental.reject_query_substring();
  options.session_.rebuild_requests_ = experimental.rebuild_requests();
  options.session_.rebuild_responses_ = experimental.rebuild_responses();
  options.reset_until_upstream_responds_ = proto_config.reset_until_upstream_responds();
  options.session_.max_tracked_requests_ =
      PROTOBUF_GET_WRAPPED_OR_DEFAULT(proto_config, max_tracked_requests, 1024);

  // Per-request access logs. Each logger gets the parser for the %CQL_...% commands; whatever
  // that parser does not know is left to Envoy's own commands.
  for (const auto& log_config : proto_config.access_log()) {
    std::vector<Formatter::CommandParserPtr> command_parsers;
    command_parsers.push_back(createCqlCommandParser());
    options.access_logs_.push_back(
        AccessLog::AccessLogFactory::fromProto(log_config, context, std::move(command_parsers)));
  }
  // The consistency level and the prepared id are read from requests only for a log.
  options.session_.capture_request_fields_ = !options.access_logs_.empty();
  const auto& log_options = proto_config.access_log_options();
  options.log_errors_only_ = log_options.errors_only();
  options.log_min_duration_ =
      std::chrono::milliseconds(PROTOBUF_GET_MS_OR_DEFAULT(log_options, min_duration, 0));
  options.log_sample_one_in_ = log_options.sample_one_in();
  // EXTENSION POINT (authorization): create the cql::analyzer::StatementCache (one per upstream
  // cluster) and put it in options.session_.statement_cache_.

  const Topology& topology = proto_config.topology();
  switch (topology.mode()) {
  case Topology::PASSTHROUGH:
    break;
  case Topology::MIRRORED: {
    NodeMap::Options map_options;
    map_options.contact_address_ = topology.contact_address();
    map_options.contact_port_ = topology.contact_port();
    map_options.require_address_per_node_ = topology.require_address_per_node();
    TopologyWatcher::Options watcher_options;
    watcher_options.cluster_ = topology.cluster();
    const auto& metadata = topology.endpoint_metadata();
    watcher_options.metadata_namespace_ =
        valueOr(metadata.metadata_namespace(), DefaultMetadataNamespace);
    watcher_options.host_id_key_ = valueOr(metadata.host_id_key(), DefaultHostIdKey);
    watcher_options.address_key_ = valueOr(metadata.address_key(), DefaultAddressKey);
    watcher_options.port_key_ = valueOr(metadata.port_key(), DefaultPortKey);
    watcher_options.events_enabled_ = !topology.node_events().disabled();
    watcher_options.event_delay_ =
        std::chrono::milliseconds(PROTOBUF_GET_MS_OR_DEFAULT(topology.node_events(), delay, 100));

    if (topology.has_static_nodes()) {
      for (const Topology::Node& node : topology.static_nodes().nodes()) {
        TopologyNode out;
        out.host_id_ = node.host_id();
        out.address_ = node.address();
        out.port_ = node.port();
        out.native_address_ = node.native_address();
        out.native_port_ = node.native_port();
        map_options.static_nodes_.push_back(out);
      }
    } else if (topology.has_endpoint_metadata()) {
      map_options.nodes_from_hosts_ = true;
      if (topology.cluster().empty()) {
        return absl::InvalidArgumentError(
            "cql_proxy: topology: endpoint_metadata needs cluster, the cluster whose endpoints "
            "are the nodes");
      }
    } else {
      return absl::InvalidArgumentError(
          "cql_proxy: topology: mirrored mode needs static_nodes or endpoint_metadata");
    }

    // Pinned: the registry only holds weak pointers, and looking it up again must find it.
    std::shared_ptr<TopologyRegistry> registry =
        context.serverFactoryContext().singletonManager().getTyped<TopologyRegistry>(
            SINGLETON_MANAGER_REGISTERED_NAME(cql_proxy_topology_registry),
            []() { return std::make_shared<TopologyRegistry>(); }, true);
    const uint64_t key = MessageUtil::hash(topology);
    TopologyWatcherSharedPtr watcher = registry->find(key);
    if (watcher == nullptr) {
      std::string error;
      std::unique_ptr<NodeMap> node_map = NodeMap::create(map_options, error);
      if (node_map == nullptr) {
        return absl::InvalidArgumentError(fmt::format("cql_proxy: topology: {}", error));
      }
      if (!node_map->snapshot()->addressPerNode()) {
        // PLAN.md section 4.4: gocql tells hosts apart by address alone and the Node.js driver
        // dials every node on one port, so neither can use nodes that differ only by port.
        if (topology.require_address_per_node()) {
          return absl::InvalidArgumentError(
              "cql_proxy: topology: some nodes share an advertised address or use the contact "
              "address, and require_address_per_node is set");
        }
        ENVOY_LOG(warn,
                  "cql_proxy: topology: some nodes share an advertised address or use the contact "
                  "address and differ by port only. gocql and the Node.js driver cannot use "
                  "such a topology: gocql sees those nodes as one host, the Node.js driver dials "
                  "every node on its one configured port.");
      }
      Server::Configuration::ServerFactoryContext& server = context.serverFactoryContext();
      watcher = std::make_shared<TopologyWatcher>(
          watcher_options, std::move(node_map), server.clusterManager(),
          server.mainThreadDispatcher(), server.threadLocal(), server.serverScope());
      registry->add(key, watcher);
    }
    options.session_.topology_state_ = watcher->state();
    // Also what keeps the watcher alive for as long as this configuration is.
    options.node_events_ = watcher;
    if (topology.route_by_local_address()) {
      options.lb_metadata_key_ = watcher_options.host_id_key_;
    }
    switch (topology.event_address_mode()) {
    case Topology::REWRITE:
      options.session_.event_addresses_ = cql::topology::EventAddressMode::Rewrite;
      break;
    case Topology::KEEP_ORIGINAL:
      options.session_.event_addresses_ = cql::topology::EventAddressMode::KeepOriginal;
      break;
    default:
      // BY_DRIVER: left to each connection.
      break;
    }
    switch (topology.internode_address_mode()) {
    case Topology::INTERNODE_KEEP:
      options.session_.internode_addresses_ = cql::topology::InternodeAddressMode::Keep;
      break;
    case Topology::INTERNODE_ADVERTISE:
      options.session_.internode_addresses_ = cql::topology::InternodeAddressMode::Advertise;
      break;
    default:
      // INTERNODE_BY_DRIVER: left to each connection.
      break;
    }
    break;
  }
  default:
    return absl::InvalidArgumentError("cql_proxy: topology: this mode is not implemented yet");
  }

  CqlFilterConfigSharedPtr filter_config = std::make_shared<CqlFilterConfig>(
      options, context.scope(), context.serverFactoryContext().timeSource());
  return [filter_config](Network::FilterManager& filter_manager) -> void {
    filter_manager.addFilter(std::make_shared<CqlFilter>(filter_config));
  };
}

/**
 * Static registration for the CQL proxy filter. @see RegisterFactory.
 */
REGISTER_FACTORY(CqlProxyConfigFactory, Server::Configuration::NamedNetworkFilterConfigFactory);

} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
