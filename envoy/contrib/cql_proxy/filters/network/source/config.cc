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
#include "contrib/cql_proxy/filters/network/source/cql_topology_config.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {

SINGLETON_MANAGER_REGISTRATION(cql_proxy_topology_registry);

std::shared_ptr<cql::topology::TopologyState>
TopologyRegistry::getOrCreate(uint64_t key,
                              std::shared_ptr<const cql::topology::TopologySnapshot> snapshot) {
  // Forget the states whose last configuration is gone.
  for (auto it = states_.begin(); it != states_.end();) {
    if (it->second.expired()) {
      it = states_.erase(it);
    } else {
      ++it;
    }
  }
  const auto found = states_.find(key);
  if (found != states_.end()) {
    std::shared_ptr<cql::topology::TopologyState> state = found->second.lock();
    if (state != nullptr) {
      return state;
    }
  }
  std::shared_ptr<cql::topology::TopologyState> state =
      std::make_shared<cql::topology::TopologyState>(std::move(snapshot));
  states_[key] = state;
  return state;
}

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
    if (!topology.has_static_nodes()) {
      return absl::InvalidArgumentError(
          "cql_proxy: topology: mirrored mode needs static_nodes (endpoint_metadata is not "
          "implemented yet)");
    }
    std::vector<TopologyNode> nodes;
    for (const Topology::Node& node : topology.static_nodes().nodes()) {
      TopologyNode out;
      out.host_id_ = node.host_id();
      out.address_ = node.address();
      out.port_ = node.port();
      out.native_address_ = node.native_address();
      out.native_port_ = node.native_port();
      nodes.push_back(out);
    }
    std::string error;
    std::shared_ptr<const cql::topology::TopologySnapshot> snapshot =
        makeTopologySnapshot(topology.contact_address(), topology.contact_port(), nodes, error);
    if (snapshot == nullptr) {
      return absl::InvalidArgumentError(fmt::format("cql_proxy: topology: {}", error));
    }
    if (!snapshot->addressPerNode()) {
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
    // Pinned: the registry only holds weak pointers, and looking it up again must find it.
    std::shared_ptr<TopologyRegistry> registry =
        context.serverFactoryContext().singletonManager().getTyped<TopologyRegistry>(
            SINGLETON_MANAGER_REGISTERED_NAME(cql_proxy_topology_registry),
            []() { return std::make_shared<TopologyRegistry>(); }, true);
    options.session_.topology_state_ =
        registry->getOrCreate(MessageUtil::hash(topology), std::move(snapshot));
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
