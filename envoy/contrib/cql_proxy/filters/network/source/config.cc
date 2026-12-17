#include "contrib/cql_proxy/filters/network/source/config.h"

#include <memory>

#include "envoy/registry/registry.h"

#include "source/common/protobuf/utility.h"

#include "contrib/cql_proxy/filters/network/source/cql_filter.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {

absl::StatusOr<Network::FilterFactoryCb> CqlProxyConfigFactory::createFilterFactoryFromProtoTyped(
    const envoy::extensions::filters::network::cql_proxy::v3alpha::CqlProxy& proto_config,
    Server::Configuration::FactoryContext& context) {
  using Topology = envoy::extensions::filters::network::cql_proxy::v3alpha::Topology;

  // The fields exist so the configuration does not have to be redesigned later. Until the
  // features exist, accepting them silently would promise something the filter does not do.
  if (proto_config.has_topology() && proto_config.topology().mode() != Topology::PASSTHROUGH) {
    return absl::InvalidArgumentError("cql_proxy: topology rewriting is not implemented yet");
  }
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
  // EXTENSION POINT (topology rewriting): build a cql::topology::TopologyState from
  // proto_config.topology() and the cluster's endpoint metadata, shared by all connections, and
  // put it in options.session_.topology_state_.
  // EXTENSION POINT (authorization): create the cql::analyzer::StatementCache (one per upstream
  // cluster) and put it in options.session_.statement_cache_.

  CqlFilterConfigSharedPtr filter_config =
      std::make_shared<CqlFilterConfig>(options, context.scope());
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
