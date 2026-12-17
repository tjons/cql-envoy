#pragma once

#include "source/extensions/filters/network/common/factory_base.h"

#include "contrib/envoy/extensions/filters/network/cql_proxy/v3alpha/cql_proxy.pb.h"
#include "contrib/envoy/extensions/filters/network/cql_proxy/v3alpha/cql_proxy.pb.validate.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {

/**
 * Config registration for the CQL proxy filter. @see NamedNetworkFilterConfigFactory.
 */
class CqlProxyConfigFactory
    : public Common::ExceptionFreeFactoryBase<
          envoy::extensions::filters::network::cql_proxy::v3alpha::CqlProxy> {
public:
  // The name is not in source/extensions/filters/network/well_known_names.h: the extension lives
  // out of the upstream tree and leaves that file alone.
  static constexpr char FilterName[] = "envoy.filters.network.cql_proxy";

  CqlProxyConfigFactory() : ExceptionFreeFactoryBase{FilterName} {}

private:
  absl::StatusOr<Network::FilterFactoryCb> createFilterFactoryFromProtoTyped(
      const envoy::extensions::filters::network::cql_proxy::v3alpha::CqlProxy& proto_config,
      Server::Configuration::FactoryContext& context) override;
};

} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
