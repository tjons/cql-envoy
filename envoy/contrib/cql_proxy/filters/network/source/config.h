#pragma once

#include <cstdint>
#include <map>
#include <memory>

#include "envoy/singleton/instance.h"

#include "source/common/common/logger.h"
#include "source/extensions/filters/network/common/factory_base.h"

#include "contrib/envoy/extensions/filters/network/cql_proxy/v3alpha/cql_proxy.pb.h"
#include "contrib/envoy/extensions/filters/network/cql_proxy/v3alpha/cql_proxy.pb.validate.h"
#include "cql_topology/state.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {

/**
 * The topology states of the server, one per distinct topology configuration.
 *
 * A mirrored-mode deployment has a listener or filter chain for the contact port and one for
 * each node, each with a filter configuration of its own. A driver prepares a statement on one
 * connection and executes it on another, and learns of a node on its control connection long
 * before it opens a pool to it, so what one configuration learns (prepared topology statements,
 * the addresses of nodes) has to be known to the others. Configurations with an equal Topology
 * message get the same state.
 *
 * Used on the main thread, when configuration is loaded. The states themselves are safe to use
 * from every worker.
 */
class TopologyRegistry : public Singleton::Instance {
public:
  // The state registered under `key`. If there is none, or no configuration uses it any more,
  // one is made from `snapshot`.
  std::shared_ptr<cql::topology::TopologyState>
  getOrCreate(uint64_t key, std::shared_ptr<const cql::topology::TopologySnapshot> snapshot);

  size_t sizeForTest() const { return states_.size(); }

private:
  std::map<uint64_t, std::weak_ptr<cql::topology::TopologyState>> states_;
};

/**
 * Config registration for the CQL proxy filter. @see NamedNetworkFilterConfigFactory.
 */
class CqlProxyConfigFactory
    : public Common::ExceptionFreeFactoryBase<
          envoy::extensions::filters::network::cql_proxy::v3alpha::CqlProxy>,
      Logger::Loggable<Logger::Id::filter> {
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
