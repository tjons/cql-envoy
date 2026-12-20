#pragma once

#include <cstdint>
#include <map>
#include <memory>

#include "envoy/singleton/instance.h"

#include "source/common/common/logger.h"
#include "source/extensions/filters/network/common/factory_base.h"

#include "contrib/cql_proxy/filters/network/source/cql_topology_watcher.h"
#include "contrib/envoy/extensions/filters/network/cql_proxy/v3alpha/cql_proxy.pb.h"
#include "contrib/envoy/extensions/filters/network/cql_proxy/v3alpha/cql_proxy.pb.validate.h"
#include "cql_topology/state.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {

/**
 * The topologies of the server, one per distinct topology configuration.
 *
 * A mirrored-mode deployment has a listener or filter chain for the contact port and one for
 * each node, each with a filter configuration of its own. A driver prepares a statement on one
 * connection and executes it on another, and learns of a node on its control connection long
 * before it opens a pool to it, so what one configuration learns (prepared topology statements,
 * the addresses of nodes) has to be known to the others; and a cluster's hosts should be watched
 * once, not once per filter chain. Configurations with an equal Topology message get the same
 * watcher and, with it, the same state.
 *
 * Used on the main thread, when configuration is loaded.
 */
class TopologyRegistry : public Singleton::Instance {
public:
  // The watcher registered under `key`; null if there is none or no configuration uses it any
  // more.
  TopologyWatcherSharedPtr find(uint64_t key);
  void add(uint64_t key, const TopologyWatcherSharedPtr& watcher);

  size_t sizeForTest() const { return watchers_.size(); }

private:
  std::map<uint64_t, std::weak_ptr<TopologyWatcher>> watchers_;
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
