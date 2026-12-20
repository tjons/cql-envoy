#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "cql_topology/state.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {

// Like cql_session.h, this file depends only on the C++ standard library and the CQL libraries.
//
// It is the only place that builds a cql::topology::TopologySnapshot or asks one about
// advertised endpoints, so a change of that API is a change to cql_topology_config.cc alone.

/**
 * One Cassandra node as the configuration names it.
 */
struct TopologyNode {
  // The node's host_id, a UUID in text form.
  std::string host_id_;
  // The endpoint clients are told to reach this node at (PLAN.md section 4.4). The default
  // layout gives every node an address of its own on one shared port; one address with a port
  // per node can be expressed too.
  std::string address_;
  uint32_t port_{0};
  // The node's own native-transport address and port, as Cassandra reports them in
  // system.peers_v2 and in events. Empty and 0 if not known.
  std::string native_address_;
  uint32_t native_port_{0};
};

/**
 * Checks a mirrored-mode topology and turns it into the snapshot the rewriter works from. Returns
 * nullptr and sets `error` if it cannot be used:
 *   - an address is not an IPv4 or IPv6 address, or a port is outside 1..65535,
 *   - a native port is given without a native address,
 *   - there is no node (unless `allow_no_nodes`: with nodes from service discovery, a cluster
 *     without endpoints is a state, not a mistake), a host_id is not a UUID or appears twice,
 *   - two nodes are advertised at the same address and port (drivers key hosts by endpoint, and
 *     some by address alone),
 *   - the contact endpoint is also a node's advertised endpoint (PLAN.md section 4.4: the Java
 *     driver drops a peer whose address and port equal its control connection's).
 */
std::shared_ptr<const cql::topology::TopologySnapshot>
makeTopologySnapshot(const std::string& contact_address, uint32_t contact_port,
                     const std::vector<TopologyNode>& nodes, std::string& error,
                     bool allow_no_nodes = false);

/**
 * The node that is advertised at this address and port, if any.
 */
std::optional<cql::topology::HostId>
findNodeByAdvertisedEndpoint(const cql::topology::TopologySnapshot& snapshot,
                             const std::string& address, uint32_t port);

/**
 * True if this address and port are the contact endpoint.
 */
bool isContactEndpoint(const cql::topology::TopologySnapshot& snapshot, const std::string& address,
                       uint32_t port);

/**
 * One node of a snapshot.
 */
struct NodeView {
  cql::topology::HostId host_id_;
  // Where clients are told to reach it.
  cql::topology::Endpoint advertised_;
  // The node's own native-transport endpoint, if known. Port 0: any port.
  std::optional<cql::topology::Endpoint> native_;
};

/**
 * The nodes of a snapshot, ordered by host_id.
 */
std::vector<NodeView> listNodes(const cql::topology::TopologySnapshot& snapshot);

} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
