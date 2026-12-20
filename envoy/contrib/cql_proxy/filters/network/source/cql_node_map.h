#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "contrib/cql_proxy/filters/network/source/cql_topology_config.h"
#include "cql_codec/types.h"
#include "cql_topology/rewriter.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {

// Like cql_session.h, this file depends only on the C++ standard library and the CQL libraries.
//
// The node map of mirrored mode as service discovery gives it: which nodes are visible to
// clients and where, and which of them the proxy can reach right now. cql_topology_watcher.h
// feeds it the hosts of an Envoy cluster.

/**
 * One host of the cluster that holds the Cassandra nodes, as the cluster manager knows it.
 */
struct ObservedHost {
  // The host's own address and port: the node's native-transport endpoint.
  std::string address_;
  uint32_t port_{0};
  // False if health checking, outlier detection or the discovery service says it cannot take
  // connections.
  bool healthy_{true};
  // The host's metadata in the configured namespace; unset where a key is absent.
  std::optional<std::string> host_id_;
  std::optional<std::string> advertised_address_;
  // 0: the key is absent, the node is advertised on the contact port.
  uint32_t advertised_port_{0};
  // The port key is there but is not a port.
  bool advertised_port_invalid_{false};
};

/**
 * Something that happened to a node and that connected clients should hear about.
 */
struct NodeChange {
  enum class Kind {
    // The node became visible to clients (TOPOLOGY_CHANGE NEW_NODE).
    Added,
    // The node is no longer visible to clients (TOPOLOGY_CHANGE REMOVED_NODE).
    Removed,
    // The proxy can reach the node again (STATUS_CHANGE UP).
    Up,
    // The proxy cannot reach the node (STATUS_CHANGE DOWN).
    Down,
  };

  Kind kind_{Kind::Up};
  cql::topology::HostId host_id_;
  // Where clients were told to reach the node.
  cql::topology::Endpoint advertised_;
  // The node's own native-transport endpoint, the address Cassandra names it by in its events.
  // Unset if not known.
  std::optional<cql::topology::Endpoint> native_;
};

const char* nodeChangeName(NodeChange::Kind kind);

/**
 * The address and port a proxy-made event for `change` carries on a connection with these
 * tracker options, or nullopt if such a connection cannot be told.
 *
 * This is the one place that decides it, and it follows what the tracker does to the server's
 * own events on the same connection, so that both name a node the same way:
 *   - internode addresses advertised (gocql) and in effect, which needs an address per node:
 *     the advertised endpoint, since that is what the client's hosts are keyed by then;
 *   - otherwise EventAddressMode::Rewrite: the advertised endpoint, the value system.peers_v2
 *     is rewritten to;
 *   - otherwise (KeepOriginal): the node's native endpoint, which is what Cassandra's own
 *     event would carry. A client that matches events against the internode address (gocql
 *     with its columns kept) recognises it only where a node's native and internode addresses
 *     are the same IP, as with Cassandra's own events.
 */
std::optional<cql::topology::Endpoint>
syntheticEventEndpoint(const NodeChange& change, cql::topology::EventAddressMode events,
                       cql::topology::InternodeAddressMode internode, bool address_per_node);

/**
 * The body of the EVENT frame for `change`, naming the node by `endpoint`.
 */
void serializeNodeEvent(const NodeChange& change, const cql::topology::Endpoint& endpoint,
                        cql::Buffer& body);

/**
 * The node map and what clients have been told about it. Used from one thread.
 *
 * Two sources of nodes:
 *   - from the hosts (endpoint metadata): every host whose metadata names a host_id and an
 *     advertised address is a node; its own address is the node's native endpoint. Hosts without
 *     that metadata are not visible to clients.
 *   - static: the nodes are fixed; the hosts only say which of them are healthy, matched by
 *     native address.
 *
 * update() takes the hosts as they are now and gives back a new snapshot if the visible nodes
 * changed. takeChanges() gives what changed since clients were last told; calling it some time
 * after update() rather than at once is what keeps a node that flaps from producing events.
 */
class NodeMap {
public:
  struct Options {
    std::string contact_address_;
    uint32_t contact_port_{0};
    // True: nodes come from the hosts. False: from static_nodes_.
    bool nodes_from_hosts_{false};
    std::vector<TopologyNode> static_nodes_;
    // Nodes from hosts: a set of hosts in which nodes share an advertised address (and differ
    // by port only) is not applied.
    bool require_address_per_node_{false};
  };

  struct UpdateResult {
    // The new snapshot, if the visible nodes changed. Null: keep the current one.
    std::shared_ptr<const cql::topology::TopologySnapshot> snapshot_;
    // The hosts did not make a usable map (error_ says why); the last good one stays.
    bool rejected_{false};
    std::string error_;
    // Hosts that carry none of the metadata, and hosts whose metadata cannot be used. Neither
    // is visible to clients.
    uint32_t hosts_without_metadata_{0};
    uint32_t hosts_invalid_{0};
    // Static nodes: hosts that are no listed node.
    uint32_t hosts_unlisted_{0};
    uint32_t nodes_{0};
    uint32_t nodes_unhealthy_{0};
  };

  // Null, with `error` set, if the options cannot be used. A map of static nodes starts with
  // all of them visible and healthy; a map from hosts starts empty.
  static std::unique_ptr<NodeMap> create(const Options& options, std::string& error);

  // The snapshot of the nodes that are visible now.
  const std::shared_ptr<const cql::topology::TopologySnapshot>& snapshot() const {
    return snapshot_;
  }

  UpdateResult update(const std::vector<ObservedHost>& hosts);

  // Whether takeChanges() would return anything.
  bool changesPending() const;
  // What changed since clients were last told, in a fixed order: removals, additions, then
  // status changes, each by host_id. What the first update() brought is never a change:
  // clients that connect read it from the system tables.
  //
  // A node that appears while it is unhealthy is announced as Added once it is healthy. A node
  // whose advertised endpoint changes is Removed at the old one and Added at the new one.
  std::vector<NodeChange> takeChanges();

private:
  struct Node {
    cql::topology::Endpoint advertised_;
    std::optional<cql::topology::Endpoint> native_;
    bool healthy_{true};
  };
  using Nodes = std::map<cql::topology::HostId, Node>;

  NodeMap(const Options& options, std::shared_ptr<const cql::topology::TopologySnapshot> snapshot);

  void setNodesFromSnapshot();
  std::vector<NodeChange> diff() const;
  // The host that is this node's native endpoint, if any.
  static const ObservedHost* hostOf(const Node& node, const std::vector<ObservedHost>& hosts);

  const Options options_;
  std::shared_ptr<const cql::topology::TopologySnapshot> snapshot_;
  // The visible nodes and their health, as of the last update().
  Nodes nodes_;
  // What clients have been told: the nodes they know of, and whether each is up.
  Nodes announced_;
  bool baseline_taken_{false};
};

} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
