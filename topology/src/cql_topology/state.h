// Configuration snapshot and the state shared by all connections of one listener.
//
// Threading model. Envoy runs one filter instance per connection, spread over several
// worker threads. Everything a connection owns lives in its ConnectionTracker and is
// touched by one thread only. Everything shared lives in TopologyState, and is safe by
// construction:
//   - a TopologySnapshot is immutable once built and handed around as shared_ptr<const>;
//     a new one is swapped in under a mutex, readers keep the one they hold;
//   - the learned address directory and the prepared-statement registry are private and
//     only reachable through methods that take the lock;
//   - the per-request hot path (QUERY/EXECUTE that have nothing to do with topology) reads
//     at most one atomic counter and never takes a lock.
#pragma once

#include <atomic>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "cql_topology/address.h"
#include "cql_topology/classifier.h"

namespace cql::topology {

// One visible Cassandra node, and where clients are told to reach it.
struct NodeConfig {
  // Advertised port: what clients dial to reach this node through the proxy.
  uint16_t port = 0;
  // Optional: the node's real native-transport endpoint (what Cassandra puts in
  // peers_v2.native_address / native_port and in EVENT frames). EDS knows it. When given,
  // events for the node can be rewritten before any peers row has been seen.
  std::optional<Endpoint> native;
  // Advertised address. Address-per-node (the default deployment, PLAN.md §4.4): each node
  // has an address of its own here and all share one port. Left empty it means "the
  // contact address", which gives the single-address, port-per-node map.
  IpAddress address;
};

// What the control plane supplies: the contact endpoint clients configure, and
// host_id -> advertised endpoint for every node service discovery lists. A host_id that is
// absent is "not visible". Immutable.
class TopologySnapshot {
public:
  using Nodes = std::unordered_map<HostId, NodeConfig, HostIdHash>;

  // Returns nullptr and sets *error when the configuration is unusable:
  //   - no contact address, or a zero port anywhere;
  //   - two nodes with the same advertised address and port (drivers key hosts by endpoint,
  //     so the two would be one host);
  //   - a node advertised at exactly the contact address and port (Java drops a peer whose
  //     endpoint equals its control connection's, JAVA-2303).
  // Nodes that share an address and differ only by port are accepted: that is port-per-node,
  // which Python and Java can use and gocql and Node cannot. See addressPerNode().
  static std::shared_ptr<const TopologySnapshot> make(IpAddress contact_address,
                                                      uint16_t contact_port, Nodes nodes,
                                                      std::string* error = nullptr);

  const IpAddress& contactAddress() const { return contact_address_; }
  uint16_t contactPort() const { return contact_port_; }
  // Older name of contactAddress(), from when every node was advertised at one VIP.
  const IpAddress& vip() const { return contact_address_; }
  // Every node as stored: `address` is always filled in.
  const Nodes& nodes() const { return nodes_; }
  // nullptr when the node is not visible.
  const NodeConfig* find(const HostId& id) const;
  // Host owning a configured native endpoint. A configured or queried port of 0 matches
  // any port.
  std::optional<HostId> findByNative(const IpAddress& address, int32_t port) const;

  // True if no two nodes share an advertised address and none uses the contact address.
  // False means some hosts differ only by port. Drivers that tell hosts apart by address
  // alone must not be pointed at such a map: gocql's host policies collapse them into one
  // host, and the Node driver dials every peer on its one configured port. A caller should
  // warn, or refuse, according to which drivers it serves.
  bool addressPerNode() const { return address_per_node_; }
  // True if every node is advertised on the contact port. Only then can a client that
  // reads legacy system.peers alone (no port column) reach every node.
  bool allOnContactPort() const { return all_on_contact_port_; }

private:
  TopologySnapshot() = default;
  IpAddress contact_address_;
  uint16_t contact_port_ = 0;
  Nodes nodes_;
  bool address_per_node_ = true;
  bool all_on_contact_port_ = true;
  std::unordered_multimap<IpAddress, std::pair<int32_t, HostId>, IpAddressHash> by_native_;
};

// A column of a prepared topology statement's result, kept for EXECUTEs that skip metadata.
struct PreparedColumn {
  std::string name;
  uint16_t type = 0;
};
struct PreparedTopologyStatement {
  Table table = Table::None;
  std::vector<PreparedColumn> columns; // empty if the PREPARED result carried no metadata
  bool restricted = false;             // the statement has a WHERE clause
};

struct StateLimits {
  // Hosts remembered by the learned address directory.
  size_t max_learned_hosts = 4096;
  // Prepared topology statements remembered (drivers do not prepare these at all; the
  // registry only fills if an application does).
  size_t max_prepared = 64;
};

class TopologyState {
public:
  explicit TopologyState(std::shared_ptr<const TopologySnapshot> snapshot, StateLimits limits = {});

  // ---- configuration ----
  std::shared_ptr<const TopologySnapshot> snapshot() const;
  // Swaps in a new snapshot. Null is ignored. Connections pick it up on their next
  // topology result or event; nothing already sent to a driver is revisited.
  void setSnapshot(std::shared_ptr<const TopologySnapshot> snapshot);
  uint64_t generation() const { return generation_.load(std::memory_order_acquire); }

  // ---- learned address directory ----
  // Events name nodes by native address, results sometimes omit host_id; this maps
  // addresses back to host ids. It is fed from every peers / local row that carries both a
  // host_id and an address, on any connection, with the addresses as Cassandra sent them.
  //
  // `native` is rpc_address / native_address with native_port (port 0: not known, as in
  // legacy system.peers). `internode` is peer / broadcast_address (may be empty).
  // Returns false if the directory is full and the host is new.
  bool learn(const HostId& id, const Endpoint& native, const IpAddress& internode);
  // By native endpoint. `port` 0 matches whatever port is known for the address; a known
  // port must match unless the directory itself has no port for that address.
  std::optional<HostId> lookupNative(const IpAddress& address, int32_t port) const;
  // By internode address (the `peer` column).
  std::optional<HostId> lookupInternode(const IpAddress& address) const;
  size_t learnedHosts() const;

  // ---- prepared topology statements ----
  // Shared, not per connection: drivers prepare on one connection of a host pool and
  // execute on any, and the id (an MD5 of the statement) is the same on every node.
  // Returns false if the registry is full and the id is new.
  bool registerPrepared(Bytes id, PreparedTopologyStatement statement);
  std::shared_ptr<const PreparedTopologyStatement> findPrepared(Bytes id) const;
  // Lock-free; lets the EXECUTE path skip the lookup while nothing is registered.
  size_t preparedCount() const { return prepared_count_.load(std::memory_order_acquire); }

private:
  struct Learned {
    Endpoint native;
    IpAddress internode;
    bool operator==(const Learned& o) const {
      return native == o.native && internode == o.internode;
    }
  };
  static Learned merged(Learned want, const Learned& have);
  void forgetLocked(const HostId& id);

  const StateLimits limits_;

  mutable std::mutex snapshot_mu_;
  std::shared_ptr<const TopologySnapshot> snapshot_;
  std::atomic<uint64_t> generation_{0};

  mutable std::shared_mutex directory_mu_;
  std::unordered_map<HostId, Learned, HostIdHash> learned_;
  std::unordered_multimap<IpAddress, std::pair<int32_t, HostId>, IpAddressHash> by_native_;
  std::unordered_map<IpAddress, HostId, IpAddressHash> by_internode_;

  mutable std::shared_mutex prepared_mu_;
  std::unordered_map<std::string, std::shared_ptr<const PreparedTopologyStatement>> prepared_;
  std::atomic<size_t> prepared_count_{0};
};

} // namespace cql::topology
