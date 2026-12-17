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

// One visible Cassandra node.
struct NodeConfig {
  // Port on the VIP that reaches this node.
  uint16_t port = 0;
  // Optional: the node's real native-transport endpoint (what Cassandra puts in
  // peers_v2.native_address / native_port and in EVENT frames). EDS knows it. When given,
  // events for the node can be rewritten before any peers row has been seen.
  std::optional<Endpoint> native;
};

// What the control plane supplies: the VIP, the contact port and host_id -> port for every
// node service discovery lists. A host_id that is absent is "not visible". Immutable.
class TopologySnapshot {
public:
  using Nodes = std::unordered_map<HostId, NodeConfig, HostIdHash>;

  // Returns nullptr and sets *error when the configuration is unusable: no VIP, a zero
  // port, or two nodes sharing a port (drivers key hosts by address:port, so two nodes on
  // one VIP port would collapse into one host).
  static std::shared_ptr<const TopologySnapshot> make(IpAddress vip, uint16_t contact_port,
                                                      Nodes nodes, std::string* error = nullptr);

  const IpAddress& vip() const { return vip_; }
  uint16_t contactPort() const { return contact_port_; }
  const Nodes& nodes() const { return nodes_; }
  // nullptr when the node is not visible.
  const NodeConfig* find(const HostId& id) const;
  // Host owning a configured native endpoint. A configured or queried port of 0 matches
  // any port.
  std::optional<HostId> findByNative(const IpAddress& address, int32_t port) const;

private:
  TopologySnapshot() = default;
  IpAddress vip_;
  uint16_t contact_port_ = 0;
  Nodes nodes_;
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
