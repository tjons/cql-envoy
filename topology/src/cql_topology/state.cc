#include "cql_topology/state.h"


namespace cql::topology {

namespace {

// Picks the host for (address, port) out of the entries stored for `address`.
template <typename Range>
std::optional<HostId> matchPort(Range range, int32_t port) {
  const HostId* any_port = nullptr;
  const HostId* only = nullptr;
  size_t n = 0;
  for (auto it = range.first; it != range.second; ++it) {
    const auto& [known_port, id] = it->second;
    if (port != 0 && known_port == port) {
      return id;
    }
    if (known_port == 0) {
      any_port = &id;
    }
    only = &id;
    n++;
  }
  if (any_port != nullptr) {
    return *any_port;
  }
  if (port == 0 && n == 1) {
    return *only;
  }
  return std::nullopt;
}

std::string key(Bytes id) { return std::string(asStringView(id)); }

} // namespace

std::shared_ptr<const TopologySnapshot> TopologySnapshot::make(IpAddress contact_address,
                                                               uint16_t contact_port, Nodes nodes,
                                                               std::string* error) {
  auto fail = [&](std::string msg) -> std::shared_ptr<const TopologySnapshot> {
    if (error != nullptr) {
      *error = std::move(msg);
    }
    return nullptr;
  };
  if (contact_address.empty() || contact_address.isUnspecified()) {
    return fail("contact address is missing");
  }
  if (contact_port == 0) {
    return fail("contact port is 0");
  }
  std::shared_ptr<TopologySnapshot> s(new TopologySnapshot());
  s->contact_address_ = contact_address;
  s->contact_port_ = contact_port;
  std::unordered_map<Endpoint, HostId, EndpointHash> endpoints;
  std::unordered_map<IpAddress, int, IpAddressHash> per_address;
  for (auto& [id, node] : nodes) {
    if (node.port == 0) {
      return fail("node " + id.toString() + " has port 0");
    }
    if (node.address.empty()) {
      node.address = contact_address;
    } else if (node.address.isUnspecified()) {
      return fail("node " + id.toString() + " has an unspecified advertised address");
    }
    const std::string where = node.address.toString() + " port " + std::to_string(node.port);
    if (node.address == contact_address && node.port == contact_port) {
      return fail("node " + id.toString() + " is advertised at the contact endpoint " + where);
    }
    if (!endpoints.emplace(Endpoint{node.address, node.port}, id).second) {
      return fail(where + " is assigned to more than one node");
    }
    per_address[node.address]++;
    s->all_on_contact_port_ &= node.port == contact_port;
    s->address_per_node_ &= !(node.address == contact_address);
  }
  for (const auto& [address, count] : per_address) {
    s->address_per_node_ &= count == 1;
  }
  s->nodes_ = std::move(nodes);
  for (const auto& [id, node] : s->nodes_) {
    if (node.native && !node.native->address.empty()) {
      s->by_native_.emplace(node.native->address, std::make_pair(node.native->port, id));
    }
  }
  return s;
}

const NodeConfig* TopologySnapshot::find(const HostId& id) const {
  const auto it = nodes_.find(id);
  return it == nodes_.end() ? nullptr : &it->second;
}

std::optional<HostId> TopologySnapshot::findByNative(const IpAddress& address, int32_t port) const {
  return matchPort(by_native_.equal_range(address), port);
}

TopologyState::TopologyState(std::shared_ptr<const TopologySnapshot> snapshot, StateLimits limits)
    : limits_(limits), snapshot_(std::move(snapshot)) {}

std::shared_ptr<const TopologySnapshot> TopologyState::snapshot() const {
  std::lock_guard<std::mutex> lock(snapshot_mu_);
  return snapshot_;
}

void TopologyState::setSnapshot(std::shared_ptr<const TopologySnapshot> snapshot) {
  if (!snapshot) {
    return;
  }
  std::lock_guard<std::mutex> lock(snapshot_mu_);
  snapshot_ = std::move(snapshot);
  generation_.fetch_add(1, std::memory_order_release);
}

void TopologyState::forgetLocked(const HostId& id) {
  const auto it = learned_.find(id);
  if (it == learned_.end()) {
    return;
  }
  auto range = by_native_.equal_range(it->second.native.address);
  for (auto n = range.first; n != range.second;) {
    n = n->second.second == id ? by_native_.erase(n) : std::next(n);
  }
  const auto p = by_internode_.find(it->second.internode);
  if (p != by_internode_.end() && p->second == id) {
    by_internode_.erase(p);
  }
  learned_.erase(it);
}

// Fills the parts a row did not carry from what is already known.
TopologyState::Learned TopologyState::merged(Learned want, const Learned& have) {
  if (want.native.address.bytes().empty()) {
    want.native = have.native;
  } else if (want.native.port == 0 && want.native.address == have.native.address) {
    want.native.port = have.native.port; // legacy peers must not forget a known port
  }
  if (want.internode.bytes().empty()) {
    want.internode = have.internode;
  }
  return want;
}

bool TopologyState::learn(const HostId& id, const Endpoint& native_in, const IpAddress& internode_in) {
  Learned want;
  if (!native_in.address.bytes().empty() && !native_in.address.isUnspecified()) {
    want.native = native_in;
  }
  if (!internode_in.bytes().empty() && !internode_in.isUnspecified()) {
    want.internode = internode_in;
  }
  if (want.native.address.bytes().empty() && want.internode.bytes().empty()) {
    return true; // nothing to learn
  }
  {
    // The common case by far: the row repeats what is known.
    std::shared_lock<std::shared_mutex> lock(directory_mu_);
    const auto it = learned_.find(id);
    if (it != learned_.end() && merged(want, it->second) == it->second) {
      return true;
    }
  }
  std::unique_lock<std::shared_mutex> lock(directory_mu_);
  const auto it = learned_.find(id);
  if (it != learned_.end()) {
    want = merged(want, it->second);
    forgetLocked(id);
  } else if (learned_.size() >= limits_.max_learned_hosts) {
    return false;
  }
  // An address now claimed by this host no longer belongs to whoever had it before.
  if (!want.native.address.bytes().empty()) {
    auto range = by_native_.equal_range(want.native.address);
    for (auto n = range.first; n != range.second;) {
      const int32_t other_port = n->second.first;
      if (other_port == want.native.port || other_port == 0 || want.native.port == 0) {
        const auto other = learned_.find(n->second.second);
        if (other != learned_.end()) {
          other->second.native = Endpoint{};
        }
        n = by_native_.erase(n);
      } else {
        ++n;
      }
    }
    by_native_.emplace(want.native.address, std::make_pair(want.native.port, id));
  }
  if (!want.internode.bytes().empty()) {
    const auto p = by_internode_.find(want.internode);
    if (p != by_internode_.end()) {
      const auto other = learned_.find(p->second);
      if (other != learned_.end()) {
        other->second.internode = IpAddress{};
      }
      by_internode_.erase(p);
    }
    by_internode_.emplace(want.internode, id);
  }
  learned_.emplace(id, want);
  return true;
}

std::optional<HostId> TopologyState::lookupNative(const IpAddress& address, int32_t port) const {
  std::shared_lock<std::shared_mutex> lock(directory_mu_);
  return matchPort(by_native_.equal_range(address), port);
}

std::optional<HostId> TopologyState::lookupInternode(const IpAddress& address) const {
  std::shared_lock<std::shared_mutex> lock(directory_mu_);
  const auto it = by_internode_.find(address);
  if (it == by_internode_.end()) {
    return std::nullopt;
  }
  return it->second;
}

size_t TopologyState::learnedHosts() const {
  std::shared_lock<std::shared_mutex> lock(directory_mu_);
  return learned_.size();
}

bool TopologyState::registerPrepared(Bytes id, PreparedTopologyStatement statement) {
  std::unique_lock<std::shared_mutex> lock(prepared_mu_);
  const std::string k = key(id);
  const auto it = prepared_.find(k);
  if (it == prepared_.end() && prepared_.size() >= limits_.max_prepared) {
    return false;
  }
  prepared_[k] = std::make_shared<const PreparedTopologyStatement>(std::move(statement));
  prepared_count_.store(prepared_.size(), std::memory_order_release);
  return true;
}

std::shared_ptr<const PreparedTopologyStatement> TopologyState::findPrepared(Bytes id) const {
  std::shared_lock<std::shared_mutex> lock(prepared_mu_);
  const auto it = prepared_.find(key(id));
  return it == prepared_.end() ? nullptr : it->second;
}

} // namespace cql::topology
