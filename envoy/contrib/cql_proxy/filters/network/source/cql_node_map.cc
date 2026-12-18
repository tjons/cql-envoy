#include "contrib/cql_proxy/filters/network/source/cql_node_map.h"

#include <utility>

#include "cql_codec/messages.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {

const char* nodeChangeName(NodeChange::Kind kind) {
  switch (kind) {
  case NodeChange::Kind::Added:
    return "NEW_NODE";
  case NodeChange::Kind::Removed:
    return "REMOVED_NODE";
  case NodeChange::Kind::Up:
    return "UP";
  case NodeChange::Kind::Down:
    return "DOWN";
  }
  return "";
}

std::optional<cql::topology::Endpoint>
syntheticEventEndpoint(const NodeChange& change, cql::topology::EventAddressMode events,
                       cql::topology::InternodeAddressMode internode, bool address_per_node) {
  if (internode == cql::topology::InternodeAddressMode::Advertise && address_per_node) {
    return change.advertised_;
  }
  switch (events) {
  case cql::topology::EventAddressMode::Rewrite:
    return change.advertised_;
  case cql::topology::EventAddressMode::KeepOriginal:
    // Port 0 stands for "any port": Cassandra's event would carry the real one, which is not
    // known then. gocql ignores the port of an event.
    return change.native_;
  }
  return std::nullopt;
}

void serializeNodeEvent(const NodeChange& change, const cql::topology::Endpoint& endpoint,
                        cql::Buffer& body) {
  cql::Event event;
  const bool topology =
      change.kind_ == NodeChange::Kind::Added || change.kind_ == NodeChange::Kind::Removed;
  event.type = topology ? "TOPOLOGY_CHANGE" : "STATUS_CHANGE";
  event.change = nodeChangeName(change.kind_);
  event.node.address = endpoint.address.bytes();
  event.node.port = endpoint.port;
  cql::serializeEvent(event, body);
}

std::unique_ptr<NodeMap> NodeMap::create(const Options& options, std::string& error) {
  std::shared_ptr<const cql::topology::TopologySnapshot> snapshot = makeTopologySnapshot(
      options.contact_address_, options.contact_port_,
      options.nodes_from_hosts_ ? std::vector<TopologyNode>{} : options.static_nodes_, error,
      options.nodes_from_hosts_);
  if (snapshot == nullptr) {
    return nullptr;
  }
  return std::unique_ptr<NodeMap>(new NodeMap(options, std::move(snapshot)));
}

NodeMap::NodeMap(const Options& options,
                 std::shared_ptr<const cql::topology::TopologySnapshot> snapshot)
    : options_(options), snapshot_(std::move(snapshot)) {
  setNodesFromSnapshot();
  if (!options_.nodes_from_hosts_) {
    // The listed nodes are what clients read from the first moment on.
    announced_ = nodes_;
    baseline_taken_ = true;
  }
}

void NodeMap::setNodesFromSnapshot() {
  Nodes nodes;
  for (const NodeView& view : listNodes(*snapshot_)) {
    Node node;
    node.advertised_ = view.advertised_;
    node.native_ = view.native_;
    const auto known = nodes_.find(view.host_id_);
    if (known != nodes_.end()) {
      node.healthy_ = known->second.healthy_;
    }
    nodes.emplace(view.host_id_, node);
  }
  nodes_ = std::move(nodes);
}

const ObservedHost* NodeMap::hostOf(const Node& node, const std::vector<ObservedHost>& hosts) {
  if (!node.native_.has_value()) {
    return nullptr;
  }
  for (const ObservedHost& host : hosts) {
    const std::optional<cql::topology::IpAddress> address =
        cql::topology::IpAddress::parse(host.address_);
    if (address.has_value() && *address == node.native_->address &&
        (node.native_->port == 0 || node.native_->port == static_cast<int32_t>(host.port_))) {
      return &host;
    }
  }
  return nullptr;
}

NodeMap::UpdateResult NodeMap::update(const std::vector<ObservedHost>& hosts) {
  UpdateResult result;

  if (options_.nodes_from_hosts_) {
    std::vector<TopologyNode> listed;
    for (const ObservedHost& host : hosts) {
      if (!host.host_id_.has_value() && !host.advertised_address_.has_value()) {
        result.hosts_without_metadata_++;
        continue;
      }
      // Whatever is wrong with one host hides that host and no other. What a host's values
      // mean next to the others' is checked for the whole map below.
      if (!host.host_id_.has_value() || !host.advertised_address_.has_value() ||
          host.advertised_port_invalid_ ||
          !cql::topology::HostId::parse(*host.host_id_).has_value() ||
          !cql::topology::IpAddress::parse(*host.advertised_address_).has_value() ||
          !cql::topology::IpAddress::parse(host.address_).has_value()) {
        result.hosts_invalid_++;
        continue;
      }
      TopologyNode node;
      node.host_id_ = *host.host_id_;
      node.address_ = *host.advertised_address_;
      node.port_ = host.advertised_port_ != 0 ? host.advertised_port_ : options_.contact_port_;
      node.native_address_ = host.address_;
      node.native_port_ = host.port_;
      listed.push_back(node);
    }
    std::shared_ptr<const cql::topology::TopologySnapshot> snapshot = makeTopologySnapshot(
        options_.contact_address_, options_.contact_port_, listed, result.error_, true);
    if (snapshot != nullptr && options_.require_address_per_node_ && !snapshot->addressPerNode()) {
      result.error_ = "some nodes share an advertised address or use the contact address, and "
                      "require_address_per_node is set";
      snapshot = nullptr;
    }
    if (snapshot == nullptr) {
      // Two hosts with one host_id or one advertised endpoint, or a node at the contact
      // endpoint. Clients keep the last map that made sense.
      result.rejected_ = true;
    } else {
      bool changed = listed.size() != nodes_.size();
      if (!changed) {
        for (const NodeView& view : listNodes(*snapshot)) {
          const auto known = nodes_.find(view.host_id_);
          if (known == nodes_.end() || !(known->second.advertised_ == view.advertised_) ||
              !(known->second.native_ == view.native_)) {
            changed = true;
            break;
          }
        }
      }
      if (changed) {
        snapshot_ = std::move(snapshot);
        setNodesFromSnapshot();
        result.snapshot_ = snapshot_;
      }
    }
  }

  // Health. A node whose host is not there keeps what it had: for a static node without a
  // native address, or one the cluster does not list, the proxy has no opinion.
  for (auto& node : nodes_) {
    const ObservedHost* host = hostOf(node.second, hosts);
    if (host != nullptr) {
      node.second.healthy_ = host->healthy_;
    }
  }
  if (!options_.nodes_from_hosts_) {
    for (const ObservedHost& host : hosts) {
      bool listed = false;
      for (const auto& node : nodes_) {
        const ObservedHost* found = hostOf(node.second, {host});
        if (found != nullptr) {
          listed = true;
          break;
        }
      }
      if (!listed) {
        result.hosts_unlisted_++;
      }
    }
  }
  if (!baseline_taken_) {
    // What the cluster has when it is first seen is not news: clients that connect read it
    // from the system tables.
    announced_ = nodes_;
    baseline_taken_ = true;
  }
  result.nodes_ = static_cast<uint32_t>(nodes_.size());
  for (const auto& node : nodes_) {
    if (!node.second.healthy_) {
      result.nodes_unhealthy_++;
    }
  }
  return result;
}

std::vector<NodeChange> NodeMap::diff() const {
  std::vector<NodeChange> removed;
  std::vector<NodeChange> added;
  std::vector<NodeChange> status;
  const auto change = [](NodeChange::Kind kind, const cql::topology::HostId& id, const Node& node) {
    NodeChange out;
    out.kind_ = kind;
    out.host_id_ = id;
    out.advertised_ = node.advertised_;
    out.native_ = node.native_;
    return out;
  };
  for (const auto& told : announced_) {
    const auto now = nodes_.find(told.first);
    if (now == nodes_.end() || !(now->second.advertised_ == told.second.advertised_)) {
      removed.push_back(change(NodeChange::Kind::Removed, told.first, told.second));
    }
  }
  for (const auto& now : nodes_) {
    const auto told = announced_.find(now.first);
    if (told == announced_.end() || !(told->second.advertised_ == now.second.advertised_)) {
      // A node that cannot be reached yet is not news; it is announced when it can.
      if (now.second.healthy_) {
        added.push_back(change(NodeChange::Kind::Added, now.first, now.second));
      }
    } else if (told->second.healthy_ != now.second.healthy_) {
      status.push_back(change(now.second.healthy_ ? NodeChange::Kind::Up : NodeChange::Kind::Down,
                              now.first, now.second));
    }
  }
  removed.insert(removed.end(), added.begin(), added.end());
  removed.insert(removed.end(), status.begin(), status.end());
  return removed;
}

bool NodeMap::changesPending() const { return baseline_taken_ && !diff().empty(); }

std::vector<NodeChange> NodeMap::takeChanges() {
  if (!baseline_taken_) {
    return {};
  }
  std::vector<NodeChange> changes = diff();
  // Clients now know the nodes as they are, except those still waiting to be announced as
  // added.
  Nodes announced;
  for (const auto& now : nodes_) {
    const auto told = announced_.find(now.first);
    const bool known =
        told != announced_.end() && told->second.advertised_ == now.second.advertised_;
    if (known || now.second.healthy_) {
      announced.emplace(now.first, now.second);
    }
  }
  announced_ = std::move(announced);
  return changes;
}

} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
