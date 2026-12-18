#include "contrib/cql_proxy/filters/network/source/cql_topology_config.h"

#include <algorithm>
#include <set>
#include <utility>

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {

namespace {

bool validPort(uint32_t port) { return port >= 1 && port <= 65535; }

// A node after its fields have been checked and parsed.
struct ParsedNode {
  cql::topology::HostId host_id_;
  cql::topology::IpAddress address_;
  uint16_t port_{0};
  std::optional<cql::topology::Endpoint> native_;
};

// ---- the topology library's snapshot API ------------------------------------------------------
//
// Everything that depends on the shape of cql::topology::TopologySnapshot is between here and
// the matching line below; nothing else in the filter knows it.

std::shared_ptr<const cql::topology::TopologySnapshot>
buildSnapshot(const cql::topology::IpAddress& contact_address, uint16_t contact_port,
              const std::vector<ParsedNode>& nodes, std::string& error) {
  cql::topology::TopologySnapshot::Nodes snapshot_nodes;
  for (const ParsedNode& node : nodes) {
    cql::topology::NodeConfig config;
    config.address = node.address_;
    config.port = node.port_;
    config.native = node.native_;
    snapshot_nodes.emplace(node.host_id_, config);
  }
  // make() checks most of what makeTopologySnapshot() has checked already; its message is the
  // fallback for anything it knows better.
  return cql::topology::TopologySnapshot::make(contact_address, contact_port,
                                               std::move(snapshot_nodes), &error);
}

} // namespace

std::optional<cql::topology::HostId>
findNodeByAdvertisedEndpoint(const cql::topology::TopologySnapshot& snapshot,
                             const std::string& address, uint32_t port) {
  const std::optional<cql::topology::IpAddress> ip = cql::topology::IpAddress::parse(address);
  if (!ip.has_value()) {
    return std::nullopt;
  }
  for (const auto& node : snapshot.nodes()) {
    if (node.second.address == *ip && node.second.port == port) {
      return node.first;
    }
  }
  return std::nullopt;
}

bool isContactEndpoint(const cql::topology::TopologySnapshot& snapshot, const std::string& address,
                       uint32_t port) {
  const std::optional<cql::topology::IpAddress> ip = cql::topology::IpAddress::parse(address);
  return ip.has_value() && *ip == snapshot.contactAddress() && port == snapshot.contactPort();
}

std::vector<NodeView> listNodes(const cql::topology::TopologySnapshot& snapshot) {
  std::vector<NodeView> nodes;
  nodes.reserve(snapshot.nodes().size());
  for (const auto& node : snapshot.nodes()) {
    NodeView view;
    view.host_id_ = node.first;
    view.advertised_ = cql::topology::Endpoint{node.second.address, node.second.port};
    view.native_ = node.second.native;
    nodes.push_back(view);
  }
  std::sort(nodes.begin(), nodes.end(),
            [](const NodeView& a, const NodeView& b) { return a.host_id_ < b.host_id_; });
  return nodes;
}

// ---- end of the part that knows the snapshot API ---------------------------------------------

std::shared_ptr<const cql::topology::TopologySnapshot>
makeTopologySnapshot(const std::string& contact_address, uint32_t contact_port,
                     const std::vector<TopologyNode>& nodes, std::string& error,
                     bool allow_no_nodes) {
  const std::optional<cql::topology::IpAddress> contact =
      cql::topology::IpAddress::parse(contact_address);
  if (!contact.has_value() || contact->isUnspecified()) {
    error = "contact_address '" + contact_address + "' is not an IPv4 or IPv6 address";
    return nullptr;
  }
  if (!validPort(contact_port)) {
    error = "contact_port must be between 1 and 65535";
    return nullptr;
  }
  if (nodes.empty() && !allow_no_nodes) {
    error = "no nodes are listed";
    return nullptr;
  }

  std::vector<ParsedNode> parsed;
  std::set<cql::topology::HostId> host_ids;
  std::set<std::pair<std::string, uint32_t>> endpoints;
  for (const TopologyNode& node : nodes) {
    ParsedNode out;
    const std::optional<cql::topology::HostId> host_id =
        cql::topology::HostId::parse(node.host_id_);
    if (!host_id.has_value()) {
      error = "host_id '" + node.host_id_ + "' is not a UUID";
      return nullptr;
    }
    if (!host_ids.insert(*host_id).second) {
      error = "host_id " + node.host_id_ + " is listed twice";
      return nullptr;
    }
    out.host_id_ = *host_id;

    const std::optional<cql::topology::IpAddress> address =
        cql::topology::IpAddress::parse(node.address_);
    if (!address.has_value() || address->isUnspecified()) {
      error = "node " + node.host_id_ + ": address '" + node.address_ +
              "' is not an IPv4 or IPv6 address";
      return nullptr;
    }
    if (!validPort(node.port_)) {
      error = "node " + node.host_id_ + ": port must be between 1 and 65535";
      return nullptr;
    }
    out.address_ = *address;
    out.port_ = static_cast<uint16_t>(node.port_);
    // Compared in the canonical text form, so that two spellings of one address are one.
    const std::string endpoint = address->toString() + " port " + std::to_string(node.port_);
    if (*address == *contact && node.port_ == contact_port) {
      error = "node " + node.host_id_ + " is advertised at " + endpoint +
              ", which is the contact endpoint; the contact endpoint must not be a node's";
      return nullptr;
    }
    if (!endpoints.emplace(address->toString(), node.port_).second) {
      error = "more than one node is advertised at " + endpoint;
      return nullptr;
    }

    if (!node.native_address_.empty()) {
      const std::optional<cql::topology::IpAddress> native =
          cql::topology::IpAddress::parse(node.native_address_);
      if (!native.has_value() || native->isUnspecified()) {
        error = "node " + node.host_id_ + ": native_address '" + node.native_address_ +
                "' is not an IPv4 or IPv6 address";
        return nullptr;
      }
      if (node.native_port_ > 65535) {
        error = "node " + node.host_id_ + ": native_port must be at most 65535";
        return nullptr;
      }
      // Port 0 stands for "any port".
      out.native_ = cql::topology::Endpoint{*native, static_cast<int32_t>(node.native_port_)};
    } else if (node.native_port_ != 0) {
      error = "node " + node.host_id_ + ": native_port is set without native_address";
      return nullptr;
    }
    parsed.push_back(out);
  }
  return buildSnapshot(*contact, static_cast<uint16_t>(contact_port), parsed, error);
}

} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
