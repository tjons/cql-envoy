#include "cql_topology/rewriter.h"

namespace cql::topology {

namespace {

// CQL type ids of the columns that matter.
constexpr uint16_t kTypeInt = 0x0009;
constexpr uint16_t kTypeUuid = 0x000C;
constexpr uint16_t kTypeInet = 0x0010;

enum class Role : uint8_t {
  Other,
  HostId,    // host_id
  Address,   // rpc_address, native_address: where clients connect -> advertised address
  Port,      // rpc_port, native_port -> advertised port
  Internode, // peer, broadcast_address: identify the node; kept, or -> advertised address
             // on connections that ask for it (gocql)
};

Role roleOf(const ColumnRef& c) {
  if (c.type == kTypeUuid && c.name == "host_id") {
    return Role::HostId;
  }
  if (c.type == kTypeInet) {
    if (c.name == "rpc_address" || c.name == "native_address") {
      return Role::Address;
    }
    if (c.name == "peer" || c.name == "broadcast_address") {
      return Role::Internode;
    }
  }
  if (c.type == kTypeInt && (c.name == "rpc_port" || c.name == "native_port")) {
    return Role::Port;
  }
  return Role::Other;
}

std::optional<int32_t> intOf(const Value& v) {
  if (v.length != 4) {
    return std::nullopt;
  }
  return static_cast<int32_t>(uint32_t{v.data[0]} << 24 | uint32_t{v.data[1]} << 16 |
                              uint32_t{v.data[2]} << 8 | uint32_t{v.data[3]});
}

bool sameBytes(Bytes a, Bytes b) {
  return a.size() == b.size() && (a.empty() || std::memcmp(a.data(), b.data(), a.size()) == 0);
}

} // namespace

bool rewriteRows(Table table, std::span<const ColumnRef> columns, const Rows& rows,
                 RowsContext& ctx, Buffer& row_data, int32_t& row_count, Outcome& outcome) {
  outcome.table = table;
  const size_t ncols = columns.size();
  if (table == Table::None || ncols == 0 ||
      ncols != static_cast<size_t>(rows.metadata.column_count)) {
    outcome.action = Action::Fail;
    outcome.reason = "column list does not match the result";
    return false;
  }
  std::vector<Role> roles(ncols);
  bool has_host_id = false, has_address = false, has_internode = false;
  for (size_t i = 0; i < ncols; i++) {
    roles[i] = roleOf(columns[i]);
    has_host_id |= roles[i] == Role::HostId;
    has_address |= roles[i] == Role::Address;
    has_internode |= roles[i] == Role::Internode;
  }
  const bool peers = table != Table::Local;
  // Advertising the internode columns needs one address per node.
  const bool advertise_internode =
      ctx.internode == InternodeAddressMode::Advertise && ctx.snapshot.addressPerNode();
  // Without any identifying column a peers row cannot be attributed to a node.
  const bool attributable = has_host_id || has_address || has_internode;

  Buffer out;
  out.reserve(rows.row_data.size() + 16);
  int32_t kept = 0;
  bool changed = false;
  std::vector<Value> cells(ncols);
  Reader r(rows.row_data);
  for (int32_t row = 0; row < rows.row_count; row++) {
    std::optional<HostId> host;
    Endpoint native;
    IpAddress internode;
    for (size_t i = 0; i < ncols; i++) {
      cells[i] = r.bytes();
      if (!cells[i].hasData()) {
        continue;
      }
      switch (roles[i]) {
      case Role::HostId:
        host = HostId::fromBytes(cells[i].data);
        break;
      case Role::Address:
        if (native.address.bytes().empty()) {
          if (auto a = IpAddress::fromBytes(cells[i].data)) {
            native.address = *a;
          }
        }
        break;
      case Role::Port:
        if (native.port == 0) {
          native.port = intOf(cells[i]).value_or(0);
        }
        break;
      case Role::Internode:
        if (internode.bytes().empty()) {
          if (auto a = IpAddress::fromBytes(cells[i].data)) {
            internode = *a;
          }
        }
        break;
      case Role::Other:
        break;
      }
    }
    if (!r.ok()) {
      outcome.action = Action::Fail;
      outcome.reason = "malformed row data";
      return false;
    }
    outcome.rows_in++;

    // Whose row is this?
    if (!host && !peers && ctx.local_host_id) {
      host = ctx.local_host_id;
    }
    if (!host && !has_host_id) {
      if (!native.address.bytes().empty()) {
        host = ctx.snapshot.findByNative(native.address, native.port);
        if (!host) {
          host = ctx.state.lookupNative(native.address, native.port);
        }
      }
      if (!host && !internode.bytes().empty()) {
        host = ctx.state.lookupInternode(internode);
      }
    }
    if (host) {
      ctx.state.learn(*host, native, internode);
      if (!peers) {
        ctx.local_host_id = host;
      }
    }

    const NodeConfig* node = host ? ctx.snapshot.find(*host) : nullptr;
    // Where this row's node is advertised.
    Bytes address = ctx.snapshot.contactAddress().bytes();
    int32_t port = 0;
    bool rewrite = true;
    if (peers) {
      if (!attributable) {
        outcome.unfiltered = true;
        rewrite = false;
      } else if (!host) {
        outcome.rows_dropped_unknown++;
        changed = true;
        continue;
      } else if (node == nullptr) {
        outcome.rows_dropped_hidden++;
        changed = true;
        continue;
      } else {
        address = node->address.bytes();
        port = node->port;
      }
    } else if (node != nullptr) {
      address = node->address.bytes();
      port = node->port;
    } else {
      // The local row cannot be dropped: every driver needs exactly one.
      // It gets the contact endpoint, which is at least where this client connected.
      port = ctx.snapshot.contactPort();
      outcome.local_unmapped = true;
    }

    kept++;
    for (size_t i = 0; i < ncols; i++) {
      const Value& cell = cells[i];
      if (rewrite && cell.hasData() &&
          (roles[i] == Role::Address || (advertise_internode && roles[i] == Role::Internode))) {
        putI32(out, static_cast<int32_t>(address.size()));
        putBytes(out, address);
        if (!sameBytes(cell.data, address)) {
          outcome.cells_rewritten++;
          changed = true;
        }
        if (table == Table::Peers && roles[i] == Role::Address && port != ctx.snapshot.contactPort()) {
          outcome.port_not_conveyed = true;
        }
      } else if (rewrite && cell.length == 4 && roles[i] == Role::Port) {
        putI32(out, 4);
        putI32(out, port);
        if (intOf(cell) != port) {
          outcome.cells_rewritten++;
          changed = true;
        }
      } else {
        putValue(out, cell);
      }
    }
  }
  if (!r.atEnd()) {
    outcome.action = Action::Fail;
    outcome.reason = "malformed row data";
    return false;
  }
  if (!changed) {
    return false;
  }
  row_data = std::move(out);
  row_count = kept;
  return true;
}

Outcome rewriteNodeEvent(const Event& event, const TopologySnapshot& snapshot,
                         const TopologyState& state, EventAddressMode mode, Inet& node) {
  Outcome o;
  const auto address = IpAddress::fromBytes(event.node.address);
  if (!address) {
    o.action = Action::Fail;
    o.reason = "event address is neither IPv4 nor IPv6";
    return o;
  }
  auto host = snapshot.findByNative(*address, event.node.port);
  if (!host) {
    host = state.lookupNative(*address, event.node.port);
  }
  if (!host) {
    o.action = Action::Drop;
    o.reason = "event for an address not yet mapped to a host";
    return o;
  }
  const NodeConfig* cfg = snapshot.find(*host);
  if (cfg == nullptr) {
    o.action = Action::Drop;
    o.reason = "event for a node that is not visible";
    return o;
  }
  if (mode == EventAddressMode::KeepOriginal) {
    return o;
  }
  node.address = cfg->address.bytes();
  node.port = cfg->port;
  if (sameBytes(node.address, event.node.address) && node.port == event.node.port) {
    return o;
  }
  o.action = Action::Replace;
  o.cells_rewritten = 1;
  return o;
}

} // namespace cql::topology
