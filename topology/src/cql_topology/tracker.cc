#include "cql_topology/tracker.h"

namespace cql::topology {

namespace {

Outcome failed(const char* reason) {
  Outcome o;
  o.action = Action::Fail;
  o.reason = reason;
  return o;
}

// Table named by result metadata: the global table spec, or the first column's.
Table tableOf(uint32_t flags, std::string_view keyspace, std::string_view table,
              const std::vector<ColumnSpec>& columns) {
  if (flags & RowsFlags::GlobalTablesSpec) {
    return tableFromMetadata(keyspace, table);
  }
  if (columns.empty()) {
    return Table::None;
  }
  return tableFromMetadata(columns[0].keyspace, columns[0].table);
}

} // namespace

ConnectionTracker::ConnectionTracker(std::shared_ptr<TopologyState> state, TrackerOptions options)
    : state_(std::move(state)), options_(options) {}

bool ConnectionTracker::plainBody(const FrameHeader& h, Bytes body, Buffer& scratch,
                                  Bytes& plain) const {
  // In v5 compression is a property of the segment, and the codec has already undone it.
  if ((h.flags & FrameFlags::Compression) == 0 || h.version >= 5) {
    plain = body;
    return true;
  }
  if (compression_ == Compression::None ||
      !decompressBody(compression_, body, options_.max_decompressed_size, scratch)) {
    return false;
  }
  plain = scratch;
  return true;
}

bool ConnectionTracker::refusesPeerLookup(const Classification& c) const {
  // A bare `peers` may be a user table; only a statement that names the keyspace (or a
  // prepared one, whose result metadata did) is refused.
  if (!c.restricted || !c.qualified || c.table == Table::Local || c.table == Table::None ||
      options_.internode_addresses != InternodeAddressMode::Advertise) {
    return false;
  }
  const std::shared_ptr<const TopologySnapshot> snapshot = state_->snapshot();
  return snapshot && advertisesInternode(*snapshot);
}

RequestAction ConnectionTracker::track(int16_t stream, Pending pending) {
  const auto it = pending_.find(stream);
  if (it != pending_.end()) {
    it->second = std::move(pending);
    return RequestAction::Track;
  }
  if (pending_.size() >= options_.max_pending) {
    last_reject_ = RejectReason::PendingFull;
    return RequestAction::Reject;
  }
  pending_.emplace(stream, std::move(pending));
  return RequestAction::Track;
}

RequestAction ConnectionTracker::onRequest(const FrameHeader& h, Bytes body) {
  // A request on a stream id supersedes whatever was tracked there.
  if (!pending_.empty()) {
    pending_.erase(h.stream);
  }
  if (h.version < kMinVersion || h.version > kMaxVersion) {
    return RequestAction::Ignore;
  }
  if (h.is(Opcode::Query) || h.is(Opcode::Prepare)) {
    Buffer scratch;
    Bytes plain;
    if (!plainBody(h, body, scratch, plain)) {
      return RequestAction::Ignore; // the server will reject it too
    }
    Reader r(plain);
    if (h.flags & FrameFlags::CustomPayload) {
      BytesMap payload;
      r.bytesMap(payload);
    }
    const std::string_view cql = r.longString();
    if (!r.ok()) {
      return RequestAction::Ignore;
    }
    const Classification c = classifyStatement(cql);
    if (!c) {
      return RequestAction::Ignore;
    }
    if (refusesPeerLookup(c)) {
      last_reject_ = RejectReason::PeerLookup;
      return RequestAction::Reject;
    }
    return track(h.stream, {h.is(Opcode::Query) ? Kind::Query : Kind::Prepare, c, nullptr});
  }
  if (h.is(Opcode::Execute)) {
    if (state_->preparedCount() == 0) {
      return RequestAction::Ignore;
    }
    Buffer scratch;
    Bytes plain;
    if (!plainBody(h, body, scratch, plain)) {
      return RequestAction::Ignore;
    }
    Reader r(plain);
    if (h.flags & FrameFlags::CustomPayload) {
      BytesMap payload;
      r.bytesMap(payload);
    }
    const Bytes id = r.shortBytes();
    if (!r.ok()) {
      return RequestAction::Ignore;
    }
    auto prepared = state_->findPrepared(id);
    if (!prepared) {
      return RequestAction::Ignore;
    }
    const Classification c{prepared->table, true, prepared->restricted};
    if (refusesPeerLookup(c)) {
      last_reject_ = RejectReason::PeerLookup;
      return RequestAction::Reject;
    }
    return track(h.stream, {Kind::Execute, c, std::move(prepared)});
  }
  return RequestAction::Ignore;
}

bool ConnectionTracker::wantsResponse(const FrameHeader& h) const {
  if (h.is(Opcode::Event)) {
    return true;
  }
  return !pending_.empty() && pending_.count(h.stream) != 0;
}

FrameHeader ConnectionTracker::outputHeader(const FrameHeader& h, const Buffer& new_body) {
  FrameHeader o = h;
  if (h.version < 5) {
    o.flags = static_cast<uint8_t>(o.flags & ~FrameFlags::Compression);
  }
  o.length = static_cast<uint32_t>(new_body.size());
  return o;
}

Outcome ConnectionTracker::onResponse(const FrameHeader& h, Bytes body, Buffer& new_body) {
  if (h.version < kMinVersion || h.version > kMaxVersion) {
    return {};
  }
  if (h.is(Opcode::Event)) {
    return onEvent(h, body, new_body);
  }
  const auto it = pending_.find(h.stream);
  if (it == pending_.end()) {
    return {};
  }
  const Pending pending = std::move(it->second);
  pending_.erase(it);
  if (!h.is(Opcode::Result)) {
    return {}; // ERROR and anything else carries no topology
  }
  Buffer scratch;
  Bytes plain, message;
  BodyPrefix prefix;
  Result result;
  if (!plainBody(h, body, scratch, plain)) {
    return failed("cannot decompress a topology result");
  }
  const FrameHeader out_header = outputHeader(h, {});
  if (!parseBodyPrefix(out_header, plain, prefix, message) ||
      !parseResult(message, h.version, result)) {
    return failed("cannot parse a topology result");
  }
  if (result.kind == ResultKind::Prepared && pending.kind == Kind::Prepare) {
    return onPrepared(pending, result);
  }
  if (result.kind == ResultKind::Rows && pending.kind != Kind::Prepare) {
    return onRows(out_header, pending, prefix, result, new_body);
  }
  return {};
}

Outcome ConnectionTracker::onPrepared(const Pending& pending, const Result& result) {
  const ResultMetadata& md = result.prepared.result_metadata;
  PreparedTopologyStatement statement;
  if (md.columns.empty()) {
    // No result metadata to confirm the table with. Trust a qualified name; a bare one
    // cannot be told apart from a user table.
    if (!pending.classification.qualified) {
      return {};
    }
    statement.table = pending.classification.table;
  } else {
    statement.table = tableOf(md.flags, md.keyspace, md.table, md.columns);
    if (statement.table == Table::None) {
      Outcome o;
      o.metadata_mismatch = pending.classification.qualified;
      return o;
    }
    statement.columns.reserve(md.columns.size());
    for (const ColumnSpec& c : md.columns) {
      statement.columns.push_back({std::string(c.name), c.type.id});
    }
  }
  statement.restricted = pending.classification.restricted;
  const Table table = statement.table;
  if (!state_->registerPrepared(result.prepared.id, std::move(statement))) {
    return failed("too many prepared topology statements");
  }
  Outcome o;
  o.table = table;
  return o;
}

Outcome ConnectionTracker::onRows(const FrameHeader& out_header, const Pending& pending,
                                  const BodyPrefix& prefix, Result& result, Buffer& new_body) {
  const ResultMetadata& md = result.rows.metadata;
  std::vector<ColumnRef> columns;
  Table table = Table::None;
  if (!md.columns.empty()) {
    // The metadata names the table the rows really come from; it settles bare table names
    // and overrides the statement text.
    table = tableOf(md.flags, md.keyspace, md.table, md.columns);
    if (table == Table::None) {
      Outcome o;
      o.metadata_mismatch = pending.classification.qualified;
      return o;
    }
    columns.reserve(md.columns.size());
    for (const ColumnSpec& c : md.columns) {
      columns.push_back({c.name, c.type.id});
    }
  } else if (md.column_count == 0) {
    return {};
  } else {
    // Rows without metadata (the request set SKIP_METADATA). Only a prepared statement's
    // recorded columns can stand in.
    if (!pending.prepared || pending.prepared->columns.empty()) {
      return failed("topology rows without metadata");
    }
    table = pending.prepared->table;
    for (const PreparedColumn& c : pending.prepared->columns) {
      columns.push_back({c.name, c.type});
    }
  }
  saw_peers_v2_ |= table == Table::PeersV2;
  saw_legacy_peers_ |= table == Table::Peers;

  const std::shared_ptr<const TopologySnapshot> snapshot = state_->snapshot();
  if (!snapshot) {
    return failed("no topology snapshot");
  }
  RowsContext ctx{*snapshot, *state_, local_host_id_, options_.internode_addresses};
  Outcome o;
  Buffer row_data;
  int32_t row_count = 0;
  if (!rewriteRows(table, columns, result.rows, ctx, row_data, row_count, o)) {
    return o; // Pass, or Fail
  }
  result.rows.row_data = row_data;
  result.rows.row_count = row_count;
  new_body.clear();
  serializeBodyPrefix(out_header, prefix, new_body);
  serializeResult(result, out_header.version, new_body);
  o.action = Action::Replace;
  return o;
}

Outcome ConnectionTracker::onEvent(const FrameHeader& h, Bytes body, Buffer& new_body) {
  Buffer scratch;
  Bytes plain, message;
  BodyPrefix prefix;
  Event event;
  if (!plainBody(h, body, scratch, plain)) {
    return failed("cannot decompress an event");
  }
  const FrameHeader out_header = outputHeader(h, {});
  if (!parseBodyPrefix(out_header, plain, prefix, message) || !parseEvent(message, event)) {
    return failed("cannot parse an event");
  }
  if (event.type != "TOPOLOGY_CHANGE" && event.type != "STATUS_CHANGE") {
    return {};
  }
  const std::shared_ptr<const TopologySnapshot> snapshot = state_->snapshot();
  if (!snapshot) {
    return failed("no topology snapshot");
  }
  Inet node;
  // Advertised internode columns and original event addresses cannot go together: the
  // client would be handed an address none of its hosts is keyed by.
  const EventAddressMode mode =
      advertisesInternode(*snapshot) ? EventAddressMode::Rewrite : options_.event_addresses;
  Outcome o = rewriteNodeEvent(event, *snapshot, *state_, mode, node);
  if (o.action != Action::Replace) {
    return o;
  }
  event.node = node;
  new_body.clear();
  serializeBodyPrefix(out_header, prefix, new_body);
  serializeEvent(event, new_body);
  return o;
}

} // namespace cql::topology
