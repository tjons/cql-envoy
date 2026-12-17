#include "cql_schema/tracker.h"

namespace cql::schema {

namespace {

constexpr uint16_t kAscii = 0x0001, kInt = 0x0009, kText = 0x000A, kVarchar = 0x000D;

bool isText(uint16_t type) { return type == kVarchar || type == kText || type == kAscii; }

// The schema table the metadata says the rows come from. Every column must agree.
Source sourceOf(uint32_t flags, std::string_view keyspace, std::string_view table,
                const std::vector<ColumnSpec>& columns, bool& is_virtual) {
  if (columns.empty()) {
    return Source::None;
  }
  if (!(flags & RowsFlags::GlobalTablesSpec)) {
    keyspace = columns[0].keyspace;
    table = columns[0].table;
    for (const ColumnSpec& c : columns) {
      if (c.keyspace != keyspace || c.table != table) {
        return Source::None;
      }
    }
  }
  return sourceFromMetadata(keyspace, table, is_virtual);
}

std::string str(const Value& v) { return std::string(asStringView(v.data)); }

Outcome skipped(Source source, const char* reason) {
  Outcome o;
  o.kind = Outcome::Kind::Skipped;
  o.source = source;
  o.reason = reason;
  return o;
}

// options['target'] of a system_schema.indexes row: a map<text, text>.
std::string indexTarget(Bytes map) {
  Reader r(map);
  const int32_t n = r.i32();
  for (int32_t i = 0; i < n && r.ok(); i++) {
    const Value key = r.bytes();
    const Value value = r.bytes();
    if (r.ok() && key.hasData() && value.hasData() && asStringView(key.data) == "target") {
      return str(value);
    }
  }
  return {};
}

} // namespace

ConnectionTracker::ConnectionTracker(std::shared_ptr<SchemaCache> cache, TrackerOptions options)
    : cache_(std::move(cache)), options_(options) {}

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

RequestAction ConnectionTracker::track(int16_t stream, Pending pending) {
  if (pending_.size() >= options_.max_pending) {
    return RequestAction::Ignore;
  }
  pending_[stream] = std::move(pending);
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
  const bool execute = h.is(Opcode::Execute);
  if (!(h.is(Opcode::Query) || h.is(Opcode::Prepare) || (execute && !prepared_.empty()))) {
    return RequestAction::Ignore;
  }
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
  if (!r.ok()) {
    return RequestAction::Ignore;
  }
  const Bytes message = plain.subspan(r.position());

  if (execute) {
    const Bytes id = r.shortBytes();
    if (!r.ok()) {
      return RequestAction::Ignore;
    }
    const auto it = prepared_.find(std::string(asStringView(id)));
    if (it == prepared_.end()) {
      return RequestAction::Ignore;
    }
    if (it->second->classification.kind == Classification::Kind::Ddl) {
      return track(h.stream, {});
    }
    Execute e;
    if (!parseExecute(message, h.version, e)) {
      return RequestAction::Ignore;
    }
    return trackRead(h, it->second->classification, e.params, it->second, id);
  }

  const std::string_view cql = r.longString();
  if (!r.ok()) {
    return RequestAction::Ignore;
  }
  Classification c = classifyStatement(cql);
  if (h.is(Opcode::Prepare)) {
    // Every PREPARE is tracked: its result is a source of key knowledge, and the ticket
    // that orders it against invalidations has to be taken now.
    Pending p;
    p.kind = Pending::Kind::Prepare;
    p.classification = std::move(c);
    p.ticket = cache_->ticket();
    return track(h.stream, std::move(p));
  }
  if (c.kind == Classification::Kind::None) {
    return RequestAction::Ignore;
  }
  if (c.kind == Classification::Kind::Ddl) {
    return track(h.stream, {});
  }
  Query q;
  if (!parseQuery(message, h.version, q)) {
    return RequestAction::Ignore;
  }
  return trackRead(h, c, q.params, nullptr, {});
}

RequestAction ConnectionTracker::trackRead(const FrameHeader& h, const Classification& c,
                                           const QueryParameters& params,
                                           std::shared_ptr<const PreparedStatement> prepared,
                                           Bytes prepared_id) {
  Scope scope;
  const auto resolve = [&](const FilterTerm& term, std::optional<std::string>& out) {
    switch (term.kind) {
    case FilterTerm::Kind::None:
      return true;
    case FilterTerm::Kind::Literal:
      out = term.literal;
      return true;
    case FilterTerm::Kind::Marker:
      break;
    }
    // Values sent by name could be matched to `?` markers only by guessing.
    if (!(params.flags & QueryFlags::Values) || (params.flags & QueryFlags::NamesForValues) ||
        term.marker >= params.values.size() || !params.values[term.marker].hasData()) {
      return false;
    }
    out = str(params.values[term.marker]);
    return true;
  };
  if (!resolve(c.keyspace, scope.keyspace) || !resolve(c.name, scope.name)) {
    return RequestAction::Ignore;
  }
  const std::string id(asStringView(prepared_id));
  Pending p;
  p.kind = Pending::Kind::Read;
  p.classification = c;
  p.prepared = std::move(prepared);
  if (params.flags & QueryFlags::PagingState) {
    // A later page. It is only believed as the continuation of a read this connection was
    // seen to start: same statement, same scope, and exactly the paging state the server
    // returned with the previous page. Anything else could begin in the middle of a table.
    if (!params.paging_state.hasData()) {
      return RequestAction::Ignore;
    }
    const std::string_view state = asStringView(params.paging_state.data);
    for (auto it = scans_.begin(); it != scans_.end(); ++it) {
      Collected& col = *it->second;
      if (it->first == state && col.scan.source == c.source && col.scan.scope == scope &&
          col.is_execute == (p.prepared != nullptr) && col.prepared_id == id) {
        p.collected = std::move(it->second);
        scans_.erase(it);
        break;
      }
    }
    if (!p.collected) {
      return RequestAction::Ignore;
    }
  } else {
    p.collected = std::make_unique<Collected>();
    p.collected->scan.source = c.source;
    p.collected->scan.scope = std::move(scope);
    p.collected->scan.ticket = cache_->ticket();
    p.collected->is_execute = p.prepared != nullptr;
    p.collected->prepared_id = id;
  }
  return track(h.stream, std::move(p));
}

bool ConnectionTracker::wantsResponse(const FrameHeader& h) const {
  if (h.is(Opcode::Event)) {
    return true;
  }
  return !pending_.empty() && pending_.count(h.stream) != 0;
}

Outcome ConnectionTracker::onResponse(const FrameHeader& h, Bytes body) {
  if (h.version < kMinVersion || h.version > kMaxVersion) {
    return {};
  }
  Pending pending;
  bool tracked = false;
  if (!h.is(Opcode::Event)) {
    const auto it = pending_.find(h.stream);
    if (it != pending_.end()) {
      pending = std::move(it->second);
      pending_.erase(it);
      tracked = true;
    }
    if (!h.is(Opcode::Result)) {
      return {}; // ERROR and anything else teaches nothing
    }
  }
  const bool read = tracked && pending.kind == Pending::Kind::Read;
  const Source source = read ? pending.classification.source : Source::None;
  Buffer scratch;
  Bytes plain, message;
  BodyPrefix prefix;
  if (!plainBody(h, body, scratch, plain)) {
    return read ? skipped(source, "cannot decompress the result") : Outcome{};
  }
  FrameHeader plain_header = h;
  if (h.version < 5) {
    plain_header.flags = static_cast<uint8_t>(h.flags & ~FrameFlags::Compression);
  }
  if (!parseBodyPrefix(plain_header, plain, prefix, message)) {
    return read ? skipped(source, "cannot parse the result") : Outcome{};
  }
  Outcome changed;
  changed.kind = Outcome::Kind::SchemaChange;
  if (h.is(Opcode::Event)) {
    Event event;
    if (!parseEvent(message, event) || event.type != "SCHEMA_CHANGE") {
      return {};
    }
    cache_->onSchemaChange(event.schema_change);
    return changed;
  }
  Result result;
  if (!parseResult(message, h.version, result)) {
    return read ? skipped(source, "cannot parse the result") : Outcome{};
  }
  if (result.kind == ResultKind::SchemaChange) {
    cache_->onSchemaChange(result.schema_change);
    return changed;
  }
  if (!tracked) {
    return {};
  }
  if (result.kind == ResultKind::Prepared && pending.kind == Pending::Kind::Prepare) {
    return onPrepared(pending, result);
  }
  if (result.kind == ResultKind::Rows && read) {
    return onRows(pending, result.rows);
  }
  return {};
}

Outcome ConnectionTracker::onPrepared(Pending& pending, const Result& result) {
  Outcome o;
  o.kind = Outcome::Kind::Prepared;
  o.ticket = pending.ticket;
  const Classification& c = pending.classification;
  if (c.kind == Classification::Kind::None) {
    return o;
  }
  auto statement = std::make_shared<PreparedStatement>();
  statement->classification = c;
  if (c.kind == Classification::Kind::SchemaRead) {
    // Register only what the server confirms: rows of the schema table the statement
    // named, and exactly the bind markers the classifier counted.
    const ResultMetadata& md = result.prepared.result_metadata;
    bool is_virtual = false;
    const Source source = sourceOf(md.flags, md.keyspace, md.table, md.columns, is_virtual);
    const size_t markers = (c.keyspace.kind == FilterTerm::Kind::Marker ? 1u : 0u) +
                           (c.name.kind == FilterTerm::Kind::Marker ? 1u : 0u);
    if (source != c.source || (c.qualified && is_virtual != c.is_virtual) ||
        result.prepared.metadata.columns.size() != markers) {
      return o;
    }
    statement->is_virtual = is_virtual;
    for (const ColumnSpec& spec : md.columns) {
      Column col;
      col.name = std::string(spec.name);
      col.type = spec.type.id;
      if (spec.type.id == TypeId::Map && spec.type.params.size() == 2) {
        col.key_type = spec.type.params[0].id;
        col.value_type = spec.type.params[1].id;
      }
      statement->columns.push_back(std::move(col));
    }
  }
  std::string id(asStringView(result.prepared.id));
  if (!prepared_.count(id)) {
    if (options_.max_prepared == 0) {
      return o;
    }
    while (prepared_.size() >= options_.max_prepared && !prepared_order_.empty()) {
      prepared_.erase(prepared_order_.front());
      prepared_order_.pop_front();
    }
    prepared_order_.push_back(id);
  }
  prepared_[std::move(id)] = std::move(statement);
  return o;
}

Outcome ConnectionTracker::onRows(Pending& pending, const Rows& rows) {
  const Classification& c = pending.classification;
  Collected& col = *pending.collected;
  const ResultMetadata& md = rows.metadata;
  std::vector<Column> columns;
  bool is_virtual = false;
  if (!md.columns.empty()) {
    // The metadata names the table the rows really come from. It settles bare table
    // names, and it must agree with what the statement said.
    const Source source = sourceOf(md.flags, md.keyspace, md.table, md.columns, is_virtual);
    if (source == Source::None && !c.qualified) {
      return {}; // a user table that happens to be called `columns`, `tables`, ...
    }
    if (source != c.source || (c.qualified && is_virtual != c.is_virtual)) {
      return skipped(c.source, "result metadata names another table");
    }
    for (const ColumnSpec& spec : md.columns) {
      Column out;
      out.name = std::string(spec.name);
      out.type = spec.type.id;
      if (spec.type.id == TypeId::Map && spec.type.params.size() == 2) {
        out.key_type = spec.type.params[0].id;
        out.value_type = spec.type.params[1].id;
      }
      columns.push_back(std::move(out));
    }
  } else {
    // Rows without metadata (SKIP_METADATA). Only a statement prepared on this connection
    // has recorded columns to stand in.
    if (!pending.prepared || pending.prepared->columns.empty() ||
        pending.prepared->columns.size() != static_cast<size_t>(md.column_count)) {
      return skipped(c.source, "rows without metadata");
    }
    columns = pending.prepared->columns;
    is_virtual = pending.prepared->is_virtual;
  }
  if (col.resolved && col.scan.is_virtual != is_virtual) {
    return skipped(c.source, "pages come from different tables");
  }
  col.scan.is_virtual = is_virtual;
  col.resolved = true;
  if (const char* why = collect(col, columns, rows)) {
    return skipped(c.source, why);
  }
  Outcome o;
  o.source = c.source;
  if (md.flags & RowsFlags::HasMorePages) {
    // Partial knowledge: nothing is concluded until the last page has been seen.
    if (!md.paging_state.hasData() || md.paging_state.data.empty() || options_.max_scans == 0) {
      return skipped(c.source, "more pages but no paging state");
    }
    while (scans_.size() >= options_.max_scans) {
      scans_.pop_front();
    }
    scans_.emplace_back(str(md.paging_state), std::move(pending.collected));
    o.kind = Outcome::Kind::Page;
    return o;
  }
  cache_->apply(col.scan);
  o.kind = Outcome::Kind::Applied;
  return o;
}

const char* ConnectionTracker::collect(Collected& collected, const std::vector<Column>& columns,
                                       const Rows& rows) {
  static const char* const kMissing = "needed columns were not selected";
  static const char* const kMalformed = "malformed rows";
  // Index of the column called `name`; -1 if absent or of the wrong type, -2 if two
  // columns carry the name.
  const auto find = [&](std::string_view name, bool text) {
    int found = -1;
    for (size_t i = 0; i < columns.size(); i++) {
      if (columns[i].name == name) {
        if (found != -1) {
          return -2;
        }
        found = (text ? isText(columns[i].type) : columns[i].type == kInt) ? static_cast<int>(i) : -3;
      }
    }
    return found < 0 ? -1 : found;
  };
  Scan& scan = collected.scan;
  const int ks = find("keyspace_name", true);
  int name = -1, a = -1, b = -1, c = -1, d = -1;
  bool ok = ks >= 0;
  switch (scan.source) {
  case Source::Columns:
    name = find("table_name", true);
    a = find("column_name", true);
    b = find("kind", true);
    c = find("position", false);
    d = find("type", true);
    ok = ok && name >= 0 && a >= 0 && b >= 0 && c >= 0 && d >= 0;
    break;
  case Source::Tables:
    name = find("table_name", true);
    ok = ok && name >= 0;
    break;
  case Source::Views:
    name = find("view_name", true);
    a = find("base_table_name", true);
    ok = ok && name >= 0 && a >= 0;
    break;
  case Source::Indexes:
    name = find("table_name", true);
    a = find("index_name", true);
    b = find("kind", true); // optional
    ok = ok && name >= 0 && a >= 0;
    break;
  case Source::None:
    ok = false;
    break;
  }
  if (!ok) {
    return kMissing;
  }
  // Optional columns.
  int order = -1, options = -1;
  if (scan.source == Source::Columns) {
    order = find("clustering_order", true);
  } else if (scan.source == Source::Indexes) {
    for (size_t i = 0; i < columns.size(); i++) {
      if (columns[i].name == "options" && columns[i].type == TypeId::Map &&
          isText(columns[i].key_type) && isText(columns[i].value_type)) {
        options = options == -1 ? static_cast<int>(i) : -2;
      }
    }
  }

  if (rows.row_count < 0 || rows.metadata.column_count < 0 ||
      static_cast<size_t>(rows.metadata.column_count) != columns.size()) {
    return kMalformed;
  }
  RowReader reader(rows.row_data);
  std::vector<Value> cells(columns.size());
  const auto has = [&](int i) { return i >= 0 && cells[static_cast<size_t>(i)].hasData(); };
  const auto text = [&](int i) { return str(cells[static_cast<size_t>(i)]); };
  for (int32_t n = 0; n < rows.row_count; n++) {
    for (Value& cell : cells) {
      if (!reader.next(cell)) {
        return kMalformed;
      }
    }
    if (!has(ks) || !has(name)) {
      return "null in a primary key column";
    }
    std::string keyspace = text(ks), relation = text(name);
    // The filter said which rows to expect; a row from elsewhere means the scope the
    // read is credited with is wrong.
    if ((scan.scope.keyspace && *scan.scope.keyspace != keyspace) ||
        (scan.scope.name && *scan.scope.name != relation)) {
      return "row outside the requested scope";
    }
    collected.bytes += keyspace.size() + relation.size() + 64;
    switch (scan.source) {
    case Source::Columns: {
      if (!has(a) || !has(b)) {
        return "null in a primary key column";
      }
      const std::string kind = text(b);
      const bool partition_key = kind == "partition_key";
      if (!partition_key && kind != "clustering") {
        collected.bytes -= keyspace.size() + relation.size() + 64;
        break; // regular and static columns are not kept
      }
      Scan::ColumnRow row;
      row.keyspace = std::move(keyspace);
      row.table = std::move(relation);
      row.column = text(a);
      row.partition_key = partition_key;
      // A missing position or type makes the table's key unusable, not the whole read.
      row.position = -1;
      if (has(c) && cells[static_cast<size_t>(c)].data.size() == 4) {
        Reader pr(cells[static_cast<size_t>(c)].data);
        row.position = pr.i32();
      }
      row.type = has(d) ? text(d) : std::string();
      row.descending = has(order) && text(order) == "desc";
      collected.bytes += row.column.size() + row.type.size();
      scan.columns.push_back(std::move(row));
      break;
    }
    case Source::Tables:
      scan.names.push_back({std::move(keyspace), std::move(relation), {}});
      break;
    case Source::Views: {
      if (!has(a)) {
        return "null base table";
      }
      Scan::NameRow row{std::move(keyspace), std::move(relation), text(a)};
      collected.bytes += row.base_table.size();
      scan.names.push_back(std::move(row));
      break;
    }
    case Source::Indexes: {
      if (!has(a)) {
        return "null in a primary key column";
      }
      Scan::IndexRow row;
      row.keyspace = std::move(keyspace);
      row.table = std::move(relation);
      row.index.name = text(a);
      row.index.kind = has(b) ? text(b) : std::string();
      row.index.target = has(options) ? indexTarget(cells[static_cast<size_t>(options)].data)
                                      : std::string();
      collected.bytes += row.index.name.size() + row.index.kind.size() + row.index.target.size();
      scan.indexes.push_back(std::move(row));
      break;
    }
    case Source::None:
      break;
    }
    if (collected.bytes > options_.max_scan_bytes) {
      return "schema read too large";
    }
  }
  Value extra;
  if (reader.next(extra)) {
    return kMalformed;
  }
  return nullptr;
}

} // namespace cql::schema
