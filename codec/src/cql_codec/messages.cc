#include "cql_codec/messages.h"

namespace cql {

namespace {

constexpr int kMaxTypeDepth = 64;

bool done(Reader& r) { return r.atEnd(); }

// ---- query parameters ----

uint32_t readFlags(Reader& r, uint8_t version) {
  return version >= 5 ? static_cast<uint32_t>(r.i32()) : r.u8();
}
void putFlags(Buffer& o, uint32_t flags, uint8_t version) {
  if (version >= 5) {
    putI32(o, static_cast<int32_t>(flags));
  } else {
    putU8(o, static_cast<uint8_t>(flags));
  }
}

// Values are [value] from v4 on (null or "not set"), plain [bytes] in v3.
Value readValue(Reader& r, uint8_t version) { return version >= 4 ? r.value() : r.bytes(); }

bool parseQueryParameters(Reader& r, uint8_t version, QueryParameters& p) {
  using namespace QueryFlags;
  p.consistency = r.u16();
  p.flags = readFlags(r, version);
  const uint32_t allowed = version >= 5 ? 0x1FFu : 0x7Fu;
  if (!r.ok() || (p.flags & ~allowed)) {
    return false;
  }
  if (p.flags & Values) {
    const uint16_t n = r.u16();
    for (uint16_t i = 0; i < n && r.ok(); i++) {
      if (p.flags & NamesForValues) {
        p.names.push_back(r.string());
      }
      p.values.push_back(readValue(r, version));
    }
  }
  if (p.flags & PageSize) {
    p.page_size = r.i32();
  }
  if (p.flags & PagingState) {
    p.paging_state = r.bytes();
  }
  if (p.flags & SerialConsistency) {
    p.serial_consistency = r.u16();
  }
  if (p.flags & DefaultTimestamp) {
    p.timestamp = r.i64();
  }
  if (p.flags & Keyspace) {
    p.keyspace = r.string();
  }
  if (p.flags & NowInSeconds) {
    p.now_in_seconds = r.i32();
  }
  return r.ok();
}

void serializeQueryParameters(const QueryParameters& p, uint8_t version, Buffer& o) {
  using namespace QueryFlags;
  putU16(o, p.consistency);
  putFlags(o, p.flags, version);
  if (p.flags & Values) {
    putU16(o, static_cast<uint16_t>(p.values.size()));
    for (size_t i = 0; i < p.values.size(); i++) {
      if (p.flags & NamesForValues) {
        putString(o, i < p.names.size() ? p.names[i] : std::string_view{});
      }
      putValue(o, p.values[i]);
    }
  }
  if (p.flags & PageSize) {
    putI32(o, p.page_size);
  }
  if (p.flags & PagingState) {
    putValue(o, p.paging_state);
  }
  if (p.flags & SerialConsistency) {
    putU16(o, p.serial_consistency);
  }
  if (p.flags & DefaultTimestamp) {
    putI64(o, p.timestamp);
  }
  if (p.flags & Keyspace) {
    putString(o, p.keyspace);
  }
  if (p.flags & NowInSeconds) {
    putI32(o, p.now_in_seconds);
  }
}

// ---- column types and metadata ----

bool parseType(Reader& r, ColumnType& t, int depth) {
  if (depth > kMaxTypeDepth) {
    return false;
  }
  t.id = r.u16();
  switch (t.id) {
  case TypeId::Custom:
    t.custom = r.string();
    break;
  case TypeId::List:
  case TypeId::Set:
    t.params.resize(1);
    return parseType(r, t.params[0], depth + 1);
  case TypeId::Map:
    t.params.resize(2);
    return parseType(r, t.params[0], depth + 1) && parseType(r, t.params[1], depth + 1);
  case TypeId::Udt: {
    t.udt_keyspace = r.string();
    t.udt_name = r.string();
    const uint16_t n = r.u16();
    for (uint16_t i = 0; i < n && r.ok(); i++) {
      t.udt_field_names.push_back(r.string());
      t.params.emplace_back();
      if (!parseType(r, t.params.back(), depth + 1)) {
        return false;
      }
    }
    break;
  }
  case TypeId::Tuple: {
    const uint16_t n = r.u16();
    for (uint16_t i = 0; i < n && r.ok(); i++) {
      t.params.emplace_back();
      if (!parseType(r, t.params.back(), depth + 1)) {
        return false;
      }
    }
    break;
  }
  default:
    break;
  }
  return r.ok();
}

void serializeType(const ColumnType& t, Buffer& o) {
  putU16(o, t.id);
  switch (t.id) {
  case TypeId::Custom:
    putString(o, t.custom);
    break;
  case TypeId::List:
  case TypeId::Set:
  case TypeId::Map:
    for (const auto& p : t.params) {
      serializeType(p, o);
    }
    break;
  case TypeId::Udt:
    putString(o, t.udt_keyspace);
    putString(o, t.udt_name);
    putU16(o, static_cast<uint16_t>(t.params.size()));
    for (size_t i = 0; i < t.params.size(); i++) {
      putString(o, i < t.udt_field_names.size() ? t.udt_field_names[i] : std::string_view{});
      serializeType(t.params[i], o);
    }
    break;
  case TypeId::Tuple:
    putU16(o, static_cast<uint16_t>(t.params.size()));
    for (const auto& p : t.params) {
      serializeType(p, o);
    }
    break;
  default:
    break;
  }
}

bool parseColumns(Reader& r, bool global, int32_t count, std::string_view& ks,
                  std::string_view& table, std::vector<ColumnSpec>& cols) {
  if (global) {
    ks = r.string();
    table = r.string();
  }
  for (int32_t i = 0; i < count && r.ok(); i++) {
    cols.emplace_back();
    ColumnSpec& c = cols.back();
    if (!global) {
      c.keyspace = r.string();
      c.table = r.string();
    }
    c.name = r.string();
    if (!parseType(r, c.type, 0)) {
      return false;
    }
  }
  return r.ok();
}

void serializeColumns(bool global, std::string_view ks, std::string_view table,
                      const std::vector<ColumnSpec>& cols, Buffer& o) {
  if (global) {
    putString(o, ks);
    putString(o, table);
  }
  for (const auto& c : cols) {
    if (!global) {
      putString(o, c.keyspace);
      putString(o, c.table);
    }
    putString(o, c.name);
    serializeType(c.type, o);
  }
}

bool parseResultMetadata(Reader& r, uint8_t version, ResultMetadata& m) {
  using namespace RowsFlags;
  m.flags = static_cast<uint32_t>(r.i32());
  m.column_count = r.i32();
  const uint32_t allowed = version >= 5 ? 0x0Fu : 0x07u;
  if (!r.ok() || m.column_count < 0 || (m.flags & ~allowed)) {
    return false;
  }
  if (m.flags & HasMorePages) {
    m.paging_state = r.bytes();
  }
  if (m.flags & MetadataChanged) {
    m.new_metadata_id = r.shortBytes();
  }
  if (m.flags & NoMetadata) {
    return r.ok();
  }
  return parseColumns(r, m.flags & GlobalTablesSpec, m.column_count, m.keyspace, m.table,
                      m.columns);
}

void serializeResultMetadata(const ResultMetadata& m, Buffer& o) {
  using namespace RowsFlags;
  putI32(o, static_cast<int32_t>(m.flags));
  putI32(o, m.column_count);
  if (m.flags & HasMorePages) {
    putValue(o, m.paging_state);
  }
  if (m.flags & MetadataChanged) {
    putShortBytes(o, m.new_metadata_id);
  }
  if (!(m.flags & NoMetadata)) {
    serializeColumns(m.flags & GlobalTablesSpec, m.keyspace, m.table, m.columns, o);
  }
}

// ---- schema change (RESULT kind 5 and EVENT) ----

bool parseSchemaChange(Reader& r, SchemaChange& s) {
  s.change_type = r.string();
  s.target = r.string();
  if (!r.ok()) {
    return false;
  }
  s.keyspace = r.string();
  if (s.target == "KEYSPACE") {
    return r.ok();
  }
  if (s.target == "TABLE" || s.target == "TYPE") {
    s.name = r.string();
    return r.ok();
  }
  if (s.target == "FUNCTION" || s.target == "AGGREGATE") {
    s.name = r.string();
    r.stringList(s.arg_types);
    return r.ok();
  }
  return false;
}

void serializeSchemaChange(const SchemaChange& s, Buffer& o) {
  putString(o, s.change_type);
  putString(o, s.target);
  putString(o, s.keyspace);
  if (s.target == "KEYSPACE") {
    return;
  }
  putString(o, s.name);
  if (s.target == "FUNCTION" || s.target == "AGGREGATE") {
    putStringList(o, s.arg_types);
  }
}

// [inetaddr]: one size byte and the address, no port.
Bytes readInetAddr(Reader& r) {
  const uint8_t n = r.u8();
  if (n != 4 && n != 16) {
    r.fail();
    return {};
  }
  return r.take(n);
}

void parseFailures(Reader& r, uint8_t version, Error& e) {
  e.num_failures = r.i32();
  if (version < 5) {
    return;
  }
  if (e.num_failures < 0) {
    r.fail();
  }
  for (int32_t i = 0; i < e.num_failures && r.ok(); i++) {
    FailureReason f;
    f.endpoint = readInetAddr(r);
    f.code = r.u16();
    e.failures.push_back(f);
  }
}

void serializeFailures(const Error& e, uint8_t version, Buffer& o) {
  if (version < 5) {
    putI32(o, e.num_failures);
    return;
  }
  putI32(o, static_cast<int32_t>(e.failures.size()));
  for (const auto& f : e.failures) {
    putU8(o, static_cast<uint8_t>(f.endpoint.size()));
    putBytes(o, f.endpoint);
    putU16(o, f.code);
  }
}

} // namespace

// ---- body prefix ----

bool parseBodyPrefix(const FrameHeader& h, Bytes body, BodyPrefix& prefix, Bytes& message) {
  Reader r(body);
  if (h.response && (h.flags & FrameFlags::Tracing)) {
    prefix.tracing_id = r.take(16);
  }
  if (h.response && (h.flags & FrameFlags::Warning)) {
    r.stringList(prefix.warnings);
  }
  if (h.flags & FrameFlags::CustomPayload) {
    r.bytesMap(prefix.custom_payload);
  }
  if (!r.ok()) {
    return false;
  }
  message = r.rest();
  return true;
}

void serializeBodyPrefix(const FrameHeader& h, const BodyPrefix& prefix, Buffer& out) {
  if (h.response && (h.flags & FrameFlags::Tracing)) {
    static constexpr uint8_t kZero[16] = {};
    putBytes(out, prefix.tracing_id ? *prefix.tracing_id : Bytes(kZero));
  }
  if (h.response && (h.flags & FrameFlags::Warning)) {
    putStringList(out, prefix.warnings);
  }
  if (h.flags & FrameFlags::CustomPayload) {
    putU16(out, static_cast<uint16_t>(prefix.custom_payload.size()));
    for (const auto& [k, v] : prefix.custom_payload) {
      putString(out, k);
      putValue(out, v);
    }
  }
}

// ---- handshake ----

std::optional<std::string_view> Startup::option(std::string_view key) const {
  for (const auto& [k, v] : options) {
    if (k == key) {
      return v;
    }
  }
  return std::nullopt;
}

bool parseStartup(Bytes body, Startup& out) {
  Reader r(body);
  r.stringMap(out.options);
  return done(r);
}
void serializeStartup(const Startup& m, Buffer& out) { putStringMap(out, m.options); }

bool parseSupported(Bytes body, Supported& out) {
  Reader r(body);
  r.stringMultimap(out.options);
  return done(r);
}
void serializeSupported(const Supported& m, Buffer& out) {
  putU16(out, static_cast<uint16_t>(m.options.size()));
  for (const auto& [k, v] : m.options) {
    putString(out, k);
    putStringList(out, v);
  }
}

bool parseAuthenticate(Bytes body, Authenticate& out) {
  Reader r(body);
  out.authenticator = r.string();
  return done(r);
}
void serializeAuthenticate(const Authenticate& m, Buffer& out) {
  putString(out, m.authenticator);
}

bool parseAuthToken(Bytes body, AuthToken& out) {
  Reader r(body);
  out.token = r.bytes();
  return done(r);
}
void serializeAuthToken(const AuthToken& m, Buffer& out) { putValue(out, m.token); }

bool parsePlainCredentials(Bytes token, PlainCredentials& out) {
  const std::string_view s = asStringView(token);
  const size_t a = s.find('\0');
  if (a == std::string_view::npos) {
    return false;
  }
  const size_t b = s.find('\0', a + 1);
  if (b == std::string_view::npos) {
    return false;
  }
  out.authorization_id = s.substr(0, a);
  out.username = s.substr(a + 1, b - a - 1);
  out.password = s.substr(b + 1);
  return true;
}

// ---- requests ----

bool parseQuery(Bytes body, uint8_t version, Query& out) {
  Reader r(body);
  out.query = r.longString();
  return r.ok() && parseQueryParameters(r, version, out.params) && done(r);
}
void serializeQuery(const Query& m, uint8_t version, Buffer& out) {
  putLongString(out, m.query);
  serializeQueryParameters(m.params, version, out);
}

bool parseExecute(Bytes body, uint8_t version, Execute& out) {
  Reader r(body);
  out.id = r.shortBytes();
  if (version >= 5) {
    out.result_metadata_id = r.shortBytes();
  }
  return r.ok() && parseQueryParameters(r, version, out.params) && done(r);
}
void serializeExecute(const Execute& m, uint8_t version, Buffer& out) {
  putShortBytes(out, m.id);
  if (version >= 5) {
    putShortBytes(out, m.result_metadata_id);
  }
  serializeQueryParameters(m.params, version, out);
}

bool parsePrepare(Bytes body, uint8_t version, Prepare& out) {
  Reader r(body);
  out.query = r.longString();
  if (version >= 5) {
    out.flags = static_cast<uint32_t>(r.i32());
    if (out.flags & ~PrepareFlags::Keyspace) {
      return false;
    }
    if (out.flags & PrepareFlags::Keyspace) {
      out.keyspace = r.string();
    }
  }
  return done(r);
}
void serializePrepare(const Prepare& m, uint8_t version, Buffer& out) {
  putLongString(out, m.query);
  if (version >= 5) {
    putI32(out, static_cast<int32_t>(m.flags));
    if (m.flags & PrepareFlags::Keyspace) {
      putString(out, m.keyspace);
    }
  }
}

bool parseBatch(Bytes body, uint8_t version, Batch& out) {
  using namespace QueryFlags;
  Reader r(body);
  out.type = r.u8();
  const uint16_t n = r.u16();
  for (uint16_t i = 0; i < n && r.ok(); i++) {
    out.statements.emplace_back();
    BatchStatement& s = out.statements.back();
    s.kind = r.u8();
    if (s.kind == 0) {
      s.query = r.longString();
    } else if (s.kind == 1) {
      s.id = r.shortBytes();
    } else {
      return false;
    }
    const uint16_t nv = r.u16();
    for (uint16_t j = 0; j < nv && r.ok(); j++) {
      s.values.push_back(readValue(r, version));
    }
  }
  out.consistency = r.u16();
  out.flags = readFlags(r, version);
  // NamesForValues (0x40) is defined for BATCH but unusable (CASSANDRA-10246): rejected.
  const uint32_t allowed =
      SerialConsistency | DefaultTimestamp | (version >= 5 ? Keyspace | NowInSeconds : 0u);
  if (!r.ok() || (out.flags & ~allowed)) {
    return false;
  }
  if (out.flags & SerialConsistency) {
    out.serial_consistency = r.u16();
  }
  if (out.flags & DefaultTimestamp) {
    out.timestamp = r.i64();
  }
  if (out.flags & Keyspace) {
    out.keyspace = r.string();
  }
  if (out.flags & NowInSeconds) {
    out.now_in_seconds = r.i32();
  }
  return done(r);
}
void serializeBatch(const Batch& m, uint8_t version, Buffer& out) {
  using namespace QueryFlags;
  putU8(out, m.type);
  putU16(out, static_cast<uint16_t>(m.statements.size()));
  for (const auto& s : m.statements) {
    putU8(out, s.kind);
    if (s.kind == 0) {
      putLongString(out, s.query);
    } else {
      putShortBytes(out, s.id);
    }
    putU16(out, static_cast<uint16_t>(s.values.size()));
    for (const auto& v : s.values) {
      putValue(out, v);
    }
  }
  putU16(out, m.consistency);
  putFlags(out, m.flags, version);
  if (m.flags & SerialConsistency) {
    putU16(out, m.serial_consistency);
  }
  if (m.flags & DefaultTimestamp) {
    putI64(out, m.timestamp);
  }
  if (m.flags & Keyspace) {
    putString(out, m.keyspace);
  }
  if (m.flags & NowInSeconds) {
    putI32(out, m.now_in_seconds);
  }
}

bool parseRegister(Bytes body, Register& out) {
  Reader r(body);
  r.stringList(out.event_types);
  return done(r);
}
void serializeRegister(const Register& m, Buffer& out) { putStringList(out, m.event_types); }

// ---- RESULT ----

bool parseResult(Bytes body, uint8_t version, Result& out) {
  Reader r(body);
  out.kind = r.i32();
  if (!r.ok()) {
    return false;
  }
  switch (out.kind) {
  case ResultKind::Void:
    return done(r);
  case ResultKind::Rows: {
    Rows& rows = out.rows;
    if (!parseResultMetadata(r, version, rows.metadata)) {
      return false;
    }
    rows.row_count = r.i32();
    if (!r.ok() || rows.row_count < 0) {
      return false;
    }
    rows.row_data = r.rest();
    // Check that the data holds exactly row_count * column_count cells.
    Reader cells(rows.row_data);
    const int64_t total = int64_t{rows.row_count} * rows.metadata.column_count;
    for (int64_t i = 0; i < total && cells.ok(); i++) {
      cells.bytes();
    }
    return cells.atEnd();
  }
  case ResultKind::SetKeyspace:
    out.keyspace = r.string();
    return done(r);
  case ResultKind::Prepared: {
    Prepared& p = out.prepared;
    p.id = r.shortBytes();
    if (version >= 5) {
      p.result_metadata_id = r.shortBytes();
    }
    PreparedMetadata& m = p.metadata;
    m.flags = static_cast<uint32_t>(r.i32());
    m.column_count = r.i32();
    if (!r.ok() || m.column_count < 0 || (m.flags & ~RowsFlags::GlobalTablesSpec)) {
      return false;
    }
    if (version >= 4) {
      const int32_t pk_count = r.i32();
      if (pk_count < 0) {
        return false;
      }
      for (int32_t i = 0; i < pk_count && r.ok(); i++) {
        m.pk_indexes.push_back(r.u16());
      }
    }
    if (!r.ok() || !parseColumns(r, m.flags & RowsFlags::GlobalTablesSpec, m.column_count,
                                 m.keyspace, m.table, m.columns)) {
      return false;
    }
    return parseResultMetadata(r, version, p.result_metadata) && done(r);
  }
  case ResultKind::SchemaChange:
    return parseSchemaChange(r, out.schema_change) && done(r);
  default:
    return false;
  }
}

void serializeResult(const Result& m, uint8_t version, Buffer& out) {
  putI32(out, m.kind);
  switch (m.kind) {
  case ResultKind::Rows:
    serializeResultMetadata(m.rows.metadata, out);
    putI32(out, m.rows.row_count);
    putBytes(out, m.rows.row_data);
    break;
  case ResultKind::SetKeyspace:
    putString(out, m.keyspace);
    break;
  case ResultKind::Prepared: {
    const Prepared& p = m.prepared;
    putShortBytes(out, p.id);
    if (version >= 5) {
      putShortBytes(out, p.result_metadata_id);
    }
    putI32(out, static_cast<int32_t>(p.metadata.flags));
    putI32(out, p.metadata.column_count);
    if (version >= 4) {
      putI32(out, static_cast<int32_t>(p.metadata.pk_indexes.size()));
      for (uint16_t i : p.metadata.pk_indexes) {
        putU16(out, i);
      }
    }
    serializeColumns(p.metadata.flags & RowsFlags::GlobalTablesSpec, p.metadata.keyspace,
                     p.metadata.table, p.metadata.columns, out);
    serializeResultMetadata(p.result_metadata, out);
    break;
  }
  case ResultKind::SchemaChange:
    serializeSchemaChange(m.schema_change, out);
    break;
  default:
    break;
  }
}

// ---- EVENT ----

bool parseEvent(Bytes body, Event& out) {
  Reader r(body);
  out.type = r.string();
  if (!r.ok()) {
    return false;
  }
  if (out.type == "TOPOLOGY_CHANGE" || out.type == "STATUS_CHANGE") {
    out.change = r.string();
    out.node.address = readInetAddr(r);
    out.node.port = r.i32();
    return done(r);
  }
  if (out.type == "SCHEMA_CHANGE") {
    return parseSchemaChange(r, out.schema_change) && done(r);
  }
  return false;
}

void serializeEvent(const Event& m, Buffer& out) {
  putString(out, m.type);
  if (m.type == "SCHEMA_CHANGE") {
    serializeSchemaChange(m.schema_change, out);
    return;
  }
  putString(out, m.change);
  putU8(out, static_cast<uint8_t>(m.node.address.size()));
  putBytes(out, m.node.address);
  putI32(out, m.node.port);
}

// ---- ERROR ----

bool parseError(Bytes body, uint8_t version, Error& e) {
  using namespace ErrorCodes;
  Reader r(body);
  e.code = r.i32();
  e.message = r.string();
  if (!r.ok()) {
    return false;
  }
  switch (e.code) {
  case Unavailable:
    e.consistency = r.u16();
    e.required = r.i32();
    e.alive = r.i32();
    break;
  case WriteTimeout:
    e.consistency = r.u16();
    e.received = r.i32();
    e.block_for = r.i32();
    e.write_type = r.string();
    if (version >= 5 && e.write_type == "CAS") {
      e.contentions = r.u16();
    }
    break;
  case ReadTimeout:
    e.consistency = r.u16();
    e.received = r.i32();
    e.block_for = r.i32();
    e.data_present = r.u8();
    break;
  case ReadFailure:
    e.consistency = r.u16();
    e.received = r.i32();
    e.block_for = r.i32();
    parseFailures(r, version, e);
    e.data_present = r.u8();
    break;
  case WriteFailure:
    e.consistency = r.u16();
    e.received = r.i32();
    e.block_for = r.i32();
    parseFailures(r, version, e);
    e.write_type = r.string();
    break;
  case CasWriteUnknown:
    e.consistency = r.u16();
    e.received = r.i32();
    e.block_for = r.i32();
    break;
  case FunctionFailure:
    e.keyspace = r.string();
    e.name = r.string();
    r.stringList(e.arg_types);
    break;
  case AlreadyExists:
    e.keyspace = r.string();
    e.name = r.string();
    break;
  case Unprepared:
    e.unprepared_id = r.shortBytes();
    break;
  case ServerError: case ProtocolError: case BadCredentials: case Overloaded:
  case IsBootstrapping: case TruncateError: case CdcWriteFailure: case SyntaxError:
  case Unauthorized: case Invalid: case ConfigError:
    break;
  default:
    // A code this library does not know: keep its payload opaque.
    e.extra = r.rest();
    break;
  }
  return done(r);
}

void serializeError(const Error& e, uint8_t version, Buffer& out) {
  using namespace ErrorCodes;
  putI32(out, e.code);
  putString(out, e.message);
  switch (e.code) {
  case Unavailable:
    putU16(out, e.consistency);
    putI32(out, e.required);
    putI32(out, e.alive);
    break;
  case WriteTimeout:
    putU16(out, e.consistency);
    putI32(out, e.received);
    putI32(out, e.block_for);
    putString(out, e.write_type);
    if (version >= 5 && e.write_type == "CAS") {
      putU16(out, e.contentions);
    }
    break;
  case ReadTimeout:
    putU16(out, e.consistency);
    putI32(out, e.received);
    putI32(out, e.block_for);
    putU8(out, e.data_present);
    break;
  case ReadFailure:
    putU16(out, e.consistency);
    putI32(out, e.received);
    putI32(out, e.block_for);
    serializeFailures(e, version, out);
    putU8(out, e.data_present);
    break;
  case WriteFailure:
    putU16(out, e.consistency);
    putI32(out, e.received);
    putI32(out, e.block_for);
    serializeFailures(e, version, out);
    putString(out, e.write_type);
    break;
  case CasWriteUnknown:
    putU16(out, e.consistency);
    putI32(out, e.received);
    putI32(out, e.block_for);
    break;
  case FunctionFailure:
    putString(out, e.keyspace);
    putString(out, e.name);
    putStringList(out, e.arg_types);
    break;
  case AlreadyExists:
    putString(out, e.keyspace);
    putString(out, e.name);
    break;
  case Unprepared:
    putShortBytes(out, e.unprepared_id);
    break;
  default:
    putBytes(out, e.extra);
    break;
  }
}

// ---- dispatch ----

bool parseMessage(const FrameHeader& h, Bytes body, Message& out) {
  const uint8_t v = h.version;
  switch (h.opcode) {
  case static_cast<uint8_t>(Opcode::Ready):
  case static_cast<uint8_t>(Opcode::Options):
    out = Empty{};
    return body.empty();
  case static_cast<uint8_t>(Opcode::Startup):
    return parseStartup(body, out.emplace<Startup>());
  case static_cast<uint8_t>(Opcode::Supported):
    return parseSupported(body, out.emplace<Supported>());
  case static_cast<uint8_t>(Opcode::Authenticate):
    return parseAuthenticate(body, out.emplace<Authenticate>());
  case static_cast<uint8_t>(Opcode::AuthResponse):
  case static_cast<uint8_t>(Opcode::AuthChallenge):
  case static_cast<uint8_t>(Opcode::AuthSuccess):
    return parseAuthToken(body, out.emplace<AuthToken>());
  case static_cast<uint8_t>(Opcode::Query):
    return parseQuery(body, v, out.emplace<Query>());
  case static_cast<uint8_t>(Opcode::Execute):
    return parseExecute(body, v, out.emplace<Execute>());
  case static_cast<uint8_t>(Opcode::Prepare):
    return parsePrepare(body, v, out.emplace<Prepare>());
  case static_cast<uint8_t>(Opcode::Batch):
    return parseBatch(body, v, out.emplace<Batch>());
  case static_cast<uint8_t>(Opcode::Register):
    return parseRegister(body, out.emplace<Register>());
  case static_cast<uint8_t>(Opcode::Result):
    return parseResult(body, v, out.emplace<Result>());
  case static_cast<uint8_t>(Opcode::Event):
    return parseEvent(body, out.emplace<Event>());
  case static_cast<uint8_t>(Opcode::Error):
    return parseError(body, v, out.emplace<Error>());
  default:
    return false;
  }
}

void serializeMessage(const FrameHeader& h, const Message& m, Buffer& out) {
  const uint8_t v = h.version;
  struct Visitor {
    uint8_t v;
    Buffer& out;
    void operator()(const std::monostate&) {}
    void operator()(const Empty&) {}
    void operator()(const Startup& m) { serializeStartup(m, out); }
    void operator()(const Supported& m) { serializeSupported(m, out); }
    void operator()(const Authenticate& m) { serializeAuthenticate(m, out); }
    void operator()(const AuthToken& m) { serializeAuthToken(m, out); }
    void operator()(const Query& m) { serializeQuery(m, v, out); }
    void operator()(const Execute& m) { serializeExecute(m, v, out); }
    void operator()(const Prepare& m) { serializePrepare(m, v, out); }
    void operator()(const Batch& m) { serializeBatch(m, v, out); }
    void operator()(const Register& m) { serializeRegister(m, out); }
    void operator()(const Result& m) { serializeResult(m, v, out); }
    void operator()(const Event& m) { serializeEvent(m, out); }
    void operator()(const Error& m) { serializeError(m, v, out); }
  };
  std::visit(Visitor{v, out}, m);
}

} // namespace cql
