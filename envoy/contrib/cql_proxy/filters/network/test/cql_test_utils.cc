#include "contrib/cql_proxy/filters/network/test/cql_test_utils.h"

#include <algorithm>
#include <set>
#include <utility>

#include "cql_codec/connection.h"
#include "cql_codec/messages.h"
#include "cql_topology/address.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {

namespace {

// Counts frames. Looks at bodies only for a visitor.
class ScanSink : public cql::FrameSink {
public:
  cql::BodyMode onHeader(const cql::FrameHeader& header) override {
    if (header.is(cql::Opcode::Startup)) {
      startup_ = true;
    }
    if (visitor_ != nullptr && header.version <= cql::kMaxVersion &&
        (header.is(cql::Opcode::Result) || header.is(cql::Opcode::Event) ||
         header.is(cql::Opcode::Error))) {
      return cql::BodyMode::Buffered;
    }
    return cql::BodyMode::Streamed;
  }
  bool onUnsupportedVersion(const cql::FrameHeader&) override { return true; }
  void onFrame(const cql::Frame& frame) override {
    if (visitor_ != nullptr && !frame.header.is(cql::Opcode::Startup)) {
      (*visitor_)(frame, codec_->compression());
    }
    count(frame.header);
  }
  void onBodyChunk(const cql::FrameHeader& header, cql::Bytes, bool last) override {
    if (last) {
      count(header);
    }
  }
  void onSegmentEnd(const cql::SegmentInfo&) override { segments_++; }

  uint64_t frames_{0};
  // Frames that are not EVENTs.
  uint64_t answering_{0};
  uint64_t segments_{0};
  bool startup_{false};
  const CapturedConnection::ResponseVisitor* visitor_{nullptr};
  const cql::ConnectionCodec* codec_{nullptr};
  // Stream ids of the frames counted since the last unit ended.
  std::vector<int16_t> streams_;

private:
  void count(const cql::FrameHeader& header) {
    frames_++;
    if (!header.is(cql::Opcode::Event)) {
      answering_++;
      streams_.push_back(header.stream);
    }
  }
};

std::string toString(const cql::Buffer& buffer) { return {buffer.begin(), buffer.end()}; }

// One byte of a string, as the codec takes it.
cql::Bytes byteAt(const std::string& bytes, size_t pos) {
  return {reinterpret_cast<const uint8_t*>(bytes.data()) + pos, 1};
}

} // namespace

bool CapturedConnection::load(const std::string& request, const std::string& response,
                              const ResponseVisitor& visitor) {
  request_ = request;
  response_ = response;
  error_.clear();
  request_units_.clear();
  response_units_.clear();

  cql::ConnectionCodec codec;
  ScanSink request_sink;
  ScanSink response_sink;
  if (visitor != nullptr) {
    response_sink.visitor_ = &visitor;
    response_sink.codec_ = &codec;
  }
  size_t request_pos = 0;
  size_t request_begin = 0;
  size_t response_pos = 0;
  size_t response_begin = 0;

  // Both streams are fed a byte at a time, so that the end of every unit is seen.
  const auto feed_request_byte = [&]() -> bool {
    const cql::Status status = codec.onRequestData(byteAt(request_, request_pos), request_sink);
    request_pos++;
    if (!status.ok()) {
      error_ = "request stream: " + status.message;
      return false;
    }
    if (codec.request().atBoundary()) {
      request_units_.push_back(Unit{request_begin, request_pos, request_sink.frames_,
                                    request_sink.startup_, std::move(request_sink.streams_)});
      request_sink.startup_ = false;
      request_sink.streams_.clear();
      request_begin = request_pos;
    }
    return true;
  };

  while (response_pos < response_.size()) {
    if (codec.response().atBoundary()) {
      // Before a response unit starts, the request its first frame answers must have been sent.
      // This is what lets the codec follow the switch to v5 segments after STARTUP.
      while (request_sink.frames_ < response_sink.answering_ + 1 && request_pos < request_.size() &&
             !codec.request().paused()) {
        if (!feed_request_byte()) {
          return false;
        }
      }
    }
    const cql::Status status = codec.onResponseData(byteAt(response_, response_pos), response_sink);
    response_pos++;
    if (!status.ok()) {
      error_ = "response stream: " + status.message;
      return false;
    }
    if (codec.response().atBoundary()) {
      response_units_.push_back(Unit{response_begin, response_pos, response_sink.answering_, false,
                                     std::move(response_sink.streams_)});
      response_sink.streams_.clear();
      response_begin = response_pos;
    }
  }
  while (request_pos < request_.size() && !codec.request().paused()) {
    if (!feed_request_byte()) {
      return false;
    }
  }
  // Whatever is left is an incomplete unit (a capture cut short).
  if (request_begin < request_.size()) {
    request_units_.push_back(Unit{request_begin, request_.size(), request_sink.frames_, false, {}});
  }
  if (response_begin < response_.size()) {
    response_units_.push_back(
        Unit{response_begin, response_.size(), response_sink.answering_, false, {}});
  }
  request_frames_ = request_sink.frames_;
  response_frames_ = response_sink.frames_;
  request_segments_ = request_sink.segments_;
  response_segments_ = response_sink.segments_;
  return true;
}

std::vector<ReplayUnit> CapturedConnection::lockstep() const {
  std::vector<ReplayUnit> out;
  size_t next_request = 0;
  uint64_t requests_sent = 0;
  // Stream ids with a request sent and no response read yet.
  std::multiset<int16_t> outstanding;
  const auto send_request = [&]() {
    const Unit& unit = request_units_[next_request++];
    out.push_back(ReplayUnit{true, request_.substr(unit.begin_, unit.end_ - unit.begin_)});
    requests_sent = unit.frames_;
    outstanding.insert(unit.streams_.begin(), unit.streams_.end());
  };
  for (const Unit& unit : response_units_) {
    // Responses come back in any order, so counting is not enough: the request each response
    // of this unit answers must have been sent.
    const auto answered = [&]() {
      for (const int16_t stream : unit.streams_) {
        if (outstanding.count(stream) == 0) {
          return false;
        }
      }
      return true;
    };
    while (next_request < request_units_.size() && (requests_sent < unit.frames_ || !answered())) {
      send_request();
    }
    out.push_back(ReplayUnit{false, response_.substr(unit.begin_, unit.end_ - unit.begin_)});
    for (const int16_t stream : unit.streams_) {
      const auto it = outstanding.find(stream);
      if (it != outstanding.end()) {
        outstanding.erase(it);
      }
    }
  }
  while (next_request < request_units_.size()) {
    send_request();
  }
  return out;
}

std::vector<ReplayUnit> CapturedConnection::pipelined() const {
  std::vector<ReplayUnit> out;
  size_t next_request = 0;
  size_t next_response = 0;
  uint64_t requests_sent = 0;
  // Stream ids with a request sent and no response read yet.
  std::multiset<int16_t> outstanding;
  const auto reuses_a_stream = [&](const Unit& unit) {
    for (const int16_t stream : unit.streams_) {
      if (outstanding.count(stream) != 0) {
        return true;
      }
    }
    return false;
  };
  while (next_request < request_units_.size() || next_response < response_units_.size()) {
    std::string batch;
    while (next_request < request_units_.size() && !reuses_a_stream(request_units_[next_request])) {
      const Unit& unit = request_units_[next_request++];
      batch.append(request_, unit.begin_, unit.end_ - unit.begin_);
      requests_sent = unit.frames_;
      outstanding.insert(unit.streams_.begin(), unit.streams_.end());
      if (unit.startup_) {
        // A client waits for the answer to STARTUP: it decides the framing of what follows.
        break;
      }
    }
    const bool sent = !batch.empty();
    if (sent) {
      out.push_back(ReplayUnit{true, std::move(batch)});
    }
    batch.clear();
    // If the client could send nothing although responses are exhausted for what it sent, the
    // capture is not one a client can have produced; send on rather than loop for ever.
    bool received = false;
    while (next_response < response_units_.size() &&
           (response_units_[next_response].frames_ <= requests_sent ||
            next_request == request_units_.size())) {
      const Unit& unit = response_units_[next_response++];
      batch.append(response_, unit.begin_, unit.end_ - unit.begin_);
      for (const int16_t stream : unit.streams_) {
        const auto it = outstanding.find(stream);
        if (it != outstanding.end()) {
          outstanding.erase(it);
        }
      }
      received = true;
    }
    if (received) {
      out.push_back(ReplayUnit{false, std::move(batch)});
    }
    if (!sent && !received) {
      outstanding.clear();
    }
  }
  return out;
}

namespace {

int32_t readInt(cql::Bytes bytes) {
  cql::Reader reader(bytes);
  return reader.i32();
}

std::string addressText(cql::Bytes bytes) {
  const auto address = cql::topology::IpAddress::fromBytes(bytes);
  return address.has_value() ? address->toString() : "";
}

void readRows(const cql::Result& result, TopologyView& view) {
  const cql::ResultMetadata& metadata = result.rows.metadata;
  if (metadata.columns.empty()) {
    return;
  }
  const bool global = (metadata.flags & cql::RowsFlags::GlobalTablesSpec) != 0;
  const auto keyspace = global ? metadata.keyspace : metadata.columns[0].keyspace;
  const auto table = global ? metadata.table : metadata.columns[0].table;
  if (keyspace != "system" || (table != "local" && table != "peers" && table != "peers_v2")) {
    return;
  }
  cql::RowReader rows(result.rows.row_data);
  for (int32_t row = 0; row < result.rows.row_count; row++) {
    AdvertisedNode node;
    node.table_ = std::string(table);
    for (const cql::ColumnSpec& column : metadata.columns) {
      cql::Value cell;
      if (!rows.next(cell)) {
        return;
      }
      if (!cell.hasData()) {
        continue;
      }
      if (column.name == "host_id") {
        const auto host_id = cql::topology::HostId::fromBytes(cell.data);
        node.host_id_ = host_id.has_value() ? host_id->toString() : "";
      } else if (column.name == "rpc_address" || column.name == "native_address") {
        node.address_ = addressText(cell.data);
      } else if (column.name == "native_port" || column.name == "rpc_port") {
        node.port_ = readInt(cell.data);
      } else if (column.name == "peer" || column.name == "broadcast_address") {
        node.peer_ = addressText(cell.data);
      }
    }
    view.nodes_.push_back(std::move(node));
  }
}

} // namespace

bool readTopology(const std::string& request, const std::string& response, TopologyView& view,
                  std::string& error) {
  bool ok = true;
  const CapturedConnection::ResponseVisitor visitor = [&](const cql::Frame& frame,
                                                          cql::Compression compression) {
    cql::Bytes body = frame.body;
    cql::Buffer plain;
    if ((frame.header.flags & cql::FrameFlags::Compression) != 0 && frame.header.version < 5) {
      if (!cql::decompressBody(compression, body, 256 * 1024 * 1024, plain)) {
        ok = false;
        error = "a frame body does not decompress";
        return;
      }
      body = cql::Bytes(plain);
    }
    cql::BodyPrefix prefix;
    cql::Bytes message;
    if (!cql::parseBodyPrefix(frame.header, body, prefix, message)) {
      ok = false;
      error = "a frame body does not parse";
      return;
    }
    if (frame.header.is(cql::Opcode::Error)) {
      if (message.size() >= 4 && readInt(message.first(4)) == cql::ErrorCodes::ServerError) {
        view.server_errors_++;
      }
    } else if (frame.header.is(cql::Opcode::Event)) {
      cql::Event event;
      if (!cql::parseEvent(message, event)) {
        ok = false;
        error = "an EVENT does not parse";
        return;
      }
      if (event.type == "TOPOLOGY_CHANGE" || event.type == "STATUS_CHANGE") {
        view.events_.push_back(NodeEvent{std::string(event.type), std::string(event.change),
                                         addressText(event.node.address), event.node.port});
      }
    } else {
      cql::Result result;
      if (!cql::parseResult(message, frame.header.version, result)) {
        ok = false;
        error = "a RESULT does not parse";
        return;
      }
      if (result.kind == cql::ResultKind::Rows) {
        readRows(result, view);
      }
    }
  };
  CapturedConnection connection;
  if (!connection.load(request, response, visitor)) {
    error = connection.error();
    return false;
  }
  view.response_frames_ = connection.responseFrames();
  return ok;
}

std::vector<ReplayUnit> splitUnits(const std::vector<ReplayUnit>& units, size_t size) {
  std::vector<ReplayUnit> out;
  for (const ReplayUnit& unit : units) {
    for (size_t pos = 0; pos < unit.bytes_.size(); pos += size) {
      out.push_back(ReplayUnit{unit.request_, unit.bytes_.substr(pos, size)});
    }
  }
  return out;
}

std::string legacyFrame(uint8_t version, bool response, int16_t stream, uint8_t opcode,
                        const std::string& body) {
  cql::FrameHeader header;
  header.version = version;
  header.response = response;
  header.stream = stream;
  header.opcode = opcode;
  cql::Buffer out;
  cql::appendFrame(out, header, cql::asBytes(body));
  return toString(out);
}

std::string legacyFrameWithFlags(uint8_t version, bool response, int16_t stream, uint8_t opcode,
                                 uint8_t flags, const std::string& body) {
  cql::FrameHeader header;
  header.version = version;
  header.response = response;
  header.flags = flags;
  header.stream = stream;
  header.opcode = opcode;
  cql::Buffer out;
  cql::appendFrame(out, header, cql::asBytes(body));
  return toString(out);
}

std::string warningsPrefix(const std::vector<std::string>& warnings) {
  cql::Buffer out;
  cql::putU16(out, static_cast<uint16_t>(warnings.size()));
  for (const std::string& warning : warnings) {
    cql::putString(out, warning);
  }
  return toString(out);
}

std::string customPayloadPrefix(const std::string& key, const std::string& value) {
  cql::Buffer out;
  cql::putU16(out, 1);
  cql::putString(out, key);
  cql::putValue(out, cql::Value::of(cql::asBytes(value)));
  return toString(out);
}

std::string segment(const std::vector<std::string>& frames) {
  std::string payload;
  for (const std::string& frame : frames) {
    payload += frame;
  }
  cql::Buffer out;
  cql::appendSegment(out, cql::asBytes(payload), true, cql::Framing::Segments);
  return toString(out);
}

std::string segmentedFrame(uint8_t version, bool response, int16_t stream, uint8_t opcode,
                           const std::string& body) {
  cql::FrameHeader header;
  header.version = version;
  header.response = response;
  header.stream = stream;
  header.opcode = opcode;
  cql::Buffer out;
  cql::SegmentEncoder encoder(out, cql::Framing::Segments);
  encoder.addFrame(header, cql::asBytes(body));
  encoder.flush();
  return toString(out);
}

std::string startupBody() {
  cql::Startup startup;
  startup.options.emplace_back("CQL_VERSION", "3.0.0");
  cql::Buffer out;
  cql::serializeStartup(startup, out);
  return toString(out);
}

std::string queryBody(uint8_t version, const std::string& statement) {
  cql::Query query;
  query.query = statement;
  query.params.consistency = 1;
  cql::Buffer out;
  cql::serializeQuery(query, version, out);
  return toString(out);
}

std::string authResponseBody(const std::string& user, const std::string& password) {
  std::string token;
  token.push_back('\0');
  token.append(user);
  token.push_back('\0');
  token.append(password);
  cql::AuthToken auth;
  auth.token = cql::Value::of(cql::asBytes(token));
  cql::Buffer out;
  cql::serializeAuthToken(auth, out);
  return toString(out);
}

std::string setKeyspaceBody(const std::string& keyspace) {
  cql::Buffer out;
  cql::putI32(out, cql::ResultKind::SetKeyspace);
  cql::putString(out, keyspace);
  return toString(out);
}

std::string voidResultBody() {
  cql::Buffer out;
  cql::putI32(out, cql::ResultKind::Void);
  return toString(out);
}

std::string registerBody() {
  cql::Register registration;
  registration.event_types = {"TOPOLOGY_CHANGE", "STATUS_CHANGE", "SCHEMA_CHANGE"};
  cql::Buffer out;
  cql::serializeRegister(registration, out);
  return toString(out);
}

std::string startupBody(const std::string& driver_name) {
  cql::Startup startup;
  startup.options.emplace_back("CQL_VERSION", "3.0.0");
  startup.options.emplace_back("DRIVER_NAME", driver_name);
  cql::Buffer out;
  cql::serializeStartup(startup, out);
  return toString(out);
}

std::string nodeEventBody(const std::string& type, const std::string& change,
                          const std::string& address, int32_t port) {
  const auto ip = cql::topology::IpAddress::parse(address);
  cql::Event event;
  event.type = type;
  event.change = change;
  if (ip.has_value()) {
    event.node.address = ip->bytes();
  }
  event.node.port = port;
  cql::Buffer out;
  cql::serializeEvent(event, out);
  return toString(out);
}

namespace {

// Names and protocol type ids (inet 0x10, uuid 0x0C, int 0x09) of the columns of the canned
// topology results.
std::vector<std::pair<std::string, uint16_t>> peersColumns(const std::string& table) {
  const bool local = table == "local";
  return {
      {local ? "broadcast_address" : "peer", 0x0010},
      {"host_id", 0x000C},
      {local ? "rpc_address" : "native_address", 0x0010},
      {local ? "rpc_port" : "native_port", 0x0009},
  };
}

// The metadata views `table` and `columns`, which must outlive it.
cql::ResultMetadata peersMetadata(const std::string& table,
                                  const std::vector<std::pair<std::string, uint16_t>>& columns) {
  cql::ResultMetadata metadata;
  metadata.flags = cql::RowsFlags::GlobalTablesSpec;
  metadata.column_count = static_cast<int32_t>(columns.size());
  metadata.keyspace = "system";
  metadata.table = table;
  for (const auto& column : columns) {
    cql::ColumnSpec spec;
    spec.name = column.first;
    spec.type.id = column.second;
    metadata.columns.push_back(spec);
  }
  return metadata;
}

} // namespace

std::string peersResultBody(uint8_t version, const std::string& table,
                            const std::vector<PeerRow>& rows, bool with_metadata) {
  const std::vector<std::pair<std::string, uint16_t>> columns = peersColumns(table);
  cql::Result result;
  result.kind = cql::ResultKind::Rows;
  if (with_metadata) {
    result.rows.metadata = peersMetadata(table, columns);
  } else {
    result.rows.metadata.flags = cql::RowsFlags::NoMetadata;
    result.rows.metadata.column_count = static_cast<int32_t>(columns.size());
  }
  cql::Buffer row_data;
  for (const PeerRow& row : rows) {
    const auto peer = cql::topology::IpAddress::parse(row.peer_);
    const auto host_id = cql::topology::HostId::parse(row.host_id_);
    const auto native = cql::topology::IpAddress::parse(row.native_address_);
    cql::putValue(row_data, peer.has_value() ? cql::Value::of(peer->bytes()) : cql::Value::null());
    cql::putValue(row_data, host_id.has_value() ? cql::Value::of(cql::Bytes(host_id->bytes))
                                                : cql::Value::null());
    cql::putValue(row_data,
                  native.has_value() ? cql::Value::of(native->bytes()) : cql::Value::null());
    cql::Buffer port;
    cql::putI32(port, row.native_port_);
    cql::putValue(row_data, cql::Value::of(port));
  }
  result.rows.row_count = static_cast<int32_t>(rows.size());
  result.rows.row_data = row_data;
  cql::Buffer out;
  cql::serializeResult(result, version, out);
  return toString(out);
}

std::string prepareBody(uint8_t version, const std::string& statement) {
  cql::Prepare prepare;
  prepare.query = statement;
  cql::Buffer out;
  cql::serializePrepare(prepare, version, out);
  return toString(out);
}

std::string executeBody(uint8_t version, const std::string& id) {
  cql::Execute execute;
  execute.id = cql::asBytes(id);
  // Any id will do for the result metadata; the filter does not look at it.
  execute.result_metadata_id = cql::asBytes(id);
  execute.params.consistency = 1;
  cql::Buffer out;
  cql::serializeExecute(execute, version, out);
  return toString(out);
}

std::string preparedResultBody(uint8_t version, const std::string& id, const std::string& table) {
  const std::vector<std::pair<std::string, uint16_t>> columns = peersColumns(table);
  cql::Result result;
  result.kind = cql::ResultKind::Prepared;
  result.prepared.id = cql::asBytes(id);
  result.prepared.result_metadata_id = cql::asBytes(id);
  // No bind variables.
  result.prepared.metadata.flags = 0;
  result.prepared.metadata.column_count = 0;
  result.prepared.result_metadata = peersMetadata(table, columns);
  cql::Buffer out;
  cql::serializeResult(result, version, out);
  return toString(out);
}

std::string schemaEventBody(const std::string& keyspace) {
  cql::Event event;
  event.type = "SCHEMA_CHANGE";
  event.schema_change.change_type = "CREATED";
  event.schema_change.target = "KEYSPACE";
  event.schema_change.keyspace = keyspace;
  cql::Buffer out;
  cql::serializeEvent(event, out);
  return toString(out);
}

std::string errorBody(uint8_t version, int32_t code, const std::string& message) {
  cql::Error error;
  error.code = code;
  error.message = message;
  cql::Buffer out;
  cql::serializeError(error, version, out);
  return toString(out);
}

} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
