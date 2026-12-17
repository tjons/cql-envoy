#include "contrib/cql_proxy/filters/network/test/cql_test_utils.h"

#include <algorithm>

#include "cql_codec/connection.h"
#include "cql_codec/messages.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {

namespace {

// Counts frames without looking at their bodies.
class ScanSink : public cql::FrameSink {
public:
  cql::BodyMode onHeader(const cql::FrameHeader& header) override {
    if (header.is(cql::Opcode::Startup)) {
      startup_ = true;
    }
    return cql::BodyMode::Streamed;
  }
  bool onUnsupportedVersion(const cql::FrameHeader&) override { return true; }
  void onFrame(const cql::Frame& frame) override { count(frame.header); }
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

private:
  void count(const cql::FrameHeader& header) {
    frames_++;
    if (!header.is(cql::Opcode::Event)) {
      answering_++;
    }
  }
};

std::string toString(const cql::Buffer& buffer) { return {buffer.begin(), buffer.end()}; }

// One byte of a string, as the codec takes it.
cql::Bytes byteAt(const std::string& bytes, size_t pos) {
  return {reinterpret_cast<const uint8_t*>(bytes.data()) + pos, 1};
}

} // namespace

bool CapturedConnection::load(const std::string& request, const std::string& response) {
  request_ = request;
  response_ = response;
  error_.clear();
  request_units_.clear();
  response_units_.clear();

  cql::ConnectionCodec codec;
  ScanSink request_sink;
  ScanSink response_sink;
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
      request_units_.push_back(
          Unit{request_begin, request_pos, request_sink.frames_, request_sink.startup_});
      request_sink.startup_ = false;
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
      response_units_.push_back(
          Unit{response_begin, response_pos, response_sink.answering_, false});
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
    request_units_.push_back(Unit{request_begin, request_.size(), request_sink.frames_, false});
  }
  if (response_begin < response_.size()) {
    response_units_.push_back(
        Unit{response_begin, response_.size(), response_sink.answering_, false});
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
  const auto send_request = [&]() {
    const Unit& unit = request_units_[next_request++];
    out.push_back(ReplayUnit{true, request_.substr(unit.begin_, unit.end_ - unit.begin_)});
    requests_sent = unit.frames_;
  };
  for (const Unit& unit : response_units_) {
    while (next_request < request_units_.size() && requests_sent < unit.frames_) {
      send_request();
    }
    out.push_back(ReplayUnit{false, response_.substr(unit.begin_, unit.end_ - unit.begin_)});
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
  while (next_request < request_units_.size() || next_response < response_units_.size()) {
    std::string batch;
    while (next_request < request_units_.size()) {
      const Unit& unit = request_units_[next_request++];
      batch.append(request_, unit.begin_, unit.end_ - unit.begin_);
      requests_sent = unit.frames_;
      if (unit.startup_) {
        // A client waits for the answer to STARTUP: it decides the framing of what follows.
        break;
      }
    }
    if (!batch.empty()) {
      out.push_back(ReplayUnit{true, std::move(batch)});
    }
    batch.clear();
    while (next_response < response_units_.size() &&
           (response_units_[next_response].frames_ <= requests_sent ||
            next_request == request_units_.size())) {
      const Unit& unit = response_units_[next_response++];
      batch.append(response_, unit.begin_, unit.end_ - unit.begin_);
    }
    if (!batch.empty()) {
      out.push_back(ReplayUnit{false, std::move(batch)});
    }
  }
  return out;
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
