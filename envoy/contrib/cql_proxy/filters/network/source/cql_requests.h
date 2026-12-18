#pragma once

#include <chrono>
#include <cstdint>
#include <map>
#include <optional>
#include <string>

#include "cql_codec/types.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {

// Like cql_session.h, this file depends only on the C++ standard library and the CQL codec.

// The clock the filter stamps frames with (Envoy's MonotonicTime is this type).
using RequestTime = std::chrono::steady_clock::time_point;

/**
 * How a request ended, as far as the filter saw.
 */
enum class RequestOutcome {
  // The server answered.
  Response,
  // The filter answered itself; the server never saw the request.
  LocalReply,
  // The client sent another request on the same stream id before a response arrived.
  Superseded,
  // The connection ended first.
  ConnectionClosed,
  // Not a request at all: an EVENT frame the server pushed.
  Event,
};
// "response", "local_reply", "superseded", "connection_closed", "event". (The access log prints
// "proxy_event" for an event the filter made itself.)
const char* requestOutcomeName(RequestOutcome outcome);

/**
 * One request and its response, from the first byte of the request frame to the last byte of the
 * response frame.
 *
 * The four times are those of the filter calls in which the bytes passed: onData() for the
 * request, onWrite() for the response. One time is taken per call, so every frame in a buffer
 * gets the same one. A start time is that of the call that brought the first byte of the frame
 * (in protocol v5: of the segment the frame starts in).
 */
struct RequestRecord {
  int16_t stream_{0};
  // Protocol version of the request frame (of the EVENT frame for an event).
  uint8_t version_{0};
  // Opcode of the request; EVENT for an event.
  uint8_t opcode_{0};
  // Frame sizes: the 9-byte header plus the body, as the header announces it (a v3/v4 body
  // compressed, if it is; v5 segment framing not counted).
  uint64_t request_bytes_{0};
  uint64_t response_bytes_{0};

  // The call that delivered the request's header, and the one that delivered its last byte. In
  // that second call the request went on to tcp_proxy, which writes it to the upstream
  // connection.
  RequestTime request_start_{};
  RequestTime request_end_{};
  // The same for the response: the first bytes came from the upstream connection, the last
  // bytes went on to the downstream connection's write buffer.
  RequestTime response_start_{};
  RequestTime response_end_{};
  bool request_complete_{false};
  bool response_started_{false};
  bool response_complete_{false};

  std::optional<uint8_t> response_opcode_;
  // QUERY and EXECUTE, when request fields are captured and the body is readable.
  std::optional<uint16_t> consistency_;
  // RESULT responses: Void 1, Rows 2, Set_keyspace 3, Prepared 4, Schema_change 5.
  std::optional<int32_t> result_kind_;
  // ERROR responses, and local replies.
  std::optional<int32_t> error_code_;
  // EXECUTE: the id sent. PREPARE: the id in the Prepared result. Raw bytes.
  std::string prepared_id_;
  // The response is not the one the server sent: topology rewriting replaced it.
  bool topology_rewritten_{false};
  // An EVENT the filter made itself, to tell the client about a node sooner than the server
  // does.
  bool proxy_event_{false};
  RequestOutcome outcome_{RequestOutcome::Response};

  // From the first byte of the request to the last byte of the response, as the filter saw them.
  // Unset unless both are there.
  std::optional<std::chrono::microseconds> duration() const;
  // From the request leaving the filter for the upstream to the first byte of the response
  // coming back: the server's time plus the network between Envoy and the server.
  std::optional<std::chrono::microseconds> upstreamDuration() const;
  // True for an ERROR response, a local reply, and a request that never got a response.
  bool failed() const;
};

/**
 * Reads a few fields out of a frame body as it streams by, without buffering it: the consistency
 * level of a QUERY or EXECUTE, the prepared id of an EXECUTE, the kind of a RESULT and the id of a
 * Prepared result. It skips over what precedes them (tracing id, warnings, custom payload, the
 * query string) by length, so it costs a few branches per chunk whatever the size of the body.
 *
 * It cannot read a compressed protocol v3/v4 body; feed it the decompressed body or nothing.
 */
class FieldScanner {
public:
  // Longest prepared id that is kept (Cassandra's are 16 bytes).
  static constexpr size_t MaxPreparedIdSize = 64;

  // Starts on a new frame. `header` decides what is looked for; any other opcode than QUERY,
  // EXECUTE and RESULT finishes at once.
  void start(const cql::FrameHeader& header);
  // Stops looking and forgets what was found, for a body that cannot be read or is read another
  // way.
  void stop() {
    step_ = Step::Done;
    consistency_.reset();
    result_kind_.reset();
    prepared_id_.clear();
  }
  void feed(cql::Bytes chunk);
  bool done() const { return step_ == Step::Done; }

  const std::optional<uint16_t>& consistency() const { return consistency_; }
  const std::optional<int32_t>& resultKind() const { return result_kind_; }
  const std::string& preparedId() const { return prepared_id_; }

private:
  enum class Step {
    Done,
    // What precedes the message.
    TracingId,
    WarningCount,
    WarningLength,
    PayloadCount,
    PayloadKeyLength,
    PayloadValueLength,
    // QUERY: <long string> <consistency>
    QueryLength,
    // EXECUTE: <short bytes id> [v5: <short bytes result metadata id>] <consistency>
    ExecuteIdLength,
    ExecuteMetadataIdLength,
    Consistency,
    // RESULT: <int kind>, and for Prepared <short bytes id>
    ResultKind,
    PreparedIdLength,
  };

  // Sets up the read or skip the step starts with. Returns false if the step has nothing to do
  // and the scanner has moved on to the next one.
  void enter(Step step);
  // Called with the value just read (big-endian, 2 or 4 bytes) for the current step.
  void onValue(uint32_t value);
  void afterPrefix();
  void read(size_t bytes) {
    need_ = bytes;
    have_ = 0;
  }
  void skip(uint64_t bytes, Step then) {
    skip_ = bytes;
    after_skip_ = then;
  }

  Step step_{Step::Done};
  Step after_skip_{Step::Done};
  uint8_t opcode_{0};
  uint8_t version_{0};
  uint8_t flags_{0};
  bool response_{false};
  // Bytes still to pass over, and whether they are the prepared id to keep.
  uint64_t skip_{0};
  bool capture_{false};
  // The integer being collected.
  size_t need_{0};
  size_t have_{0};
  uint8_t value_[4] = {0, 0, 0, 0};
  // Entries left in the list being walked.
  uint32_t count_{0};

  std::optional<uint16_t> consistency_;
  std::optional<int32_t> result_kind_;
  std::string prepared_id_;
};

/**
 * The requests of one connection that await a response, by stream id.
 */
class RequestTable {
public:
  explicit RequestTable(size_t max_requests) : max_requests_(max_requests) {}

  // The record on `stream`, or null.
  RequestRecord* find(int16_t stream);
  // A new record on `stream`, or null if the table is full. The caller has closed whatever was
  // on the stream before.
  RequestRecord* open(int16_t stream);
  void close(int16_t stream) { records_.erase(stream); }
  size_t size() const { return records_.size(); }
  // Removes and returns one record; false when none is left.
  bool pop(RequestRecord& out);

private:
  const size_t max_requests_;
  // A node-based map: records keep their address while others come and go.
  std::map<int16_t, RequestRecord> records_;
};

} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
