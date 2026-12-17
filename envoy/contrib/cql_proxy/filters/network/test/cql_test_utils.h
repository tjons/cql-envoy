#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "cql_codec/decoder.h"
#include "cql_codec/frame.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {

// Helpers for replaying captured CQL connections and for building frames by hand. They use only
// the C++ standard library and the CQL codec.

/**
 * A piece of one direction of a captured connection.
 */
struct ReplayUnit {
  bool request_{false};
  std::string bytes_;
};

/**
 * One captured connection: the bytes the client sent and the bytes the server sent, cut into
 * units (a protocol v3/v4 frame, a protocol v5 segment, or a v5 frame that spans segments) and
 * put in an order in which they can have been on the wire.
 */
class CapturedConnection {
public:
  // Called for every RESULT, EVENT and ERROR frame of the response stream, with the compression
  // the connection negotiated for frame bodies.
  using ResponseVisitor = std::function<void(const cql::Frame&, cql::Compression)>;

  // Cuts the two byte streams into units. Returns false and sets error() if they do not decode.
  bool load(const std::string& request, const std::string& response,
            const ResponseVisitor& visitor = nullptr);

  const std::string& error() const { return error_; }
  const std::string& request() const { return request_; }
  const std::string& response() const { return response_; }
  uint64_t requestFrames() const { return request_frames_; }
  uint64_t responseFrames() const { return response_frames_; }
  uint64_t requestSegments() const { return request_segments_; }
  uint64_t responseSegments() const { return response_segments_; }

  // Request and response alternate: a request unit is sent only when the next response needs
  // it.
  std::vector<ReplayUnit> lockstep() const;
  // The client sends as much as it can before reading: everything up to a STARTUP, or up to a
  // request that reuses a stream id whose response it has not read yet. Adjacent units of one
  // direction are joined into one buffer, so a buffer holds many frames.
  std::vector<ReplayUnit> pipelined() const;

private:
  struct Unit {
    size_t begin_{0};
    size_t end_{0};
    // Requests: frames ended up to the end of this unit. Responses: the same, not counting
    // EVENT frames, which answer no request.
    uint64_t frames_{0};
    bool startup_{false};
    // Stream ids of the frames (responses: other than EVENT) that ended in this unit.
    std::vector<int16_t> streams_;
  };

  std::string request_;
  std::string response_;
  std::string error_;
  std::vector<Unit> request_units_;
  std::vector<Unit> response_units_;
  uint64_t request_frames_{0};
  uint64_t response_frames_{0};
  uint64_t request_segments_{0};
  uint64_t response_segments_{0};
};

/**
 * A row of system.local, system.peers or system.peers_v2 as a client received it.
 */
struct AdvertisedNode {
  // "local", "peers" or "peers_v2".
  std::string table_;
  // Empty if the result has no such column or the cell is null.
  std::string host_id_;
  // rpc_address or native_address.
  std::string address_;
  // native_port or rpc_port; -1 if the result has no such column.
  int32_t port_{-1};
  // The internode address: peer, or broadcast_address in system.local.
  std::string peer_;
};

/**
 * A TOPOLOGY_CHANGE or STATUS_CHANGE event as a client received it.
 */
struct NodeEvent {
  std::string type_;
  std::string change_;
  std::string address_;
  int32_t port_{0};
};

/**
 * What one connection told its client about the cluster.
 */
struct TopologyView {
  std::vector<AdvertisedNode> nodes_;
  std::vector<NodeEvent> events_;
  // ERROR frames with the code Server_error.
  uint64_t server_errors_{0};
  uint64_t response_frames_{0};
};

// Reads the topology rows and node events out of a connection's two byte streams (the response
// stream may be one the filter rewrote). Returns false and sets `error` if they do not decode.
bool readTopology(const std::string& request, const std::string& response, TopologyView& view,
                  std::string& error);

// Cuts every unit into pieces of at most `size` bytes.
std::vector<ReplayUnit> splitUnits(const std::vector<ReplayUnit>& units, size_t size);

// A complete protocol v3/v4 frame (also the framing of v5 before the handshake completes).
std::string legacyFrame(uint8_t version, bool response, int16_t stream, uint8_t opcode,
                        const std::string& body);
// The same with frame flags (cql::FrameFlags).
std::string legacyFrameWithFlags(uint8_t version, bool response, int16_t stream, uint8_t opcode,
                                 uint8_t flags, const std::string& body);
// The part of a response body that the Warning flag announces: a list of strings.
std::string warningsPrefix(const std::vector<std::string>& warnings);
// The part of a body that the CustomPayload flag announces: a map of one key and value.
std::string customPayloadPrefix(const std::string& key, const std::string& value);
// The frames, each as built by legacyFrame(), packed into one self-contained v5 segment.
std::string segment(const std::vector<std::string>& frames);

// One frame written the way protocol v5 requires: in one self-contained segment if it fits,
// otherwise as a run of segments that are not self-contained.
std::string segmentedFrame(uint8_t version, bool response, int16_t stream, uint8_t opcode,
                           const std::string& body);

// Message bodies.
std::string startupBody();
std::string queryBody(uint8_t version, const std::string& statement);
std::string authResponseBody(const std::string& user, const std::string& password);
std::string setKeyspaceBody(const std::string& keyspace);
std::string voidResultBody();
std::string errorBody(uint8_t version, int32_t code, const std::string& message);
std::string registerBody();
// A STARTUP that names the driver.
std::string startupBody(const std::string& driver_name);
// TOPOLOGY_CHANGE or STATUS_CHANGE for an IPv4 node.
std::string nodeEventBody(const std::string& type, const std::string& change,
                          const std::string& address, int32_t port);

/**
 * One row of a canned system.peers_v2 result.
 */
struct PeerRow {
  std::string host_id_;
  // The internode address (the `peer` column).
  std::string peer_;
  std::string native_address_;
  int32_t native_port_{9042};
};
// A Rows result of `SELECT peer, host_id, native_address, native_port FROM system.peers_v2`, or
// with `table` = "local" the same columns under the names of system.local (broadcast_address,
// host_id, rpc_address, rpc_port).
// With `with_metadata` false the result is what a server sends when the request set
// SKIP_METADATA: the rows only.
std::string peersResultBody(uint8_t version, const std::string& table,
                            const std::vector<PeerRow>& rows, bool with_metadata = true);
// PREPARE of a statement, EXECUTE of a prepared id, and the Prepared result for a statement that
// selects the columns of peersResultBody() from `table`.
std::string prepareBody(uint8_t version, const std::string& statement);
std::string executeBody(uint8_t version, const std::string& id);
std::string preparedResultBody(uint8_t version, const std::string& id, const std::string& table);
// A SCHEMA_CHANGE event for a created keyspace.
std::string schemaEventBody(const std::string& keyspace);

} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
