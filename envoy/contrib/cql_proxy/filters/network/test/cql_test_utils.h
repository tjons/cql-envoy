#pragma once

#include <cstdint>
#include <string>
#include <vector>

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
  // Cuts the two byte streams into units. Returns false and sets error() if they do not decode.
  bool load(const std::string& request, const std::string& response);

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
  // The client sends as much as it can before reading: everything up to a STARTUP, then
  // everything else. Adjacent units of one direction are joined into one buffer, so a buffer
  // holds many frames.
  std::vector<ReplayUnit> pipelined() const;

private:
  struct Unit {
    size_t begin_{0};
    size_t end_{0};
    // Requests: frames ended up to the end of this unit. Responses: the same, not counting
    // EVENT frames, which answer no request.
    uint64_t frames_{0};
    bool startup_{false};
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

// Cuts every unit into pieces of at most `size` bytes.
std::vector<ReplayUnit> splitUnits(const std::vector<ReplayUnit>& units, size_t size);

// A complete protocol v3/v4 frame (also the framing of v5 before the handshake completes).
std::string legacyFrame(uint8_t version, bool response, int16_t stream, uint8_t opcode,
                        const std::string& body);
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

} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
