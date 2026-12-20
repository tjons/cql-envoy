// Basic types for the CQL native protocol codec (v3, v4, v5).
// No dependencies beyond the C++20 standard library.
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace cql {

using Bytes = std::span<const uint8_t>;

inline std::string_view asStringView(Bytes b) {
  return {reinterpret_cast<const char*>(b.data()), b.size()};
}
inline Bytes asBytes(std::string_view s) {
  return {reinterpret_cast<const uint8_t*>(s.data()), s.size()};
}

enum class Direction : uint8_t { Request, Response };

enum class Opcode : uint8_t {
  Error = 0x00,
  Startup = 0x01,
  Ready = 0x02,
  Authenticate = 0x03,
  Options = 0x05,
  Supported = 0x06,
  Query = 0x07,
  Result = 0x08,
  Prepare = 0x09,
  Execute = 0x0A,
  Register = 0x0B,
  Event = 0x0C,
  Batch = 0x0D,
  AuthChallenge = 0x0E,
  AuthResponse = 0x0F,
  AuthSuccess = 0x10,
};

// Returns nullptr for an unknown opcode.
const char* opcodeName(uint8_t opcode);
// True if `opcode` is a known opcode that may travel in `dir`.
bool opcodeValidFor(uint8_t opcode, Direction dir);

namespace FrameFlags {
constexpr uint8_t Compression = 0x01;
constexpr uint8_t Tracing = 0x02;
constexpr uint8_t CustomPayload = 0x04;
constexpr uint8_t Warning = 0x08;
constexpr uint8_t Beta = 0x10;
} // namespace FrameFlags

constexpr size_t kFrameHeaderSize = 9;
constexpr uint8_t kMinVersion = 3;
constexpr uint8_t kMaxVersion = 5;
// The protocol's own limit on a frame body is 256 MiB. Deployments normally configure
// DecoderConfig::max_frame_size much lower.
constexpr uint32_t kDefaultMaxFrameSize = 256u * 1024 * 1024;

// The 9-byte frame header (called "envelope header" in the v5 spec).
struct FrameHeader {
  uint8_t version = 0;   // protocol version without the direction bit
  bool response = false; // direction bit (0x80 of the version byte)
  uint8_t flags = 0;
  int16_t stream = 0;
  uint8_t opcode = 0;
  uint32_t length = 0; // body length

  Direction direction() const { return response ? Direction::Response : Direction::Request; }
  bool is(Opcode op) const { return opcode == static_cast<uint8_t>(op); }
};

enum class ErrorCode {
  Ok = 0,
  UnsupportedVersion, // version below min or above max
  WrongDirection,     // direction bit does not match the stream being decoded
  UnknownOpcode,      // unknown opcode, or opcode not valid for this direction
  FrameTooLarge,      // body length above max_frame_size (or negative)
  BadHeaderCrc,       // v5 segment header CRC24 mismatch
  BadPayloadCrc,      // v5 segment payload CRC32 mismatch
  BadSegment,         // malformed segment contents (partial envelope, trailing bytes, ...)
  BadCompression,     // LZ4 segment payload failed to decompress
  BadHandshake,       // malformed or unexpected STARTUP / handshake reply
  BufferOverflow,     // too much data fed while paused
  InvalidState,       // API misuse (e.g. framing switch in the middle of a frame)
};

struct Status {
  ErrorCode code = ErrorCode::Ok;
  std::string message;
  bool ok() const { return code == ErrorCode::Ok; }
};

} // namespace cql
