// Frame header encode/decode, v5 segment encode, CRCs, and decompression helpers.
#pragma once

#include "cql_codec/types.h"
#include "cql_codec/wire.h"

namespace cql {

// ---- 9-byte frame header ----

// Decodes without validation. `in` must hold at least kFrameHeaderSize bytes. A length with
// the top bit set (negative int32) is returned as-is (> INT32_MAX) for the caller to reject.
FrameHeader decodeFrameHeader(const uint8_t* in);
void encodeFrameHeader(const FrameHeader& h, uint8_t* out);
// Appends header + body to `out`. header.length is ignored; body.size() is written.
void appendFrame(Buffer& out, const FrameHeader& h, Bytes body);

// ---- v5 segments ----

constexpr size_t kMaxSegmentPayload = 0x1FFFF; // 131071
constexpr size_t kSegmentHeaderSize = 6;       // uncompressed format
constexpr size_t kSegmentHeaderSizeLz4 = 8;    // LZ4 format
constexpr size_t kSegmentTrailerSize = 4;      // CRC32

// CRC24 of the segment header bytes (init 0x875060, poly 0x1974F0B).
uint32_t crc24(Bytes data);
// CRC32 (IEEE) of the payload, seeded with the bytes FA 2D 55 CA.
uint32_t crc32Payload(Bytes data);

enum class Framing : uint8_t {
  Legacy,      // v3/v4 frames, and v5 before the handshake switch
  Segments,    // v5 uncompressed segments (6-byte header)
  SegmentsLz4, // v5 LZ4 segments (8-byte header)
};

// Appends one segment holding `payload` (at most kMaxSegmentPayload bytes). In the LZ4
// format the payload is stored uncompressed (uncompressed-length field 0), which the spec
// allows; this library never compresses.
void appendSegment(Buffer& out, Bytes payload, bool self_contained, Framing framing);

// Packs frames into segments. Frames are coalesced into one self-contained segment until
// flush() or until the next frame would not fit. A frame larger than one segment payload
// is written as a run of non-self-contained segments (all full except the last).
class SegmentEncoder {
public:
  explicit SegmentEncoder(Buffer& out, Framing framing = Framing::Segments)
      : out_(out), framing_(framing) {}
  void addFrame(const FrameHeader& h, Bytes body);
  void flush();

private:
  Buffer& out_;
  Framing framing_;
  Buffer pending_;
};

// ---- compression (decode only) ----

enum class Compression : uint8_t { None, Lz4, Snappy };

// Raw LZ4 block. Fails unless the block decodes to exactly `out_size` bytes.
bool lz4DecompressBlock(Bytes in, uint8_t* out, size_t out_size);
// Raw snappy stream. Fails if the declared length exceeds `max_size`.
bool snappyDecompress(Bytes in, size_t max_size, Buffer& out);
// A v3/v4 frame body sent with the compression flag. LZ4 bodies start with a 4-byte
// big-endian uncompressed length. `out` is replaced.
bool decompressBody(Compression c, Bytes body, size_t max_size, Buffer& out);

} // namespace cql
