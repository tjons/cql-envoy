// Frame header encode/decode, v5 segment encode, CRCs, and compression helpers.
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

enum class Compression : uint8_t { None, Lz4, Snappy };

// Appends a v3/v4 frame whose uncompressed body is `plain_body`, for a connection that
// negotiated `c`. With Compression::Lz4 the body is written compressed and
// FrameFlags::Compression is set, provided that makes the frame smaller. In every other
// case the body is written as it is and the flag is cleared, which the protocol allows on
// any connection because the flag is per frame: that is what happens for Compression::None,
// for Compression::Snappy (this library cannot compress snappy), for a body that does not
// shrink, and for STARTUP and OPTIONS, which are never compressed. Returns true if the body
// was compressed. Not for v5, where segments are compressed instead of bodies: a header
// with version >= 5 is written exactly as appendFrame() would write it (flags untouched).
bool appendCompressedFrame(Buffer& out, const FrameHeader& h, Bytes plain_body, Compression c);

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
// format (Framing::SegmentsLz4) the payload is LZ4-compressed if that makes it smaller;
// otherwise, or with `compress` false, it is stored as it is with the uncompressed-length
// field 0, as the spec prescribes for a payload that does not shrink. `compress` has no
// effect in the uncompressed format.
void appendSegment(Buffer& out, Bytes payload, bool self_contained, Framing framing,
                   bool compress = true);

// Packs frames into segments. Frames are coalesced into one self-contained segment until
// flush() or until the next frame would not fit. A frame larger than one segment payload
// is written as a run of non-self-contained segments (all full except the last). With
// Framing::SegmentsLz4 each segment is compressed if it shrinks, unless `compress` is false.
class SegmentEncoder {
public:
  explicit SegmentEncoder(Buffer& out, Framing framing = Framing::Segments, bool compress = true)
      : out_(out), framing_(framing), compress_(compress) {}
  void addFrame(const FrameHeader& h, Bytes body);
  void flush();

private:
  Buffer& out_;
  Framing framing_;
  bool compress_;
  Buffer pending_;
};

// ---- compression (LZ4 both ways, snappy decode only) ----

// Largest input of lz4CompressBlock() (the limit of the LZ4 block format).
constexpr size_t kLz4MaxInput = 0x7E000000;
// Upper bound on the size of the block lz4CompressBlock() produces for `n` input bytes.
constexpr size_t lz4CompressBound(size_t n) { return n + n / 255 + 16; }
// Appends `in` to `out` as one raw LZ4 block (no length prefix). The block follows the
// format's end-of-block rules, so the reference decoder and lz4-java accept it. Runs in
// time linear in the input. Fails, appending nothing, only if `in` exceeds kLz4MaxInput.
// `in` must not point into `out`.
bool lz4CompressBlock(Bytes in, Buffer& out);
// The body of a v3/v4 frame sent with the compression flag: for LZ4 a 4-byte big-endian
// uncompressed length, then the block. `out` is replaced. Fails for anything but
// Compression::Lz4 (snappy compression is not implemented) and for oversized input. Most
// callers want appendCompressedFrame(), which also sets the flag and falls back.
bool compressBody(Compression c, Bytes plain, Buffer& out);

// Raw LZ4 block. Fails unless the block decodes to exactly `out_size` bytes.
bool lz4DecompressBlock(Bytes in, uint8_t* out, size_t out_size);
// Raw snappy stream. Fails if the declared length exceeds `max_size`.
bool snappyDecompress(Bytes in, size_t max_size, Buffer& out);
// A v3/v4 frame body sent with the compression flag. LZ4 bodies start with a 4-byte
// big-endian uncompressed length. `out` is replaced.
bool decompressBody(Compression c, Bytes body, size_t max_size, Buffer& out);

} // namespace cql
