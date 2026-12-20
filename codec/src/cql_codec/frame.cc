#include "cql_codec/frame.h"

#include <algorithm>
#include <array>

namespace cql {

const char* opcodeName(uint8_t opcode) {
  switch (opcode) {
  case 0x00: return "ERROR";
  case 0x01: return "STARTUP";
  case 0x02: return "READY";
  case 0x03: return "AUTHENTICATE";
  case 0x05: return "OPTIONS";
  case 0x06: return "SUPPORTED";
  case 0x07: return "QUERY";
  case 0x08: return "RESULT";
  case 0x09: return "PREPARE";
  case 0x0A: return "EXECUTE";
  case 0x0B: return "REGISTER";
  case 0x0C: return "EVENT";
  case 0x0D: return "BATCH";
  case 0x0E: return "AUTH_CHALLENGE";
  case 0x0F: return "AUTH_RESPONSE";
  case 0x10: return "AUTH_SUCCESS";
  default: return nullptr;
  }
}

bool opcodeValidFor(uint8_t opcode, Direction dir) {
  switch (opcode) {
  case 0x01: case 0x05: case 0x07: case 0x09: case 0x0A: case 0x0B: case 0x0D: case 0x0F:
    return dir == Direction::Request;
  case 0x00: case 0x02: case 0x03: case 0x06: case 0x08: case 0x0C: case 0x0E: case 0x10:
    return dir == Direction::Response;
  default:
    return false;
  }
}

FrameHeader decodeFrameHeader(const uint8_t* in) {
  FrameHeader h;
  h.version = in[0] & 0x7F;
  h.response = (in[0] & 0x80) != 0;
  h.flags = in[1];
  h.stream = static_cast<int16_t>(static_cast<uint16_t>(in[2] << 8 | in[3]));
  h.opcode = in[4];
  h.length = uint32_t{in[5]} << 24 | uint32_t{in[6]} << 16 | uint32_t{in[7]} << 8 | uint32_t{in[8]};
  return h;
}

void encodeFrameHeader(const FrameHeader& h, uint8_t* out) {
  out[0] = static_cast<uint8_t>((h.version & 0x7F) | (h.response ? 0x80 : 0));
  out[1] = h.flags;
  out[2] = static_cast<uint8_t>(static_cast<uint16_t>(h.stream) >> 8);
  out[3] = static_cast<uint8_t>(static_cast<uint16_t>(h.stream));
  out[4] = h.opcode;
  out[5] = static_cast<uint8_t>(h.length >> 24);
  out[6] = static_cast<uint8_t>(h.length >> 16);
  out[7] = static_cast<uint8_t>(h.length >> 8);
  out[8] = static_cast<uint8_t>(h.length);
}

void appendFrame(Buffer& out, const FrameHeader& h, Bytes body) {
  FrameHeader hh = h;
  hh.length = static_cast<uint32_t>(body.size());
  uint8_t hdr[kFrameHeaderSize];
  encodeFrameHeader(hh, hdr);
  out.insert(out.end(), hdr, hdr + kFrameHeaderSize);
  putBytes(out, body);
}

bool appendCompressedFrame(Buffer& out, const FrameHeader& h, Bytes plain_body, Compression c) {
  if (h.version >= 5) {
    appendFrame(out, h, plain_body);
    return false;
  }
  FrameHeader hh = h;
  hh.flags = static_cast<uint8_t>(hh.flags & ~FrameFlags::Compression);
  const bool eligible = c == Compression::Lz4 && !h.is(Opcode::Startup) &&
                        !h.is(Opcode::Options) && plain_body.size() > 4 &&
                        plain_body.size() <= kLz4MaxInput;
  if (eligible) {
    // Compress straight into `out` behind a placeholder header; undo if it did not help.
    const size_t start = out.size();
    out.resize(start + kFrameHeaderSize);
    putI32(out, static_cast<int32_t>(plain_body.size()));
    lz4CompressBlock(plain_body, out);
    const size_t body_size = out.size() - start - kFrameHeaderSize;
    if (body_size < plain_body.size()) {
      hh.flags = static_cast<uint8_t>(hh.flags | FrameFlags::Compression);
      hh.length = static_cast<uint32_t>(body_size);
      encodeFrameHeader(hh, out.data() + start);
      return true;
    }
    out.resize(start);
  }
  appendFrame(out, hh, plain_body);
  return false;
}

// ---- CRCs ----

uint32_t crc24(Bytes data) {
  uint32_t crc = 0x875060;
  for (uint8_t b : data) {
    crc ^= uint32_t{b} << 16;
    for (int i = 0; i < 8; i++) {
      crc <<= 1;
      if (crc & 0x1000000) {
        crc ^= 0x1974F0B;
      }
    }
  }
  return crc & 0xFFFFFF;
}

namespace {

// Slicing-by-8 tables for the reflected IEEE polynomial.
struct Crc32Tables {
  uint32_t t[8][256];
  constexpr Crc32Tables() : t() {
    for (uint32_t i = 0; i < 256; i++) {
      uint32_t c = i;
      for (int k = 0; k < 8; k++) {
        c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
      }
      t[0][i] = c;
    }
    for (uint32_t i = 0; i < 256; i++) {
      for (int s = 1; s < 8; s++) {
        t[s][i] = (t[s - 1][i] >> 8) ^ t[0][t[s - 1][i] & 0xFF];
      }
    }
  }
};
constexpr Crc32Tables kCrc32;

// Raw update: `crc` is the internal (pre-final-xor) register.
uint32_t crc32Update(uint32_t crc, const uint8_t* p, size_t n) {
  while (n >= 8) {
    uint32_t a = crc ^ (uint32_t{p[0]} | uint32_t{p[1]} << 8 | uint32_t{p[2]} << 16 |
                        uint32_t{p[3]} << 24);
    crc = kCrc32.t[7][a & 0xFF] ^ kCrc32.t[6][(a >> 8) & 0xFF] ^ kCrc32.t[5][(a >> 16) & 0xFF] ^
          kCrc32.t[4][a >> 24] ^ kCrc32.t[3][p[4]] ^ kCrc32.t[2][p[5]] ^ kCrc32.t[1][p[6]] ^
          kCrc32.t[0][p[7]];
    p += 8;
    n -= 8;
  }
  while (n--) {
    crc = kCrc32.t[0][(crc ^ *p++) & 0xFF] ^ (crc >> 8);
  }
  return crc;
}

} // namespace

uint32_t crc32Payload(Bytes data) {
  static constexpr uint8_t kSeed[4] = {0xFA, 0x2D, 0x55, 0xCA};
  uint32_t crc = crc32Update(0xFFFFFFFFu, kSeed, 4);
  crc = crc32Update(crc, data.data(), data.size());
  return ~crc;
}

// ---- segments ----

void appendSegment(Buffer& out, Bytes payload, bool self_contained, Framing framing,
                   bool compress) {
  const size_t start = out.size();
  const bool lz4 = framing == Framing::SegmentsLz4;
  const size_t hsize = lz4 ? kSegmentHeaderSizeLz4 : kSegmentHeaderSize;
  out.resize(start + hsize); // header, filled in below
  uint64_t len = payload.size() & kMaxSegmentPayload;
  uint64_t uncompressed = 0; // LZ4 format: 0 means the payload is stored as it is
  if (lz4 && compress && !payload.empty() && payload.size() <= kMaxSegmentPayload &&
      lz4CompressBlock(payload, out)) {
    const size_t clen = out.size() - start - hsize;
    if (clen < payload.size()) {
      uncompressed = payload.size();
      len = clen;
    } else {
      out.resize(start + hsize);
    }
  }
  if (uncompressed == 0) {
    putBytes(out, payload);
  }
  uint8_t* hdr = out.data() + start;
  // LZ4 format: 17 bits length on the wire, 17 bits uncompressed length, 1 bit flag.
  // Uncompressed format: 17 bits length, 1 bit flag.
  const uint64_t h = lz4 ? len | uncompressed << 17 | (self_contained ? uint64_t{1} << 34 : 0)
                         : len | (self_contained ? uint64_t{1} << 17 : 0);
  const size_t dsize = hsize - 3;
  for (size_t i = 0; i < dsize; i++) {
    hdr[i] = static_cast<uint8_t>(h >> (8 * i));
  }
  const uint32_t c24 = crc24({hdr, dsize});
  for (size_t i = 0; i < 3; i++) {
    hdr[dsize + i] = static_cast<uint8_t>(c24 >> (8 * i));
  }
  const uint32_t c32 = crc32Payload({out.data() + start + hsize, out.size() - start - hsize});
  for (int i = 0; i < 4; i++) {
    out.push_back(static_cast<uint8_t>(c32 >> (8 * i)));
  }
}

void SegmentEncoder::addFrame(const FrameHeader& h, Bytes body) {
  const size_t size = kFrameHeaderSize + body.size();
  if (pending_.size() + size > kMaxSegmentPayload) {
    flush();
  }
  appendFrame(pending_, h, body);
  if (size > kMaxSegmentPayload) {
    Bytes all(pending_);
    while (!all.empty()) {
      size_t n = std::min(all.size(), kMaxSegmentPayload);
      appendSegment(out_, all.first(n), false, framing_, compress_);
      all = all.subspan(n);
    }
    pending_.clear();
  }
}

void SegmentEncoder::flush() {
  if (!pending_.empty()) {
    appendSegment(out_, pending_, true, framing_, compress_);
    pending_.clear();
  }
}

// ---- LZ4 block compression ----

namespace {

constexpr size_t kLz4MinMatch = 4;
constexpr size_t kLz4LastLiterals = 5; // the last 5 bytes of a block are always literals
constexpr size_t kLz4MfLimit = 12;     // no match starts within the last 12 bytes
constexpr size_t kLz4MaxOffset = 65535;
constexpr unsigned kLz4HashBits = 12;

uint32_t lz4Load32(const uint8_t* p) {
  uint32_t v;
  std::memcpy(&v, p, sizeof v);
  return v;
}

// Length bytes that follow a token nibble of 15: `n` is the length minus 15.
void lz4PutLength(Buffer& out, size_t n) {
  while (n >= 255) {
    out.push_back(255);
    n -= 255;
  }
  out.push_back(static_cast<uint8_t>(n));
}

// One sequence: literals, then a match of `match_len` bytes at `offset` back. match_len 0
// writes the last sequence of a block, which has literals only.
void lz4PutSequence(Buffer& out, const uint8_t* literals, size_t lit_len, size_t offset,
                    size_t match_len) {
  const size_t ml = match_len != 0 ? match_len - kLz4MinMatch : 0;
  out.push_back(static_cast<uint8_t>(std::min<size_t>(lit_len, 15) << 4 | std::min<size_t>(ml, 15)));
  if (lit_len >= 15) {
    lz4PutLength(out, lit_len - 15);
  }
  out.insert(out.end(), literals, literals + lit_len);
  if (match_len != 0) {
    out.push_back(static_cast<uint8_t>(offset));
    out.push_back(static_cast<uint8_t>(offset >> 8));
    if (ml >= 15) {
      lz4PutLength(out, ml - 15);
    }
  }
}

} // namespace

// Greedy single pass with a hash table of the most recent position of each 4-byte sequence
// (the scheme of the reference "fast" compressor, without its tuning). Every position is
// looked up at most once and bytes covered by a match are skipped, so the work is linear.
bool lz4CompressBlock(Bytes in, Buffer& out) {
  const size_t n = in.size();
  if (n > kLz4MaxInput) {
    return false;
  }
  const uint8_t* const src = in.data();
  size_t anchor = 0; // start of the literals not yet written
  if (n > kLz4MfLimit) {
    uint32_t table[size_t{1} << kLz4HashBits]; // position + 1 of a sequence; 0 = none
    std::memset(table, 0, sizeof table);
    const size_t last_start = n - kLz4MfLimit;      // last position a match may start at
    const size_t match_end = n - kLz4LastLiterals;  // matches end at or before this
    size_t ip = 0;
    size_t misses = 0;
    while (ip <= last_start) {
      const uint32_t seq = lz4Load32(src + ip);
      const uint32_t hash = (seq * 2654435761u) >> (32 - kLz4HashBits);
      const size_t candidate = table[hash];
      table[hash] = static_cast<uint32_t>(ip + 1);
      if (candidate == 0 || ip - (candidate - 1) > kLz4MaxOffset ||
          lz4Load32(src + candidate - 1) != seq) {
        // Step faster through data that does not compress.
        ip += 1 + (misses++ >> 6);
        continue;
      }
      misses = 0;
      size_t ref = candidate - 1;
      while (ip > anchor && ref > 0 && src[ip - 1] == src[ref - 1]) { // extend backwards
        ip--;
        ref--;
      }
      size_t len = kLz4MinMatch;
      while (ip + len < match_end && src[ip + len] == src[ref + len]) {
        len++;
      }
      lz4PutSequence(out, src + anchor, ip - anchor, ip - ref, len);
      ip += len;
      anchor = ip;
    }
  }
  lz4PutSequence(out, src + anchor, n - anchor, 0, 0);
  return true;
}

bool compressBody(Compression c, Bytes plain, Buffer& out) {
  if (c != Compression::Lz4 || plain.size() > kLz4MaxInput) {
    return false;
  }
  out.clear();
  putI32(out, static_cast<int32_t>(plain.size()));
  return lz4CompressBlock(plain, out);
}

// ---- decompression ----

bool lz4DecompressBlock(Bytes in, uint8_t* out, size_t out_size) {
  size_t ip = 0, op = 0;
  const size_t n = in.size();
  while (ip < n) {
    const uint8_t token = in[ip++];
    size_t lit = token >> 4;
    if (lit == 15) {
      uint8_t b;
      do {
        if (ip >= n) {
          return false;
        }
        b = in[ip++];
        lit += b;
      } while (b == 255);
    }
    if (lit > n - ip || lit > out_size - op) {
      return false;
    }
    if (lit > 0) {
      std::memcpy(out + op, in.data() + ip, lit);
    }
    ip += lit;
    op += lit;
    if (ip == n) {
      break; // last sequence holds literals only
    }
    if (n - ip < 2) {
      return false;
    }
    const size_t offset = in[ip] | static_cast<size_t>(in[ip + 1]) << 8;
    ip += 2;
    if (offset == 0 || offset > op) {
      return false;
    }
    size_t mlen = token & 0x0F;
    if (mlen == 15) {
      uint8_t b;
      do {
        if (ip >= n) {
          return false;
        }
        b = in[ip++];
        mlen += b;
      } while (b == 255);
    }
    mlen += 4;
    if (mlen > out_size - op) {
      return false;
    }
    for (size_t i = 0; i < mlen; i++) { // may overlap: byte by byte
      out[op] = out[op - offset];
      op++;
    }
  }
  return op == out_size;
}

bool snappyDecompress(Bytes in, size_t max_size, Buffer& out) {
  size_t ip = 0;
  const size_t n = in.size();
  uint64_t total = 0;
  for (int shift = 0;; shift += 7) {
    if (ip >= n || shift > 28) {
      return false;
    }
    const uint8_t b = in[ip++];
    total |= static_cast<uint64_t>(b & 0x7F) << shift;
    if (!(b & 0x80)) {
      break;
    }
  }
  if (total > max_size) {
    return false;
  }
  out.clear();
  out.reserve(std::min<uint64_t>(total, n * 64 + 64)); // do not trust `total` for allocation
  while (ip < n) {
    const uint8_t tag = in[ip++];
    size_t len, offset;
    if ((tag & 3) == 0) { // literal
      len = (tag >> 2) + 1;
      if (len > 60) {
        const size_t extra = len - 60;
        if (n - ip < extra) {
          return false;
        }
        len = 0;
        for (size_t i = 0; i < extra; i++) {
          len |= static_cast<size_t>(in[ip + i]) << (8 * i);
        }
        len += 1;
        ip += extra;
      }
      if (len > n - ip || len > total - out.size()) {
        return false;
      }
      out.insert(out.end(), in.begin() + ip, in.begin() + ip + len);
      ip += len;
      continue;
    }
    if ((tag & 3) == 1) {
      if (ip >= n) {
        return false;
      }
      len = ((tag >> 2) & 7) + 4;
      offset = static_cast<size_t>(tag >> 5) << 8 | in[ip++];
    } else {
      const size_t nb = (tag & 3) == 2 ? 2 : 4;
      if (n - ip < nb) {
        return false;
      }
      len = (tag >> 2) + 1;
      offset = 0;
      for (size_t i = 0; i < nb; i++) {
        offset |= static_cast<size_t>(in[ip + i]) << (8 * i);
      }
      ip += nb;
    }
    if (offset == 0 || offset > out.size() || len > total - out.size()) {
      return false;
    }
    for (size_t i = 0; i < len; i++) {
      out.push_back(out[out.size() - offset]);
    }
  }
  return out.size() == total;
}

bool decompressBody(Compression c, Bytes body, size_t max_size, Buffer& out) {
  switch (c) {
  case Compression::Lz4: {
    if (body.size() < 4) {
      return false;
    }
    const uint32_t len = uint32_t{body[0]} << 24 | uint32_t{body[1]} << 16 |
                         uint32_t{body[2]} << 8 | uint32_t{body[3]};
    // LZ4 expands at most ~255x, which bounds a plausible declared length.
    if (len > max_size || len > (body.size() - 4) * 255 + 64) {
      return false;
    }
    out.assign(len, 0);
    return lz4DecompressBlock(body.subspan(4), out.data(), len);
  }
  case Compression::Snappy:
    return snappyDecompress(body, max_size, out);
  case Compression::None:
    return false;
  }
  return false;
}

} // namespace cql
