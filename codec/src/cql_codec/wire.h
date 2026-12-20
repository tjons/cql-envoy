// Primitive readers and writers for CQL notations ([short], [string], [bytes], ...).
#pragma once

#include <cstring>
#include <utility>
#include <vector>

#include "cql_codec/types.h"

namespace cql {

// A [bytes] or [value]. `length` is the raw int from the wire: >= 0 means `data` holds the
// bytes, -1 is null, -2 is "not set" ([value] only, v4+). Other negative values are kept
// as read so a parsed message serializes back to identical bytes.
struct Value {
  int32_t length = -1;
  Bytes data;

  static Value of(Bytes b) { return {static_cast<int32_t>(b.size()), b}; }
  static Value null() { return {-1, {}}; }
  static Value unset() { return {-2, {}}; }
  bool isNull() const { return length == -1; }
  bool isUnset() const { return length == -2; }
  bool hasData() const { return length >= 0; }
};

using StringList = std::vector<std::string_view>;
using StringMap = std::vector<std::pair<std::string_view, std::string_view>>;
using StringMultimap = std::vector<std::pair<std::string_view, StringList>>;
using BytesMap = std::vector<std::pair<std::string_view, Value>>;

// Bounds-checked reader over a byte span. A failed read sets a sticky error flag and
// returns a zero value; callers check ok() once at the end. Returned views point into the
// input span (no copies).
class Reader {
public:
  explicit Reader(Bytes data) : d_(data) {}

  bool ok() const { return ok_; }
  bool atEnd() const { return ok_ && p_ == d_.size(); }
  size_t remaining() const { return d_.size() - p_; }
  size_t position() const { return p_; }
  void fail() { ok_ = false; }

  Bytes take(size_t n) {
    if (!ok_ || d_.size() - p_ < n) {
      ok_ = false;
      return {};
    }
    Bytes r = d_.subspan(p_, n);
    p_ += n;
    return r;
  }
  Bytes rest() { return take(remaining()); }

  uint8_t u8() {
    Bytes b = take(1);
    return ok_ ? b[0] : 0;
  }
  uint16_t u16() {
    Bytes b = take(2);
    return ok_ ? static_cast<uint16_t>(b[0] << 8 | b[1]) : 0;
  }
  int32_t i32() {
    Bytes b = take(4);
    return ok_ ? static_cast<int32_t>(uint32_t{b[0]} << 24 | uint32_t{b[1]} << 16 |
                                      uint32_t{b[2]} << 8 | uint32_t{b[3]})
               : 0;
  }
  int64_t i64() {
    uint64_t hi = static_cast<uint32_t>(i32());
    uint64_t lo = static_cast<uint32_t>(i32());
    return static_cast<int64_t>(hi << 32 | lo);
  }
  std::string_view string() { return asStringView(take(u16())); }
  std::string_view longString() {
    int32_t n = i32();
    if (n < 0) {
      ok_ = false;
      return {};
    }
    return asStringView(take(static_cast<size_t>(n)));
  }
  Bytes shortBytes() { return take(u16()); }
  // [bytes]: any negative length is null.
  Value bytes() {
    int32_t n = i32();
    if (n < 0) {
      return {n, {}};
    }
    return {n, take(static_cast<size_t>(n))};
  }
  // [value]: -1 null, -2 not set, anything below is invalid.
  Value value() {
    int32_t n = i32();
    if (n < -2) {
      ok_ = false;
    }
    if (n < 0) {
      return {n, {}};
    }
    return {n, take(static_cast<size_t>(n))};
  }
  void stringList(StringList& out) {
    uint16_t n = u16();
    for (uint16_t i = 0; i < n && ok_; i++) {
      out.push_back(string());
    }
  }
  void stringMap(StringMap& out) {
    uint16_t n = u16();
    for (uint16_t i = 0; i < n && ok_; i++) {
      std::string_view k = string();
      out.emplace_back(k, string());
    }
  }
  void stringMultimap(StringMultimap& out) {
    uint16_t n = u16();
    for (uint16_t i = 0; i < n && ok_; i++) {
      std::string_view k = string();
      out.emplace_back(k, StringList{});
      stringList(out.back().second);
    }
  }
  void bytesMap(BytesMap& out) {
    uint16_t n = u16();
    for (uint16_t i = 0; i < n && ok_; i++) {
      std::string_view k = string();
      out.emplace_back(k, bytes());
    }
  }

private:
  Bytes d_;
  size_t p_ = 0;
  bool ok_ = true;
};

using Buffer = std::vector<uint8_t>;

inline void putBytes(Buffer& o, Bytes b) { o.insert(o.end(), b.begin(), b.end()); }
inline void putU8(Buffer& o, uint8_t v) { o.push_back(v); }
inline void putU16(Buffer& o, uint16_t v) {
  o.push_back(static_cast<uint8_t>(v >> 8));
  o.push_back(static_cast<uint8_t>(v));
}
inline void putI32(Buffer& o, int32_t v) {
  uint32_t u = static_cast<uint32_t>(v);
  const uint8_t b[4] = {static_cast<uint8_t>(u >> 24), static_cast<uint8_t>(u >> 16),
                        static_cast<uint8_t>(u >> 8), static_cast<uint8_t>(u)};
  o.insert(o.end(), b, b + 4);
}
inline void putI64(Buffer& o, int64_t v) {
  putI32(o, static_cast<int32_t>(static_cast<uint64_t>(v) >> 32));
  putI32(o, static_cast<int32_t>(static_cast<uint64_t>(v)));
}
inline void putString(Buffer& o, std::string_view s) {
  putU16(o, static_cast<uint16_t>(s.size()));
  putBytes(o, asBytes(s));
}
inline void putLongString(Buffer& o, std::string_view s) {
  putI32(o, static_cast<int32_t>(s.size()));
  putBytes(o, asBytes(s));
}
inline void putShortBytes(Buffer& o, Bytes b) {
  putU16(o, static_cast<uint16_t>(b.size()));
  putBytes(o, b);
}
inline void putValue(Buffer& o, const Value& v) {
  putI32(o, v.length);
  if (v.length >= 0) {
    putBytes(o, v.data);
  }
}
inline void putStringList(Buffer& o, const StringList& l) {
  putU16(o, static_cast<uint16_t>(l.size()));
  for (auto s : l) {
    putString(o, s);
  }
}
inline void putStringMap(Buffer& o, const StringMap& m) {
  putU16(o, static_cast<uint16_t>(m.size()));
  for (const auto& [k, v] : m) {
    putString(o, k);
    putString(o, v);
  }
}

} // namespace cql
