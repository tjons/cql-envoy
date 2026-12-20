#include "cql_analyzer/values.h"

#include <algorithm>
#include <cstdio>

namespace cql::analyzer {
namespace {

using Class = CanonicalValue::Class;

bool isDigit(char c) { return c >= '0' && c <= '9'; }
int hexValue(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}
char lower(char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; }
bool equalsIgnoreCase(std::string_view a, std::string_view lower_b) {
  return a.size() == lower_b.size() &&
         std::equal(a.begin(), a.end(), lower_b.begin(), [](char x, char y) { return lower(x) == y; });
}

CanonicalValue make(Class cls, std::string bytes) { return CanonicalValue{cls, std::move(bytes)}; }
std::string bytesOf(Bytes b) { return std::string(asStringView(b)); }

std::string bigEndian(uint64_t v, size_t width) {
  std::string out(width, '\0');
  for (size_t i = 0; i < width; i++) {
    out[width - 1 - i] = static_cast<char>(v >> (8 * i));
  }
  return out;
}

// ---- integers ----

// Largest fixed width in bytes; 0 for varint (unbounded).
size_t integerWidth(ValueType t) {
  switch (t) {
  case ValueType::TinyInt:
    return 1;
  case ValueType::SmallInt:
    return 2;
  case ValueType::Int:
    return 4;
  case ValueType::BigInt:
    return 8;
  default:
    return 0;
  }
}

// Shortest two's-complement form of a big-endian two's-complement number (at least 1 byte).
std::string minimalTwosComplement(std::string_view b) {
  size_t i = 0;
  while (i + 1 < b.size()) {
    const auto cur = static_cast<uint8_t>(b[i]), next = static_cast<uint8_t>(b[i + 1]);
    if ((cur == 0x00 && (next & 0x80) == 0) || (cur == 0xFF && (next & 0x80) != 0)) {
      i++;
    } else {
      break;
    }
  }
  return std::string(b.substr(i));
}

// Decimal text of varint literals is converted with schoolbook arithmetic, which is
// quadratic; longer literals are refused rather than converted.
constexpr size_t kMaxIntegerDigits = 1024;

// -?[0-9]+ to minimal two's complement.
std::optional<std::string> parseDecimal(std::string_view text) {
  bool negative = false;
  if (!text.empty() && text[0] == '-') {
    negative = true;
    text.remove_prefix(1);
  }
  if (text.empty() || !std::all_of(text.begin(), text.end(), isDigit)) {
    return std::nullopt;
  }
  while (text.size() > 1 && text[0] == '0') {
    text.remove_prefix(1);
  }
  if (text.size() > kMaxIntegerDigits) {
    return std::nullopt;
  }
  // Magnitude, little-endian base 256.
  std::vector<uint8_t> mag;
  for (char c : text) {
    unsigned carry = static_cast<unsigned>(c - '0');
    for (uint8_t& b : mag) {
      const unsigned v = b * 10u + carry;
      b = static_cast<uint8_t>(v);
      carry = v >> 8;
    }
    if (carry != 0) {
      mag.push_back(static_cast<uint8_t>(carry));
    }
  }
  // Big-endian with a zero sign byte in front.
  std::string out(mag.size() + 1, '\0');
  for (size_t i = 0; i < mag.size(); i++) {
    out[out.size() - 1 - i] = static_cast<char>(mag[i]);
  }
  if (negative) {
    unsigned carry = 1;
    for (size_t i = out.size(); i-- > 0;) {
      const unsigned v = static_cast<uint8_t>(~static_cast<uint8_t>(out[i])) + carry;
      out[i] = static_cast<char>(v);
      carry = v >> 8;
    }
  }
  return minimalTwosComplement(out);
}

std::optional<CanonicalValue> integerFromText(ValueType type, std::string_view text) {
  auto bytes = parseDecimal(text);
  const size_t width = integerWidth(type);
  if (!bytes || (width != 0 && bytes->size() > width)) {
    return std::nullopt;
  }
  return make(Class::Integer, std::move(*bytes));
}

// A decimal that fits int64, as a value.
std::optional<int64_t> parseInt64(std::string_view text) {
  auto bytes = parseDecimal(text);
  if (!bytes || bytes->size() > 8) {
    return std::nullopt;
  }
  uint64_t v = (static_cast<uint8_t>((*bytes)[0]) & 0x80) ? ~uint64_t{0} : 0;
  for (char c : *bytes) {
    v = v << 8 | static_cast<uint8_t>(c);
  }
  return static_cast<int64_t>(v);
}

// ---- uuid ----

std::optional<CanonicalValue> uuidFromText(std::string_view text) {
  if (text.size() != 36) {
    return std::nullopt;
  }
  std::string out;
  out.reserve(16);
  for (size_t i = 0; i < 36;) {
    if (i == 8 || i == 13 || i == 18 || i == 23) {
      if (text[i] != '-') {
        return std::nullopt;
      }
      i++;
      continue;
    }
    const int hi = hexValue(text[i]), lo = hexValue(text[i + 1]);
    if (hi < 0 || lo < 0) {
      return std::nullopt;
    }
    out.push_back(static_cast<char>(hi << 4 | lo));
    i += 2;
  }
  return make(Class::Uuid, std::move(out));
}

// ---- dates and timestamps ----

// Reads exactly `n` digits at `pos`.
bool fixedDigits(std::string_view s, size_t& pos, size_t n, int& out) {
  if (s.size() - pos < n || pos > s.size()) {
    return false;
  }
  out = 0;
  for (size_t i = 0; i < n; i++) {
    if (!isDigit(s[pos + i])) {
      return false;
    }
    out = out * 10 + (s[pos + i] - '0');
  }
  pos += n;
  return true;
}

bool validDate(int64_t y, int m, int d) {
  if (m < 1 || m > 12 || d < 1) {
    return false;
  }
  static constexpr int days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
  const bool leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
  return d <= days[m - 1] + ((m == 2 && leap) ? 1 : 0);
}

// Days since 1970-01-01 in the proleptic Gregorian calendar.
int64_t daysFromCivil(int64_t y, int m, int d) {
  y -= m <= 2;
  const int64_t era = (y >= 0 ? y : y - 399) / 400;
  const int64_t yoe = y - era * 400;
  const int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
  const int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return era * 146097 + doe - 719468;
}

// `date` as a literal: raw day number (0 .. 2^32-1, epoch at 2^31), or an ISO local date.
std::optional<CanonicalValue> dateFromText(std::string_view text) {
  const bool raw = !text.empty() &&
                   std::all_of(text.begin() + (text[0] == '-' ? 1 : 0), text.end(), isDigit) &&
                   !(text == "-");
  if (raw) {
    const auto v = parseInt64(text);
    if (!v || *v < 0 || *v > 0xFFFFFFFFll) {
      return std::nullopt;
    }
    return make(Class::Date, bigEndian(static_cast<uint64_t>(*v), 4));
  }
  // [+-]?Y{4,9}-MM-DD; a '+' sign is only legal with more than four year digits.
  size_t pos = 0;
  bool negative = false, plus = false;
  if (!text.empty() && (text[0] == '-' || text[0] == '+')) {
    negative = text[0] == '-';
    plus = !negative;
    pos = 1;
  }
  const size_t year_start = pos;
  while (pos < text.size() && isDigit(text[pos])) {
    pos++;
  }
  const size_t year_digits = pos - year_start;
  if (year_digits < 4 || year_digits > 9 || (plus && year_digits == 4) ||
      (!plus && !negative && year_digits > 4)) {
    return std::nullopt;
  }
  int64_t year = 0;
  for (size_t i = year_start; i < pos; i++) {
    year = year * 10 + (text[i] - '0');
  }
  if (negative) {
    year = -year;
  }
  int month = 0, day = 0;
  if (pos >= text.size() || text[pos++] != '-' || !fixedDigits(text, pos, 2, month) ||
      pos >= text.size() || text[pos++] != '-' || !fixedDigits(text, pos, 2, day) ||
      pos != text.size() || !validDate(year, month, day)) {
    return std::nullopt;
  }
  const int64_t days = daysFromCivil(year, month, day);
  if (days < -2147483648ll || days > 2147483647ll) {
    return std::nullopt;
  }
  return make(Class::Date, bigEndian(static_cast<uint64_t>(days + 2147483648ll), 4));
}

// `timestamp` as a literal: milliseconds, or yyyy-MM-dd[(' '|'T')HH:mm[:ss[.SSS]]] followed
// by an explicit UTC offset. A literal without an offset means "in the server's time zone",
// which the proxy cannot know, so it is refused; so is 'now'.
std::optional<CanonicalValue> timestampFromText(std::string_view text) {
  const bool raw = !text.empty() &&
                   std::all_of(text.begin() + (text[0] == '-' ? 1 : 0), text.end(), isDigit) &&
                   !(text == "-");
  if (raw) {
    const auto v = parseInt64(text);
    if (!v) {
      return std::nullopt;
    }
    return make(Class::Timestamp, bigEndian(static_cast<uint64_t>(*v), 8));
  }
  size_t pos = 0;
  int year = 0, month = 0, day = 0, hour = 0, minute = 0, second = 0, millis = 0;
  if (!fixedDigits(text, pos, 4, year) || pos >= text.size() || text[pos++] != '-' ||
      !fixedDigits(text, pos, 2, month) || pos >= text.size() || text[pos++] != '-' ||
      !fixedDigits(text, pos, 2, day) || !validDate(year, month, day)) {
    return std::nullopt;
  }
  if (pos < text.size() && (text[pos] == 'T' || (text[pos] == ' ' && pos + 1 < text.size() &&
                                                isDigit(text[pos + 1])))) {
    pos++;
    if (!fixedDigits(text, pos, 2, hour) || pos >= text.size() || text[pos++] != ':' ||
        !fixedDigits(text, pos, 2, minute)) {
      return std::nullopt;
    }
    if (pos < text.size() && text[pos] == ':') {
      pos++;
      if (!fixedDigits(text, pos, 2, second)) {
        return std::nullopt;
      }
      if (pos < text.size() && text[pos] == '.') {
        pos++;
        if (!fixedDigits(text, pos, 3, millis)) {
          return std::nullopt;
        }
      }
    }
    if (hour > 23 || minute > 59 || second > 59) {
      return std::nullopt;
    }
  }
  // Zone: optional space, then Z | UTC | GMT | [+-]HH | [+-]HHMM | [+-]HH:MM.
  if (pos < text.size() && text[pos] == ' ') {
    pos++;
  }
  const std::string_view zone = text.substr(pos);
  int64_t offset_minutes = 0;
  if (zone == "Z" || zone == "UTC" || zone == "GMT") {
    offset_minutes = 0;
  } else if (!zone.empty() && (zone[0] == '+' || zone[0] == '-')) {
    size_t zp = 1;
    int zh = 0, zm = 0;
    if (!fixedDigits(zone, zp, 2, zh)) {
      return std::nullopt;
    }
    if (zp < zone.size()) {
      if (zone[zp] == ':') {
        zp++;
      }
      if (!fixedDigits(zone, zp, 2, zm) || zp != zone.size()) {
        return std::nullopt;
      }
    }
    if (zh > 18 || zm > 59) {
      return std::nullopt;
    }
    offset_minutes = (zh * 60 + zm) * (zone[0] == '-' ? -1 : 1);
  } else {
    return std::nullopt;
  }
  const int64_t ms = daysFromCivil(year, month, day) * 86400000ll + hour * 3600000ll +
                     minute * 60000ll + second * 1000ll + millis - offset_minutes * 60000ll;
  return make(Class::Timestamp, bigEndian(static_cast<uint64_t>(ms), 8));
}

// ---- inet ----

// Dotted quad with plain decimal octets (no leading zeros).
bool parseIpv4(std::string_view s, uint8_t out[4]) {
  size_t pos = 0;
  for (int i = 0; i < 4; i++) {
    if (i > 0) {
      if (pos >= s.size() || s[pos++] != '.') {
        return false;
      }
    }
    const size_t start = pos;
    unsigned v = 0;
    while (pos < s.size() && isDigit(s[pos]) && pos - start < 3) {
      v = v * 10 + static_cast<unsigned>(s[pos++] - '0');
    }
    if (pos == start || v > 255 || (pos - start > 1 && s[start] == '0')) {
      return false;
    }
    out[i] = static_cast<uint8_t>(v);
  }
  return pos == s.size();
}

bool parseIpv6(std::string_view s, uint8_t out[16]) {
  // Up to 8 groups, one optional "::", optional trailing dotted quad.
  uint16_t head[8], tail[8];
  int nhead = 0, ntail = 0;
  bool compressed = false;
  size_t pos = 0;
  if (s.size() >= 2 && s[0] == ':' && s[1] == ':') {
    compressed = true;
    pos = 2;
  } else if (!s.empty() && s[0] == ':') {
    return false;
  }
  bool have_v4 = false;
  uint8_t v4[4] = {};
  while (pos < s.size()) {
    // A dotted quad may only be the last element.
    const size_t next_colon = s.find(':', pos);
    const std::string_view piece = s.substr(pos, next_colon == std::string_view::npos ? std::string_view::npos : next_colon - pos);
    if (piece.find('.') != std::string_view::npos) {
      if (next_colon != std::string_view::npos || !parseIpv4(piece, v4)) {
        return false;
      }
      have_v4 = true;
      pos = s.size();
      break;
    }
    if (piece.empty() || piece.size() > 4) {
      return false;
    }
    unsigned v = 0;
    for (char c : piece) {
      const int h = hexValue(c);
      if (h < 0) {
        return false;
      }
      v = v << 4 | static_cast<unsigned>(h);
    }
    if (nhead + ntail >= 8) {
      return false;
    }
    (compressed ? tail[ntail++] : head[nhead++]) = static_cast<uint16_t>(v);
    pos += piece.size();
    if (pos == s.size()) {
      break;
    }
    // s[pos] == ':'
    if (pos + 1 < s.size() && s[pos + 1] == ':') {
      if (compressed) {
        return false;
      }
      compressed = true;
      pos += 2;
    } else {
      pos++;
      if (pos == s.size()) {
        return false; // trailing single ':'
      }
    }
  }
  const int groups = nhead + ntail + (have_v4 ? 2 : 0);
  if (groups > 8 || (!compressed && groups != 8) || (compressed && groups > 7)) {
    return false;
  }
  uint16_t all[8] = {};
  for (int i = 0; i < nhead; i++) {
    all[i] = head[i];
  }
  int end = 8 - (have_v4 ? 2 : 0);
  for (int i = 0; i < ntail; i++) {
    all[end - ntail + i] = tail[i];
  }
  if (have_v4) {
    all[6] = static_cast<uint16_t>(v4[0] << 8 | v4[1]);
    all[7] = static_cast<uint16_t>(v4[2] << 8 | v4[3]);
  }
  for (int i = 0; i < 8; i++) {
    out[2 * i] = static_cast<uint8_t>(all[i] >> 8);
    out[2 * i + 1] = static_cast<uint8_t>(all[i]);
  }
  return true;
}

std::optional<CanonicalValue> inetFromText(std::string_view text) {
  uint8_t a[16];
  if (parseIpv4(text, a)) {
    return make(Class::Inet, std::string(reinterpret_cast<const char*>(a), 4));
  }
  if (parseIpv6(text, a)) {
    // Java turns an IPv4-mapped address (::ffff:a.b.c.d) into a 4-byte Inet4Address, and
    // that is what Cassandra then serializes for the literal.
    static constexpr uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
    if (std::equal(mapped, mapped + 12, a)) {
      return make(Class::Inet, std::string(reinterpret_cast<const char*>(a + 12), 4));
    }
    return make(Class::Inet, std::string(reinterpret_cast<const char*>(a), 16));
  }
  return std::nullopt;
}

// ---- blob ----

std::optional<CanonicalValue> blobFromText(std::string_view text) {
  if (text.size() < 2 || text[0] != '0' || (text[1] != 'x' && text[1] != 'X') ||
      text.size() % 2 != 0) {
    return std::nullopt;
  }
  std::string out;
  out.reserve(text.size() / 2 - 1);
  for (size_t i = 2; i < text.size(); i += 2) {
    const int hi = hexValue(text[i]), lo = hexValue(text[i + 1]);
    if (hi < 0 || lo < 0) {
      return std::nullopt;
    }
    out.push_back(static_cast<char>(hi << 4 | lo));
  }
  return make(Class::Blob, std::move(out));
}

bool isAscii(std::string_view s) {
  return std::all_of(s.begin(), s.end(), [](char c) { return static_cast<unsigned char>(c) < 0x80; });
}

} // namespace

const char* valueTypeName(ValueType t) {
  static const char* const names[] = {"unsupported", "ascii",    "text", "tinyint", "smallint",
                                      "int",         "bigint",   "varint", "uuid",  "timeuuid",
                                      "boolean",     "date",     "timestamp", "inet", "blob"};
  const auto i = static_cast<size_t>(t);
  return i < sizeof names / sizeof names[0] ? names[i] : "?";
}

ValueType valueTypeFromProtocolId(uint16_t id) {
  switch (id) {
  case 0x0001:
    return ValueType::Ascii;
  case 0x0002:
    return ValueType::BigInt;
  case 0x0003:
    return ValueType::Blob;
  case 0x0004:
    return ValueType::Boolean;
  case 0x0009:
    return ValueType::Int;
  case 0x000B:
    return ValueType::Timestamp;
  case 0x000C:
    return ValueType::Uuid;
  case 0x000D:
    return ValueType::Text;
  case 0x000E:
    return ValueType::VarInt;
  case 0x000F:
    return ValueType::TimeUuid;
  case 0x0010:
    return ValueType::Inet;
  case 0x0011:
    return ValueType::Date;
  case 0x0013:
    return ValueType::SmallInt;
  case 0x0014:
    return ValueType::TinyInt;
  default:
    return ValueType::Unsupported;
  }
}

ValueType valueTypeFromProtocol(const ColumnType& type) { return valueTypeFromProtocolId(type.id); }

ValueType valueTypeFromCqlName(std::string_view name) {
  static constexpr struct {
    const char* name;
    ValueType type;
  } table[] = {
      {"ascii", ValueType::Ascii},       {"text", ValueType::Text},
      {"varchar", ValueType::Text},      {"tinyint", ValueType::TinyInt},
      {"smallint", ValueType::SmallInt}, {"int", ValueType::Int},
      {"bigint", ValueType::BigInt},     {"varint", ValueType::VarInt},
      {"uuid", ValueType::Uuid},         {"timeuuid", ValueType::TimeUuid},
      {"boolean", ValueType::Boolean},   {"date", ValueType::Date},
      {"timestamp", ValueType::Timestamp}, {"inet", ValueType::Inet},
      {"blob", ValueType::Blob},
  };
  for (const auto& e : table) {
    if (equalsIgnoreCase(name, e.name)) {
      return e.type;
    }
  }
  return ValueType::Unsupported;
}

std::optional<CanonicalValue> decodeBound(ValueType type, Bytes data) {
  const size_t n = data.size();
  switch (type) {
  case ValueType::Ascii:
    return isAscii(asStringView(data)) ? std::optional(make(Class::Text, bytesOf(data))) : std::nullopt;
  case ValueType::Text:
    return make(Class::Text, bytesOf(data));
  case ValueType::TinyInt:
  case ValueType::SmallInt:
  case ValueType::Int:
  case ValueType::BigInt:
    if (n == 0) {
      return make(Class::Integer, {});
    }
    if (n != integerWidth(type)) {
      return std::nullopt;
    }
    return make(Class::Integer, minimalTwosComplement(asStringView(data)));
  case ValueType::VarInt:
    return make(Class::Integer, n == 0 ? std::string() : minimalTwosComplement(asStringView(data)));
  case ValueType::Uuid:
  case ValueType::TimeUuid:
    return (n == 16 || n == 0) ? std::optional(make(Class::Uuid, bytesOf(data))) : std::nullopt;
  case ValueType::Boolean:
    if (n == 0) {
      return make(Class::Boolean, {});
    }
    if (n != 1) {
      return std::nullopt;
    }
    return make(Class::Boolean, std::string(1, data[0] != 0 ? '\1' : '\0'));
  case ValueType::Date:
    return (n == 4 || n == 0) ? std::optional(make(Class::Date, bytesOf(data))) : std::nullopt;
  case ValueType::Timestamp:
    return (n == 8 || n == 0) ? std::optional(make(Class::Timestamp, bytesOf(data))) : std::nullopt;
  case ValueType::Inet:
    return (n == 4 || n == 16 || n == 0) ? std::optional(make(Class::Inet, bytesOf(data)))
                                         : std::nullopt;
  case ValueType::Blob:
    return make(Class::Blob, bytesOf(data));
  case ValueType::Unsupported:
    break;
  }
  return std::nullopt;
}

std::optional<CanonicalValue> parseLiteral(ValueType type, LiteralKind kind, std::string_view text) {
  switch (type) {
  case ValueType::Ascii:
    if (kind != LiteralKind::String || !isAscii(text)) {
      return std::nullopt;
    }
    return make(Class::Text, std::string(text));
  case ValueType::Text:
    if (kind != LiteralKind::String) {
      return std::nullopt;
    }
    return make(Class::Text, std::string(text));
  case ValueType::TinyInt:
  case ValueType::SmallInt:
  case ValueType::Int:
  case ValueType::BigInt:
  case ValueType::VarInt:
    return kind == LiteralKind::Integer ? integerFromText(type, text) : std::nullopt;
  case ValueType::Uuid:
  case ValueType::TimeUuid:
    return kind == LiteralKind::Uuid ? uuidFromText(text) : std::nullopt;
  case ValueType::Boolean:
    if (kind != LiteralKind::Boolean) {
      return std::nullopt;
    }
    if (equalsIgnoreCase(text, "true")) {
      return make(Class::Boolean, std::string(1, '\1'));
    }
    if (equalsIgnoreCase(text, "false")) {
      return make(Class::Boolean, std::string(1, '\0'));
    }
    return std::nullopt;
  case ValueType::Date:
    return (kind == LiteralKind::String || kind == LiteralKind::Integer) ? dateFromText(text)
                                                                         : std::nullopt;
  case ValueType::Timestamp:
    return (kind == LiteralKind::String || kind == LiteralKind::Integer) ? timestampFromText(text)
                                                                         : std::nullopt;
  case ValueType::Inet:
    return kind == LiteralKind::String ? inetFromText(text) : std::nullopt;
  case ValueType::Blob:
    return kind == LiteralKind::Hex ? blobFromText(text) : std::nullopt;
  case ValueType::Unsupported:
    break;
  }
  return std::nullopt;
}

std::optional<CanonicalValue> parsePlainText(ValueType type, std::string_view text) {
  switch (type) {
  case ValueType::Ascii:
  case ValueType::Text:
  case ValueType::Date:
  case ValueType::Timestamp:
  case ValueType::Inet:
    return parseLiteral(type, LiteralKind::String, text);
  case ValueType::TinyInt:
  case ValueType::SmallInt:
  case ValueType::Int:
  case ValueType::BigInt:
  case ValueType::VarInt:
    return parseLiteral(type, LiteralKind::Integer, text);
  case ValueType::Uuid:
  case ValueType::TimeUuid:
    return parseLiteral(type, LiteralKind::Uuid, text);
  case ValueType::Boolean:
    return parseLiteral(type, LiteralKind::Boolean, text);
  case ValueType::Blob:
    return parseLiteral(type, LiteralKind::Hex, text);
  case ValueType::Unsupported:
    break;
  }
  return std::nullopt;
}

std::optional<std::vector<CanonicalValue>> decodeBoundList(ValueType element_type, Bytes data) {
  Reader r(data);
  const int32_t n = r.i32();
  if (!r.ok() || n < 0 || static_cast<size_t>(n) > r.remaining() / 4) {
    return std::nullopt;
  }
  std::vector<CanonicalValue> out;
  out.reserve(static_cast<size_t>(n));
  for (int32_t i = 0; i < n; i++) {
    const Value v = r.bytes();
    if (!r.ok() || !v.hasData()) {
      return std::nullopt;
    }
    auto c = decodeBound(element_type, v.data);
    if (!c) {
      return std::nullopt;
    }
    out.push_back(std::move(*c));
  }
  if (!r.atEnd()) {
    return std::nullopt;
  }
  return out;
}

std::string toString(const CanonicalValue& v) {
  static const char* const classes[] = {"text", "int", "uuid", "bool", "date", "timestamp", "inet", "blob"};
  std::string out = classes[static_cast<size_t>(v.cls)];
  out += ':';
  if (v.cls == Class::Text) {
    out += v.bytes;
    return out;
  }
  static const char digits[] = "0123456789abcdef";
  for (char c : v.bytes) {
    out.push_back(digits[static_cast<uint8_t>(c) >> 4]);
    out.push_back(digits[static_cast<uint8_t>(c) & 0xF]);
  }
  return out;
}

} // namespace cql::analyzer
