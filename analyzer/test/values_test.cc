// Canonical values: a literal, bound bytes and policy text for the same value must agree,
// and different values must not.
#include <string>

#include "cql_analyzer/values.h"
#include "test.h"

using namespace cql;
using namespace cql::analyzer;

namespace {

Buffer bytes(std::initializer_list<int> b) {
  Buffer out;
  for (int v : b) {
    out.push_back(static_cast<uint8_t>(v));
  }
  return out;
}
Buffer text(std::string_view s) { return Buffer(s.begin(), s.end()); }

std::optional<CanonicalValue> lit(ValueType t, LiteralKind k, std::string_view s) { return parseLiteral(t, k, s); }

// literal == bound == plain text, all present.
void same(ValueType type, LiteralKind kind, std::string_view literal, const Buffer& bound,
          const char* file, int line) {
  const auto a = parseLiteral(type, kind, literal);
  const auto b = decodeBound(type, bound);
  const bool ok = a && b && *a == *b;
  if (!ok) {
    testing::fail(file, line, std::string(valueTypeName(type)) + " literal " + std::string(literal) +
                                  ": " + (a ? toString(*a) : "<none>") + " vs bound " +
                                  (b ? toString(*b) : "<none>"));
  }
}
void differ(ValueType type, LiteralKind kind, std::string_view literal, const Buffer& bound,
            const char* file, int line) {
  const auto a = parseLiteral(type, kind, literal);
  const auto b = decodeBound(type, bound);
  if (!a || !b || *a == *b) {
    testing::fail(file, line, std::string(valueTypeName(type)) + " literal " + std::string(literal) +
                                  " should parse and differ from the bound value");
  }
}
#define SAME(type, kind, literal, bound) same(type, kind, literal, bound, __FILE__, __LINE__)
#define DIFFER(type, kind, literal, bound) differ(type, kind, literal, bound, __FILE__, __LINE__)

const LiteralKind S = LiteralKind::String, I = LiteralKind::Integer, U = LiteralKind::Uuid,
                  B = LiteralKind::Boolean, H = LiteralKind::Hex, F = LiteralKind::Float;

} // namespace

TEST(values_text) {
  for (ValueType t : {ValueType::Text, ValueType::Ascii}) {
    SAME(t, S, "acme", text("acme"));
    SAME(t, S, "", text(""));
    SAME(t, S, "it's", text("it's"));
    DIFFER(t, S, "acme", text("Acme"));
    DIFFER(t, S, "acme", text("acme "));
    DIFFER(t, S, "acme", text("acm"));
    DIFFER(t, S, "acme", bytes({'a', 'c', 'm', 'e', 0}));
    CHECK(!lit(t, I, "1"));
    CHECK(!lit(t, U, "11111111-1111-1111-1111-111111111111"));
    CHECK(!lit(t, B, "true"));
  }
  SAME(ValueType::Text, S, "caf\xC3\xA9", text("caf\xC3\xA9"));
  // Unicode is compared byte for byte, as Cassandra does: NFC and NFD forms differ.
  DIFFER(ValueType::Text, S, "caf\xC3\xA9", text("cafe\xCC\x81"));
  CHECK(!lit(ValueType::Ascii, S, "caf\xC3\xA9"));
  CHECK(!decodeBound(ValueType::Ascii, text("caf\xC3\xA9")));
  CHECK(parsePlainText(ValueType::Text, "acme") == decodeBound(ValueType::Text, text("acme")));
  // ascii and text of the same characters are the same value
  CHECK(lit(ValueType::Ascii, S, "x") == lit(ValueType::Text, S, "x"));
}

TEST(values_integers) {
  SAME(ValueType::Int, I, "0", bytes({0, 0, 0, 0}));
  SAME(ValueType::Int, I, "42", bytes({0, 0, 0, 42}));
  SAME(ValueType::Int, I, "042", bytes({0, 0, 0, 42}));
  SAME(ValueType::Int, I, "-0", bytes({0, 0, 0, 0}));
  SAME(ValueType::Int, I, "-1", bytes({0xFF, 0xFF, 0xFF, 0xFF}));
  SAME(ValueType::Int, I, "128", bytes({0, 0, 0, 0x80}));
  SAME(ValueType::Int, I, "-128", bytes({0xFF, 0xFF, 0xFF, 0x80}));
  SAME(ValueType::Int, I, "-129", bytes({0xFF, 0xFF, 0xFF, 0x7F}));
  SAME(ValueType::Int, I, "255", bytes({0, 0, 0, 0xFF}));
  SAME(ValueType::Int, I, "256", bytes({0, 0, 1, 0}));
  SAME(ValueType::Int, I, "2147483647", bytes({0x7F, 0xFF, 0xFF, 0xFF}));
  SAME(ValueType::Int, I, "-2147483648", bytes({0x80, 0, 0, 0}));
  DIFFER(ValueType::Int, I, "42", bytes({0, 0, 0, 43}));
  DIFFER(ValueType::Int, I, "1", bytes({0xFF, 0xFF, 0xFF, 0xFF}));
  DIFFER(ValueType::Int, I, "0", bytes({})); // the legacy empty value is not zero
  CHECK(!lit(ValueType::Int, I, "2147483648"));
  CHECK(!lit(ValueType::Int, I, "-2147483649"));
  CHECK(!lit(ValueType::Int, I, "99999999999999999999999999"));
  CHECK(!lit(ValueType::Int, S, "42"));
  CHECK(!lit(ValueType::Int, F, "42.0"));
  CHECK(!lit(ValueType::Int, I, ""));
  CHECK(!lit(ValueType::Int, I, "-"));
  CHECK(!lit(ValueType::Int, I, "4 2"));
  CHECK(!lit(ValueType::Int, I, "+42"));
  CHECK(!lit(ValueType::Int, I, "0x2a"));
  CHECK(!decodeBound(ValueType::Int, bytes({0, 0, 42})));       // wrong width
  CHECK(!decodeBound(ValueType::Int, bytes({0, 0, 0, 0, 42})));
  CHECK(!decodeBound(ValueType::Int, bytes({0, 0, 0, 0, 0, 0, 0, 42})));

  SAME(ValueType::TinyInt, I, "127", bytes({0x7F}));
  SAME(ValueType::TinyInt, I, "-128", bytes({0x80}));
  CHECK(!lit(ValueType::TinyInt, I, "128"));
  CHECK(!decodeBound(ValueType::TinyInt, bytes({0, 1})));
  SAME(ValueType::SmallInt, I, "-2", bytes({0xFF, 0xFE}));
  SAME(ValueType::SmallInt, I, "32767", bytes({0x7F, 0xFF}));
  CHECK(!lit(ValueType::SmallInt, I, "32768"));

  SAME(ValueType::BigInt, I, "42", bytes({0, 0, 0, 0, 0, 0, 0, 42}));
  SAME(ValueType::BigInt, I, "9223372036854775807", bytes({0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}));
  SAME(ValueType::BigInt, I, "-9223372036854775808", bytes({0x80, 0, 0, 0, 0, 0, 0, 0}));
  SAME(ValueType::BigInt, I, "4294967296", bytes({0, 0, 0, 1, 0, 0, 0, 0}));
  CHECK(!lit(ValueType::BigInt, I, "9223372036854775808"));
  CHECK(!lit(ValueType::BigInt, I, "-9223372036854775809"));
  CHECK(!decodeBound(ValueType::BigInt, bytes({0, 0, 0, 42})));

  // varint: any length on the wire, including padded encodings
  SAME(ValueType::VarInt, I, "0", bytes({0}));
  SAME(ValueType::VarInt, I, "0", bytes({0, 0, 0}));
  SAME(ValueType::VarInt, I, "127", bytes({0x7F}));
  SAME(ValueType::VarInt, I, "128", bytes({0x00, 0x80}));
  SAME(ValueType::VarInt, I, "-128", bytes({0x80}));
  SAME(ValueType::VarInt, I, "-128", bytes({0xFF, 0xFF, 0x80}));
  SAME(ValueType::VarInt, I, "-129", bytes({0xFF, 0x7F}));
  SAME(ValueType::VarInt, I, "-1", bytes({0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}));
  SAME(ValueType::VarInt, I, "18446744073709551616", bytes({1, 0, 0, 0, 0, 0, 0, 0, 0}));  // 2^64
  SAME(ValueType::VarInt, I, "-18446744073709551616", bytes({0xFF, 0, 0, 0, 0, 0, 0, 0, 0}));
  SAME(ValueType::VarInt, I, "0000340282366920938463463374607431768211455",                  // 2^128-1
       bytes({0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}));
  DIFFER(ValueType::VarInt, I, "128", bytes({0x80}));
  CHECK(!lit(ValueType::VarInt, I, std::string(5000, '9'))); // refused, not converted
  CHECK(lit(ValueType::VarInt, I, std::string(1000, '9')).has_value());

  // the same number in columns of different integer types is the same value
  CHECK(lit(ValueType::Int, I, "7") == lit(ValueType::BigInt, I, "7"));
  CHECK(decodeBound(ValueType::Int, bytes({0, 0, 0, 7})) == decodeBound(ValueType::BigInt, bytes({0, 0, 0, 0, 0, 0, 0, 7})));
  CHECK(parsePlainText(ValueType::Int, "-5") == decodeBound(ValueType::Int, bytes({0xFF, 0xFF, 0xFF, 0xFB})));
  CHECK(!parsePlainText(ValueType::Int, "five"));
}

TEST(values_uuid) {
  const Buffer b = bytes({0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0});
  for (ValueType t : {ValueType::Uuid, ValueType::TimeUuid}) {
    SAME(t, U, "12345678-9abc-def0-1234-56789abcdef0", b);
    SAME(t, U, "12345678-9ABC-DEF0-1234-56789ABCDEF0", b);
    SAME(t, U, "12345678-9aBc-dEf0-1234-56789AbCdEf0", b);
    DIFFER(t, U, "12345678-9abc-def0-1234-56789abcdef1", b);
    DIFFER(t, U, "00000000-0000-0000-0000-000000000000", b);
    CHECK(!lit(t, S, "12345678-9abc-def0-1234-56789abcdef0")); // a string is not a uuid in CQL
    CHECK(!lit(t, U, "12345678-9abc-def0-1234-56789abcdef"));
    CHECK(!lit(t, U, "123456789abcdef0123456789abcdef0"));
    CHECK(!lit(t, U, "12345678-9abc-def0-1234-56789abcdefg"));
    CHECK(!lit(t, U, "12345678x9abc-def0-1234-56789abcdef0"));
    CHECK(!decodeBound(t, bytes({1, 2, 3})));
    CHECK(!decodeBound(t, Buffer(17, 0)));
    CHECK(parsePlainText(t, "12345678-9ABC-def0-1234-56789abcdef0") == decodeBound(t, b));
  }
}

TEST(values_boolean) {
  SAME(ValueType::Boolean, B, "true", bytes({1}));
  SAME(ValueType::Boolean, B, "TRUE", bytes({1}));
  SAME(ValueType::Boolean, B, "True", bytes({0x7F})); // any non-zero byte is true
  SAME(ValueType::Boolean, B, "false", bytes({0}));
  SAME(ValueType::Boolean, B, "FALSE", bytes({0}));
  DIFFER(ValueType::Boolean, B, "true", bytes({0}));
  DIFFER(ValueType::Boolean, B, "false", bytes({1}));
  DIFFER(ValueType::Boolean, B, "false", bytes({}));
  CHECK(!lit(ValueType::Boolean, S, "true"));
  CHECK(!lit(ValueType::Boolean, I, "1"));
  CHECK(!lit(ValueType::Boolean, B, "yes"));
  CHECK(!decodeBound(ValueType::Boolean, bytes({0, 1})));
}

TEST(values_date) {
  // days since the epoch, offset by 2^31
  SAME(ValueType::Date, S, "1970-01-01", bytes({0x80, 0, 0, 0}));
  SAME(ValueType::Date, S, "1970-01-02", bytes({0x80, 0, 0, 1}));
  SAME(ValueType::Date, S, "1969-12-31", bytes({0x7F, 0xFF, 0xFF, 0xFF}));
  SAME(ValueType::Date, S, "2026-12-01", bytes({0x80, 0, 0x51, 0x34})); // 20788 days
  SAME(ValueType::Date, S, "2000-02-29", bytes({0x80, 0, 0x2B, 0x08})); // 11016
  SAME(ValueType::Date, I, "2147483648", bytes({0x80, 0, 0, 0}));
  SAME(ValueType::Date, S, "2147483649", bytes({0x80, 0, 0, 1}));
  SAME(ValueType::Date, I, "0", bytes({0, 0, 0, 0}));
  SAME(ValueType::Date, I, "4294967295", bytes({0xFF, 0xFF, 0xFF, 0xFF}));
  SAME(ValueType::Date, S, "-0001-01-01", bytes({0x7F, 0xF5, 0x03, 0xEB})); // -719893 days
  DIFFER(ValueType::Date, S, "2026-12-01", bytes({0x80, 0, 0x51, 0x35}));
  CHECK(!lit(ValueType::Date, S, "2026-02-30"));
  CHECK(!lit(ValueType::Date, S, "2025-02-29"));
  CHECK(!lit(ValueType::Date, S, "2026-13-01"));
  CHECK(!lit(ValueType::Date, S, "2026-00-10"));
  CHECK(!lit(ValueType::Date, S, "2026-1-1"));
  CHECK(!lit(ValueType::Date, S, "2026/12/01"));
  CHECK(!lit(ValueType::Date, S, "2026-12-01 "));
  CHECK(!lit(ValueType::Date, S, "2026-12-01T00:00:00Z"));
  CHECK(!lit(ValueType::Date, S, "12026-01-01"));
  CHECK(lit(ValueType::Date, S, "+12026-01-01").has_value());
  CHECK(!lit(ValueType::Date, S, "+2026-01-01"));
  CHECK(!lit(ValueType::Date, I, "4294967296"));
  CHECK(!lit(ValueType::Date, I, "-1"));
  CHECK(!lit(ValueType::Date, S, ""));
  CHECK(!lit(ValueType::Date, S, "today"));
  CHECK(!lit(ValueType::Date, U, "11111111-1111-1111-1111-111111111111"));
  CHECK(!decodeBound(ValueType::Date, bytes({0x80, 0, 0})));
  CHECK(parsePlainText(ValueType::Date, "2026-12-01") == decodeBound(ValueType::Date, bytes({0x80, 0, 0x51, 0x34})));
}

TEST(values_timestamp) {
  const Buffer epoch = bytes({0, 0, 0, 0, 0, 0, 0, 0});
  // 2026-12-01T10:20:30.456Z = 1796120430456 ms = 0x000001A2311EC778
  const Buffer t = bytes({0x00, 0x00, 0x01, 0xA2, 0x31, 0x1E, 0xC7, 0x78});
  SAME(ValueType::Timestamp, I, "0", epoch);
  SAME(ValueType::Timestamp, S, "0", epoch);
  SAME(ValueType::Timestamp, S, "1970-01-01T00:00:00Z", epoch);
  SAME(ValueType::Timestamp, S, "1970-01-01 00:00:00+0000", epoch);
  SAME(ValueType::Timestamp, S, "1970-01-01 00:00+00:00", epoch);
  SAME(ValueType::Timestamp, S, "1970-01-01 00:00 UTC", epoch);
  SAME(ValueType::Timestamp, S, "1970-01-01Z", epoch);
  SAME(ValueType::Timestamp, S, "1970-01-01+0000", epoch);
  SAME(ValueType::Timestamp, S, "1970-01-01 01:00:00+01:00", epoch);
  SAME(ValueType::Timestamp, S, "1969-12-31T19:00:00-0500", epoch);
  SAME(ValueType::Timestamp, S, "1970-01-01T05:30+05:30", epoch);
  SAME(ValueType::Timestamp, I, "1796120430456", t);
  SAME(ValueType::Timestamp, S, "2026-12-01T10:20:30.456Z", t);
  SAME(ValueType::Timestamp, S, "2026-12-01 10:20:30.456+0000", t);
  SAME(ValueType::Timestamp, S, "2026-12-01 12:20:30.456+02", t);
  SAME(ValueType::Timestamp, I, "-1", bytes({0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}));
  SAME(ValueType::Timestamp, S, "1969-12-31T23:59:59.999Z", bytes({0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}));
  DIFFER(ValueType::Timestamp, S, "2026-12-01T10:20:30.457Z", t);
  DIFFER(ValueType::Timestamp, S, "2026-12-01T10:20:30Z", t);
  // No zone: means the server's zone, which the proxy does not know. Refused.
  CHECK(!lit(ValueType::Timestamp, S, "2026-12-01 10:20:30"));
  CHECK(!lit(ValueType::Timestamp, S, "2026-12-01T10:20"));
  CHECK(!lit(ValueType::Timestamp, S, "2026-12-01"));
  CHECK(!lit(ValueType::Timestamp, S, "now"));
  CHECK(!lit(ValueType::Timestamp, S, "2026-12-01 10:20:30 PST"));
  CHECK(!lit(ValueType::Timestamp, S, "2026-12-01T25:00:00Z"));
  CHECK(!lit(ValueType::Timestamp, S, "2026-12-01T10:60:00Z"));
  CHECK(!lit(ValueType::Timestamp, S, "2026-02-30T10:00:00Z"));
  CHECK(!lit(ValueType::Timestamp, S, "2026-12-01T10:20:30.4Z"));
  CHECK(!lit(ValueType::Timestamp, S, "2026-12-01T10:20:30.4567Z"));
  CHECK(!lit(ValueType::Timestamp, S, "2026-12-01T10:20:30Zjunk"));
  CHECK(!lit(ValueType::Timestamp, S, "2026-12-01T10:20:30+99:00"));
  CHECK(!lit(ValueType::Timestamp, I, "99999999999999999999"));
  CHECK(!lit(ValueType::Timestamp, U, "11111111-1111-1111-1111-111111111111"));
  CHECK(!decodeBound(ValueType::Timestamp, bytes({0, 0, 0, 0})));
  CHECK(parsePlainText(ValueType::Timestamp, "2026-12-01T10:20:30.456Z") == decodeBound(ValueType::Timestamp, t));
}

TEST(values_inet) {
  SAME(ValueType::Inet, S, "10.0.0.1", bytes({10, 0, 0, 1}));
  SAME(ValueType::Inet, S, "255.255.255.255", bytes({255, 255, 255, 255}));
  SAME(ValueType::Inet, S, "0.0.0.0", bytes({0, 0, 0, 0}));
  SAME(ValueType::Inet, S, "::1", bytes({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}));
  SAME(ValueType::Inet, S, "::", Buffer(16, 0));
  SAME(ValueType::Inet, S, "2001:db8::1", bytes({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}));
  SAME(ValueType::Inet, S, "2001:0DB8:0000:0000:0000:0000:0000:0001",
       bytes({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}));
  SAME(ValueType::Inet, S, "fe80::", bytes({0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}));
  SAME(ValueType::Inet, S, "1:2:3:4:5:6:7:8", bytes({0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0, 7, 0, 8}));
  SAME(ValueType::Inet, S, "64:ff9b::192.0.2.33",
       bytes({0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 33}));
  // an IPv4-mapped literal is the 4-byte address, as in Java
  SAME(ValueType::Inet, S, "::ffff:10.0.0.1", bytes({10, 0, 0, 1}));
  SAME(ValueType::Inet, S, "::ffff:a00:1", bytes({10, 0, 0, 1}));
  // ... but 16 mapped bytes on the wire are a different partition key than the 4 bytes
  DIFFER(ValueType::Inet, S, "10.0.0.1", bytes({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 10, 0, 0, 1}));
  DIFFER(ValueType::Inet, S, "10.0.0.1", bytes({10, 0, 0, 2}));
  for (const char* bad : {"", "10.0.0", "10.0.0.1.2", "10.0.0.256", "10.0.0.01", "10.0.0.-1", "10.0.0.1 ",
                          "localhost", "example.com", "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9", "1::2::3", ":1",
                          "1:", ":::", "12345::", "g::1", "::1%eth0", "1.2.3.4::", "::1.2.3", "[::1]",
                          "1:2:3:4:5:6:7::8"}) {
    CHECK_MSG(!lit(ValueType::Inet, S, bad), bad);
  }
  CHECK(!lit(ValueType::Inet, I, "1"));
  CHECK(!decodeBound(ValueType::Inet, bytes({1, 2, 3})));
  CHECK(!decodeBound(ValueType::Inet, Buffer(8, 0)));
}

TEST(values_blob) {
  SAME(ValueType::Blob, H, "0xcafe", bytes({0xCA, 0xFE}));
  SAME(ValueType::Blob, H, "0XCAFE", bytes({0xCA, 0xFE}));
  SAME(ValueType::Blob, H, "0x", bytes({}));
  SAME(ValueType::Blob, H, "0x00", bytes({0}));
  DIFFER(ValueType::Blob, H, "0xcafe", bytes({0xCA}));
  DIFFER(ValueType::Blob, H, "0x00", bytes({}));
  CHECK(!lit(ValueType::Blob, H, "0xcaf"));
  CHECK(!lit(ValueType::Blob, H, "cafe"));
  CHECK(!lit(ValueType::Blob, S, "cafe"));
  CHECK(!lit(ValueType::Blob, I, "1"));
}

TEST(values_types_and_lists) {
  // Types that cannot be partition-key components here are refused everywhere.
  for (int id : {0x0000, 0x0005, 0x0006, 0x0007, 0x0008, 0x0012, 0x0015, 0x0020, 0x0021, 0x0022, 0x0030, 0x0031, 0x7777}) {
    CHECK_MSG(valueTypeFromProtocolId(static_cast<uint16_t>(id)) == ValueType::Unsupported, id);
  }
  CHECK(!decodeBound(ValueType::Unsupported, bytes({1})));
  CHECK(!lit(ValueType::Unsupported, S, "x"));
  CHECK(!parsePlainText(ValueType::Unsupported, "x"));
  CHECK(valueTypeFromProtocolId(0x000D) == ValueType::Text);
  CHECK(valueTypeFromProtocolId(0x0001) == ValueType::Ascii);
  CHECK(valueTypeFromProtocolId(0x0009) == ValueType::Int);
  CHECK(valueTypeFromProtocolId(0x000C) == ValueType::Uuid);
  CHECK(valueTypeFromCqlName("text") == ValueType::Text);
  CHECK(valueTypeFromCqlName("varchar") == ValueType::Text);
  CHECK(valueTypeFromCqlName("TIMEUUID") == ValueType::TimeUuid);
  CHECK(valueTypeFromCqlName("frozen<list<int>>") == ValueType::Unsupported);
  CHECK(valueTypeFromCqlName("double") == ValueType::Unsupported);
  cql::ColumnType ct;
  ct.id = 0x0002;
  CHECK(valueTypeFromProtocol(ct) == ValueType::BigInt);

  // A different class never compares equal, even with the same bytes.
  CHECK(!(*decodeBound(ValueType::Text, bytes({0, 0, 0, 1})) == *decodeBound(ValueType::Int, bytes({0, 0, 0, 1}))));
  CHECK(!(*decodeBound(ValueType::Blob, bytes({1})) == *decodeBound(ValueType::Boolean, bytes({1}))));

  // list<text> as bound to `k IN ?`: [int n] then n [bytes]
  const Buffer list = bytes({0, 0, 0, 2, 0, 0, 0, 4, 'a', 'c', 'm', 'e', 0, 0, 0, 0});
  const auto values = decodeBoundList(ValueType::Text, list);
  CHECK(values && values->size() == 2);
  if (values && values->size() == 2) {
    CHECK((*values)[0] == *lit(ValueType::Text, S, "acme"));
    CHECK((*values)[1] == *lit(ValueType::Text, S, ""));
  }
  CHECK(decodeBoundList(ValueType::Text, bytes({0, 0, 0, 0}))->empty());
  CHECK(!decodeBoundList(ValueType::Text, bytes({})));
  CHECK(!decodeBoundList(ValueType::Text, bytes({0, 0, 0, 1})));                           // truncated
  CHECK(!decodeBoundList(ValueType::Text, bytes({0, 0, 0, 1, 0, 0, 0, 2, 'a'})));          // truncated
  CHECK(!decodeBoundList(ValueType::Text, bytes({0, 0, 0, 1, 0, 0, 0, 1, 'a', 'b'})));     // trailing
  CHECK(!decodeBoundList(ValueType::Text, bytes({0, 0, 0, 1, 0xFF, 0xFF, 0xFF, 0xFF})));   // null element
  CHECK(!decodeBoundList(ValueType::Text, bytes({0xFF, 0xFF, 0xFF, 0xFF})));               // negative count
  CHECK(!decodeBoundList(ValueType::Text, bytes({0x7F, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0})));   // huge count
  CHECK(!decodeBoundList(ValueType::Int, bytes({0, 0, 0, 1, 0, 0, 0, 2, 0, 1})));          // bad element

  // Composite keys compare as ordered tuples.
  const KeyTuple a = {*lit(ValueType::Text, S, "acme"), *lit(ValueType::Int, I, "1")};
  const KeyTuple b = {*decodeBound(ValueType::Text, text("acme")), *decodeBound(ValueType::Int, bytes({0, 0, 0, 1}))};
  const KeyTuple c = {*lit(ValueType::Int, I, "1"), *lit(ValueType::Text, S, "acme")};
  CHECK(a == b);
  CHECK(!(a == c));
}
