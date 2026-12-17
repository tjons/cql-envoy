// Typed CQL values in a canonical form, for comparing partition-key values (PLAN.md §5.3
// "comparing values by type").
//
// A value reaches the proxy in three shapes: as bound bytes in QUERY/EXECUTE/BATCH, as a
// literal in the statement text, and as plain text in the policy configuration. Each is
// converted to a CanonicalValue; two values of the same column are the same partition-key
// component exactly when their canonical forms are equal.
//
// Everything here fails closed: a value that cannot be converted (unsupported type, wrong
// length, malformed or out-of-range literal) yields nullopt, never a guess.
//
// This belongs in the codec eventually; it lives here until the codec grows value decoding.
#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "cql_analyzer/analysis.h"
#include "cql_codec/messages.h"

namespace cql::analyzer {

// The column types supported as partition-key components.
enum class ValueType : uint8_t {
  Unsupported,
  Ascii,
  Text, // text and varchar
  TinyInt,
  SmallInt,
  Int,
  BigInt,
  VarInt,
  Uuid,
  TimeUuid,
  Boolean,
  Date,
  Timestamp,
  Inet,
  Blob,
};
const char* valueTypeName(ValueType t);
// From a column type of RESULT metadata. Collections, tuples, UDTs, custom types and the
// remaining native types (float, double, decimal, counter, time, duration) are Unsupported.
ValueType valueTypeFromProtocol(const ColumnType& type);
ValueType valueTypeFromProtocolId(uint16_t id);
// From a CQL type name as stored in system_schema.columns.type ("text", "int", ...).
ValueType valueTypeFromCqlName(std::string_view name);

struct CanonicalValue {
  enum class Class : uint8_t { Text, Integer, Uuid, Boolean, Date, Timestamp, Inet, Blob };
  Class cls = Class::Blob;
  // Text: the UTF-8 bytes. Integer: minimal big-endian two's complement. Uuid: 16 bytes.
  // Boolean: one byte, 0 or 1. Date: 4 bytes as on the wire. Timestamp: 8 bytes,
  // milliseconds since the epoch. Inet: 4 or 16 address bytes. Blob: the bytes.
  // Cassandra's legacy "empty" value of a non-text type is kept as empty bytes, which no
  // literal produces.
  std::string bytes;

  bool operator==(const CanonicalValue&) const = default;
};
// An ordered composite partition key.
using KeyTuple = std::vector<CanonicalValue>;

// A bound [value] (non-null; the caller handles null and unset) of a column of `type`.
std::optional<CanonicalValue> decodeBound(ValueType type, Bytes data);
// A literal from a statement, with the rules Cassandra uses to assign that kind of literal
// to a column of `type` (for example: a string literal is not a valid int).
std::optional<CanonicalValue> parseLiteral(ValueType type, LiteralKind kind, std::string_view text);
inline std::optional<CanonicalValue> parseLiteral(ValueType type, const Operand& literal) {
  return literal.is_marker ? std::nullopt : parseLiteral(type, literal.literal_kind, literal.text);
}
// A value written as bare text, as in a policy file: acme, 42, a uuid, true, 2026-12-01,
// 2026-12-01T10:00:00Z, 10.0.0.1, 0xcafe.
std::optional<CanonicalValue> parsePlainText(ValueType type, std::string_view text);

// Elements of a bound list<type> (the value of `column IN ?`). nullopt if the encoding is
// malformed or any element is null or undecodable.
std::optional<std::vector<CanonicalValue>> decodeBoundList(ValueType element_type, Bytes data);

// Human-readable rendering for logs and test output.
std::string toString(const CanonicalValue& v);

} // namespace cql::analyzer
