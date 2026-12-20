// CQL column types as Cassandra prints them in system_schema.columns.type, and as the
// protocol describes them in result and bind metadata.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "cql_codec/messages.h"

namespace cql::schema {

struct CqlType {
  enum class Kind : uint8_t { Native, List, Set, Map, Tuple, Vector, Udt, Custom };
  Kind kind = Kind::Native;
  // frozen<...> around this type. The protocol does not convey it, so types built from
  // protocol metadata never have it set.
  bool frozen = false;
  // Native: the CQL name in lower case, with `varchar` spelled `text`. Udt: the type name
  // without quotes. Custom: the Java class name (with its parameters, if any).
  std::string name;
  std::string udt_keyspace; // Udt: only when the source named it
  std::vector<CqlType> params; // List/Set/Vector: 1, Map: 2, Tuple: n
  uint32_t dimension = 0;      // Vector

  // CQL text, in the form Cassandra prints: `frozen<map<text, int>>`, `"MyType"`,
  // `'org.example.Type'`, `vector<float, 3>`.
  std::string toString() const;
  bool operator==(const CqlType&) const = default;
};

struct TypeLimits {
  size_t max_length = 4096; // bytes of type text
  size_t max_depth = 32;    // nesting of <...>
};

// Parses a type string from system_schema.columns.type. nullopt for anything that is not a
// complete, well-formed type (unknown parameterized name, unbalanced brackets, trailing
// text, too long, nested too deep).
std::optional<CqlType> parseCqlType(std::string_view text, const TypeLimits& limits = {});

// From a protocol [option]. Total: an id this library does not know becomes a Custom type
// named "0x....".
CqlType typeFromProtocol(const ColumnType& type);

// True if two descriptions can be of the same column. `frozen` is ignored (the protocol
// drops it), a UDT matches by name only, and a Custom type on either side matches anything
// (the protocol sends vector<> and other newer types as custom class names).
bool sameColumnType(const CqlType& a, const CqlType& b);

} // namespace cql::schema
