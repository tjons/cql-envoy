// The document of INSERT ... JSON, read the way Cassandra 5.0 reads it (PLAN.md §5.2).
//
// Cassandra (cql3/Json.java parseJson, utils/JsonUtils.java handleCaseSensitivity) parses
// the document with Jackson into a map, rewrites the member names, and then looks every
// column of the table up in that map:
//   * a name that starts and ends with a double quote loses that pair of quotes and keeps
//     its case ("\"MyCol\"" is column MyCol);
//   * any other name is lower-cased ("MyCol" is column mycol).
// Duplicate names are not an error there: Jackson keeps the last of two equal names, and
// two names that become equal after the rewriting overwrite each other in an order that
// depends on which one needed rewriting. This parser does not reproduce that. It refuses
// every document in which two names could end up as the same column, and everything else
// it cannot read exactly as Cassandra would; the caller then treats the key as not
// restricted.
//
// Strict RFC 8259 syntax, valid UTF-8 only, nothing after the closing brace. No exceptions,
// bounded recursion, time and memory linear in the document length.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "cql_analyzer/analysis.h"
#include "cql_analyzer/values.h"

namespace cql::analyzer {

struct JsonLimits {
  // Longer documents are not looked at.
  size_t max_document_bytes = 1 << 20;
  // Nesting of arrays and objects inside the top-level object (values of collection, tuple
  // and UDT columns). At most 256 is honoured.
  int max_depth = 32;
  // Members of the top-level object, that is, columns written.
  size_t max_members = 4096;
};

enum class JsonKind : uint8_t {
  Null,
  True,
  False,
  Integer, // a number without fraction and exponent: what Jackson reads as an integer
  Number,  // any other number: Jackson reads a double
  String,
  Array,
  Object,
};
const char* jsonKindName(JsonKind k);

// One member of the top-level object.
struct JsonMember {
  // The column the member names, as Cassandra identifies it (see above).
  std::string column;
  JsonKind kind = JsonKind::Null;
  // String: the value, unescaped, UTF-8. Integer: the digits as written. Otherwise empty.
  std::string text;
};

struct JsonDocument {
  bool ok = false;
  std::string error; // when !ok
  // In document order; no two members name the same column. Empty when !ok.
  std::vector<JsonMember> members;

  const JsonMember* find(std::string_view column) const;
};

JsonDocument parseJsonDocument(std::string_view text, const JsonLimits& limits = {});

// The JSON value of a column of `type` as the equivalent CQL literal, following the
// fromJSONObject() of Cassandra's types: strings for text and for the types JSON carries as
// strings (uuid, timestamp, date, inet, blob as "0x..."), integers for the integer types
// (also as a decimal string), true / false (also as a string) for boolean, and a number of
// milliseconds for timestamp. nullopt when the value cannot be that column's value, or when
// Cassandra's reading of it is not reproduced exactly here: null, arrays and objects,
// numbers with a fraction or exponent, an empty string for a non-text type, an integer
// string with a '+' sign, blanks or non-ASCII digits.
//
// The result still has to pass parseLiteral(), which checks ranges and formats.
std::optional<Operand> jsonValueAsLiteral(ValueType type, const JsonMember& value);

} // namespace cql::analyzer
