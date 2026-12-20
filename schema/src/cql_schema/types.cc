#include "cql_schema/types.h"

#include <array>
#include <cstdio>

namespace cql::schema {

namespace {

struct Native {
  std::string_view name;
  uint16_t id;
};
// Protocol ids from native_protocol_v5.spec section 4.2.5.2. `text` is sent as varchar
// (0x000D); 0x000A is the pre-v3 id some servers still accept.
constexpr std::array<Native, 22> kNatives = {{
    {"ascii", 0x0001},    {"bigint", 0x0002},   {"blob", 0x0003},     {"boolean", 0x0004},
    {"counter", 0x0005},  {"decimal", 0x0006},  {"double", 0x0007},   {"float", 0x0008},
    {"int", 0x0009},      {"text", 0x000D},     {"timestamp", 0x000B}, {"uuid", 0x000C},
    {"varint", 0x000E},   {"timeuuid", 0x000F}, {"inet", 0x0010},     {"date", 0x0011},
    {"time", 0x0012},     {"smallint", 0x0013}, {"tinyint", 0x0014},  {"duration", 0x0015},
    {"empty", 0xFFFF},    {"text", 0x000A},
}};

bool isNativeName(std::string_view n) {
  for (const Native& t : kNatives) {
    if (t.name == n) {
      return true;
    }
  }
  return false;
}

bool isIdentStart(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'; }
bool isIdentChar(char c) { return isIdentStart(c) || (c >= '0' && c <= '9'); }
char lower(char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; }

class Parser {
public:
  Parser(std::string_view s, const TypeLimits& limits) : s_(s), limits_(limits) {}

  bool parse(CqlType& out) {
    if (s_.size() > limits_.max_length || !type(out, 0)) {
      return false;
    }
    skipSpace();
    return p_ == s_.size();
  }

private:
  void skipSpace() {
    while (p_ < s_.size() && (s_[p_] == ' ' || s_[p_] == '\t' || s_[p_] == '\n' || s_[p_] == '\r')) {
      p_++;
    }
  }
  bool eat(char c) {
    skipSpace();
    if (p_ < s_.size() && s_[p_] == c) {
      p_++;
      return true;
    }
    return false;
  }
  // 'text' or "text", with the quote doubled to escape it. Empty content is refused.
  bool quoted(char q, std::string& out) {
    p_++; // opening quote
    out.clear();
    while (p_ < s_.size()) {
      const char c = s_[p_++];
      if (c != q) {
        out.push_back(c);
      } else if (p_ < s_.size() && s_[p_] == q) {
        out.push_back(q);
        p_++;
      } else {
        return !out.empty();
      }
    }
    return false;
  }
  // An unquoted word, folded to lower case; or a quoted name. `was_quoted` tells which.
  bool name(std::string& out, bool& was_quoted) {
    skipSpace();
    if (p_ >= s_.size()) {
      return false;
    }
    if (s_[p_] == '"') {
      was_quoted = true;
      return quoted('"', out);
    }
    was_quoted = false;
    if (!isIdentStart(s_[p_])) {
      return false;
    }
    out.clear();
    while (p_ < s_.size() && isIdentChar(s_[p_])) {
      out.push_back(lower(s_[p_++]));
    }
    return true;
  }
  bool params(CqlType& out, size_t depth, size_t min, size_t max) {
    do {
      if (out.params.size() >= max) {
        return false;
      }
      out.params.emplace_back();
      if (!type(out.params.back(), depth + 1)) {
        return false;
      }
    } while (eat(','));
    return out.params.size() >= min && eat('>');
  }

  bool type(CqlType& out, size_t depth) {
    if (depth > limits_.max_depth) {
      return false;
    }
    skipSpace();
    if (p_ < s_.size() && s_[p_] == '\'') {
      out.kind = CqlType::Kind::Custom;
      return quoted('\'', out.name);
    }
    std::string word;
    bool was_quoted = false;
    if (!name(word, was_quoted)) {
      return false;
    }
    if (!was_quoted && eat('<')) {
      if (word == "frozen") {
        if (!type(out, depth + 1) || !eat('>')) {
          return false;
        }
        out.frozen = true;
        return true;
      }
      if (word == "list" || word == "set") {
        out.kind = word == "list" ? CqlType::Kind::List : CqlType::Kind::Set;
        return params(out, depth, 1, 1);
      }
      if (word == "map") {
        out.kind = CqlType::Kind::Map;
        return params(out, depth, 2, 2);
      }
      if (word == "tuple") {
        out.kind = CqlType::Kind::Tuple;
        return params(out, depth, 1, 32768);
      }
      if (word == "vector") {
        out.kind = CqlType::Kind::Vector;
        out.params.emplace_back();
        if (!type(out.params.back(), depth + 1) || !eat(',')) {
          return false;
        }
        skipSpace();
        uint64_t n = 0;
        size_t digits = 0;
        while (p_ < s_.size() && s_[p_] >= '0' && s_[p_] <= '9' && digits < 10) {
          n = n * 10 + static_cast<uint64_t>(s_[p_++] - '0');
          digits++;
        }
        if (digits == 0 || n == 0 || n > 0x7fffffff) {
          return false;
        }
        out.dimension = static_cast<uint32_t>(n);
        return eat('>');
      }
      return false; // no other type takes parameters
    }
    if (eat('.')) { // keyspace.type
      out.udt_keyspace = std::move(word);
      bool q2 = false;
      if (!name(word, q2)) {
        return false;
      }
      was_quoted = true; // a qualified name is never a native type
    }
    if (!was_quoted && isNativeName(word)) {
      out.kind = CqlType::Kind::Native;
      out.name = std::move(word);
      return true;
    }
    if (!was_quoted && word == "varchar") {
      out.kind = CqlType::Kind::Native;
      out.name = "text";
      return true;
    }
    out.kind = CqlType::Kind::Udt;
    out.name = std::move(word);
    return true;
  }

  std::string_view s_;
  const TypeLimits& limits_;
  size_t p_ = 0;
};

void appendName(std::string& out, const std::string& name) {
  bool plain = !name.empty() && name[0] >= 'a' && name[0] <= 'z';
  for (const char c : name) {
    plain = plain && ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_');
  }
  // A UDT that is spelled like a native or parameterized type must be quoted to read back
  // as a UDT.
  if (plain && !isNativeName(name) && name != "varchar" && name != "frozen" && name != "list" &&
      name != "set" && name != "map" && name != "tuple" && name != "vector") {
    out += name;
    return;
  }
  out.push_back('"');
  for (const char c : name) {
    out.push_back(c);
    if (c == '"') {
      out.push_back('"');
    }
  }
  out.push_back('"');
}

void append(std::string& out, const CqlType& t) {
  if (t.frozen) {
    out += "frozen<";
  }
  switch (t.kind) {
  case CqlType::Kind::Native:
    out += t.name;
    break;
  case CqlType::Kind::Udt:
    if (!t.udt_keyspace.empty()) {
      appendName(out, t.udt_keyspace);
      out.push_back('.');
    }
    appendName(out, t.name);
    break;
  case CqlType::Kind::Custom:
    out.push_back('\'');
    for (const char c : t.name) {
      out.push_back(c);
      if (c == '\'') {
        out.push_back('\'');
      }
    }
    out.push_back('\'');
    break;
  default: {
    out += t.kind == CqlType::Kind::List    ? "list<"
           : t.kind == CqlType::Kind::Set   ? "set<"
           : t.kind == CqlType::Kind::Map   ? "map<"
           : t.kind == CqlType::Kind::Tuple ? "tuple<"
                                            : "vector<";
    for (size_t i = 0; i < t.params.size(); i++) {
      if (i) {
        out += ", ";
      }
      append(out, t.params[i]);
    }
    if (t.kind == CqlType::Kind::Vector) {
      out += ", " + std::to_string(t.dimension);
    }
    out.push_back('>');
  }
  }
  if (t.frozen) {
    out.push_back('>');
  }
}

} // namespace

std::string CqlType::toString() const {
  std::string out;
  append(out, *this);
  return out;
}

std::optional<CqlType> parseCqlType(std::string_view text, const TypeLimits& limits) {
  CqlType t;
  if (!Parser(text, limits).parse(t)) {
    return std::nullopt;
  }
  return t;
}

CqlType typeFromProtocol(const ColumnType& type) {
  CqlType t;
  switch (type.id) {
  case TypeId::Custom:
    t.kind = CqlType::Kind::Custom;
    t.name = std::string(type.custom);
    return t;
  case TypeId::List:
  case TypeId::Set:
  case TypeId::Map:
  case TypeId::Tuple:
    t.kind = type.id == TypeId::List   ? CqlType::Kind::List
             : type.id == TypeId::Set  ? CqlType::Kind::Set
             : type.id == TypeId::Map  ? CqlType::Kind::Map
                                       : CqlType::Kind::Tuple;
    for (const ColumnType& p : type.params) {
      t.params.push_back(typeFromProtocol(p));
    }
    return t;
  case TypeId::Udt:
    t.kind = CqlType::Kind::Udt;
    t.name = std::string(type.udt_name);
    t.udt_keyspace = std::string(type.udt_keyspace);
    return t;
  default:
    break;
  }
  for (const Native& n : kNatives) {
    if (n.id == type.id && n.id != 0xFFFF) {
      t.name = std::string(n.name);
      return t;
    }
  }
  char buf[16];
  std::snprintf(buf, sizeof(buf), "0x%04x", type.id);
  t.kind = CqlType::Kind::Custom;
  t.name = buf;
  return t;
}

bool sameColumnType(const CqlType& a, const CqlType& b) {
  if (a.kind == CqlType::Kind::Custom || b.kind == CqlType::Kind::Custom) {
    return true;
  }
  if (a.kind != b.kind) {
    return false;
  }
  if (a.kind == CqlType::Kind::Native || a.kind == CqlType::Kind::Udt) {
    return a.name == b.name;
  }
  if (a.params.size() != b.params.size() || a.dimension != b.dimension) {
    return false;
  }
  for (size_t i = 0; i < a.params.size(); i++) {
    if (!sameColumnType(a.params[i], b.params[i])) {
      return false;
    }
  }
  return true;
}

} // namespace cql::schema
