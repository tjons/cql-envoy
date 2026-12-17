#include "cql_analyzer/json.h"

#include <algorithm>

namespace cql::analyzer {
namespace {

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
bool isAscii(std::string_view s) {
  return std::all_of(s.begin(), s.end(), [](char c) { return static_cast<unsigned char>(c) < 0x80; });
}
bool equalsIgnoreCase(std::string_view a, std::string_view lower_b) {
  return a.size() == lower_b.size() &&
         std::equal(a.begin(), a.end(), lower_b.begin(), [](char x, char y) { return lower(x) == y; });
}
// Java's startsWith("\"") && endsWith("\""), for a name the quotes can be taken off.
bool isQuoted(std::string_view name) {
  return name.size() >= 2 && name.front() == '"' && name.back() == '"';
}

void appendUtf8(std::string& out, uint32_t cp) {
  if (cp < 0x80) {
    out.push_back(static_cast<char>(cp));
  } else if (cp < 0x800) {
    out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else if (cp < 0x10000) {
    out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  } else {
    out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
  }
}

class Parser {
public:
  Parser(std::string_view text, const JsonLimits& limits)
      : s_(text), max_depth_(std::clamp(limits.max_depth, 0, 256)), max_members_(limits.max_members) {}

  // Raw members: `column` holds the name exactly as written (unescaped).
  bool document(std::vector<JsonMember>& members) {
    skipSpace();
    if (!accept('{')) {
      return fail("the document is not a JSON object");
    }
    skipSpace();
    if (!accept('}')) {
      for (;;) {
        if (members.size() >= max_members_) {
          return fail("too many members");
        }
        JsonMember m;
        skipSpace();
        if (!string(&m.column)) {
          return false;
        }
        skipSpace();
        if (!accept(':')) {
          return fail("expected ':'");
        }
        if (!value(0, &m)) {
          return false;
        }
        members.push_back(std::move(m));
        skipSpace();
        if (accept(',')) {
          continue;
        }
        if (accept('}')) {
          break;
        }
        return fail("expected ',' or '}'");
      }
    }
    skipSpace();
    if (i_ != s_.size()) {
      return fail("text after the JSON object");
    }
    return true;
  }

  const std::string& error() const { return error_; }

private:
  bool fail(const char* what) {
    if (error_.empty()) {
      error_ = std::string(what) + " at offset " + std::to_string(i_);
    }
    return false;
  }
  bool accept(char c) {
    if (i_ < s_.size() && s_[i_] == c) {
      i_++;
      return true;
    }
    return false;
  }
  void skipSpace() {
    while (i_ < s_.size() && (s_[i_] == ' ' || s_[i_] == '\t' || s_[i_] == '\n' || s_[i_] == '\r')) {
      i_++;
    }
  }
  bool word(std::string_view w) {
    if (s_.substr(i_, w.size()) != w) {
      return fail("unexpected text");
    }
    i_ += w.size();
    return true;
  }

  // Four hex digits after "\u".
  bool hex4(uint32_t& out) {
    if (s_.size() - i_ < 4) {
      return fail("truncated \\u escape");
    }
    out = 0;
    for (int k = 0; k < 4; k++) {
      const int h = hexValue(s_[i_ + k]);
      if (h < 0) {
        return fail("bad \\u escape");
      }
      out = out << 4 | static_cast<uint32_t>(h);
    }
    i_ += 4;
    return true;
  }

  // One well-formed UTF-8 sequence of a non-ASCII character, copied to `out`.
  bool utf8(std::string* out) {
    const auto b = [&](size_t k) { return static_cast<uint8_t>(s_[i_ + k]); };
    const uint8_t lead = b(0);
    size_t n = 0;
    uint8_t lo = 0x80, hi = 0xBF; // allowed range of the second byte
    if (lead >= 0xC2 && lead <= 0xDF) {
      n = 2;
    } else if (lead >= 0xE0 && lead <= 0xEF) {
      n = 3;
      lo = lead == 0xE0 ? 0xA0 : 0x80; // no overlong forms
      hi = lead == 0xED ? 0x9F : 0xBF; // no surrogates
    } else if (lead >= 0xF0 && lead <= 0xF4) {
      n = 4;
      lo = lead == 0xF0 ? 0x90 : 0x80;
      hi = lead == 0xF4 ? 0x8F : 0xBF; // nothing above U+10FFFF
    } else {
      return fail("invalid UTF-8");
    }
    if (s_.size() - i_ < n || b(1) < lo || b(1) > hi) {
      return fail("invalid UTF-8");
    }
    for (size_t k = 2; k < n; k++) {
      if ((b(k) & 0xC0) != 0x80) {
        return fail("invalid UTF-8");
      }
    }
    if (out != nullptr) {
      out->append(s_.substr(i_, n));
    }
    i_ += n;
    return true;
  }

  // A string; `out` (may be null) receives the unescaped UTF-8.
  bool string(std::string* out) {
    if (!accept('"')) {
      return fail("expected a string");
    }
    for (;;) {
      // The plain run up to the next character that needs a closer look.
      const size_t start = i_;
      while (i_ < s_.size() && s_[i_] != '"' && s_[i_] != '\\' && static_cast<uint8_t>(s_[i_]) >= 0x20 &&
             static_cast<uint8_t>(s_[i_]) < 0x80) {
        i_++;
      }
      if (out != nullptr) {
        out->append(s_.substr(start, i_ - start));
      }
      if (i_ >= s_.size()) {
        return fail("unterminated string");
      }
      const char c = s_[i_];
      if (c == '"') {
        i_++;
        return true;
      }
      if (static_cast<uint8_t>(c) < 0x20) {
        return fail("control character in a string");
      }
      if (static_cast<uint8_t>(c) >= 0x80) {
        if (!utf8(out)) {
          return false;
        }
        continue;
      }
      i_++; // the backslash
      if (i_ >= s_.size()) {
        return fail("unterminated string");
      }
      uint32_t cp = 0;
      switch (s_[i_++]) {
      case '"':
        cp = '"';
        break;
      case '\\':
        cp = '\\';
        break;
      case '/':
        cp = '/';
        break;
      case 'b':
        cp = '\b';
        break;
      case 'f':
        cp = '\f';
        break;
      case 'n':
        cp = '\n';
        break;
      case 'r':
        cp = '\r';
        break;
      case 't':
        cp = '\t';
        break;
      case 'u': {
        if (!hex4(cp)) {
          return false;
        }
        if (cp >= 0xDC00 && cp <= 0xDFFF) {
          return fail("unpaired surrogate");
        }
        if (cp >= 0xD800 && cp <= 0xDBFF) {
          // Java would keep a lone surrogate in the string and write '?' for it later;
          // only a proper pair is accepted here.
          uint32_t low = 0;
          if (!accept('\\') || !accept('u')) {
            return fail("unpaired surrogate");
          }
          if (!hex4(low)) {
            return false;
          }
          if (low < 0xDC00 || low > 0xDFFF) {
            return fail("unpaired surrogate");
          }
          cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
        }
        break;
      }
      default:
        i_--;
        return fail("bad escape");
      }
      if (out != nullptr) {
        appendUtf8(*out, cp);
      }
    }
  }

  // -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?
  bool number(JsonMember* out) {
    const size_t start = i_;
    accept('-');
    if (accept('0')) {
      if (i_ < s_.size() && isDigit(s_[i_])) {
        return fail("leading zero in a number");
      }
    } else if (!digits()) {
      return fail("expected a value");
    }
    bool integer = true;
    if (accept('.')) {
      integer = false;
      if (!digits()) {
        return fail("bad number");
      }
    }
    if (i_ < s_.size() && (s_[i_] == 'e' || s_[i_] == 'E')) {
      integer = false;
      i_++;
      if (!accept('+')) {
        accept('-');
      }
      if (!digits()) {
        return fail("bad number");
      }
    }
    if (out != nullptr) {
      out->kind = integer ? JsonKind::Integer : JsonKind::Number;
      if (integer) {
        out->text = std::string(s_.substr(start, i_ - start));
      }
    }
    return true;
  }
  bool digits() {
    const size_t start = i_;
    while (i_ < s_.size() && isDigit(s_[i_])) {
      i_++;
    }
    return i_ != start;
  }

  // Any value. `out` (null inside arrays and objects) receives kind and text. `depth` is
  // the number of arrays and objects around the value, not counting the document itself.
  bool value(int depth, JsonMember* out) {
    skipSpace();
    if (i_ >= s_.size()) {
      return fail("expected a value");
    }
    const auto kind = [&](JsonKind k) {
      if (out != nullptr) {
        out->kind = k;
      }
      return true;
    };
    switch (s_[i_]) {
    case '"':
      return kind(JsonKind::String) && string(out != nullptr ? &out->text : nullptr);
    case 't':
      return word("true") && kind(JsonKind::True);
    case 'f':
      return word("false") && kind(JsonKind::False);
    case 'n':
      return word("null") && kind(JsonKind::Null);
    case '[':
    case '{': {
      const bool object = s_[i_] == '{';
      if (depth >= max_depth_) {
        return fail("nested too deeply");
      }
      i_++;
      kind(object ? JsonKind::Object : JsonKind::Array);
      const char close = object ? '}' : ']';
      skipSpace();
      if (accept(close)) {
        return true;
      }
      for (;;) {
        if (object) {
          skipSpace();
          if (!string(nullptr)) {
            return false;
          }
          skipSpace();
          if (!accept(':')) {
            return fail("expected ':'");
          }
        }
        if (!value(depth + 1, nullptr)) {
          return false;
        }
        skipSpace();
        if (accept(',')) {
          continue;
        }
        if (accept(close)) {
          return true;
        }
        return fail(object ? "expected ',' or '}'" : "expected ',' or ']'");
      }
    }
    default:
      return number(out);
    }
  }

  std::string_view s_;
  size_t i_ = 0;
  const int max_depth_;
  const size_t max_members_;
  std::string error_;
};

// Equal for any two names that Cassandra's rewriting could turn into the same map key,
// directly or by one rewritten name landing on another name that is rewritten later:
// every pair of surrounding quotes removed, then lower-cased.
std::string foldName(std::string_view name) {
  while (isQuoted(name)) {
    name = name.substr(1, name.size() - 2);
  }
  std::string out(name);
  std::transform(out.begin(), out.end(), out.begin(), lower);
  return out;
}

JsonDocument refused(std::string why) {
  JsonDocument d;
  d.error = std::move(why);
  return d;
}

} // namespace

const char* jsonKindName(JsonKind k) {
  static const char* const names[] = {"null", "true", "false", "integer", "number", "string", "array", "object"};
  return static_cast<size_t>(k) < std::size(names) ? names[static_cast<size_t>(k)] : "?";
}

const JsonMember* JsonDocument::find(std::string_view column) const {
  for (const JsonMember& m : members) {
    if (m.column == column) {
      return &m;
    }
  }
  return nullptr;
}

JsonDocument parseJsonDocument(std::string_view text, const JsonLimits& limits) {
  if (text.size() > limits.max_document_bytes) {
    return refused("the document is longer than the limit");
  }
  JsonDocument doc;
  Parser parser(text, limits);
  if (!parser.document(doc.members)) {
    return refused(parser.error());
  }
  std::vector<std::string> folded;
  folded.reserve(doc.members.size());
  for (JsonMember& m : doc.members) {
    const std::string_view raw = m.column;
    if (raw == "\"") {
      return refused("a member is named by a single double quote");
    }
    const bool quoted = isQuoted(raw);
    if (!quoted && !isAscii(raw)) {
      // Cassandra lower-cases with Java's Unicode rules (the Kelvin sign becomes 'k'),
      // which are not reproduced here.
      return refused("a member name with non-ASCII characters is not in double quotes");
    }
    folded.push_back(foldName(raw));
    m.column = quoted ? std::string(raw.substr(1, raw.size() - 2)) : folded.back();
  }
  std::sort(folded.begin(), folded.end());
  const auto dup = std::adjacent_find(folded.begin(), folded.end());
  if (dup != folded.end()) {
    std::string name = dup->substr(0, 64);
    for (char& c : name) {
      if (static_cast<uint8_t>(c) < 0x20) {
        c = '?';
      }
    }
    return refused("more than one member can name column '" + name + "'");
  }
  doc.ok = true;
  return doc;
}

std::optional<Operand> jsonValueAsLiteral(ValueType type, const JsonMember& value) {
  const auto literal = [&](LiteralKind kind, std::string_view text) {
    Operand op;
    op.literal_kind = kind;
    op.text = std::string(text);
    return std::optional<Operand>(std::move(op));
  };
  const std::string_view text = value.text;
  const bool string = value.kind == JsonKind::String;
  switch (type) {
  case ValueType::Ascii:
  case ValueType::Text:
    return string ? literal(LiteralKind::String, text) : std::nullopt;
  case ValueType::TinyInt:
  case ValueType::SmallInt:
  case ValueType::Int:
  case ValueType::BigInt:
  case ValueType::VarInt:
    if (value.kind == JsonKind::Integer) {
      return literal(LiteralKind::Integer, text);
    }
    // Java's number parsers also take '+' and non-ASCII digits, and "" gives the legacy
    // empty value; only plain decimal strings are taken here.
    if (string && !text.empty() && !(text == "-") &&
        std::all_of(text.begin() + (text[0] == '-' ? 1 : 0), text.end(), isDigit)) {
      return literal(LiteralKind::Integer, text);
    }
    return std::nullopt;
  case ValueType::Uuid:
  case ValueType::TimeUuid:
    return string && !text.empty() ? literal(LiteralKind::Uuid, text) : std::nullopt;
  case ValueType::Boolean:
    if (value.kind == JsonKind::True || value.kind == JsonKind::False) {
      return literal(LiteralKind::Boolean, value.kind == JsonKind::True ? "true" : "false");
    }
    // "" would be false in Cassandra; it is not accepted here.
    if (string && (equalsIgnoreCase(text, "true") || equalsIgnoreCase(text, "false"))) {
      return literal(LiteralKind::Boolean, text);
    }
    return std::nullopt;
  case ValueType::Timestamp:
    if (value.kind == JsonKind::Integer) {
      // TimestampType takes a number only when Jackson read it as a Long, that is, when it
      // does not fit an int; smaller numbers are an error on the server.
      if (parseLiteral(ValueType::BigInt, LiteralKind::Integer, text) &&
          !parseLiteral(ValueType::Int, LiteralKind::Integer, text)) {
        return literal(LiteralKind::Integer, text);
      }
      return std::nullopt;
    }
    return string && !text.empty() ? literal(LiteralKind::String, text) : std::nullopt;
  case ValueType::Date:
  case ValueType::Inet:
    return string && !text.empty() ? literal(LiteralKind::String, text) : std::nullopt;
  case ValueType::Blob:
    // BytesType wants the prefix exactly as "0x".
    return string && text.substr(0, 2) == "0x" ? literal(LiteralKind::Hex, text) : std::nullopt;
  case ValueType::Unsupported:
    break;
  }
  return std::nullopt;
}

} // namespace cql::analyzer
