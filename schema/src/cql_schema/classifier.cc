#include "cql_schema/classifier.h"

namespace cql::schema {

namespace {

constexpr std::string_view kSchemaKeyspace = "system_schema";
constexpr std::string_view kVirtualKeyspace = "system_virtual_schema";

Source sourceFromTable(std::string_view table) {
  if (table == "columns") {
    return Source::Columns;
  }
  if (table == "tables") {
    return Source::Tables;
  }
  if (table == "views") {
    return Source::Views;
  }
  if (table == "indexes") {
    return Source::Indexes;
  }
  return Source::None;
}

struct Token {
  enum class Kind : uint8_t { End, Word, QuotedName, String, Marker, Punct, Other, Error };
  Kind kind = Kind::End;
  std::string text; // Word: lower case; QuotedName, String: unescaped content
  char punct = 0;
};

// A lexer for the few token kinds the accepted shapes are made of, following Cassandra's
// Lexer.g for whitespace, comments, quoted names and string literals. Everything it does
// not need to understand becomes Other, which no accepted shape contains.
class Lexer {
public:
  explicit Lexer(std::string_view s) : s_(s) {}

  Token next() {
    Token t;
    if (!skipBlank()) {
      t.kind = Token::Kind::Error;
      return t;
    }
    if (p_ >= s_.size()) {
      return t;
    }
    const char c = s_[p_];
    if (isLetter(c) || c == '_') {
      // Cassandra's IDENT starts with a letter; a leading underscore is not an identifier.
      if (c == '_') {
        t.kind = Token::Kind::Other;
        p_++;
        return t;
      }
      t.kind = Token::Kind::Word;
      while (p_ < s_.size() && (isLetter(s_[p_]) || isDigit(s_[p_]) || s_[p_] == '_')) {
        const char ch = s_[p_++];
        t.text.push_back(ch >= 'A' && ch <= 'Z' ? static_cast<char>(ch - 'A' + 'a') : ch);
      }
      return t;
    }
    if (c == '"' || c == '\'') {
      t.kind = quoted(c, t.text) ? (c == '"' ? Token::Kind::QuotedName : Token::Kind::String)
                                 : Token::Kind::Error;
      // An empty quoted name is not a name.
      if (t.kind == Token::Kind::QuotedName && t.text.empty()) {
        t.kind = Token::Kind::Error;
      }
      return t;
    }
    if (c == '$' && p_ + 1 < s_.size() && s_[p_ + 1] == '$') {
      const size_t end = s_.find("$$", p_ + 2);
      if (end == std::string_view::npos) {
        t.kind = Token::Kind::Error;
        return t;
      }
      t.kind = Token::Kind::String;
      t.text = std::string(s_.substr(p_ + 2, end - p_ - 2));
      p_ = end + 2;
      return t;
    }
    p_++;
    if (c == '?') {
      t.kind = Token::Kind::Marker;
      return t;
    }
    if (c == '*' || c == ',' || c == '.' || c == '=' || c == ';') {
      t.kind = Token::Kind::Punct;
      t.punct = c;
      return t;
    }
    t.kind = Token::Kind::Other;
    return t;
  }

private:
  static bool isLetter(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
  static bool isDigit(char c) { return c >= '0' && c <= '9'; }

  // Skips whitespace and comments. False on an unterminated block comment.
  bool skipBlank() {
    while (p_ < s_.size()) {
      const char c = s_[p_];
      if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
        p_++;
      } else if ((c == '-' && p_ + 1 < s_.size() && s_[p_ + 1] == '-') ||
                 (c == '/' && p_ + 1 < s_.size() && s_[p_ + 1] == '/')) {
        while (p_ < s_.size() && s_[p_] != '\n' && s_[p_] != '\r') {
          p_++;
        }
      } else if (c == '/' && p_ + 1 < s_.size() && s_[p_ + 1] == '*') {
        const size_t end = s_.find("*/", p_ + 2);
        if (end == std::string_view::npos) {
          return false;
        }
        p_ = end + 2;
      } else {
        break;
      }
    }
    return true;
  }
  bool quoted(char q, std::string& out) {
    p_++;
    while (p_ < s_.size()) {
      const char c = s_[p_++];
      if (c != q) {
        out.push_back(c);
      } else if (p_ < s_.size() && s_[p_] == q) {
        out.push_back(q);
        p_++;
      } else {
        return true;
      }
    }
    return false;
  }

  std::string_view s_;
  size_t p_ = 0;
};

bool isName(const Token& t) {
  return t.kind == Token::Kind::Word || t.kind == Token::Kind::QuotedName;
}
bool isPunct(const Token& t, char c) { return t.kind == Token::Kind::Punct && t.punct == c; }
bool isWord(const Token& t, std::string_view w) {
  return t.kind == Token::Kind::Word && t.text == w;
}

Classification classifySelect(Lexer& lex) {
  // Selectors: `*`, or plain column names separated by commas. `FROM` ends the list; a
  // column that is really called "from" would have to be quoted.
  Token t = lex.next();
  if (isPunct(t, '*')) {
    t = lex.next();
  } else {
    for (;;) {
      // JSON and DISTINCT are words followed by another selector without a comma, `AS`
      // aliases likewise, and a function call brings a parenthesis: none of them fits.
      if (!isName(t) || isWord(t, "from")) {
        return {};
      }
      t = lex.next();
      if (!isPunct(t, ',')) {
        break;
      }
      t = lex.next();
    }
  }
  if (!isWord(t, "from")) {
    return {};
  }
  Classification c;
  Token first = lex.next();
  if (!isName(first)) {
    return {};
  }
  t = lex.next();
  if (isPunct(t, '.')) {
    const Token table = lex.next();
    if (!isName(table) || (first.text != kSchemaKeyspace && first.text != kVirtualKeyspace)) {
      return {};
    }
    c.qualified = true;
    c.is_virtual = first.text == kVirtualKeyspace;
    c.source = sourceFromTable(table.text);
    t = lex.next();
  } else {
    c.source = sourceFromTable(first.text);
  }
  if (c.source == Source::None || (c.is_virtual && c.source != Source::Columns &&
                                   c.source != Source::Tables)) {
    return {};
  }
  if (isWord(t, "where")) {
    const std::string_view name_column = c.source == Source::Views ? "view_name" : "table_name";
    uint16_t markers = 0;
    for (;;) {
      const Token column = lex.next();
      FilterTerm* term = nullptr;
      if (isName(column) && column.text == "keyspace_name") {
        term = &c.keyspace;
      } else if (isName(column) && column.text == name_column) {
        term = &c.name;
      }
      if (!term || term->kind != FilterTerm::Kind::None || !isPunct(lex.next(), '=')) {
        return {};
      }
      Token value = lex.next();
      if (value.kind == Token::Kind::String) {
        term->kind = FilterTerm::Kind::Literal;
        term->literal = std::move(value.text);
      } else if (value.kind == Token::Kind::Marker) {
        term->kind = FilterTerm::Kind::Marker;
        term->marker = markers++;
      } else {
        return {};
      }
      t = lex.next();
      if (!isWord(t, "and")) {
        break;
      }
    }
    // table_name alone would need ALLOW FILTERING, which is not accepted.
    if (c.keyspace.kind == FilterTerm::Kind::None) {
      return {};
    }
  }
  if (isPunct(t, ';')) {
    t = lex.next();
  }
  if (t.kind != Token::Kind::End) {
    return {};
  }
  c.kind = Classification::Kind::SchemaRead;
  return c;
}

} // namespace

Source sourceFromMetadata(std::string_view keyspace, std::string_view table, bool& is_virtual) {
  if (keyspace == kSchemaKeyspace) {
    is_virtual = false;
    return sourceFromTable(table);
  }
  if (keyspace == kVirtualKeyspace) {
    is_virtual = true;
    const Source s = sourceFromTable(table);
    return s == Source::Columns || s == Source::Tables ? s : Source::None;
  }
  return Source::None;
}

Classification classifyStatement(std::string_view cql) {
  Lexer lex(cql);
  const Token first = lex.next();
  if (first.kind != Token::Kind::Word) {
    return {};
  }
  if (first.text == "select") {
    return classifySelect(lex);
  }
  if (first.text == "create" || first.text == "alter" || first.text == "drop") {
    Classification c;
    c.kind = Classification::Kind::Ddl;
    return c;
  }
  return {};
}

} // namespace cql::schema
