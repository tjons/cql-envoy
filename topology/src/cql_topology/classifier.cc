#include "cql_topology/classifier.h"

#include <string>

namespace cql::topology {

namespace {

bool isSpace(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'; }
bool isIdentStart(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'; }
bool isIdentChar(char c) { return isIdentStart(c) || (c >= '0' && c <= '9'); }
char lower(char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; }

// Case-insensitive compare of an unquoted word with a lower-case keyword.
bool wordIs(std::string_view word, std::string_view keyword) {
  if (word.size() != keyword.size()) {
    return false;
  }
  for (size_t i = 0; i < word.size(); i++) {
    if (lower(word[i]) != keyword[i]) {
      return false;
    }
  }
  return true;
}

enum class Tok : uint8_t { End, Word, Quoted, Dot, Other, Bad };

class Lexer {
public:
  explicit Lexer(std::string_view s) : s_(s) {}

  // Next token. For Word, `text` is the raw word; for Quoted, the raw text between the
  // outer quotes (doubled quotes not yet collapsed).
  Tok next(std::string_view& text) {
    skipBlank();
    if (bad_) {
      return Tok::Bad;
    }
    if (p_ >= s_.size()) {
      return Tok::End;
    }
    const char c = s_[p_];
    if (isIdentStart(c)) {
      const size_t b = p_;
      while (p_ < s_.size() && isIdentChar(s_[p_])) {
        p_++;
      }
      text = s_.substr(b, p_ - b);
      return Tok::Word;
    }
    if (c == '"') {
      return quoted('"', text) ? Tok::Quoted : Tok::Bad;
    }
    if (c == '\'') {
      return quoted('\'', text) ? Tok::Other : Tok::Bad;
    }
    if (c == '$' && p_ + 1 < s_.size() && s_[p_ + 1] == '$') {
      const size_t e = s_.find("$$", p_ + 2);
      if (e == std::string_view::npos) {
        return Tok::Bad;
      }
      p_ = e + 2;
      return Tok::Other;
    }
    if (c == '.') {
      p_++;
      return Tok::Dot;
    }
    if (c >= '0' && c <= '9') {
      // A number, including forms like 1.5e3 or a uuid; its dots are not name separators.
      while (p_ < s_.size() && (isIdentChar(s_[p_]) || s_[p_] == '.' || s_[p_] == '-')) {
        p_++;
      }
      return Tok::Other;
    }
    p_++;
    return Tok::Other;
  }

private:
  void skipBlank() {
    while (p_ < s_.size()) {
      const char c = s_[p_];
      if (isSpace(c)) {
        p_++;
      } else if (c == '-' && p_ + 1 < s_.size() && s_[p_ + 1] == '-') {
        skipLine();
      } else if (c == '/' && p_ + 1 < s_.size() && s_[p_ + 1] == '/') {
        skipLine();
      } else if (c == '/' && p_ + 1 < s_.size() && s_[p_ + 1] == '*') {
        const size_t e = s_.find("*/", p_ + 2);
        if (e == std::string_view::npos) {
          bad_ = true;
          return;
        }
        p_ = e + 2;
      } else {
        return;
      }
    }
  }
  void skipLine() {
    while (p_ < s_.size() && s_[p_] != '\n') {
      p_++;
    }
  }
  // Consumes a quoted run in which the quote character is escaped by doubling it.
  bool quoted(char q, std::string_view& text) {
    const size_t b = ++p_;
    while (p_ < s_.size()) {
      if (s_[p_] == q) {
        if (p_ + 1 < s_.size() && s_[p_ + 1] == q) {
          p_ += 2;
          continue;
        }
        text = s_.substr(b, p_ - b);
        p_++;
        return true;
      }
      p_++;
    }
    return false;
  }

  std::string_view s_;
  size_t p_ = 0;
  bool bad_ = false;
};

// Compares an identifier token with a lower-case name. Unquoted identifiers fold to lower
// case; quoted ones compare exactly, with "" standing for one quote.
bool identIs(Tok kind, std::string_view text, std::string_view name) {
  if (kind == Tok::Word) {
    return wordIs(text, name);
  }
  // No name of interest contains a quote, so any doubled quote is a mismatch.
  return text == name;
}

Table tableByName(Tok kind, std::string_view text) {
  if (identIs(kind, text, "local")) {
    return Table::Local;
  }
  if (identIs(kind, text, "peers")) {
    return Table::Peers;
  }
  if (identIs(kind, text, "peers_v2")) {
    return Table::PeersV2;
  }
  return Table::None;
}

} // namespace

const char* tableName(Table t) {
  switch (t) {
  case Table::Local:
    return "system.local";
  case Table::Peers:
    return "system.peers";
  case Table::PeersV2:
    return "system.peers_v2";
  case Table::None:
    break;
  }
  return "none";
}

Table tableFromMetadata(std::string_view keyspace, std::string_view table) {
  if (keyspace != "system") {
    return Table::None;
  }
  if (table == "local") {
    return Table::Local;
  }
  if (table == "peers") {
    return Table::Peers;
  }
  if (table == "peers_v2") {
    return Table::PeersV2;
  }
  return Table::None;
}

Classification classifyStatement(std::string_view cql) {
  Lexer lex(cql);
  std::string_view text;
  Tok t = lex.next(text);
  if (t != Tok::Word || !wordIs(text, "select")) {
    return {};
  }
  // CQL has no subqueries and FROM is a reserved word, so the first bare FROM is the one.
  for (;;) {
    t = lex.next(text);
    if (t == Tok::End || t == Tok::Bad) {
      return {};
    }
    if (t == Tok::Word && wordIs(text, "from")) {
      break;
    }
  }
  std::string_view first;
  const Tok first_kind = lex.next(first);
  if (first_kind != Tok::Word && first_kind != Tok::Quoted) {
    return {};
  }
  std::string_view second;
  const Tok after = lex.next(second);
  if (after != Tok::Dot) {
    const Table bare = tableByName(first_kind, first);
    return {bare, false, bare != Table::None && after == Tok::Word && wordIs(second, "where")};
  }
  const Tok second_kind = lex.next(second);
  if (second_kind != Tok::Word && second_kind != Tok::Quoted) {
    return {};
  }
  if (!identIs(first_kind, first, "system")) {
    return {};
  }
  const Table table = tableByName(second_kind, second);
  if (table == Table::None) {
    return {};
  }
  std::string_view next;
  const bool restricted = lex.next(next) == Tok::Word && wordIs(next, "where");
  return {table, true, restricted};
}

} // namespace cql::topology
