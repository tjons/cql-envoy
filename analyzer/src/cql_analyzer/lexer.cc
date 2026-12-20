#include "cql_analyzer/lexer.h"

#include <algorithm>
#include <cstring>

namespace cql::analyzer {
namespace {

bool isDigit(char c) { return c >= '0' && c <= '9'; }
bool isLetter(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
bool isHex(char c) {
  return isDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}
bool isIdentChar(char c) { return isLetter(c) || isDigit(c) || c == '_'; }
char lower(char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; }

struct KwEntry {
  const char* text;
  Kw kw;
};
// Sorted by text (checked by a test through keyword lookups).
constexpr KwEntry kKeywords[] = {
    {"add", Kw::Add},
    {"aggregate", Kw::Aggregate},
    {"all", Kw::All},
    {"allow", Kw::Allow},
    {"alter", Kw::Alter},
    {"and", Kw::And},
    {"ann", Kw::Ann},
    {"apply", Kw::Apply},
    {"as", Kw::As},
    {"asc", Kw::Asc},
    {"authorize", Kw::Authorize},
    {"batch", Kw::Batch},
    {"begin", Kw::Begin},
    {"by", Kw::By},
    {"cast", Kw::Cast},
    {"columnfamilies", Kw::Tables},
    {"columnfamily", Kw::ColumnFamily},
    {"contains", Kw::Contains},
    {"count", Kw::Count},
    {"counter", Kw::Counter},
    {"create", Kw::Create},
    {"custom", Kw::Custom},
    {"default", Kw::Default},
    {"delete", Kw::Delete},
    {"desc", Kw::Desc},
    {"describe", Kw::Describe},
    {"distinct", Kw::Distinct},
    {"drop", Kw::Drop},
    {"entries", Kw::Entries},
    {"execute", Kw::Execute},
    {"exists", Kw::Exists},
    {"filtering", Kw::Filtering},
    {"from", Kw::From},
    {"full", Kw::Full},
    {"function", Kw::Function},
    {"functions", Kw::Functions},
    {"grant", Kw::Grant},
    {"group", Kw::Group},
    {"identity", Kw::Identity},
    {"if", Kw::If},
    {"in", Kw::In},
    {"index", Kw::Index},
    {"infinity", Kw::Infinity},
    {"insert", Kw::Insert},
    {"into", Kw::Into},
    {"is", Kw::Is},
    {"json", Kw::Json},
    {"key", Kw::Key},
    {"keyspace", Kw::Keyspace},
    {"keyspaces", Kw::Keyspaces},
    {"like", Kw::Like},
    {"limit", Kw::Limit},
    {"list", Kw::List},
    {"materialized", Kw::Materialized},
    {"mbean", Kw::MBean},
    {"mbeans", Kw::MBeans},
    {"modify", Kw::Modify},
    {"nan", Kw::Nan},
    {"norecursive", Kw::NoRecursive},
    {"not", Kw::Not},
    {"null", Kw::Null},
    {"of", Kw::Of},
    {"on", Kw::On},
    {"or", Kw::Or},
    {"order", Kw::Order},
    {"partition", Kw::Partition},
    {"per", Kw::Per},
    {"primary", Kw::Primary},
    {"rename", Kw::Rename},
    {"replace", Kw::Replace},
    {"revoke", Kw::Revoke},
    {"role", Kw::Role},
    {"roles", Kw::Roles},
    {"schema", Kw::Schema},
    {"select", Kw::Select},
    {"set", Kw::Set},
    {"table", Kw::ColumnFamily},
    {"tables", Kw::Tables},
    {"timestamp", Kw::Timestamp},
    {"to", Kw::To},
    {"token", Kw::Token},
    {"trigger", Kw::Trigger},
    {"truncate", Kw::Truncate},
    {"ttl", Kw::Ttl},
    {"type", Kw::Type},
    {"unlogged", Kw::Unlogged},
    {"unset", Kw::Unset},
    {"update", Kw::Update},
    {"use", Kw::Use},
    {"user", Kw::User},
    {"users", Kw::Users},
    {"using", Kw::Using},
    {"values", Kw::Values},
    {"view", Kw::View},
    {"where", Kw::Where},
    {"with", Kw::With},
};
constexpr size_t kMaxKeywordLength = 14;

Kw lookupKeyword(std::string_view word) {
  if (word.size() > kMaxKeywordLength) {
    return Kw::None;
  }
  char buf[kMaxKeywordLength + 1];
  for (size_t i = 0; i < word.size(); i++) {
    buf[i] = lower(word[i]);
  }
  buf[word.size()] = 0;
  const auto* end = std::end(kKeywords);
  const auto* it = std::lower_bound(std::begin(kKeywords), end, buf,
                                    [](const KwEntry& e, const char* w) {
                                      return std::strcmp(e.text, w) < 0;
                                    });
  return (it != end && std::strcmp(it->text, buf) == 0) ? it->kw : Kw::None;
}

bool equalsIgnoreCase(std::string_view a, std::string_view lower_b) {
  if (a.size() != lower_b.size()) {
    return false;
  }
  for (size_t i = 0; i < a.size(); i++) {
    if (lower(a[i]) != lower_b[i]) {
      return false;
    }
  }
  return true;
}

class Lexer {
public:
  Lexer(std::string_view src, std::vector<Token>& out) : s_(src), n_(src.size()), out_(out) {}

  void run() {
    while (step()) {
    }
  }

private:
  char at(size_t i) const { return i < n_ ? s_[i] : '\0'; }

  void emit(Tok kind, size_t start, size_t end, Kw kw = Kw::None) {
    out_.push_back({kind, kw, static_cast<uint32_t>(start), static_cast<uint32_t>(end - start)});
    p_ = end;
  }
  bool error() {
    out_.push_back({Tok::Error, Kw::None, static_cast<uint32_t>(p_), 0});
    return false;
  }
  // A literal that runs straight into identifier characters ("1abc", "0x1g") is something
  // Cassandra would split into two tokens. No valid statement needs that, so refuse it.
  bool emitUnlessGlued(Tok kind, size_t start, size_t end) {
    if (end < n_ && (isIdentChar(s_[end]) || static_cast<unsigned char>(s_[end]) >= 0x80)) {
      return error();
    }
    emit(kind, start, end);
    return true;
  }

  // 8-4-4-4-12 hex digits at `i`.
  bool uuidAt(size_t i) const {
    if (n_ - i < 36) {
      return false;
    }
    static constexpr int groups[] = {8, 4, 4, 4, 12};
    size_t q = i;
    for (int g = 0; g < 5; g++) {
      for (int k = 0; k < groups[g]; k++) {
        if (!isHex(s_[q++])) {
          return false;
        }
      }
      if (g < 4 && s_[q++] != '-') {
        return false;
      }
    }
    return true;
  }

  // Length of a duration unit at `i`, or 0.
  size_t unitAt(size_t i) const {
    const char a = lower(at(i)), b = lower(at(i + 1));
    if ((a == 'm' && (b == 'o' || b == 's')) || (a == 'u' && b == 's') || (a == 'n' && b == 's')) {
      return 2;
    }
    if (static_cast<unsigned char>(at(i)) == 0xC2 && static_cast<unsigned char>(at(i + 1)) == 0xB5 &&
        lower(at(i + 2)) == 's') {
      return 3; // micro sign + s
    }
    if (a == 'y' || a == 'w' || a == 'd' || a == 'h' || a == 'm' || a == 's') {
      return 1;
    }
    return 0;
  }

  // At a digit, or at '-' followed by a digit.
  bool number() {
    const size_t start = p_;
    size_t q = p_;
    const bool negative = s_[q] == '-';
    if (negative) {
      q++;
    }
    if (!negative && uuidAt(q)) {
      return emitUnlessGlued(Tok::Uuid, start, q + 36);
    }
    if (!negative && s_[q] == '0' && (at(q + 1) == 'x' || at(q + 1) == 'X')) {
      q += 2;
      while (q < n_ && isHex(s_[q])) {
        q++;
      }
      return emitUnlessGlued(Tok::Hex, start, q);
    }
    while (q < n_ && isDigit(s_[q])) {
      q++;
    }
    auto exponentAt = [&](size_t i) -> size_t { // length of [eE][+-]?[0-9]+ at i, or 0
      if (at(i) != 'e' && at(i) != 'E') {
        return 0;
      }
      size_t j = i + 1;
      if (at(j) == '+' || at(j) == '-') {
        j++;
      }
      const size_t digits = j;
      while (j < n_ && isDigit(s_[j])) {
        j++;
      }
      return j > digits ? j - i : 0;
    };
    if (at(q) == '.') {
      if (at(q + 1) == '.') {
        emit(Tok::Integer, start, q); // "1..2": integer, then a range
        return true;
      }
      q++;
      while (q < n_ && isDigit(s_[q])) {
        q++;
      }
      q += exponentAt(q);
      return emitUnlessGlued(Tok::Float, start, q);
    }
    if (const size_t e = exponentAt(q)) {
      return emitUnlessGlued(Tok::Float, start, q + e);
    }
    if (unitAt(q) != 0) {
      // -?digits unit (digits unit)*
      for (;;) {
        const size_t u = unitAt(q);
        if (u == 0) {
          return error();
        }
        q += u;
        if (!(q < n_ && isDigit(s_[q]))) {
          break;
        }
        while (q < n_ && isDigit(s_[q])) {
          q++;
        }
      }
      return emitUnlessGlued(Tok::Duration, start, q);
    }
    return emitUnlessGlued(Tok::Integer, start, q);
  }

  bool word() {
    const size_t start = p_;
    if (isHex(s_[start]) && uuidAt(start)) {
      return emitUnlessGlued(Tok::Uuid, start, start + 36);
    }
    size_t q = start;
    while (q < n_ && isIdentChar(s_[q])) {
      q++;
    }
    if (q < n_ && static_cast<unsigned char>(s_[q]) >= 0x80) {
      return error();
    }
    const std::string_view text = s_.substr(start, q - start);
    if (text == "expr" && at(q) == '(') {
      emit(Tok::ExprOpen, start, q + 1);
      return true;
    }
    if (equalsIgnoreCase(text, "true") || equalsIgnoreCase(text, "false")) {
      emit(Tok::Boolean, start, q);
      return true;
    }
    emit(Tok::Word, start, q, lookupKeyword(text));
    return true;
  }

  // '-' followed by NAN or INFINITY is one token in Cassandra.
  bool negativeSpecialFloat() {
    size_t q = p_ + 1;
    while (q < n_ && isIdentChar(s_[q])) {
      q++;
    }
    const std::string_view text = s_.substr(p_ + 1, q - p_ - 1);
    if (equalsIgnoreCase(text, "nan") || equalsIgnoreCase(text, "infinity")) {
      emit(Tok::Float, p_, q);
      return true;
    }
    return false;
  }

  bool step() {
    // Whitespace and comments.
    for (;;) {
      if (p_ >= n_) {
        out_.push_back({Tok::End, Kw::None, static_cast<uint32_t>(n_), 0});
        return false;
      }
      const char c = s_[p_];
      if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
        p_++;
      } else if ((c == '-' && at(p_ + 1) == '-') || (c == '/' && at(p_ + 1) == '/')) {
        // Line comment. Cassandra's rule needs the terminating newline, so a comment that
        // runs to the end of the input is an error there, and here.
        size_t q = p_ + 2;
        while (q < n_ && s_[q] != '\n' && s_[q] != '\r') {
          q++;
        }
        if (q >= n_) {
          return error();
        }
        p_ = q + 1;
      } else if (c == '/' && at(p_ + 1) == '*') {
        const size_t close = s_.find("*/", p_ + 2);
        if (close == std::string_view::npos) {
          return error();
        }
        p_ = close + 2;
      } else {
        break;
      }
    }

    const size_t start = p_;
    const char c = s_[p_];
    if (isDigit(c)) {
      return number();
    }
    if (isLetter(c)) {
      return word();
    }
    switch (c) {
    case '\'': {
      size_t q = start + 1;
      for (;;) {
        if (q >= n_) {
          return error();
        }
        if (s_[q] == '\'') {
          if (at(q + 1) == '\'') {
            q += 2;
            continue;
          }
          break;
        }
        q++;
      }
      emit(Tok::String, start, q + 1);
      return true;
    }
    case '$': {
      if (at(start + 1) != '$') {
        return error();
      }
      const size_t close = s_.find("$$", start + 2);
      if (close == std::string_view::npos) {
        return error();
      }
      emit(Tok::String, start, close + 2);
      return true;
    }
    case '"': {
      if (at(start + 1) == '"') {
        // `""` is the empty name. `"""...` could also be read as a name that starts with
        // an escaped quote; which reading Cassandra's generated lexer takes is not
        // something to guess at, so refuse it.
        if (at(start + 2) == '"') {
          return error();
        }
        emit(Tok::EmptyQuotedName, start, start + 2);
        return true;
      }
      size_t q = start + 1;
      for (;;) {
        if (q >= n_) {
          return error();
        }
        if (s_[q] == '"') {
          if (at(q + 1) == '"') {
            q += 2;
            continue;
          }
          break;
        }
        q++;
      }
      emit(Tok::QuotedName, start, q + 1);
      return true;
    }
    case '?':
      emit(Tok::QMark, start, start + 1);
      return true;
    case '(':
      emit(Tok::LParen, start, start + 1);
      return true;
    case ')':
      emit(Tok::RParen, start, start + 1);
      return true;
    case '[':
      emit(Tok::LBracket, start, start + 1);
      return true;
    case ']':
      emit(Tok::RBracket, start, start + 1);
      return true;
    case '{':
      emit(Tok::LBrace, start, start + 1);
      return true;
    case '}':
      emit(Tok::RBrace, start, start + 1);
      return true;
    case ',':
      emit(Tok::Comma, start, start + 1);
      return true;
    case ';':
      emit(Tok::Semicolon, start, start + 1);
      return true;
    case ':':
      emit(Tok::Colon, start, start + 1);
      return true;
    case '.':
      if (at(start + 1) == '.') {
        emit(Tok::Range, start, start + 2);
      } else {
        emit(Tok::Dot, start, start + 1);
      }
      return true;
    case '=':
      emit(Tok::Eq, start, start + 1);
      return true;
    case '<':
      if (at(start + 1) == '=') {
        emit(Tok::Le, start, start + 2);
      } else {
        emit(Tok::Lt, start, start + 1);
      }
      return true;
    case '>':
      if (at(start + 1) == '=') {
        emit(Tok::Ge, start, start + 2);
      } else {
        emit(Tok::Gt, start, start + 1);
      }
      return true;
    case '!':
      if (at(start + 1) == '=') {
        emit(Tok::Ne, start, start + 2);
        return true;
      }
      return error();
    case '+':
      if (at(start + 1) == '=') {
        emit(Tok::PlusEq, start, start + 2);
      } else {
        emit(Tok::Plus, start, start + 1);
      }
      return true;
    case '-':
      if (isDigit(at(start + 1))) {
        return number();
      }
      if (at(start + 1) == '=') {
        emit(Tok::MinusEq, start, start + 2);
        return true;
      }
      if (isLetter(at(start + 1)) && negativeSpecialFloat()) {
        return true;
      }
      emit(Tok::Minus, start, start + 1);
      return true;
    case '*':
      emit(Tok::Star, start, start + 1);
      return true;
    case '/':
      emit(Tok::Slash, start, start + 1);
      return true;
    case '%':
      emit(Tok::Percent, start, start + 1);
      return true;
    default:
      return error();
    }
  }

  std::string_view s_;
  size_t n_;
  size_t p_ = 0;
  std::vector<Token>& out_;
};

} // namespace

void tokenize(std::string_view src, std::vector<Token>& out) {
  out.clear();
  Lexer(src, out).run();
}

std::string identifierText(std::string_view src, const Token& t) {
  const std::string_view raw = rawText(src, t);
  std::string out;
  if (t.kind == Tok::QuotedName) {
    out.reserve(raw.size());
    for (size_t i = 1; i + 1 < raw.size(); i++) {
      out.push_back(raw[i]);
      if (raw[i] == '"') {
        i++; // skip the second quote of an escaped pair
      }
    }
  } else if (t.kind == Tok::Word) {
    out.resize(raw.size());
    for (size_t i = 0; i < raw.size(); i++) {
      out[i] = lower(raw[i]);
    }
  }
  return out;
}

std::string stringText(std::string_view src, const Token& t) {
  const std::string_view raw = rawText(src, t);
  std::string out;
  if (t.kind != Tok::String || raw.size() < 2) {
    return out;
  }
  if (raw[0] == '$') {
    return std::string(raw.substr(2, raw.size() - 4));
  }
  out.reserve(raw.size());
  for (size_t i = 1; i + 1 < raw.size(); i++) {
    out.push_back(raw[i]);
    if (raw[i] == '\'') {
      i++;
    }
  }
  return out;
}

} // namespace cql::analyzer
