// Recursive-descent parser for the statements described in analysis.h, written against
// Cassandra 5.0's src/antlr/Parser.g. Rule names in comments refer to that grammar.
#include <cstdio>

#include "cql_analyzer/analysis.h"
#include "cql_analyzer/lexer.h"

namespace cql::analyzer {
namespace {

// Cassandra refuses statements with more bind markers than fit a [short].
constexpr uint32_t kMaxMarkers = 65535;

struct TermResult {
  enum Kind : uint8_t { Literal, Marker, Other } kind = Other;
  Operand op;
};

class Parser {
public:
  Parser(std::string_view src, const Limits& limits) : src_(src), limits_(limits) {}

  Analysis run() {
    Analysis a;
    if (src_.size() > limits_.max_statement_bytes) {
      a.error = "statement longer than max_statement_bytes";
      return a;
    }
    tokenize(src_, toks_);
    const bool ok = topLevel(a) && !failed_;
    if (ok) {
      a.parseable = true;
      a.marker_count = markers_;
      a.statement_count = static_cast<uint32_t>(a.children.size());
      a.batch_targets_complete = true;
      for (const Statement& s : a) {
        a.conditional = a.conditional || s.conditional;
      }
      return a;
    }
    // Fail closed: keep only what identifies the target.
    a.parseable = false;
    a.error = error_.empty() ? "syntax error" : error_;
    a.marker_count = 0;
    a.conditional = false;
    a.batch_targets_complete = false;
    strip(a.statement);
    if (!a.children.empty() && !a.children.back().target_known) {
      a.children.pop_back();
    }
    for (Statement& s : a.children) {
      strip(s);
    }
    a.statement_count = static_cast<uint32_t>(a.children.size());
    return a;
  }

private:
  // ---- plumbing ----

  static void strip(Statement& s) {
    Statement keep;
    keep.kind = s.kind;
    if (s.target_known) {
      keep.target_known = true;
      keep.keyspace = std::move(s.keyspace);
      keep.table = std::move(s.table);
      keep.object = std::move(s.object);
    }
    s = std::move(keep);
  }

  const Token& peek(size_t k = 0) const {
    const size_t i = pos_ + k;
    return i < toks_.size() ? toks_[i] : toks_.back();
  }
  void advance() {
    if (pos_ + 1 < toks_.size()) {
      pos_++;
    }
  }
  bool fail(const char* what) {
    if (!failed_) {
      failed_ = true;
      const Token& t = peek();
      char buf[160];
      if (t.kind == Tok::Error) {
        std::snprintf(buf, sizeof buf, "lexical error at offset %u", t.offset);
      } else {
        std::snprintf(buf, sizeof buf, "%s at offset %u", what, t.offset);
      }
      error_ = buf;
    }
    return false;
  }
  bool is(Tok k, size_t ahead = 0) const { return peek(ahead).kind == k; }
  bool isKw(Kw k, size_t ahead = 0) const {
    const Token& t = peek(ahead);
    return t.kind == Tok::Word && t.kw == k;
  }
  bool accept(Tok k) {
    if (is(k)) {
      advance();
      return true;
    }
    return false;
  }
  bool acceptKw(Kw k) {
    if (isKw(k)) {
      advance();
      return true;
    }
    return false;
  }
  bool expect(Tok k, const char* what) { return accept(k) || fail(what); }
  bool expectKw(Kw k, const char* what) { return acceptKw(k) || fail(what); }

  struct Depth {
    explicit Depth(Parser& p) : p_(p), ok(++p.depth_ <= p.limits_.max_depth) {}
    ~Depth() { p_.depth_--; }
    Parser& p_;
    bool ok;
  };

  // ---- identifiers ----

  // IDENT | QUOTED_NAME | unreserved_keyword
  static bool isName(const Token& t) {
    return t.kind == Tok::QuotedName || (t.kind == Tok::Word && !isReserved(t.kw));
  }
  // cident: also the empty quoted name
  static bool isColumnName(const Token& t) { return isName(t) || t.kind == Tok::EmptyQuotedName; }

  bool name(std::string& out, const char* what) {
    if (!isName(peek())) {
      return fail(what);
    }
    out = identifierText(src_, peek());
    advance();
    return true;
  }
  bool columnName(std::string& out) {
    if (!isColumnName(peek())) {
      return fail("expected a column name");
    }
    out = identifierText(src_, peek());
    advance();
    return true;
  }
  // (ksName '.')? name
  bool qualifiedName(std::optional<std::string>& keyspace, std::string& out, const char* what) {
    std::string first;
    if (!name(first, what)) {
      return false;
    }
    if (accept(Tok::Dot)) {
      keyspace = std::move(first);
      return name(out, what);
    }
    out = std::move(first);
    return true;
  }
  bool tableName(Statement& s) { return qualifiedName(s.keyspace, s.table, "expected a table name"); }

  // ---- bind markers ----

  bool newMarker(uint16_t& index) {
    if (markers_ >= kMaxMarkers) {
      return fail("too many bind markers");
    }
    index = static_cast<uint16_t>(markers_++);
    return true;
  }
  static bool isMarkerStart(const Token& t) { return t.kind == Tok::QMark || t.kind == Tok::Colon; }
  // QMARK | ':' noncol_ident
  bool marker(Operand& op) {
    op = Operand{};
    op.is_marker = true;
    if (accept(Tok::QMark)) {
      return newMarker(op.marker_index);
    }
    if (!expect(Tok::Colon, "expected a bind marker")) {
      return false;
    }
    return name(op.marker_name, "expected a bind marker name") && newMarker(op.marker_index);
  }
  // intValue: INTEGER | marker
  bool intValue() {
    if (accept(Tok::Integer)) {
      return true;
    }
    Operand op;
    return isMarkerStart(peek()) ? marker(op) : fail("expected an integer or a bind marker");
  }

  // ---- types (comparatorType), only to find where they end ----

  // Never reports an error itself: callers either fail or back off and try something else.
  bool typeSpec(int depth = 0) {
    if (depth > limits_.max_depth) {
      return false;
    }
    if (accept(Tok::String)) {
      return true; // custom type
    }
    if (!isName(peek())) {
      return false;
    }
    advance();
    if (is(Tok::Dot)) {
      advance();
      if (!isName(peek())) {
        return false;
      }
      advance();
    }
    if (accept(Tok::Lt)) {
      for (;;) {
        if (!accept(Tok::Integer) && !typeSpec(depth + 1)) { // vector<float, 3>
          return false;
        }
        if (!accept(Tok::Comma)) {
          break;
        }
      }
      if (!accept(Tok::Gt)) {
        return false;
      }
    }
    return true;
  }

  // ---- terms ----

  static bool startsSimpleTerm(const Token& t) {
    switch (t.kind) {
    case Tok::String:
    case Tok::Integer:
    case Tok::Float:
    case Tok::Boolean:
    case Tok::Duration:
    case Tok::Uuid:
    case Tok::Hex:
    case Tok::QMark:
    case Tok::Colon:
    case Tok::LBracket:
    case Tok::LBrace:
    case Tok::LParen:
    case Tok::QuotedName:
      return true;
    case Tok::Word:
      return !isReserved(t.kw) || t.kw == Kw::Null || t.kw == Kw::Nan || t.kw == Kw::Infinity ||
             t.kw == Kw::Token;
    default:
      return false;
    }
  }

  void literal(TermResult& r, LiteralKind kind) {
    r.kind = TermResult::Literal;
    r.op = Operand{};
    r.op.literal_kind = kind;
    r.op.text = kind == LiteralKind::String ? stringText(src_, peek())
                                            : std::string(rawText(src_, peek()));
    advance();
  }

  // term (',' term)* up to, and including, `close`.
  bool termList(Tok close) {
    for (;;) {
      TermResult tmp;
      if (!term(tmp)) {
        return false;
      }
      if (accept(Tok::Comma)) {
        continue;
      }
      return expect(close, "expected ',' or a closing bracket");
    }
  }

  // term / termAddition. With stop_at_plus_column, a '+' followed by a column name is left
  // for the caller (UPDATE ... SET l = [1] + l).
  bool term(TermResult& r, bool stop_at_plus_column = false) {
    Depth d(*this);
    if (!d.ok) {
      return fail("expression nested too deeply");
    }
    if (!termMultiplication(r)) {
      return false;
    }
    while (is(Tok::Plus) || is(Tok::Minus)) {
      if (stop_at_plus_column && is(Tok::Plus) && isColumnName(peek(1)) && !is(Tok::LParen, 2) &&
          !is(Tok::Dot, 2)) {
        break;
      }
      advance();
      TermResult rhs;
      if (!termMultiplication(rhs)) {
        return false;
      }
      r = TermResult{};
    }
    return true;
  }
  bool termMultiplication(TermResult& r) {
    if (!termGroup(r)) {
      return false;
    }
    while (is(Tok::Star) || is(Tok::Slash) || is(Tok::Percent)) {
      advance();
      TermResult rhs;
      if (!termGroup(rhs)) {
        return false;
      }
      r = TermResult{};
    }
    return true;
  }
  bool termGroup(TermResult& r) {
    if (accept(Tok::Minus)) {
      if (!simpleTerm(r)) {
        return false;
      }
      r = TermResult{};
      return true;
    }
    return simpleTerm(r);
  }

  bool simpleTerm(TermResult& r) {
    Depth d(*this);
    if (!d.ok) {
      return fail("expression nested too deeply");
    }
    r = TermResult{};
    const Token& t = peek();
    switch (t.kind) {
    case Tok::String:
      literal(r, LiteralKind::String);
      return true;
    case Tok::Integer:
      literal(r, LiteralKind::Integer);
      return true;
    case Tok::Float:
      literal(r, LiteralKind::Float);
      return true;
    case Tok::Boolean:
      literal(r, LiteralKind::Boolean);
      return true;
    case Tok::Duration:
      literal(r, LiteralKind::Duration);
      return true;
    case Tok::Uuid:
      literal(r, LiteralKind::Uuid);
      return true;
    case Tok::Hex:
      literal(r, LiteralKind::Hex);
      return true;
    case Tok::QMark:
    case Tok::Colon:
      r.kind = TermResult::Marker;
      return marker(r.op);
    case Tok::LBracket: // listLiteral
      advance();
      return accept(Tok::RBracket) || termList(Tok::RBracket);
    case Tok::LBrace:
      return braceLiteral();
    case Tok::LParen:
      return parenthesized();
    case Tok::QuotedName:
      return functionCall();
    case Tok::Word:
      if (t.kw == Kw::Null) {
        advance();
        return true;
      }
      if (t.kw == Kw::Nan || t.kw == Kw::Infinity) {
        literal(r, LiteralKind::Float);
        return true;
      }
      if (t.kw == Kw::Cast && is(Tok::LParen, 1)) { // CAST '(' simpleTerm AS native_type ')'
        advance();
        advance();
        TermResult inner;
        return simpleTerm(inner) && expectKw(Kw::As, "expected AS") &&
               (typeSpec() || fail("expected a type")) && expect(Tok::RParen, "expected ')'");
      }
      if (!isReserved(t.kw) || t.kw == Kw::Token) {
        return functionCall();
      }
      return fail("expected a value");
    default:
      return fail("expected a value");
    }
  }

  // function: functionName '(' (term (',' term)*)? ')'
  bool functionCall() {
    advance(); // name, checked by the caller
    if (accept(Tok::Dot)) {
      if (!isName(peek()) && !isKw(Kw::Token)) {
        return fail("expected a function name");
      }
      advance();
    }
    if (!expect(Tok::LParen, "expected '(' of a function call")) {
      return false;
    }
    return accept(Tok::RParen) || termList(Tok::RParen);
  }

  // '{' ... '}': set, map or user-type literal.
  bool braceLiteral() {
    advance();
    if (accept(Tok::RBrace)) {
      return true;
    }
    if (isName(peek()) && is(Tok::Colon, 1)) { // usertypeLiteral: fident ':' term, ...
      for (;;) {
        std::string field;
        TermResult v;
        if (!name(field, "expected a field name") || !expect(Tok::Colon, "expected ':'") ||
            !term(v)) {
          return false;
        }
        if (!accept(Tok::Comma)) {
          return expect(Tok::RBrace, "expected ',' or '}'");
        }
      }
    }
    TermResult first;
    if (!term(first)) {
      return false;
    }
    if (accept(Tok::Colon)) { // map
      for (;;) {
        TermResult v;
        if (!term(v)) {
          return false;
        }
        if (!accept(Tok::Comma)) {
          return expect(Tok::RBrace, "expected ',' or '}'");
        }
        TermResult k;
        if (!term(k) || !expect(Tok::Colon, "expected ':'")) {
          return false;
        }
      }
    }
    if (accept(Tok::Comma)) { // set
      return termList(Tok::RBrace);
    }
    return expect(Tok::RBrace, "expected ',' or '}'");
  }

  // '(' comparatorType ')' simpleTerm   or   tupleLiteral
  bool parenthesized() {
    advance();
    const size_t save = pos_;
    const bool single_string = is(Tok::String) && is(Tok::RParen, 1);
    if (typeSpec() && is(Tok::RParen) && startsSimpleTerm(peek(1))) {
      if (single_string && is(Tok::Colon, 1)) {
        // ('x') :y  is a type hint on a named marker, or a tuple followed by a map's ':'.
        return fail("ambiguous ':' after a parenthesized string");
      }
      advance();
      TermResult inner;
      return simpleTerm(inner);
    }
    pos_ = save;
    return termList(Tok::RParen);
  }

  // ---- skipping selectors ----

  // Walks over selectors (SELECT list, GROUP BY) without building anything, counting bind
  // markers, until `stop` holds outside all brackets. Selectors are only passed over, so
  // this is deliberately loose about what they contain; the one thing that must be right is
  // the marker count, which needs ':' classified as "named marker" or "map separator".
  template <class Stop> bool skipSelectors(Stop stop) {
    struct Open {
      Tok kind;
      bool call; // '(' directly after a name
    };
    std::vector<Open> stack;
    bool expect_operand = true;
    bool after_name = false;
    bool after_plain_paren = false;
    for (;;) {
      const Token& t = peek();
      if (stack.empty() && stop(t)) {
        return true;
      }
      const bool was_after_name = after_name, was_after_plain_paren = after_plain_paren;
      after_name = after_plain_paren = false;
      switch (t.kind) {
      case Tok::End:
        return fail("unexpected end of statement");
      case Tok::QMark:
      case Tok::Colon:
        if (t.kind == Tok::QMark || expect_operand) {
          Operand op;
          if (!marker(op)) {
            return false;
          }
          expect_operand = false;
          continue;
        }
        if (was_after_plain_paren) {
          // (x) :y  is a type hint on a marker, or a map entry with a parenthesized key.
          return fail("ambiguous ':' after ')'");
        }
        if (stack.empty() || stack.back().kind != Tok::LBrace) {
          return fail("unexpected ':'");
        }
        expect_operand = true;
        break;
      case Tok::LParen:
      case Tok::LBracket:
      case Tok::LBrace:
        if (static_cast<int>(stack.size()) >= limits_.max_depth) {
          return fail("expression nested too deeply");
        }
        stack.push_back({t.kind, was_after_name});
        expect_operand = true;
        break;
      case Tok::RParen:
      case Tok::RBracket:
      case Tok::RBrace: {
        const Tok open = t.kind == Tok::RParen     ? Tok::LParen
                         : t.kind == Tok::RBracket ? Tok::LBracket
                                                   : Tok::LBrace;
        if (stack.empty() || stack.back().kind != open) {
          return fail("unbalanced bracket");
        }
        after_plain_paren = t.kind == Tok::RParen && !stack.back().call;
        stack.pop_back();
        expect_operand = false;
        break;
      }
      case Tok::Word:
      case Tok::QuotedName:
      case Tok::EmptyQuotedName:
        after_name = true;
        expect_operand = false;
        break;
      case Tok::String:
      case Tok::Integer:
      case Tok::Float:
      case Tok::Boolean:
      case Tok::Duration:
      case Tok::Uuid:
      case Tok::Hex:
        expect_operand = false;
        break;
      case Tok::Star: // count(*) / SELECT *, or multiplication
        expect_operand = !expect_operand;
        break;
      case Tok::Comma:
      case Tok::Dot:
      case Tok::Range:
      case Tok::Plus:
      case Tok::Minus:
      case Tok::Slash:
      case Tok::Percent:
      case Tok::Lt:
      case Tok::Gt:
        expect_operand = true;
        break;
      default:
        return fail("unexpected token in a selector");
      }
      advance();
    }
  }

  // ---- WHERE ----

  static bool isRelationOperator(Tok k) {
    return k == Tok::Eq || k == Tok::Lt || k == Tok::Le || k == Tok::Gt || k == Tok::Ge ||
           k == Tok::Ne;
  }

  static void addOther(Statement& s, std::string column, OtherReason why) {
    Restriction r;
    r.column = std::move(column);
    r.kind = RestrictionKind::Other;
    r.other = why;
    s.restrictions.push_back(std::move(r));
  }

  // '(' cident (',' cident)* ')'
  bool tupleOfIdentifiers(std::vector<std::string>& columns) {
    if (!expect(Tok::LParen, "expected '('")) {
      return false;
    }
    for (;;) {
      std::string c;
      if (!columnName(c)) {
        return false;
      }
      columns.push_back(std::move(c));
      if (!accept(Tok::Comma)) {
        return expect(Tok::RParen, "expected ',' or ')'");
      }
    }
  }

  // IN: a marker for the whole list, or '(' term, ... ')'. `r` gets the kind and operands.
  bool inValues(Restriction& r) {
    if (isMarkerStart(peek())) {
      r.kind = RestrictionKind::InMarker;
      r.operands.emplace_back();
      return marker(r.operands.back());
    }
    if (!expect(Tok::LParen, "expected '(' or a bind marker after IN")) {
      return false;
    }
    r.kind = RestrictionKind::In;
    bool simple = true;
    if (!accept(Tok::RParen)) {
      for (;;) {
        TermResult t;
        if (!term(t)) {
          return false;
        }
        if (t.kind == TermResult::Other) {
          simple = false;
        } else {
          r.operands.push_back(std::move(t.op));
        }
        if (!accept(Tok::Comma)) {
          if (!expect(Tok::RParen, "expected ',' or ')'")) {
            return false;
          }
          break;
        }
      }
    }
    if (!simple) {
      r.kind = RestrictionKind::Other;
      r.other = OtherReason::Expression;
      r.operands.clear();
    }
    return true;
  }

  bool relation(Statement& s) {
    Depth d(*this);
    if (!d.ok) {
      return fail("relation nested too deeply");
    }
    TermResult t;
    if (accept(Tok::ExprOpen)) { // customIndexExpression: 'expr(' idxName ',' term ')'
      std::string index;
      s.custom_index_expression = true;
      return name(index, "expected an index name") && expect(Tok::Comma, "expected ','") &&
             term(t) && expect(Tok::RParen, "expected ')'");
    }
    if (acceptKw(Kw::Token)) { // K_TOKEN tupleOfIdentifiers relationType term
      std::vector<std::string> columns;
      if (!tupleOfIdentifiers(columns)) {
        return false;
      }
      if (!isRelationOperator(peek().kind)) {
        return fail("expected a comparison operator");
      }
      advance();
      if (!term(t)) {
        return false;
      }
      s.uses_token = true;
      for (auto& c : columns) {
        addOther(s, std::move(c), OtherReason::Token);
      }
      return true;
    }
    if (is(Tok::LParen)) {
      const bool tuple =
          isColumnName(peek(1)) && (is(Tok::Comma, 2) || is(Tok::RParen, 2));
      if (!tuple) { // '(' relation ')'
        advance();
        return relation(s) && expect(Tok::RParen, "expected ')'");
      }
      std::vector<std::string> columns;
      if (!tupleOfIdentifiers(columns)) {
        return false;
      }
      if (acceptKw(Kw::In)) {
        // '(' ')' | marker | '(' tuple literals or markers ')'
        if (isMarkerStart(peek())) {
          Operand op;
          if (!marker(op)) {
            return false;
          }
        } else if (!expect(Tok::LParen, "expected '(' or a bind marker after IN") ||
                   !(accept(Tok::RParen) || termList(Tok::RParen))) {
          return false;
        }
      } else if (isRelationOperator(peek().kind)) {
        advance();
        if (!term(t)) { // a tuple literal or a marker
          return false;
        }
      } else {
        return fail("expected IN or a comparison operator");
      }
      for (auto& c : columns) {
        addOther(s, std::move(c), OtherReason::MultiColumn);
      }
      return true;
    }

    Restriction r;
    if (!columnName(r.column)) {
      return false;
    }
    const Token& op = peek();
    if (isRelationOperator(op.kind)) {
      advance();
      if (!term(t)) {
        return false;
      }
      if (op.kind != Tok::Eq) {
        r.other = OtherReason::Range;
      } else if (t.kind == TermResult::Other) {
        r.other = OtherReason::Expression;
      } else {
        r.kind = RestrictionKind::Eq;
        r.operands.push_back(std::move(t.op));
      }
    } else if (op.kind == Tok::LBracket) { // cident '[' term ']' relationType term
      advance();
      if (!term(t) || !expect(Tok::RBracket, "expected ']'")) {
        return false;
      }
      if (!isRelationOperator(peek().kind)) {
        return fail("expected a comparison operator");
      }
      advance();
      if (!term(t)) {
        return false;
      }
      r.other = OtherReason::Element;
    } else if (acceptKw(Kw::In)) {
      if (!inValues(r)) {
        return false;
      }
    } else if (acceptKw(Kw::Like)) {
      if (!term(t)) {
        return false;
      }
      r.other = OtherReason::Like;
    } else if (acceptKw(Kw::Is)) {
      if (!expectKw(Kw::Not, "expected NOT") || !expectKw(Kw::Null, "expected NULL")) {
        return false;
      }
      r.other = OtherReason::IsNotNull;
    } else if (acceptKw(Kw::Contains)) {
      acceptKw(Kw::Key);
      if (!term(t)) {
        return false;
      }
      r.other = OtherReason::Contains;
    } else {
      return fail("expected a relation");
    }
    s.restrictions.push_back(std::move(r));
    return true;
  }

  bool whereClause(Statement& s) {
    do {
      if (!relation(s)) {
        return false;
      }
    } while (acceptKw(Kw::And));
    return true;
  }

  // ---- clauses shared by the modification statements ----

  // usingClause: USING (TIMESTAMP | TTL) intValue (AND ...)*
  bool usingClause() {
    advance(); // USING
    do {
      if (!acceptKw(Kw::Timestamp) && !acceptKw(Kw::Ttl)) {
        return fail("expected TIMESTAMP or TTL");
      }
      if (!intValue()) {
        return false;
      }
    } while (acceptKw(Kw::And));
    return true;
  }

  // What may follow a relation operator in an IF condition.
  bool conditionTail(bool allow_contains) {
    TermResult t;
    if (isRelationOperator(peek().kind)) {
      advance();
      return term(t);
    }
    if (acceptKw(Kw::In)) {
      Restriction ignored;
      return inValues(ignored);
    }
    if (allow_contains && acceptKw(Kw::Contains)) {
      acceptKw(Kw::Key);
      return term(t);
    }
    return fail("expected a condition");
  }

  // IF EXISTS | IF columnCondition (AND columnCondition)*
  bool ifClause(Statement& s) {
    advance(); // IF
    s.conditional = true;
    if (isKw(Kw::Exists)) {
      // EXISTS is also a legal column name: IF exists = 1.
      const Token& next = peek(1);
      const bool condition = isRelationOperator(next.kind) || next.kind == Tok::LBracket ||
                             next.kind == Tok::Dot ||
                             (next.kind == Tok::Word && (next.kw == Kw::In || next.kw == Kw::Contains));
      if (!condition) {
        advance();
        return true;
      }
    }
    do {
      std::string column, field;
      TermResult t;
      if (!columnName(column)) {
        return false;
      }
      if (accept(Tok::LBracket)) {
        if (!term(t) || !expect(Tok::RBracket, "expected ']'") || !conditionTail(false)) {
          return false;
        }
      } else if (accept(Tok::Dot)) {
        if (!name(field, "expected a field name") || !conditionTail(false)) {
          return false;
        }
      } else if (!conditionTail(true)) {
        return false;
      }
    } while (acceptKw(Kw::And));
    return true;
  }

  // ---- DML ----

  bool selectStatement(Statement& s) {
    advance(); // SELECT
    s.kind = StatementKind::Select;
    // JSON and DISTINCT are keywords only when a selector follows; otherwise column names.
    auto prefix = [&](Kw k) {
      if (!isKw(k)) {
        return false;
      }
      const Token& n = peek(1);
      const bool selector_follows =
          n.kind == Tok::Star || n.kind == Tok::Minus || (startsSimpleTerm(n) && !(n.kind == Tok::Word && n.kw == Kw::As));
      if (selector_follows) {
        advance();
      }
      return selector_follows;
    };
    s.json = prefix(Kw::Json);
    s.distinct = prefix(Kw::Distinct);
    if (!skipSelectors([](const Token& t) { return t.kind == Tok::Word && t.kw == Kw::From; })) {
      return false;
    }
    advance(); // FROM
    if (!tableName(s)) {
      return false;
    }
    s.target_known = true;
    if (acceptKw(Kw::Where) && !whereClause(s)) {
      return false;
    }
    if (isKw(Kw::Group) && isKw(Kw::By, 1)) {
      advance();
      advance();
      const bool ok = skipSelectors([this](const Token& t) {
        if (t.kind == Tok::End || t.kind == Tok::Semicolon) {
          return true;
        }
        if (t.kind != Tok::Word) {
          return false;
        }
        return t.kw == Kw::Order || t.kw == Kw::Limit || t.kw == Kw::Allow ||
               (t.kw == Kw::Per && isKw(Kw::Partition, 1) && isKw(Kw::Limit, 2));
      });
      if (!ok) {
        return false;
      }
    }
    if (isKw(Kw::Order)) {
      advance();
      if (!expectKw(Kw::By, "expected BY")) {
        return false;
      }
      do { // cident (ANN OF term)? (ASC | DESC)?
        std::string column;
        TermResult t;
        if (!columnName(column)) {
          return false;
        }
        if (isKw(Kw::Ann) && isKw(Kw::Of, 1)) {
          advance();
          advance();
          if (!term(t)) {
            return false;
          }
        }
        if (!acceptKw(Kw::Asc)) {
          acceptKw(Kw::Desc);
        }
      } while (accept(Tok::Comma));
    }
    if (isKw(Kw::Per) && isKw(Kw::Partition, 1) && isKw(Kw::Limit, 2)) {
      advance();
      advance();
      advance();
      if (!intValue()) {
        return false;
      }
    }
    if (acceptKw(Kw::Limit) && !intValue()) {
      return false;
    }
    if (acceptKw(Kw::Allow)) {
      if (!expectKw(Kw::Filtering, "expected FILTERING")) {
        return false;
      }
      s.allow_filtering = true;
    }
    return true;
  }

  bool ifNotExists(Statement& s) {
    if (acceptKw(Kw::If)) {
      if (!expectKw(Kw::Not, "expected NOT") || !expectKw(Kw::Exists, "expected EXISTS")) {
        return false;
      }
      s.conditional = true;
    }
    return true;
  }

  bool insertStatement(Statement& s) {
    advance(); // INSERT
    s.kind = StatementKind::Insert;
    if (!expectKw(Kw::Into, "expected INTO") || !tableName(s)) {
      return false;
    }
    s.target_known = true;
    if (acceptKw(Kw::Json)) { // jsonInsertStatement
      s.json = true;
      Operand doc;
      if (is(Tok::String)) {
        doc.literal_kind = LiteralKind::String;
        doc.text = stringText(src_, peek());
        advance();
      } else if (!isMarkerStart(peek())) {
        return fail("expected a JSON string or a bind marker");
      } else if (!marker(doc)) {
        return false;
      }
      s.json_value = std::move(doc);
      if (acceptKw(Kw::Default) && !acceptKw(Kw::Null) && !acceptKw(Kw::Unset)) {
        return fail("expected NULL or UNSET");
      }
    } else { // normalInsertStatement
      std::vector<std::string> columns;
      if (!tupleOfIdentifiers(columns)) {
        return false;
      }
      if (!expectKw(Kw::Values, "expected VALUES") || !expect(Tok::LParen, "expected '('")) {
        return false;
      }
      size_t i = 0;
      for (;; i++) {
        TermResult t;
        if (!term(t)) {
          return false;
        }
        if (i >= columns.size()) {
          return fail("more values than columns");
        }
        Restriction r;
        r.column = std::move(columns[i]);
        if (t.kind == TermResult::Other) {
          r.other = OtherReason::Expression;
        } else {
          r.kind = RestrictionKind::Eq;
          r.operands.push_back(std::move(t.op));
        }
        s.restrictions.push_back(std::move(r));
        if (!accept(Tok::Comma)) {
          break;
        }
      }
      if (!expect(Tok::RParen, "expected ',' or ')'")) {
        return false;
      }
      if (i + 1 != columns.size()) {
        return fail("fewer values than columns");
      }
    }
    if (!ifNotExists(s)) {
      return false;
    }
    return !isKw(Kw::Using) || usingClause();
  }

  // columnOperation
  bool columnOperation() {
    std::string column, field;
    TermResult t;
    if (!columnName(column)) {
      return false;
    }
    if (accept(Tok::Eq)) { // normalColumnOperation
      if (isColumnName(peek()) && !is(Tok::LParen, 1) && !is(Tok::Dot, 1)) {
        // c = c + term | c = c - term | c = c <negative integer>
        advance();
        if (accept(Tok::Plus) || accept(Tok::Minus)) {
          return term(t);
        }
        return expect(Tok::Integer, "expected '+', '-' or an integer");
      }
      if (!term(t, /*stop_at_plus_column=*/true)) {
        return false;
      }
      if (accept(Tok::Plus)) { // term + c
        return columnName(column);
      }
      return true;
    }
    if (accept(Tok::PlusEq) || accept(Tok::MinusEq)) {
      return term(t);
    }
    if (accept(Tok::LBracket)) {
      return term(t) && expect(Tok::RBracket, "expected ']'") && expect(Tok::Eq, "expected '='") &&
             term(t);
    }
    if (accept(Tok::Dot)) {
      return name(field, "expected a field name") && expect(Tok::Eq, "expected '='") && term(t);
    }
    return fail("expected an assignment");
  }

  bool updateStatement(Statement& s) {
    advance(); // UPDATE
    s.kind = StatementKind::Update;
    if (!tableName(s)) {
      return false;
    }
    s.target_known = true;
    if (isKw(Kw::Using) && !usingClause()) {
      return false;
    }
    if (!expectKw(Kw::Set, "expected SET")) {
      return false;
    }
    do {
      if (!columnOperation()) {
        return false;
      }
    } while (accept(Tok::Comma));
    if (!expectKw(Kw::Where, "expected WHERE") || !whereClause(s)) {
      return false;
    }
    return !isKw(Kw::If) || ifClause(s);
  }

  bool deleteStatement(Statement& s) {
    advance(); // DELETE
    s.kind = StatementKind::Delete;
    if (!isKw(Kw::From)) { // deleteSelection
      do {
        std::string column, field;
        TermResult t;
        if (!columnName(column)) {
          return false;
        }
        if (accept(Tok::LBracket)) {
          if (!term(t) || !expect(Tok::RBracket, "expected ']'")) {
            return false;
          }
        } else if (accept(Tok::Dot) && !name(field, "expected a field name")) {
          return false;
        }
      } while (accept(Tok::Comma));
    }
    if (!expectKw(Kw::From, "expected FROM") || !tableName(s)) {
      return false;
    }
    s.target_known = true;
    if (acceptKw(Kw::Using)) { // usingClauseDelete
      if (!expectKw(Kw::Timestamp, "expected TIMESTAMP") || !intValue()) {
        return false;
      }
    }
    if (!expectKw(Kw::Where, "expected WHERE") || !whereClause(s)) {
      return false;
    }
    return !isKw(Kw::If) || ifClause(s);
  }

  bool batchStatement(Analysis& a) {
    advance(); // BEGIN
    a.statement.kind = StatementKind::Batch;
    if (acceptKw(Kw::Unlogged)) {
      a.batch_type = BatchType::Unlogged;
    } else if (acceptKw(Kw::Counter)) {
      a.batch_type = BatchType::Counter;
    }
    if (!expectKw(Kw::Batch, "expected BATCH")) {
      return false;
    }
    a.statement.target_known = true; // a batch has no target of its own
    if (isKw(Kw::Using) && !usingClause()) {
      return false;
    }
    while (!isKw(Kw::Apply)) {
      if (a.children.size() >= limits_.max_batch_statements) {
        return fail("too many statements in a batch");
      }
      a.children.emplace_back();
      Statement& s = a.children.back();
      bool ok;
      if (isKw(Kw::Insert)) {
        ok = insertStatement(s);
      } else if (isKw(Kw::Update)) {
        ok = updateStatement(s);
      } else if (isKw(Kw::Delete)) {
        ok = deleteStatement(s);
      } else {
        ok = fail("expected INSERT, UPDATE, DELETE or APPLY BATCH");
      }
      if (!ok) {
        return false;
      }
      accept(Tok::Semicolon);
    }
    advance(); // APPLY
    return expectKw(Kw::Batch, "expected BATCH");
  }

  // ---- everything else: operation and target only ----

  // The rest of the statement is not examined, beyond making sure it lexes and that no
  // second statement follows a ';'.
  bool skipTail() {
    bool semicolon = false;
    for (;;) {
      const Token& t = peek();
      if (t.kind == Tok::End) {
        return true;
      }
      if (t.kind == Tok::Error) {
        return fail("lexical error");
      }
      if (t.kind == Tok::Semicolon) {
        semicolon = true;
      } else if (semicolon) {
        return fail("unexpected input after ';'");
      }
      advance();
    }
  }

  // IF NOT EXISTS / IF EXISTS
  bool ifExistsClause(bool negated) {
    if (!acceptKw(Kw::If)) {
      return true;
    }
    if (negated && !expectKw(Kw::Not, "expected NOT")) {
      return false;
    }
    return expectKw(Kw::Exists, "expected EXISTS");
  }

  // roleName / username: IDENT | STRING_LITERAL | QUOTED_NAME | unreserved keyword
  bool roleName(std::string& out) {
    if (is(Tok::String)) {
      out = stringText(src_, peek());
      advance();
      return true;
    }
    return name(out, "expected a role name");
  }

  bool functionName(Statement& s) {
    std::string first;
    auto part = [&](std::string& out) {
      if (!isName(peek()) && !isKw(Kw::Token)) {
        return fail("expected a function name");
      }
      out = identifierText(src_, peek());
      advance();
      return true;
    };
    if (!part(first)) {
      return false;
    }
    if (accept(Tok::Dot)) {
      s.keyspace = std::move(first);
      return part(s.object);
    }
    s.object = std::move(first);
    return true;
  }

  bool known(Statement& s) {
    s.target_known = true;
    return true;
  }

  bool createStatement(Statement& s) {
    advance(); // CREATE
    if (isKw(Kw::Or) && isKw(Kw::Replace, 1)) {
      advance();
      advance();
      if (!isKw(Kw::Function) && !isKw(Kw::Aggregate)) {
        return fail("expected FUNCTION or AGGREGATE");
      }
    }
    if (acceptKw(Kw::Keyspace) || acceptKw(Kw::Schema)) {
      s.kind = StatementKind::CreateKeyspace;
      std::string ks;
      if (!ifExistsClause(true) || !name(ks, "expected a keyspace name")) {
        return false;
      }
      s.keyspace = std::move(ks);
      return known(s) && skipTail();
    }
    if (acceptKw(Kw::ColumnFamily)) {
      s.kind = StatementKind::CreateTable;
      return ifExistsClause(true) && tableName(s) && known(s) && skipTail();
    }
    if (isKw(Kw::Index) || (isKw(Kw::Custom) && isKw(Kw::Index, 1))) {
      acceptKw(Kw::Custom);
      advance();
      s.kind = StatementKind::CreateIndex;
      if (!ifExistsClause(true)) {
        return false;
      }
      if (!isKw(Kw::On) && !name(s.object, "expected an index name or ON")) {
        return false;
      }
      return expectKw(Kw::On, "expected ON") && tableName(s) && known(s) && skipTail();
    }
    if (isKw(Kw::Materialized) && isKw(Kw::View, 1)) {
      advance();
      advance();
      s.kind = StatementKind::CreateView;
      std::optional<std::string> view_keyspace;
      if (!ifExistsClause(true) || !qualifiedName(view_keyspace, s.object, "expected a view name") ||
          !expectKw(Kw::As, "expected AS") || !expectKw(Kw::Select, "expected SELECT")) {
        return false;
      }
      // The base table follows the first FROM (a reserved word, so it cannot be a selector).
      while (!isKw(Kw::From)) {
        if (is(Tok::End) || is(Tok::Error) || is(Tok::Semicolon)) {
          return fail("expected FROM");
        }
        advance();
      }
      advance();
      if (!tableName(s)) {
        return false;
      }
      // A view lives in its base table's keyspace; if the two are written differently
      // Cassandra rejects the statement, so either is right.
      if (!s.keyspace) {
        s.keyspace = std::move(view_keyspace);
      }
      return known(s) && skipTail();
    }
    if (acceptKw(Kw::Type)) {
      s.kind = StatementKind::CreateType;
      return ifExistsClause(true) && qualifiedName(s.keyspace, s.object, "expected a type name") &&
             known(s) && skipTail();
    }
    if (isKw(Kw::Function) || isKw(Kw::Aggregate)) {
      s.kind = isKw(Kw::Function) ? StatementKind::CreateFunction : StatementKind::CreateAggregate;
      advance();
      return ifExistsClause(true) && functionName(s) && known(s) && skipTail();
    }
    if (acceptKw(Kw::Trigger)) {
      s.kind = StatementKind::CreateTrigger;
      return ifExistsClause(true) && name(s.object, "expected a trigger name") &&
             expectKw(Kw::On, "expected ON") && tableName(s) && known(s) && skipTail();
    }
    if (acceptKw(Kw::Role) || acceptKw(Kw::User)) {
      s.kind = StatementKind::CreateRole;
      return ifExistsClause(true) && roleName(s.object) && known(s) && skipTail();
    }
    return fail("unsupported CREATE statement");
  }

  bool alterStatement(Statement& s) {
    advance(); // ALTER
    if (acceptKw(Kw::Keyspace) || acceptKw(Kw::Schema)) {
      s.kind = StatementKind::AlterKeyspace;
      std::string ks;
      if (!ifExistsClause(false) || !name(ks, "expected a keyspace name")) {
        return false;
      }
      s.keyspace = std::move(ks);
      return known(s) && skipTail();
    }
    if (acceptKw(Kw::ColumnFamily)) {
      s.kind = StatementKind::AlterTable;
      return ifExistsClause(false) && tableName(s) && known(s) && skipTail();
    }
    if (isKw(Kw::Materialized) && isKw(Kw::View, 1)) {
      advance();
      advance();
      s.kind = StatementKind::AlterView;
      return ifExistsClause(false) && tableName(s) && known(s) && skipTail();
    }
    if (acceptKw(Kw::Type)) {
      s.kind = StatementKind::AlterType;
      return ifExistsClause(false) && qualifiedName(s.keyspace, s.object, "expected a type name") &&
             known(s) && skipTail();
    }
    if (acceptKw(Kw::Role) || acceptKw(Kw::User)) {
      s.kind = StatementKind::AlterRole;
      return ifExistsClause(false) && roleName(s.object) && known(s) && skipTail();
    }
    return fail("unsupported ALTER statement");
  }

  bool dropStatement(Statement& s) {
    advance(); // DROP
    if (acceptKw(Kw::Keyspace) || acceptKw(Kw::Schema)) {
      s.kind = StatementKind::DropKeyspace;
      std::string ks;
      if (!ifExistsClause(false) || !name(ks, "expected a keyspace name")) {
        return false;
      }
      s.keyspace = std::move(ks);
      return known(s) && finish();
    }
    if (acceptKw(Kw::ColumnFamily)) {
      s.kind = StatementKind::DropTable;
      return ifExistsClause(false) && tableName(s) && known(s) && finish();
    }
    if (acceptKw(Kw::Index)) {
      s.kind = StatementKind::DropIndex;
      return ifExistsClause(false) && qualifiedName(s.keyspace, s.object, "expected an index name") &&
             known(s) && finish();
    }
    if (isKw(Kw::Materialized) && isKw(Kw::View, 1)) {
      advance();
      advance();
      s.kind = StatementKind::DropView;
      return ifExistsClause(false) && tableName(s) && known(s) && finish();
    }
    if (acceptKw(Kw::Type)) {
      s.kind = StatementKind::DropType;
      return ifExistsClause(false) && qualifiedName(s.keyspace, s.object, "expected a type name") &&
             known(s) && finish();
    }
    if (isKw(Kw::Function) || isKw(Kw::Aggregate)) {
      s.kind = isKw(Kw::Function) ? StatementKind::DropFunction : StatementKind::DropAggregate;
      advance();
      return ifExistsClause(false) && functionName(s) && known(s) && skipTail();
    }
    if (acceptKw(Kw::Trigger)) {
      s.kind = StatementKind::DropTrigger;
      return ifExistsClause(false) && name(s.object, "expected a trigger name") &&
             expectKw(Kw::On, "expected ON") && tableName(s) && known(s) && finish();
    }
    if (acceptKw(Kw::Role) || acceptKw(Kw::User)) {
      s.kind = StatementKind::DropRole;
      return ifExistsClause(false) && roleName(s.object) && known(s) && finish();
    }
    if (acceptKw(Kw::Identity)) {
      s.kind = StatementKind::DropIdentity;
      return known(s) && skipTail();
    }
    return fail("unsupported DROP statement");
  }

  // GRANT / REVOKE. The resource is reported only in the unambiguous table and keyspace
  // forms; role, function and MBean resources leave keyspace and table empty.
  bool grantOrRevoke(Statement& s, StatementKind kind) {
    advance();
    s.kind = kind;
    size_t on = 0;
    for (size_t k = 0;; k++) {
      const Token& t = peek(k);
      if (t.kind == Tok::End || t.kind == Tok::Semicolon) {
        break; // GRANT role TO role
      }
      if (t.kind == Tok::Error) {
        pos_ += k;
        return fail("lexical error");
      }
      if (t.kind == Tok::Word && t.kw == Kw::On) {
        on = k + 1;
        break;
      }
    }
    if (on != 0) {
      pos_ += on;
      if (acceptKw(Kw::Keyspace) || acceptKw(Kw::Schema)) {
        std::string ks;
        if (!name(ks, "expected a keyspace name")) {
          return false;
        }
        s.keyspace = std::move(ks);
      } else if (acceptKw(Kw::ColumnFamily)) {
        if (!tableName(s)) {
          return false;
        }
      } else if (isName(peek()) && !isKw(Kw::All) && !isKw(Kw::Role) && !isKw(Kw::Function) &&
                 !isKw(Kw::MBean) && !isKw(Kw::MBeans)) {
        if (!tableName(s)) {
          return false;
        }
      }
    }
    return known(s) && skipTail();
  }

  // (';')* EOF
  bool finish() {
    while (accept(Tok::Semicolon)) {
    }
    return is(Tok::End) || fail("unexpected input after the statement");
  }

  bool topLevel(Analysis& a) {
    Statement& s = a.statement;
    const Token& t = peek();
    if (t.kind != Tok::Word) {
      return fail("expected a statement");
    }
    switch (t.kw) {
    case Kw::Select:
      return selectStatement(s) && finish();
    case Kw::Insert:
      return insertStatement(s) && finish();
    case Kw::Update:
      return updateStatement(s) && finish();
    case Kw::Delete:
      return deleteStatement(s) && finish();
    case Kw::Begin:
      return batchStatement(a) && finish();
    case Kw::Use: {
      advance();
      s.kind = StatementKind::Use;
      std::string ks;
      if (!name(ks, "expected a keyspace name")) {
        return false;
      }
      s.keyspace = std::move(ks);
      return known(s) && finish();
    }
    case Kw::Truncate:
      advance();
      s.kind = StatementKind::Truncate;
      acceptKw(Kw::ColumnFamily);
      return tableName(s) && known(s) && finish();
    case Kw::Create:
      return createStatement(s);
    case Kw::Alter:
      return alterStatement(s);
    case Kw::Drop:
      return dropStatement(s);
    case Kw::Grant:
      return grantOrRevoke(s, StatementKind::Grant);
    case Kw::Revoke:
      return grantOrRevoke(s, StatementKind::Revoke);
    case Kw::List:
      advance();
      s.kind = StatementKind::List;
      return known(s) && skipTail();
    case Kw::Describe:
    case Kw::Desc:
      advance();
      s.kind = StatementKind::Describe;
      return known(s) && skipTail();
    case Kw::Add:
      advance();
      s.kind = StatementKind::AddIdentity;
      return expectKw(Kw::Identity, "expected IDENTITY") && known(s) && skipTail();
    default:
      return fail("unsupported statement");
    }
  }

  std::string_view src_;
  const Limits& limits_;
  std::vector<Token> toks_;
  size_t pos_ = 0;
  uint32_t markers_ = 0;
  int depth_ = 0;
  bool failed_ = false;
  std::string error_;
};

size_t usage(const std::string& s) { return s.capacity() > 15 ? s.capacity() : 0; }
size_t usage(const Statement& s) {
  size_t n = usage(s.table) + usage(s.object) + (s.keyspace ? usage(*s.keyspace) : 0);
  n += s.restrictions.capacity() * sizeof(Restriction);
  for (const Restriction& r : s.restrictions) {
    n += usage(r.column) + r.operands.capacity() * sizeof(Operand);
    for (const Operand& o : r.operands) {
      n += usage(o.marker_name) + usage(o.text);
    }
  }
  if (s.json_value) {
    n += usage(s.json_value->text) + usage(s.json_value->marker_name);
  }
  return n;
}

} // namespace

const char* statementKindName(StatementKind k) {
  static const char* const names[] = {
      "UNKNOWN",          "SELECT",        "INSERT",         "UPDATE",          "DELETE",
      "BATCH",            "USE",           "TRUNCATE",       "CREATE_KEYSPACE", "ALTER_KEYSPACE",
      "DROP_KEYSPACE",    "CREATE_TABLE",  "ALTER_TABLE",    "DROP_TABLE",      "CREATE_INDEX",
      "DROP_INDEX",       "CREATE_VIEW",   "ALTER_VIEW",     "DROP_VIEW",       "CREATE_TYPE",
      "ALTER_TYPE",       "DROP_TYPE",     "CREATE_FUNCTION", "DROP_FUNCTION",  "CREATE_AGGREGATE",
      "DROP_AGGREGATE",   "CREATE_TRIGGER", "DROP_TRIGGER",  "CREATE_ROLE",     "ALTER_ROLE",
      "DROP_ROLE",        "GRANT",         "REVOKE",         "LIST",            "DESCRIBE",
      "ADD_IDENTITY",     "DROP_IDENTITY",
  };
  const auto i = static_cast<size_t>(k);
  return i < sizeof names / sizeof names[0] ? names[i] : "?";
}

size_t Analysis::memoryUsage() const {
  size_t n = sizeof(Analysis) + usage(error) + usage(statement) + children.capacity() * sizeof(Statement);
  for (const Statement& s : children) {
    n += usage(s);
  }
  return n;
}

Analysis analyze(std::string_view statement, const Limits& limits) {
  return Parser(statement, limits).run();
}

} // namespace cql::analyzer
