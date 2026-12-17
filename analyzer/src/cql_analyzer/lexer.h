// Lexer for CQL statements, following the token rules of Apache Cassandra 5.0
// (src/antlr/Lexer.g). The goal is to split the text into tokens exactly where Cassandra
// would, or to report an error: anything that Cassandra tokenizes in a way this lexer does
// not reproduce becomes an Error token, never a different valid token stream.
#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace cql::analyzer {

enum class Tok : uint8_t {
  End,
  Error,
  Word,            // unquoted identifier or keyword; see Token::kw
  QuotedName,      // "..." with "" as an escaped quote, at least one character
  EmptyQuotedName, // ""
  String,          // '...' with '' as an escaped quote, or $$...$$
  Integer,         // -?[0-9]+
  Float,           // 1.5, 1e9, 1., NaN, Infinity (also with a leading '-')
  Boolean,         // true / false
  Duration,        // 1h30m ...
  Uuid,
  Hex,             // 0x...
  QMark,
  LParen,
  RParen,
  LBracket,
  RBracket,
  LBrace,
  RBrace,
  Comma,
  Semicolon,
  Dot,
  Range, // ..
  Colon,
  Eq,
  Lt,
  Le,
  Gt,
  Ge,
  Ne,
  Plus,
  Minus,
  Star,
  Slash,
  Percent,
  PlusEq,
  MinusEq,
  ExprOpen, // the single token "expr(" of custom index expressions
};

// Keywords the parser looks at. Every other word is Kw::None.
enum class Kw : uint8_t {
  None,
  // ---- reserved: never usable as an unquoted identifier ----
  Add, Allow, Alter, And, Apply, Asc, Authorize, Batch, Begin, By, ColumnFamily, Create,
  Delete, Desc, Describe, Drop, Entries, Execute, From, Full, Grant, If, In, Index, Infinity,
  Insert, Into, Is, Keyspace, Limit, Materialized, Modify, Nan, NoRecursive, Not, Null, Of,
  On, Or, Order, Primary, Rename, Revoke, Schema, Select, Set, To, Token, Truncate, Unlogged,
  Update, Use, Using, View, Where, With,
  kLastReserved = With,
  // ---- unreserved: also valid identifiers ----
  Aggregate, All, Ann, As, Cast, Contains, Count, Counter, Custom, Default, Distinct, Exists,
  Filtering, Function, Functions, Group, Identity, Json, Key, Keyspaces, Like, List, MBean,
  MBeans, Partition, Per, Replace, Role, Roles, Tables, Timestamp, Trigger, Ttl, Type, Unset,
  User, Users, Values,
};

struct Token {
  Tok kind = Tok::End;
  Kw kw = Kw::None;
  uint32_t offset = 0;
  uint32_t length = 0;
};

inline bool isReserved(Kw k) { return k != Kw::None && k <= Kw::kLastReserved; }

// Splits `src` into tokens. Comments and whitespace are dropped. The result always ends
// with exactly one End or Error token; after an Error nothing else is produced. Runs in
// time linear in src.size(). `src` must be shorter than 4 GiB.
void tokenize(std::string_view src, std::vector<Token>& out);

// Text of an identifier token as Cassandra sees it: unquoted words are lower-cased, quoted
// names keep their case and have "" unescaped.
std::string identifierText(std::string_view src, const Token& t);
// Contents of a String token with quoting removed.
std::string stringText(std::string_view src, const Token& t);
inline std::string_view rawText(std::string_view src, const Token& t) {
  return src.substr(t.offset, t.length);
}

} // namespace cql::analyzer
