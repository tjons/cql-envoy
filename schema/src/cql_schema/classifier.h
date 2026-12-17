// Recognises the statements the schema cache learns from: plain reads of the schema tables,
// and DDL (whose result announces a schema change).
#pragma once

#include <cstdint>
#include <string>
#include <string_view>

#include "cql_schema/cache.h"

namespace cql::schema {

// Source for a (keyspace, table) pair exactly as result metadata spells it; `is_virtual`
// is set for system_virtual_schema.
Source sourceFromMetadata(std::string_view keyspace, std::string_view table, bool& is_virtual);

// The right-hand side of `keyspace_name = ...` / `table_name = ...`.
struct FilterTerm {
  enum class Kind : uint8_t { None, Literal, Marker };
  Kind kind = Kind::None;
  std::string literal; // Literal: the string's content
  uint16_t marker = 0; // Marker: index of the `?` among the statement's bind markers
};

struct Classification {
  enum class Kind : uint8_t {
    None,       // nothing the cache learns from
    SchemaRead, // a read of a schema table in exactly the shape described below
    Ddl,        // CREATE / ALTER / DROP: the result may be a Schema_change
  };
  Kind kind = Kind::None;
  Source source = Source::None;
  // True if the statement wrote the keyspace. A bare `columns`, `tables`, `views` or
  // `indexes` is a schema table only if the keyspace in effect says so; the classifier
  // does not know it, and the result metadata settles it.
  bool qualified = false;
  bool is_virtual = false; // qualified: system_virtual_schema
  FilterTerm keyspace;     // WHERE keyspace_name = ...
  FilterTerm name;         // AND table_name = ... (views: view_name)
  explicit operator bool() const { return kind != Kind::None; }
};

// Classifies a QUERY or PREPARE string. Runs on every such request: one forward scan that
// stops at the first token that does not fit.
//
// A schema read is accepted only in this exact shape, because the result is believed to be
// *all* rows of the scope the statement names, with every column meaning what its name
// says:
//
//   SELECT ( * | column [, column]... ) FROM [keyspace.]table
//     [ WHERE keyspace_name = <term> [ AND table_name = <term> ] ] [;]
//
// where <term> is a string literal or `?`. Anything else is Kind::None and its result is
// never learned from: aliases and functions (a column could be made to carry another
// column's name), JSON and DISTINCT, LIMIT / PER PARTITION LIMIT / ALLOW FILTERING and
// any other relation (rows would be missing), ORDER BY, named markers.
Classification classifyStatement(std::string_view cql);

} // namespace cql::schema
