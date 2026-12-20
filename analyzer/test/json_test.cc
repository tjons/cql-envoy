// INSERT ... JSON: the document parser, Cassandra's member-name rules, the mapping of JSON
// values onto typed key values, and the ways a document could try to hide its key.
#include <chrono>
#include <string>

#include "cql_analyzer/json.h"
#include "cql_analyzer/partition_key.h"
#include "test.h"

using namespace cql;
using namespace cql::analyzer;

namespace {

const std::vector<KeyColumn> kTenant = {{"tenant_id", ValueType::Text}};

std::string render(const KeyValues& v, const std::vector<KeyColumn>& pk) {
  if (!v.ok) {
    return "DENY: " + v.reason;
  }
  std::string out;
  for (size_t i = 0; i < v.columns.size(); i++) {
    out += (i ? " " : "") + pk[i].name + "=[";
    for (size_t j = 0; j < v.columns[i].size(); j++) {
      const CanonicalValue& c = v.columns[i][j];
      out += (j ? "|" : "") + (c.cls == CanonicalValue::Class::Text ? c.bytes : toString(c));
    }
    out += "]";
  }
  return out;
}

std::string keysOf(const std::string& cql, const std::vector<KeyColumn>& pk, const std::vector<Value>& values = {},
                   const std::vector<std::string_view>& names = {}) {
  const Analysis a = analyze(cql);
  if (!a.parseable || a.isBatch()) {
    return "UNPARSEABLE";
  }
  return render(evaluatePartitionKey(restrictPartitionKey(a.statement, pk), BoundValues{values, names}), pk);
}

std::string quoteCql(const std::string& s) {
  std::string out = "'";
  for (char c : s) {
    out += c;
    if (c == '\'') {
      out += c;
    }
  }
  return out + "'";
}

bool denied(const std::string& outcome) { return outcome.rfind("DENY", 0) == 0 || outcome == "UNPARSEABLE"; }

// The key of a document, which must come out the same through all three entrances: the
// document alone, as a literal in the statement, and bound to a marker.
std::string jsonKeys(const std::string& doc, const std::vector<KeyColumn>& pk) {
  const std::string direct = render(evaluateJsonPartitionKey(doc, pk), pk);
  const std::string literal = keysOf("INSERT INTO t JSON " + quoteCql(doc), pk);
  const Buffer bytes(doc.begin(), doc.end());
  const std::string bound = keysOf("INSERT INTO t JSON ?", pk, {Value::of(bytes)});
  const std::string named = keysOf("INSERT INTO t JSON :doc DEFAULT UNSET IF NOT EXISTS", pk, {Value::of(bytes)});
  // Reasons differ in wording between the entrances only by where they were found.
  const bool same = denied(direct) ? (denied(literal) && denied(bound) && denied(named))
                                   : (direct == literal && direct == bound && direct == named);
  CHECK_MSG(same, doc << ": '" << direct << "' / '" << literal << "' / '" << bound << "' / '" << named << "'");
  return same ? direct : "INCONSISTENT";
}

std::string members(const std::string& doc, const JsonLimits& limits = {}) {
  const JsonDocument d = parseJsonDocument(doc, limits);
  if (!d.ok) {
    CHECK(d.members.empty() && !d.error.empty());
    return "ERR";
  }
  std::string out;
  for (const JsonMember& m : d.members) {
    out += (out.empty() ? "" : " ") + m.column + ":" + jsonKindName(m.kind);
    if (!m.text.empty()) {
      out += "=" + m.text;
    }
  }
  return out;
}

} // namespace

TEST(json_document_syntax) {
  struct {
    std::string doc, expected;
  } cases[] = {
      {"{}", ""},
      {" \t\r\n{ } \n", ""},
      {R"({"a": 1, "b": "x", "c": true, "d": false, "e": null})", "a:integer=1 b:string=x c:true d:false e:null"},
      {R"({"a":-0,"b":-12,"c":1.5,"d":1e3,"e":-2.5E-3,"f":0.0,"g":12345678901234567890123})",
       "a:integer=-0 b:integer=-12 c:number d:number e:number f:number g:integer=12345678901234567890123"},
      {R"({"a": [1, [2, {"x": [null, true]}], "s"], "b": {"k": {"k": []}}, "c": [], "d": {}})",
       "a:array b:object c:array d:object"},
      {R"({"a": "q\"b\\s\/f\b\f\n\r\tz"})", "a:string=q\"b\\s/f\b\f\n\r\tz"},
      {R"({"a": "\u0041\u00e9\u20ac\ud83d\ude00"})", "a:string=A\xC3\xA9\xE2\x82\xAC\xF0\x9F\x98\x80"},
      {"{\"a\": \"\xC3\xA9\xE2\x82\xAC\xF0\x9F\x98\x80\"}", "a:string=\xC3\xA9\xE2\x82\xAC\xF0\x9F\x98\x80"},
      {R"({"": 1})", ":integer=1"},
      // not an object, or not exactly one
      {"", "ERR"},
      {"null", "ERR"},
      {"[]", "ERR"},
      {"\"{}\"", "ERR"},
      {"1", "ERR"},
      {"{} {}", "ERR"},
      {"{} x", "ERR"},
      {"{}}", "ERR"},
      {"{", "ERR"},
      {"{\"a\"", "ERR"},
      {"{\"a\":", "ERR"},
      {"{\"a\":1", "ERR"},
      {"{\"a\":1,", "ERR"},
      {"{\"a\":1,}", "ERR"},
      {"{,}", "ERR"},
      {"{\"a\" 1}", "ERR"},
      {"{\"a\":1 \"b\":2}", "ERR"},
      {"{a:1}", "ERR"},
      {"{'a':1}", "ERR"},
      {"{1:1}", "ERR"},
      {"\xEF\xBB\xBF{}", "ERR"}, // byte order mark
      {std::string("{}\0", 3), "ERR"},
      {"/* c */ {}", "ERR"},
      {"{\"a\":1} // c", "ERR"},
      {"\x0B{}", "ERR"},      // vertical tab is not JSON white space
      {"\xC2\xA0{}", "ERR"}, // nor is a no-break space
      // numbers
      {"{\"a\":01}", "ERR"},
      {"{\"a\":+1}", "ERR"},
      {"{\"a\":-}", "ERR"},
      {"{\"a\":1.}", "ERR"},
      {"{\"a\":.5}", "ERR"},
      {"{\"a\":1e}", "ERR"},
      {"{\"a\":1e+}", "ERR"},
      {"{\"a\":0x10}", "ERR"},
      {"{\"a\":NaN}", "ERR"},
      {"{\"a\":Infinity}", "ERR"},
      {"{\"a\":1_000}", "ERR"},
      {"{\"a\":1 2}", "ERR"},
      // words
      {"{\"a\":True}", "ERR"},
      {"{\"a\":nul}", "ERR"},
      {"{\"a\":truex}", "ERR"},
      {"{\"a\":undefined}", "ERR"},
      // strings
      {"{\"a\":\"x}", "ERR"},
      {"{\"a\":\"x\\\"}", "ERR"},
      {"{\"a\":\"\\x41\"}", "ERR"},
      {"{\"a\":\"\\u12\"}", "ERR"},
      {"{\"a\":\"\\u12G4\"}", "ERR"},
      {"{\"a\":\"\\ud83d\"}", "ERR"},        // lone high surrogate
      {"{\"a\":\"\\ud83dx\"}", "ERR"},
      {"{\"a\":\"\\ud83d\\u0041\"}", "ERR"},
      {"{\"a\":\"\\ude00\"}", "ERR"},        // lone low surrogate
      {"{\"a\":\"\\ude00\\ud83d\"}", "ERR"}, // wrong order
      {"{\"a\":\"line\nbreak\"}", "ERR"},    // raw control character
      {"{\"a\":\"tab\there\"}", "ERR"},
      {std::string("{\"a\":\"nul\0here\"}", 17), "ERR"},
      {"{\"a\":\"\xFF\"}", "ERR"},             // invalid UTF-8
      {"{\"a\":\"\xC3\"}", "ERR"},             // truncated sequence
      {"{\"a\":\"\xC0\xAF\"}", "ERR"},         // overlong '/'
      {"{\"a\":\"\xE0\x80\xAF\"}", "ERR"},     // overlong
      {"{\"a\":\"\xED\xA0\xBD\"}", "ERR"},     // surrogate encoded in UTF-8
      {"{\"a\":\"\xF4\x90\x80\x80\"}", "ERR"}, // above U+10FFFF
      {"{\"a\":\"\xF8\x88\x80\x80\x80\"}", "ERR"},
      {"{\"\xFF\":1}", "ERR"},
      // also inside nested values, which are otherwise only passed over
      {"{\"a\":[1,]}", "ERR"},
      {"{\"a\":[01]}", "ERR"},
      {"{\"a\":{\"x\":}}", "ERR"},
      {"{\"a\":{x:1}}", "ERR"},
      {"{\"a\":[\"\\ud800\"]}", "ERR"},
      {"{\"a\":[1}", "ERR"},
      {"{\"a\":{\"b\":1]}", "ERR"},
  };
  for (const auto& c : cases) {
    CHECK_MSG(members(c.doc) == c.expected, c.doc << " => " << members(c.doc));
  }
  // an escaped NUL is a character like any other
  const JsonDocument nul = parseJsonDocument(R"({"a": "x\u0000y"})");
  CHECK(nul.ok && nul.members.size() == 1 && nul.members[0].text == std::string("x\0y", 3));
}

// Cassandra: JsonUtils.handleCaseSensitivity().
TEST(json_member_names) {
  struct {
    std::string doc, expected;
  } cases[] = {
      {R"({"tenant_id": 1})", "tenant_id:integer=1"},
      {R"({"Tenant_ID": 1})", "tenant_id:integer=1"},
      {R"({"TENANT_ID": 1})", "tenant_id:integer=1"},
      {R"({"\"Tenant_ID\"": 1})", "Tenant_ID:integer=1"},
      {R"({"\"tenant_id\"": 1})", "tenant_id:integer=1"},
      // only one pair of quotes comes off, and only a pair
      {R"({"\"\"A\"\"": 1})", "\"A\":integer=1"},
      {R"({"\"A": 1})", "\"a:integer=1"},
      {R"({"A\"": 1})", "a\":integer=1"},
      {R"({"a\"b": 1})", "a\"b:integer=1"},
      {R"({"\"\"": 1})", ":integer=1"},
      {R"({"\"A B\"": 1, "c d": 2})", "A B:integer=1 c d:integer=2"},
      // escapes are resolved before the rules apply
      {R"({"\u0054enant": 1})", "tenant:integer=1"},
      {R"({"\u0022Tenant\u0022": 1})", "Tenant:integer=1"},
      // a name of one double quote makes Cassandra fail in substring()
      {R"({"\"": 1})", "ERR"},
      // non-ASCII: only in quotes, where no case mapping happens
      {"{\"\\\"gr\xC3\xB6\xC3\x9F" "e\\\"\": 1}", "gr\xC3\xB6\xC3\x9F" "e:integer=1"},
      {"{\"gr\xC3\xB6\xC3\x9F" "e\": 1}", "ERR"},
      {R"({"\u212A": 1})", "ERR"},          // KELVIN SIGN, lower-cased to 'k' by Java
      {R"({"p\u212a": 1, "x": 2})", "ERR"}, // the same, as part of a name
      {R"({"\u0130d": 1})", "ERR"},         // dotted capital I
      // duplicates, in every disguise
      {R"({"a": 1, "a": 2})", "ERR"},
      {R"({"a": 1, "b": 2, "a": 1})", "ERR"},
      {R"({"a": 1, "A": 2})", "ERR"},
      {R"({"A": 1, "a": 2})", "ERR"},
      {R"({"a": 1, "\"a\"": 2})", "ERR"},
      {R"({"\"a\"": 1, "a": 2})", "ERR"},
      {R"({"a": 1, "\u0061": 2})", "ERR"},
      {R"({"a": 1, "\u0041": 2})", "ERR"},
      {R"({"\"A\"": 1, "\"A\"": 2})", "ERR"},
      // "A" (quoted) is put back as A, and A is then lower-cased to a: three names, one column
      {R"({"\"A\"": 1, "A": 2})", "ERR"},
      {R"({"A": 2, "\"A\"": 1})", "ERR"},
      {R"({"\"A\"": 1, "a": 2})", "ERR"},
      {R"({"\"\"A\"\"": 1, "\"A\"": 2})", "ERR"},
      {R"({"\"\"a\"\"": 1, "a": 2})", "ERR"},
      {R"({"": 1, "\"\"": 2})", "ERR"},
      // names that differ stay apart
      {R"({"a": 1, "a ": 2, " a": 3, "a\u0000": 4})", std::string("a:integer=1 a :integer=2  a:integer=3 a") + '\0' + ":integer=4"},
  };
  for (const auto& c : cases) {
    CHECK_MSG(members(c.doc) == c.expected, c.doc << " => " << members(c.doc));
  }
  const JsonDocument d = parseJsonDocument(R"({"a": 1, "a ": 2, "a\u0000": 4})");
  CHECK(d.ok && d.members.size() == 3 && d.members[2].column == std::string("a\0", 2));
  CHECK(d.find("a") == &d.members[0] && d.find("A") == nullptr && d.find("b") == nullptr);
}

TEST(json_key_extraction) {
  CHECK_EQ(jsonKeys(R"({"tenant_id": "acme", "v": 1})", kTenant), "tenant_id=[acme]");
  CHECK_EQ(jsonKeys(R"({"v": [1, {"tenant_id": "evil"}], "TENANT_ID": "acme"})", kTenant), "tenant_id=[acme]");
  CHECK_EQ(jsonKeys(R"({"\"tenant_id\"": "it's \"x\" \u00e9"})", kTenant), "tenant_id=[it's \"x\" \xC3\xA9]");
  CHECK_EQ(jsonKeys(R"({"tenant_id": ""})", kTenant), "tenant_id=[]");
  // a column created with a quoted name
  const std::vector<KeyColumn> mixed = {{"TenantId", ValueType::Text}};
  CHECK_EQ(jsonKeys(R"({"\"TenantId\"": "acme"})", mixed), "TenantId=[acme]");
  CHECK(denied(jsonKeys(R"({"TenantId": "acme"})", mixed)));  // names column tenantid
  CHECK(denied(jsonKeys(R"({"tenantid": "acme"})", mixed)));
  CHECK(denied(jsonKeys(R"({"\"tenantid\"": "acme"})", mixed)));
  CHECK(denied(jsonKeys(R"({"\"Tenant_ID\"": "acme"})", kTenant))); // names column Tenant_ID
  // composite keys: every column, in key order whatever the document order
  const std::vector<KeyColumn> two = {{"tenant_id", ValueType::Text}, {"order_id", ValueType::Int}};
  CHECK_EQ(jsonKeys(R"({"order_id": 7, "x": null, "tenant_id": "acme"})", two), "tenant_id=[acme] order_id=[int:07]");
  CHECK(denied(jsonKeys(R"({"tenant_id": "acme"})", two)));
  CHECK(denied(jsonKeys(R"({"order_id": 7})", two)));
  CHECK(denied(jsonKeys(R"({"tenant_id": "acme", "order_id": null})", two)));
  // missing, null, or of a JSON type that cannot be text
  for (const char* doc : {
           "{}",
           R"({"v": 1})",
           R"({"tenant_id": null})",
           R"({"tenant_id": 1})",
           R"({"tenant_id": 1.5})",
           R"({"tenant_id": true})",
           R"({"tenant_id": ["acme"]})",
           R"({"tenant_id": {"tenant_id": "acme"}})",
           R"({"tenant_id": {}})",
           R"({"v": {"tenant_id": "acme"}})",
           R"([{"tenant_id": "acme"}])",
           R"("{\"tenant_id\": \"acme\"}")",
           "",
           "null",
           R"({"tenant_id": "acme"} {"tenant_id": "evil"})",
           R"({"tenant_id": "acme"}, {"tenant_id": "evil"})",
           R"({"tenant_id": "acme")",
       }) {
    CHECK_MSG(denied(jsonKeys(doc, kTenant)), doc);
  }
  // no key columns known, or a key type the analyzer has no values for
  CHECK(!restrictJsonPartitionKey(R"({"tenant_id": "acme"})", {}).restricted);
  CHECK(!evaluateJsonPartitionKey(R"({"tenant_id": "acme"})", {}).ok);
  const std::vector<KeyColumn> unsupported = {{"tenant_id", ValueType::Unsupported}};
  CHECK(denied(jsonKeys(R"({"tenant_id": 1.5})", unsupported)));
  CHECK(denied(jsonKeys(R"({"tenant_id": "acme"})", unsupported)));
}

// A document that Cassandra and a careless reader would understand differently must never
// yield a key.
TEST(json_key_evasion) {
  for (const char* doc : {
           // duplicate keys: Jackson keeps the last, a first-match reader the first
           R"({"tenant_id": "acme", "tenant_id": "evil"})",
           R"({"tenant_id": "evil", "tenant_id": "acme"})",
           R"({"tenant_id": "acme", "v": 1, "tenant_id": "acme"})",
           // case tricks: both become tenant_id; in Cassandra the upper-case one wins
           R"({"tenant_id": "acme", "TENANT_ID": "evil"})",
           R"({"Tenant_id": "evil", "tenant_id": "acme"})",
           R"({"tenant_Id": "evil", "TENANT_ID": "acme"})",
           // quoted and plain spellings of the same column
           R"({"tenant_id": "acme", "\"tenant_id\"": "evil"})",
           R"({"\"tenant_id\"": "evil", "tenant_id": "acme"})",
           // "\"TENANT_ID\"" is put back as TENANT_ID, which is then lower-cased over tenant_id
           R"({"\"TENANT_ID\"": "evil", "TENANT_ID": "acme"})",
           R"({"tenant_id": "acme", "\"TENANT_ID\"": "evil", "TENANT_ID": "x"})",
           R"({"\"\"tenant_id\"\"": "evil", "\"tenant_id\"": "x", "tenant_id": "acme"})",
           R"({"\"\"tenant_id\"\"": "evil", "tenant_id": "acme"})",
           // the same name behind escapes
           R"({"tenant_id": "acme", "tenant\u005fid": "evil"})",
           R"({"tenant_id": "acme", "\u0074enant_id": "evil"})",
           R"({"tenant_id": "acme", "\u0054ENANT_ID": "evil"})",
           R"({"tenant_id": "acme", "\u0022tenant_id\u0022": "evil"})",
           R"({"tenant_id": "acme", "tenant_\u0069d": "evil"})",
           // unicode characters Java lower-cases to ASCII or near it
           R"({"tenant_id": "acme", "tenant_\u0130d": "evil"})",
           "{\"tenant_id\": \"acme\", \"tenant_\xC4\xB0" "d\": \"evil\"}",
           // the key as something other than a string
           R"({"tenant_id": {"tenant_id": "acme"}})",
           R"({"tenant_id": ["acme"]})",
           R"({"tenant_id": null, "v": "acme"})",
           // things lenient JSON readers accept
           R"({"tenant_id": "acme",})",
           R"({'tenant_id': 'acme'})",
           R"({tenant_id: "acme"})",
           R"({"tenant_id": "acme" /* , "tenant_id": "evil" */})",
           R"({"tenant_id": "acme"} garbage)",
           R"({"tenant_id": "acme"}{"tenant_id": "evil"})",
           "{\"tenant_id\": \"ac\\me\"}",
           "{\"tenant_id\": \"acme\\ud800\"}",
           "{\"tenant_id\": \"acme\xC0\x80\"}",
           "{\"tenant_id\": \"ac\nme\"}",
       }) {
    CHECK_MSG(denied(jsonKeys(doc, kTenant)), doc);
  }
  // The Kelvin sign: "p\u212A" is column pk to Cassandra.
  const std::vector<KeyColumn> pk = {{"pk", ValueType::Text}};
  CHECK(denied(jsonKeys(R"({"pk": "acme", "p\u212A": "evil"})", pk)));
  CHECK(denied(jsonKeys(R"({"p\u212A": "evil", "pk": "acme"})", pk)));
  CHECK(denied(jsonKeys(R"({"p\u212A": "evil"})", pk)));
  // An escaped value is compared as the characters it stands for.
  CHECK_EQ(jsonKeys(R"({"tenant_id": "\u0061cme"})", kTenant), "tenant_id=[acme]");
  CHECK_EQ(jsonKeys(R"({"tenant_id": "acme\u0000"})", kTenant), std::string("tenant_id=[acme\0]", 17));
  CHECK_EQ(jsonKeys(R"({"tenant_id": "acme\u0020"})", kTenant), "tenant_id=[acme ]");
  // A quote inside the document does not end the CQL string early: the statement with the
  // undoubled quote is not the same statement.
  CHECK_EQ(keysOf("INSERT INTO t JSON '{\"tenant_id\": \"it''s\"}'", kTenant), "tenant_id=[it's]");
  CHECK_EQ(keysOf("INSERT INTO t JSON '{\"tenant_id\": \"acme\"}' IF NOT EXISTS USING TTL 5", kTenant), "tenant_id=[acme]");
  CHECK_EQ(keysOf("INSERT INTO t JSON '{\"tenant_id\": \"acme\"}' DEFAULT UNSET", kTenant), "tenant_id=[acme]");
  CHECK_EQ(keysOf("INSERT INTO t JSON '{\"v\": 1}' DEFAULT UNSET", kTenant).rfind("DENY", 0), size_t{0});
  CHECK_EQ(keysOf("INSERT INTO t JSON '{\"v\": 1}' DEFAULT NULL", kTenant).rfind("DENY", 0), size_t{0});
  CHECK_EQ(keysOf("INSERT INTO t JSON $${\"tenant_id\": \"it's\"}$$", kTenant), "tenant_id=[it's]");
  CHECK_EQ(keysOf("INSERT INTO t JSON '{\"tenant_id\": \"acme\"}' ; SELECT 1", kTenant), "UNPARSEABLE");
}

// JSON values against column types: fromJSONObject() of Cassandra's types.
TEST(json_typed_values) {
  struct {
    ValueType type;
    const char* json;     // the value as written in the document
    const char* expected; // the value as policy text (parsePlainText), or nullptr: not restricted
  } cases[] = {
      // integers: numbers and decimal strings
      {ValueType::Int, "42", "42"},
      {ValueType::Int, "\"42\"", "42"},
      {ValueType::Int, "-0", "0"},
      {ValueType::Int, "\"-0\"", "0"},
      {ValueType::Int, "\"007\"", "7"},
      {ValueType::Int, "2147483647", "2147483647"},
      {ValueType::Int, "-2147483648", "-2147483648"},
      {ValueType::Int, "\"-2147483648\"", "-2147483648"},
      {ValueType::Int, "2147483648", nullptr},
      {ValueType::Int, "-2147483649", nullptr},
      {ValueType::Int, "\"2147483648\"", nullptr},
      {ValueType::Int, "42.0", nullptr},
      {ValueType::Int, "4.2e1", nullptr},
      {ValueType::Int, "42e0", nullptr},
      {ValueType::Int, "\"42.0\"", nullptr},
      {ValueType::Int, "\"+42\"", nullptr},
      {ValueType::Int, "\" 42\"", nullptr},
      {ValueType::Int, "\"42 \"", nullptr},
      {ValueType::Int, "\"0x2a\"", nullptr},
      {ValueType::Int, "\"\"", nullptr},
      {ValueType::Int, "\"-\"", nullptr},
      {ValueType::Int, "\"\\u0664\\u0662\"", nullptr}, // ARABIC-INDIC 42: Integer.parseInt takes it
      {ValueType::Int, "true", nullptr},
      {ValueType::Int, "[42]", nullptr},
      {ValueType::Int, "{\"v\": 42}", nullptr},
      {ValueType::TinyInt, "127", "127"},
      {ValueType::TinyInt, "-128", "-128"},
      {ValueType::TinyInt, "\"-128\"", "-128"},
      {ValueType::TinyInt, "128", nullptr},
      {ValueType::TinyInt, "-129", nullptr},
      {ValueType::TinyInt, "1.0", nullptr},
      {ValueType::SmallInt, "32767", "32767"},
      {ValueType::SmallInt, "-32768", "-32768"},
      {ValueType::SmallInt, "32768", nullptr},
      {ValueType::SmallInt, "\"-32769\"", nullptr},
      {ValueType::BigInt, "9223372036854775807", "9223372036854775807"},
      {ValueType::BigInt, "-9223372036854775808", "-9223372036854775808"},
      {ValueType::BigInt, "\"9223372036854775807\"", "9223372036854775807"},
      {ValueType::BigInt, "9223372036854775808", nullptr},
      {ValueType::BigInt, "-9223372036854775809", nullptr},
      {ValueType::BigInt, "1e3", nullptr},
      {ValueType::VarInt, "123456789012345678901234567890", "123456789012345678901234567890"},
      {ValueType::VarInt, "\"-123456789012345678901234567890\"", "-123456789012345678901234567890"},
      {ValueType::VarInt, "1.0", nullptr},
      {ValueType::VarInt, "true", nullptr},
      // text
      {ValueType::Text, "\"42\"", "42"},
      {ValueType::Text, "42", nullptr},
      {ValueType::Text, "true", nullptr},
      {ValueType::Ascii, "\"abc\"", "abc"},
      {ValueType::Ascii, "\"\\u00e9\"", nullptr},
      // boolean
      {ValueType::Boolean, "true", "true"},
      {ValueType::Boolean, "false", "false"},
      {ValueType::Boolean, "\"true\"", "true"},
      {ValueType::Boolean, "\"FALSE\"", "false"},
      {ValueType::Boolean, "\"\"", nullptr}, // false in Cassandra; not guessed here
      {ValueType::Boolean, "\"yes\"", nullptr},
      {ValueType::Boolean, "1", nullptr},
      {ValueType::Boolean, "0", nullptr},
      // types carried as strings
      {ValueType::Uuid, "\"12345678-9ABC-def0-1234-56789abcdef0\"", "12345678-9abc-def0-1234-56789abcdef0"},
      {ValueType::Uuid, "\"12345678-9abc-def0-1234-56789abcdef\"", nullptr},
      {ValueType::Uuid, "\"\"", nullptr},
      {ValueType::Uuid, "1", nullptr},
      {ValueType::TimeUuid, "\"12345678-9abc-11f0-8234-56789abcdef0\"", "12345678-9abc-11f0-8234-56789abcdef0"},
      {ValueType::Inet, "\"10.0.0.1\"", "10.0.0.1"},
      {ValueType::Inet, "\"::ffff:10.0.0.1\"", "10.0.0.1"},
      {ValueType::Inet, "\"example.com\"", nullptr},
      {ValueType::Inet, "\"\"", nullptr},
      {ValueType::Inet, "167772161", nullptr},
      {ValueType::Date, "\"2026-12-01\"", "2026-12-01"},
      {ValueType::Date, "\"2026-02-30\"", nullptr},
      {ValueType::Date, "\"\"", nullptr},
      {ValueType::Date, "20423", nullptr}, // SimpleDateType takes strings only
      {ValueType::Timestamp, "\"2026-12-01T10:00:00Z\"", "2026-12-01T10:00:00Z"},
      {ValueType::Timestamp, "\"2026-12-01 12:00:00+0200\"", "2026-12-01T10:00:00Z"},
      {ValueType::Timestamp, "\"2026-12-01T10:00:00\"", nullptr}, // the server's zone
      {ValueType::Timestamp, "\"now\"", nullptr},
      {ValueType::Timestamp, "\"\"", nullptr},
      {ValueType::Timestamp, "1796119200000", "2026-12-01T10:00:00Z"},
      {ValueType::Timestamp, "\"1796119200000\"", "2026-12-01T10:00:00Z"},
      // TimestampType takes a number only as a Long; Jackson reads small ones as Integer
      {ValueType::Timestamp, "0", nullptr},
      {ValueType::Timestamp, "2147483647", nullptr},
      {ValueType::Timestamp, "-2147483648", nullptr},
      {ValueType::Timestamp, "2147483648", "1970-01-25T20:31:23.648Z"},
      {ValueType::Timestamp, "1.7961192e12", nullptr},
      {ValueType::Timestamp, "9223372036854775808", nullptr},
      {ValueType::Blob, "\"0xcafe\"", "0xcafe"},
      {ValueType::Blob, "\"0xCAFE\"", "0xcafe"},
      {ValueType::Blob, "\"0x\"", "0x"},
      {ValueType::Blob, "\"0Xcafe\"", nullptr}, // BytesType wants "0x"
      {ValueType::Blob, "\"cafe\"", nullptr},
      {ValueType::Blob, "\"0xcaf\"", nullptr},
      {ValueType::Blob, "\"0xzz\"", nullptr},
      {ValueType::Blob, "51966", nullptr},
  };
  for (const auto& c : cases) {
    const std::vector<KeyColumn> pk = {{"k", c.type}};
    const std::string doc = std::string("{\"v\": 0, \"K\": ") + c.json + "}";
    const std::string got = jsonKeys(doc, pk);
    if (c.expected == nullptr) {
      CHECK_MSG(denied(got), valueTypeName(c.type) << " " << c.json << " => " << got);
      continue;
    }
    const auto want = parsePlainText(c.type, c.expected);
    CHECK_MSG(want.has_value(), valueTypeName(c.type) << " " << c.expected);
    if (want) {
      KeyValues v;
      v.ok = true;
      v.columns = {{*want}};
      CHECK_MSG(got == render(v, pk), valueTypeName(c.type) << " " << c.json << " => " << got);
    }
  }
  // null is never a key, whatever the type.
  for (int t = 1; t <= static_cast<int>(ValueType::Blob); t++) {
    const std::vector<KeyColumn> pk = {{"k", static_cast<ValueType>(t)}};
    CHECK(denied(jsonKeys("{\"k\": null}", pk)));
    CHECK(denied(jsonKeys("{\"k\": [1]}", pk)));
    CHECK(denied(jsonKeys("{\"k\": {\"k\": 1}}", pk)));
    CHECK(denied(jsonKeys("{\"k\": 1.5}", pk)));
  }
}

// The same row as INSERT ... JSON, as a normal INSERT with literals, and as a normal INSERT
// with bound values: one key.
TEST(json_equals_normal_insert) {
  const std::vector<KeyColumn> pk = {
      {"tenant_id", ValueType::Text}, {"n", ValueType::BigInt}, {"id", ValueType::Uuid},
      {"ok", ValueType::Boolean},     {"day", ValueType::Date}, {"at", ValueType::Timestamp},
      {"ip", ValueType::Inet},        {"raw", ValueType::Blob}, {"big", ValueType::VarInt},
      {"s", ValueType::SmallInt},
  };
  const std::string normal = keysOf(
      "INSERT INTO t (tenant_id, n, id, ok, day, at, ip, raw, big, s, v) VALUES ('a''c\"me', -42, "
      "12345678-9abc-def0-1234-56789abcdef0, true, '2026-12-01', '2026-12-01T10:00:00Z', '10.0.0.1', "
      "0xCAFE, 123456789012345678901234567890, 7, 1)",
      pk);
  CHECK(!denied(normal));
  const char* docs[] = {
      R"({"tenant_id": "a'c\"me", "n": -42, "id": "12345678-9abc-def0-1234-56789abcdef0", "ok": true,
          "day": "2026-12-01", "at": "2026-12-01T10:00:00Z", "ip": "10.0.0.1", "raw": "0xCAFE",
          "big": 123456789012345678901234567890, "s": 7, "v": 1})",
      // other spellings of the same values, other order, other name forms
      R"({"v": [1, 2], "S": "7", "BIG": "123456789012345678901234567890", "raw": "0xcafe",
          "ip": "::ffff:10.0.0.1", "at": 1796119200000, "day": "2147504436", "ok": "TRUE",
          "ID": "12345678-9ABC-DEF0-1234-56789ABCDEF0", "\"n\"": "-42", "Tenant_Id": "a\u0027c\u0022me"})",
  };
  for (const char* doc : docs) {
    CHECK_EQ(jsonKeys(doc, pk), normal);
  }
  const std::vector<KeyColumn> day = {{"day", ValueType::Date}};
  CHECK_EQ(keysOf("INSERT INTO t JSON '{\"day\": \"2026-12-01\"}'", day),
           keysOf("INSERT INTO t (day) VALUES ('2026-12-01')", day));
  // Bound values of a normal INSERT against a bound document.
  const Buffer tenant = {'a', 'c', 'm', 'e'};
  Buffer order;
  putI32(order, 7);
  const std::vector<KeyColumn> two = {{"tenant_id", ValueType::Text}, {"order_id", ValueType::Int}};
  const std::string doc = R"({"order_id": 7, "tenant_id": "acme", "note": "x"})";
  const Buffer doc_bytes(doc.begin(), doc.end());
  CHECK_EQ(keysOf("INSERT INTO t JSON ?", two, {Value::of(doc_bytes)}),
           keysOf("INSERT INTO t (tenant_id, order_id, note) VALUES (?, ?, 'x')", two,
                  {Value::of(tenant), Value::of(order)}));
}

TEST(json_bound_document) {
  const std::string doc = R"({"tenant_id": "acme", "v": 1})";
  const Buffer bytes(doc.begin(), doc.end());
  const Buffer ttl = {0, 0, 0, 5};
  const Analysis a = analyze("INSERT INTO t JSON ?");
  const KeyRestriction r = restrictPartitionKey(a.statement, kTenant);
  CHECK(r.restricted && r.json_document && r.components.size() == 1);
  CHECK(r.components[0].json_document && r.components[0].operands.size() == 1 &&
        r.components[0].operands[0].is_marker);
  // a literal document gives an ordinary restriction
  const KeyRestriction lit = restrictPartitionKey(analyze("INSERT INTO t JSON '" + doc + "'").statement, kTenant);
  CHECK(lit.restricted && !lit.json_document && lit.components.size() == 1 && !lit.components[0].json_document &&
        lit.components[0].operands.size() == 1 && !lit.components[0].operands[0].is_marker &&
        lit.components[0].operands[0].text == "acme");

  CHECK_EQ(keysOf("INSERT INTO t JSON ?", kTenant, {Value::of(bytes)}), "tenant_id=[acme]");
  // the document's marker is not the first one
  {
    const Analysis b = analyze("BEGIN BATCH INSERT INTO u (tenant_id) VALUES (?); INSERT INTO t JSON ? USING TTL ?; APPLY BATCH");
    CHECK(b.parseable && b.children.size() == 2);
    const Buffer other = {'x'};
    const std::vector<Value> values = {Value::of(other), Value::of(bytes), Value::of(ttl)};
    if (b.children.size() == 2) {
      CHECK_EQ(render(evaluatePartitionKey(restrictPartitionKey(b.children[1], kTenant), BoundValues{values, {}}), kTenant),
               "tenant_id=[acme]");
      CHECK_EQ(render(evaluatePartitionKey(restrictPartitionKey(b.children[0], kTenant), BoundValues{values, {}}), kTenant),
               "tenant_id=[x]");
    }
  }
  // named values: Cassandra calls the `?` of a JSON insert "[json]"
  CHECK_EQ(keysOf("INSERT INTO t JSON ? USING TTL ?", kTenant, {Value::of(ttl), Value::of(bytes)}, {"[ttl]", "[json]"}),
           "tenant_id=[acme]");
  CHECK_EQ(keysOf("INSERT INTO t JSON :doc", kTenant, {Value::of(ttl), Value::of(bytes)}, {"x", "doc"}), "tenant_id=[acme]");
  CHECK(denied(keysOf("INSERT INTO t JSON :doc", kTenant, {Value::of(bytes)}, {"[json]"})));
  CHECK(denied(keysOf("INSERT INTO t JSON ?", kTenant, {Value::of(bytes), Value::of(bytes)}, {"[json]", "[json]"})));
  // no value, null, unset, not a document
  CHECK(denied(keysOf("INSERT INTO t JSON ?", kTenant)));
  CHECK(denied(keysOf("INSERT INTO t JSON ?", kTenant, {Value::null()})));
  CHECK(denied(keysOf("INSERT INTO t JSON ?", kTenant, {Value::unset()})));
  const Buffer empty, garbage = {'{', '"', 0xFF, '"', ':', '1', '}'}, plain = {'a', 'c', 'm', 'e'};
  CHECK(denied(keysOf("INSERT INTO t JSON ?", kTenant, {Value::of(empty)})));
  CHECK(denied(keysOf("INSERT INTO t JSON ?", kTenant, {Value::of(garbage)})));
  // A caller that took the marker for a tenant_id value would compare the whole document;
  // the document itself as the key is never what comes out.
  CHECK(denied(keysOf("INSERT INTO t JSON ?", kTenant, {Value::of(plain)})));
  // A restriction put together by hand in a shape the analyzer never produces.
  KeyRestriction odd = r;
  odd.json_document = false;
  CHECK(!evaluatePartitionKey(odd, BoundValues{std::vector<Value>{Value::of(bytes)}, {}}).ok);
  odd = r;
  odd.components[0].operands.clear();
  CHECK(!evaluatePartitionKey(odd, BoundValues{std::vector<Value>{Value::of(bytes)}, {}}).ok);
}

TEST(json_limits) {
  auto doc = [](const std::string& value) { return "{\"tenant_id\": \"acme\", \"v\": " + value + "}"; };
  // nesting
  auto nested = [](size_t depth, bool objects) {
    std::string s;
    for (size_t i = 0; i < depth; i++) {
      s += objects ? "{\"a\":" : "[";
    }
    s += "1";
    for (size_t i = 0; i < depth; i++) {
      s += objects ? "}" : "]";
    }
    return s;
  };
  const JsonLimits defaults;
  for (bool objects : {false, true}) {
    CHECK_EQ(jsonKeys(doc(nested(static_cast<size_t>(defaults.max_depth), objects)), kTenant), "tenant_id=[acme]");
    CHECK(denied(jsonKeys(doc(nested(static_cast<size_t>(defaults.max_depth) + 1, objects)), kTenant)));
    CHECK(denied(jsonKeys(doc(nested(100000, objects)), kTenant)));
  }
  CHECK(denied(jsonKeys(doc(std::string(200000, '[')), kTenant)));
  CHECK(denied(jsonKeys(std::string(200000, '{'), kTenant)));
  JsonLimits deep;
  deep.max_depth = 1 << 30; // honoured up to 256 only
  CHECK(parseJsonDocument(doc(nested(256, false)), deep).ok);
  CHECK(!parseJsonDocument(doc(nested(257, false)), deep).ok);
  CHECK(!parseJsonDocument(doc(nested(500000, true)), deep).ok);
  JsonLimits flat;
  flat.max_depth = 0;
  CHECK(parseJsonDocument(doc("1"), flat).ok && !parseJsonDocument(doc("[]"), flat).ok);
  flat.max_depth = -5;
  CHECK(parseJsonDocument(doc("1"), flat).ok && !parseJsonDocument(doc("{}"), flat).ok);
  // size
  const std::string padding(defaults.max_document_bytes, ' ');
  CHECK(denied(jsonKeys(padding + doc("1"), kTenant)));
  const std::string fits = doc("\"" + std::string(defaults.max_document_bytes - 64, 'x') + "\"");
  CHECK(fits.size() <= defaults.max_document_bytes);
  CHECK_EQ(render(evaluateJsonPartitionKey(fits, kTenant), kTenant), "tenant_id=[acme]");
  CHECK(!evaluateJsonPartitionKey(fits + std::string(64, ' '), kTenant).ok);
  JsonLimits small;
  small.max_document_bytes = 16;
  CHECK(!evaluateJsonPartitionKey(doc("1"), kTenant, small).ok);
  // members
  auto wide = [](size_t n) {
    std::string s = "{\"tenant_id\": \"acme\"";
    for (size_t i = 1; i < n; i++) {
      s += ",\"c" + std::to_string(i) + "\":" + std::to_string(i);
    }
    return s + "}";
  };
  CHECK_EQ(render(evaluateJsonPartitionKey(wide(defaults.max_members), kTenant), kTenant), "tenant_id=[acme]");
  CHECK(!evaluateJsonPartitionKey(wide(defaults.max_members + 1), kTenant).ok);
  // a huge key value: varint digits are capped (values.cc), text is not
  const std::vector<KeyColumn> big = {{"k", ValueType::VarInt}};
  CHECK(evaluateJsonPartitionKey("{\"k\": " + std::string(1024, '9') + "}", big).ok);
  CHECK(!evaluateJsonPartitionKey("{\"k\": " + std::string(1025, '9') + "}", big).ok);
  CHECK(!evaluateJsonPartitionKey("{\"k\": \"" + std::string(100000, '9') + "\"}", big).ok);
}

TEST(json_linear_time) {
  auto build = [](const char* head, const char* unit, size_t n, const char* tail) {
    std::string s = head;
    for (size_t i = 0; i < n; i++) {
      s += unit;
    }
    return s + tail;
  };
  struct {
    const char *name, *head, *unit, *tail;
  } shapes[] = {
      {"long string", "{\"tenant_id\": \"", "abcdefgh", "\"}"},
      {"escapes", "{\"tenant_id\": \"", "\\u0041\\n\\ud83d\\ude00", "\"}"},
      {"utf-8", "{\"tenant_id\": \"", "\xC3\xA9\xE2\x82\xAC\xF0\x9F\x98\x80", "\"}"},
      {"array", "{\"tenant_id\": \"acme\", \"v\": [0", ",1.5e3", "]}"},
      {"object", "{\"tenant_id\": \"acme\", \"v\": {\"a\":0", ",\"a\":[]", "}}"},
      {"long name", "{\"", "TENANT_ID", "\": 1}"},
      {"quoted name", "{\"", "\\\"", "\": 1}"},
      {"same members", "{\"a\": 1", ",\"a\":1", "}"},
      {"open brackets", "{\"v\": ", "[", ""},
      {"open objects", "{\"v\": ", "{\"a\":", ""},
      {"white space", "{", " \n\t\r", "}"},
      {"digits", "{\"tenant_id\": ", "1234567890", "}"},
      {"unterminated", "{\"tenant_id\": \"", "\\\\", ""},
      {"bad tail", "{\"tenant_id\": \"acme\"}", "  ", "x"},
  };
  JsonLimits limits;
  limits.max_document_bytes = 64 << 20;
  limits.max_members = 1 << 30;
  for (const auto& sh : shapes) {
    auto time = [&](size_t n) {
      const std::string s = build(sh.head, sh.unit, n, sh.tail);
      double best = 1e9;
      for (int rep = 0; rep < 3; rep++) {
        const auto t0 = std::chrono::steady_clock::now();
        const KeyValues v = evaluateJsonPartitionKey(s, kTenant, limits);
        const auto t1 = std::chrono::steady_clock::now();
        (void)v;
        best = std::min(best, std::chrono::duration<double>(t1 - t0).count());
      }
      return best;
    };
    const double small = time(20000), large = time(160000);
    // 8x the input may take up to 24x the time (noise, cache effects), as in parser_linear_time.
    CHECK_MSG(large < small * 24 + 0.01,
              sh.name << ": " << small * 1e3 << " ms for 20k units, " << large * 1e3 << " ms for 160k");
  }
  // Many distinct members: the duplicate check sorts their names.
  auto members_doc = [](size_t n) {
    std::string s = "{\"tenant_id\": \"acme\"";
    for (size_t i = 0; i < n; i++) {
      s += ",\"c" + std::to_string(i) + "\":1";
    }
    return s + "}";
  };
  const std::string m20 = members_doc(20000), m160 = members_doc(160000);
  auto time = [&](const std::string& s) {
    double best = 1e9;
    for (int rep = 0; rep < 3; rep++) {
      const auto t0 = std::chrono::steady_clock::now();
      const KeyValues v = evaluateJsonPartitionKey(s, kTenant, limits);
      const auto t1 = std::chrono::steady_clock::now();
      CHECK(v.ok);
      best = std::min(best, std::chrono::duration<double>(t1 - t0).count());
    }
    return best;
  };
  const double small = time(m20), large = time(m160);
  CHECK_MSG(large < small * 24 + 0.01, "members: " << small * 1e3 << " ms for 20k, " << large * 1e3 << " ms for 160k");
}
