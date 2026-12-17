// Typed parsers and serializers for CQL message bodies (protocol v3, v4, v5).
//
// Parsed messages are views: every string_view / Bytes points into the body that was
// parsed, so the body must outlive the message. Parsers are strict: unknown flag bits,
// unknown kinds and trailing bytes make them fail (a proxy that enforces policy must not
// accept what it does not fully understand). For any body a parser accepts, the matching
// serializer reproduces the same bytes.
#pragma once

#include <optional>
#include <variant>
#include <vector>

#include "cql_codec/types.h"
#include "cql_codec/wire.h"

namespace cql {

// ---- what precedes the message in a frame body, selected by the frame flags ----

struct BodyPrefix {
  std::optional<Bytes> tracing_id; // 16 bytes; responses with FrameFlags::Tracing
  StringList warnings;             // responses with FrameFlags::Warning
  BytesMap custom_payload;         // FrameFlags::CustomPayload
};
// Splits an uncompressed frame body into prefix and message. `message` is the remainder.
bool parseBodyPrefix(const FrameHeader& h, Bytes body, BodyPrefix& prefix, Bytes& message);
// Writes the prefix sections selected by h.flags.
void serializeBodyPrefix(const FrameHeader& h, const BodyPrefix& prefix, Buffer& out);

// ---- handshake ----

struct Startup {
  StringMap options;
  std::optional<std::string_view> option(std::string_view key) const;
};
struct Supported {
  StringMultimap options;
};
struct Authenticate {
  std::string_view authenticator;
};
// AUTH_RESPONSE, AUTH_CHALLENGE and AUTH_SUCCESS all carry one [bytes] token.
struct AuthToken {
  Value token;
};
// SASL PLAIN token: authzid NUL authcid NUL password.
struct PlainCredentials {
  std::string_view authorization_id;
  std::string_view username;
  std::string_view password;
};
bool parsePlainCredentials(Bytes token, PlainCredentials& out);

// ---- requests ----

namespace QueryFlags {
constexpr uint32_t Values = 0x01;
constexpr uint32_t SkipMetadata = 0x02;
constexpr uint32_t PageSize = 0x04;
constexpr uint32_t PagingState = 0x08;
constexpr uint32_t SerialConsistency = 0x10;
constexpr uint32_t DefaultTimestamp = 0x20;
constexpr uint32_t NamesForValues = 0x40;
constexpr uint32_t Keyspace = 0x80;       // v5
constexpr uint32_t NowInSeconds = 0x100; // v5
} // namespace QueryFlags

// <query_parameters> of QUERY and EXECUTE. Optional fields are present on the wire exactly
// when their flag is set in `flags`; the serializer follows `flags`, not the field values.
struct QueryParameters {
  uint16_t consistency = 0;
  uint32_t flags = 0;        // one byte on the wire in v3/v4, [int] in v5
  std::vector<Value> values; // Values
  StringList names;          // Values + NamesForValues: one name per value
  int32_t page_size = 0;
  Value paging_state;
  uint16_t serial_consistency = 0;
  int64_t timestamp = 0;
  std::string_view keyspace;
  int32_t now_in_seconds = 0;
};

struct Query {
  std::string_view query;
  QueryParameters params;
};

struct Execute {
  Bytes id;
  Bytes result_metadata_id; // v5
  QueryParameters params;
};

namespace PrepareFlags {
constexpr uint32_t Keyspace = 0x01;
}
struct Prepare {
  std::string_view query;
  uint32_t flags = 0; // v5
  std::string_view keyspace;
};

struct BatchStatement {
  uint8_t kind = 0;       // 0: query string, 1: prepared id
  std::string_view query; // kind 0
  Bytes id;               // kind 1
  std::vector<Value> values;
};
struct Batch {
  uint8_t type = 0; // 0 LOGGED, 1 UNLOGGED, 2 COUNTER
  std::vector<BatchStatement> statements;
  uint16_t consistency = 0;
  uint32_t flags = 0; // SerialConsistency, DefaultTimestamp, Keyspace (v5), NowInSeconds (v5)
  uint16_t serial_consistency = 0;
  int64_t timestamp = 0;
  std::string_view keyspace;
  int32_t now_in_seconds = 0;
};

struct Register {
  StringList event_types;
};

// ---- RESULT ----

namespace TypeId {
constexpr uint16_t Custom = 0x0000;
constexpr uint16_t List = 0x0020;
constexpr uint16_t Map = 0x0021;
constexpr uint16_t Set = 0x0022;
constexpr uint16_t Udt = 0x0030;
constexpr uint16_t Tuple = 0x0031;
} // namespace TypeId

// A column type [option]. Simple types have only `id`.
struct ColumnType {
  uint16_t id = 0;
  std::string_view custom;        // Custom: Java class name
  std::vector<ColumnType> params; // List/Set: 1, Map: 2, Tuple: n, Udt: one per field
  std::string_view udt_keyspace;
  std::string_view udt_name;
  StringList udt_field_names;
};

struct ColumnSpec {
  std::string_view keyspace; // empty when the metadata has a global table spec
  std::string_view table;
  std::string_view name;
  ColumnType type;
};

namespace RowsFlags {
constexpr uint32_t GlobalTablesSpec = 0x01;
constexpr uint32_t HasMorePages = 0x02;
constexpr uint32_t NoMetadata = 0x04;
constexpr uint32_t MetadataChanged = 0x08; // v5
} // namespace RowsFlags

struct ResultMetadata {
  uint32_t flags = 0;
  int32_t column_count = 0;
  Value paging_state;            // HasMorePages
  Bytes new_metadata_id;         // MetadataChanged
  std::string_view keyspace;     // GlobalTablesSpec
  std::string_view table;        // GlobalTablesSpec
  std::vector<ColumnSpec> columns; // empty with NoMetadata
};

struct Rows {
  ResultMetadata metadata;
  int32_t row_count = 0;
  // row_count * column_count cells, each a [bytes]. Walk them with RowReader.
  Bytes row_data;
};

// Iterates the cells of Rows::row_data in row-major order.
class RowReader {
public:
  explicit RowReader(Bytes row_data) : r_(row_data) {}
  // False at the end of the data or on malformed data.
  bool next(Value& cell) {
    if (r_.remaining() == 0) {
      return false;
    }
    cell = r_.bytes();
    return r_.ok();
  }

private:
  Reader r_;
};

struct PreparedMetadata {
  uint32_t flags = 0; // GlobalTablesSpec
  int32_t column_count = 0;
  std::vector<uint16_t> pk_indexes; // v4+
  std::string_view keyspace;
  std::string_view table;
  std::vector<ColumnSpec> columns;
};

struct Prepared {
  Bytes id;
  Bytes result_metadata_id; // v5
  PreparedMetadata metadata;
  ResultMetadata result_metadata;
};

// Body of a Schema_change result and of a SCHEMA_CHANGE event.
struct SchemaChange {
  std::string_view change_type; // CREATED, UPDATED, DROPPED
  std::string_view target;      // KEYSPACE, TABLE, TYPE, FUNCTION, AGGREGATE
  std::string_view keyspace;
  std::string_view name;   // all targets but KEYSPACE
  StringList arg_types;    // FUNCTION, AGGREGATE
};

namespace ResultKind {
constexpr int32_t Void = 1;
constexpr int32_t Rows = 2;
constexpr int32_t SetKeyspace = 3;
constexpr int32_t Prepared = 4;
constexpr int32_t SchemaChange = 5;
} // namespace ResultKind

struct Result {
  int32_t kind = 0;
  Rows rows;                  // Rows
  std::string_view keyspace;  // SetKeyspace
  Prepared prepared;          // Prepared
  SchemaChange schema_change; // SchemaChange
};

// ---- EVENT ----

struct Inet {
  Bytes address; // 4 or 16 bytes
  int32_t port = 0;
};

struct Event {
  std::string_view type;      // TOPOLOGY_CHANGE, STATUS_CHANGE, SCHEMA_CHANGE
  std::string_view change;    // TOPOLOGY_CHANGE / STATUS_CHANGE: NEW_NODE, UP, DOWN, ...
  Inet node;                  // TOPOLOGY_CHANGE / STATUS_CHANGE
  SchemaChange schema_change; // SCHEMA_CHANGE
};

// ---- ERROR ----

namespace ErrorCodes {
constexpr int32_t ServerError = 0x0000;
constexpr int32_t ProtocolError = 0x000A;
constexpr int32_t BadCredentials = 0x0100;
constexpr int32_t Unavailable = 0x1000;
constexpr int32_t Overloaded = 0x1001;
constexpr int32_t IsBootstrapping = 0x1002;
constexpr int32_t TruncateError = 0x1003;
constexpr int32_t WriteTimeout = 0x1100;
constexpr int32_t ReadTimeout = 0x1200;
constexpr int32_t ReadFailure = 0x1300;
constexpr int32_t FunctionFailure = 0x1400;
constexpr int32_t WriteFailure = 0x1500;
constexpr int32_t CdcWriteFailure = 0x1600;
constexpr int32_t CasWriteUnknown = 0x1700;
constexpr int32_t SyntaxError = 0x2000;
constexpr int32_t Unauthorized = 0x2100;
constexpr int32_t Invalid = 0x2200;
constexpr int32_t ConfigError = 0x2300;
constexpr int32_t AlreadyExists = 0x2400;
constexpr int32_t Unprepared = 0x2500;
} // namespace ErrorCodes

struct FailureReason {
  Bytes endpoint; // 4 or 16 address bytes
  uint16_t code = 0;
};

// Only the fields of the given code are meaningful.
struct Error {
  int32_t code = 0;
  std::string_view message;
  // Unavailable, *Timeout, *Failure, CasWriteUnknown
  uint16_t consistency = 0;
  int32_t required = 0;  // Unavailable
  int32_t alive = 0;     // Unavailable
  int32_t received = 0;  // *Timeout, *Failure, CasWriteUnknown
  int32_t block_for = 0; // *Timeout, *Failure, CasWriteUnknown
  int32_t num_failures = 0;           // *Failure; in v5 the count of `failures`
  std::vector<FailureReason> failures; // *Failure, v5
  uint8_t data_present = 0;           // ReadTimeout, ReadFailure
  std::string_view write_type;        // WriteTimeout, WriteFailure
  uint16_t contentions = 0;           // WriteTimeout with write_type CAS, v5
  std::string_view keyspace;          // FunctionFailure, AlreadyExists
  std::string_view name;              // FunctionFailure: function; AlreadyExists: table
  StringList arg_types;               // FunctionFailure
  Bytes unprepared_id;                // Unprepared
  Bytes extra;                        // unknown codes: whatever follows the message
};

// ---- per-message parse / serialize ----
// `version` is the frame's protocol version. Parsers take the message part of the body
// (after parseBodyPrefix) and return false on malformed input.

bool parseStartup(Bytes body, Startup& out);
void serializeStartup(const Startup& m, Buffer& out);
bool parseSupported(Bytes body, Supported& out);
void serializeSupported(const Supported& m, Buffer& out);
bool parseAuthenticate(Bytes body, Authenticate& out);
void serializeAuthenticate(const Authenticate& m, Buffer& out);
bool parseAuthToken(Bytes body, AuthToken& out);
void serializeAuthToken(const AuthToken& m, Buffer& out);
bool parseQuery(Bytes body, uint8_t version, Query& out);
void serializeQuery(const Query& m, uint8_t version, Buffer& out);
bool parseExecute(Bytes body, uint8_t version, Execute& out);
void serializeExecute(const Execute& m, uint8_t version, Buffer& out);
bool parsePrepare(Bytes body, uint8_t version, Prepare& out);
void serializePrepare(const Prepare& m, uint8_t version, Buffer& out);
bool parseBatch(Bytes body, uint8_t version, Batch& out);
void serializeBatch(const Batch& m, uint8_t version, Buffer& out);
bool parseRegister(Bytes body, Register& out);
void serializeRegister(const Register& m, Buffer& out);
bool parseResult(Bytes body, uint8_t version, Result& out);
void serializeResult(const Result& m, uint8_t version, Buffer& out);
bool parseEvent(Bytes body, Event& out);
void serializeEvent(const Event& m, Buffer& out);
bool parseError(Bytes body, uint8_t version, Error& out);
void serializeError(const Error& m, uint8_t version, Buffer& out);

// ---- generic dispatch by opcode ----

struct Empty {}; // READY, OPTIONS

using Message = std::variant<std::monostate, Empty, Startup, Supported, Authenticate, AuthToken,
                             Query, Execute, Prepare, Batch, Register, Result, Event, Error>;

// Parses the message part of a frame body according to h.opcode and h.version.
bool parseMessage(const FrameHeader& h, Bytes message, Message& out);
// Serializes the alternative held by `m` (monostate writes nothing).
void serializeMessage(const FrameHeader& h, const Message& m, Buffer& out);

} // namespace cql
