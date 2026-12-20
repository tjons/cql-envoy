#pragma once

#include <string>

#include "envoy/common/time.h"
#include "envoy/formatter/substitution_formatter.h"

#include "contrib/cql_proxy/filters/network/source/cql_session.h"

namespace Envoy {
namespace Extensions {
namespace NetworkFilters {
namespace CqlProxy {

/**
 * What the %CQL_...% access log commands read: one request (or one EVENT) and the state of its
 * connection at the time the entry is written. Handed to the access loggers as the extension of
 * the formatter context; it lives on the stack of the call that logs.
 */
class CqlLogEntry : public Formatter::Context::Extension {
public:
  CqlLogEntry(const RequestRecord& record, const ConnectionState& connection,
              const std::string& node, SystemTime start_time)
      : record_(record), connection_(connection), node_(node), start_time_(start_time) {}

  const RequestRecord& record_;
  const ConnectionState& connection_;
  // host_id of the node the connection is bound to; empty if not known.
  const std::string& node_;
  // Wall-clock time of the request's first byte.
  const SystemTime start_time_;
};

/**
 * The parser for the commands a cql_proxy access log format can use besides Envoy's own:
 *
 *   CQL_OPCODE             request opcode by name (QUERY, EXECUTE, ...); EVENT for an event
 *   CQL_STREAM             stream id
 *   CQL_PROTOCOL_VERSION   protocol version of the request frame
 *   CQL_ROLE               role the connection authenticated as (empty before AUTH_SUCCESS)
 *   CQL_KEYSPACE           keyspace the connection is using when the entry is written
 *   CQL_CONSISTENCY        consistency level of a QUERY or EXECUTE, by name
 *   CQL_OUTCOME            response, local_reply, superseded, connection_closed, event,
 *                          proxy_event (an event the filter made itself)
 *   CQL_RESPONSE_OPCODE    opcode of the response by name
 *   CQL_RESULT_KIND        Void, Rows, Set_keyspace, Prepared, Schema_change
 *   CQL_ERROR_CODE         error code of an ERROR response, as 0x2200
 *   CQL_ERROR_NAME         its name, as Invalid
 *   CQL_REQUEST_BYTES      size of the request frame
 *   CQL_RESPONSE_BYTES     size of the response frame
 *   CQL_DURATION           first request byte to last response byte, microseconds
 *   CQL_UPSTREAM_DURATION  request forwarded to first response byte, microseconds
 *   CQL_START_TIME         when the first request byte arrived, UTC with milliseconds
 *   CQL_PREPARED_ID        id of the prepared statement (EXECUTE, PREPARE), hexadecimal
 *   CQL_TOPOLOGY_REWRITTEN true if topology rewriting replaced the response
 *   CQL_DRIVER_NAME        DRIVER_NAME of the connection's STARTUP
 *   CQL_DRIVER_VERSION     DRIVER_VERSION of the connection's STARTUP
 *   CQL_COMPRESSION        none, lz4 or snappy
 *   CQL_NODE               host_id of the node the connection is bound to (mirrored mode)
 *
 * A value that is not known prints as "-" (null in JSON). Sizes, durations, the stream id and the
 * protocol version are numbers in JSON. Nothing a client binds, no password, no SASL token and no
 * statement text is available to a format.
 */
Formatter::CommandParserPtr createCqlCommandParser();

// Names used by the commands above; null or empty for a value without one.
const char* consistencyName(uint16_t consistency);
const char* resultKindName(int32_t kind);
const char* errorCodeName(int32_t code);
const char* compressionName(cql::Compression compression);

} // namespace CqlProxy
} // namespace NetworkFilters
} // namespace Extensions
} // namespace Envoy
