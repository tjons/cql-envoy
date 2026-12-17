.. _config_network_filters_cql_proxy:

CQL proxy
=========

The CQL proxy filter decodes the Cassandra native protocol (CQL binary protocol, versions 3, 4
and 5, including the checksummed segments of version 5) between a driver and a Cassandra node.
It is not a terminal filter: it must be followed by the
:ref:`TCP proxy <config_network_filters_tcp_proxy>`, which owns the upstream connection. Each
downstream connection is bound to one upstream connection, and the authentication handshake
passes through unchanged.

The filter observes the traffic and emits :ref:`statistics <config_network_filters_cql_proxy_stats>`
and, if configured, an :ref:`access log entry for every request
<config_network_filters_cql_proxy_access_log>`. It keeps, per connection, the negotiated
protocol version, the role name of the SASL PLAIN token (trusted only after the server answered
``AUTH_SUCCESS``) and the keyspace in use. In :ref:`mirrored mode
<config_network_filters_cql_proxy_topology>` it also rewrites the cluster topology that drivers
discover, so that they reach every node through Envoy.

.. attention::

   The ``cql_proxy`` filter is experimental and is currently under active development.

.. warning::

   The ``cql_proxy`` filter was tested with Apache Cassandra 5.0 only.

* This filter should be configured with the type URL
  ``type.googleapis.com/envoy.extensions.filters.network.cql_proxy.v3alpha.CqlProxy``.
* :ref:`v3 API reference <envoy_v3_api_msg_extensions.filters.network.cql_proxy.v3alpha.CqlProxy>`

Configuration
-------------

.. code-block:: yaml

  filter_chains:
  - filters:
    - name: envoy.filters.network.cql_proxy
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.filters.network.cql_proxy.v3alpha.CqlProxy
        stat_prefix: cassandra
    - name: envoy.filters.network.tcp_proxy
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy
        stat_prefix: cassandra
        cluster: cassandra_node_1

.. _config_network_filters_cql_proxy_topology:

Mirrored topology
-----------------

A driver connects to a contact point, reads ``system.local``, ``system.peers`` and
``system.peers_v2``, and then opens connections to every node it found there. In ``MIRRORED``
mode the filter advertises each Cassandra node at an endpoint of the proxy instead. Give every
node an address of its own, all on one port, next to a contact address that clients configure:

* ``rpc_address`` / ``native_address`` become the node's advertised address and ``native_port`` /
  ``rpc_port`` its advertised port. Tokens, ``host_id``, data center, rack and the internode
  address ``peer`` are not changed.
* Rows of nodes that are not listed are removed, so a client never learns of them.
* ``TOPOLOGY_CHANGE`` and ``STATUS_CHANGE`` events are rewritten the same way; events for nodes
  that are not listed, or whose address is not known yet, are dropped. gocql matches events
  against the internode address, so it has to get events with the address the node sent. By
  default the filter decides from the ``DRIVER_NAME`` of ``STARTUP``, which is only a hint; set
  ``event_address_mode`` where the drivers are known.
* ``system.local`` carries the endpoint of the node the connection is bound to. The filter knows
  that node from the upstream host ``tcp_proxy`` connected to, if a listed node has that
  ``native_address``; else from the listener address the client connected to, if it is a node's
  advertised endpoint; else from the first ``system.local`` row with a ``host_id``.

Envoy needs a listener (or a filter chain matched on the destination address) for the contact
endpoint and one for each node's endpoint, the latter routing to that node only. All of them must
carry the same ``topology``: filter chains with an equal topology share what they learn, for
example statements that read these tables and were prepared on another connection.

.. code-block:: yaml

  - name: envoy.filters.network.cql_proxy
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.filters.network.cql_proxy.v3alpha.CqlProxy
      stat_prefix: node1
      topology:
        mode: MIRRORED
        contact_address: 192.0.2.10
        contact_port: 9042
        static_nodes:
          nodes:
          - host_id: cbdb6f16-e759-4b1d-8cac-5c0513964d9a
            address: 192.0.2.11
            port: 9042
            native_address: 10.0.0.1
            native_port: 9042
          - host_id: 92d54e83-b2fd-4a95-9f95-4ce7542c9ee6
            address: 192.0.2.12
            port: 9042
            native_address: 10.0.0.2
            native_port: 9042

The configuration is refused if two nodes have the same advertised address and port, or if a
node is advertised at the contact address and port.

Nodes can also share one address and differ by port. The Python and Java drivers work with
that. gocql does not, because it tells hosts apart by address alone, and neither does the Node.js
driver, which reads only the legacy ``system.peers`` (no port column) and dials every node on the
port it was configured with. Such a topology is accepted with a warning in the log;
``require_address_per_node`` refuses it.

Requests are never changed. The response stream of a connection passes through untouched except
while a read of one of the three tables awaits its result, and, on a connection that has sent
``REGISTER``, from then on. A result that cannot be rewritten is replaced by a ``Server_error`` on
its stream. A connection with more than 256 such reads in flight is closed.

The rewrite steers drivers; it is not an access control boundary. ``SELECT JSON``, aliased or
computed address columns and other tables that expose addresses are not rewritten, and the
internode addresses stay visible.

Decoding errors
---------------

A stream that cannot be decoded (a protocol version below 3, an unknown opcode, a frame larger
than ``max_frame_size``, a checksum mismatch in a version 5 segment) closes the connection. The
buffer that held the error is not forwarded. Frames with a protocol version above 5, which drivers
send to probe for DSE and beta versions, are forwarded untouched so that the server's own
``Protocol_error`` makes the driver step down.

.. _config_network_filters_cql_proxy_stats:

Statistics
----------

Every configured CQL proxy filter has statistics rooted at ``cql.<stat_prefix>.`` with the
following statistics:

.. csv-table::
  :header: Name, Type, Description
  :widths: 1, 1, 2

  cx_total, Counter, Connections
  cx_active, Gauge, Connections currently open
  cx_active_v<N>, Gauge, "Connections currently open on which the server accepted a ``STARTUP`` of protocol version 3, 4 or 5"
  compression_<algorithm>, Counter, "Connections by the compression their accepted ``STARTUP`` asked for: ``none``, ``lz4``, ``snappy``"
  decoder_error, Counter, Connections closed because a stream could not be decoded
  decoder_error_request, Counter, Decoding errors in the stream from the client
  decoder_error_response, Counter, Decoding errors in the stream from the server
  protocol_v3, Counter, Connections on which the server accepted a ``STARTUP`` of protocol version 3
  protocol_v4, Counter, Connections on which the server accepted a ``STARTUP`` of protocol version 4
  protocol_v5, Counter, Connections on which the server accepted a ``STARTUP`` of protocol version 5
  protocol_unsupported, Counter, Frames of any other protocol version that were forwarded untouched
  auth_success, Counter, ``AUTH_SUCCESS`` answers from the server
  auth_failure, Counter, ``Bad_credentials`` errors from the server during the handshake
  request_total, Counter, Request frames
  request_bytes, Counter, Bytes of the stream from the client that were decoded
  response_bytes, Counter, Bytes of the stream from the server that were decoded
  request_active, Gauge, Requests that were received and are not answered yet
  request_time, Histogram, "Microseconds from the first byte of a request to the last byte of its response; see :ref:`latency <config_network_filters_cql_proxy_latency>`"
  request_upstream_time, Histogram, Microseconds from the last byte of a request to the first byte of its response
  request_<opcode>_time, Histogram, "``request_time`` by request opcode: ``startup``, ``options``, ``query``, ``prepare``, ``execute``, ``batch``, ``register``, ``auth_response``"
  request_<opcode>_upstream_time, Histogram, ``request_upstream_time`` by request opcode
  request_unanswered, Counter, Requests that had no complete response when their connection closed
  request_superseded, Counter, Requests without a response whose stream id the client used again
  request_untracked, Counter, "Requests that were forwarded but not followed, because ``max_tracked_requests`` requests of the connection were in flight; they have no latency sample and no access log entry"
  response_unmatched, Counter, "Responses that matched no followed request (the response to an untracked request, or a stray stream id)"
  result_<kind>, Counter, "``RESULT`` responses by kind: ``void``, ``rows``, ``set_keyspace``, ``prepared``, ``schema_change``"
  request_<opcode>, Counter, "Request frames by opcode: ``startup``, ``options``, ``query``, ``prepare``, ``execute``, ``batch``, ``register``, ``auth_response``, ``other``"
  response_total, Counter, Response frames from the server
  response_<opcode>, Counter, "Response frames by opcode: ``error``, ``ready``, ``authenticate``, ``supported``, ``result``, ``event``, ``auth_challenge``, ``auth_success``, ``other``"
  error_<family>, Counter, "``ERROR`` frames from the server by error code: ``server`` (0x0000), ``protocol`` (0x000A), ``bad_credentials`` (0x0100), ``unavailable`` (0x1000 to 0x1003), ``timeout`` (0x1100 and 0x1200), ``failure`` (0x1300 to 0x1700), ``syntax`` (0x2000), ``unauthorized`` (0x2100), ``invalid`` (0x2200 to 0x2400), ``unprepared`` (0x2500), ``other``"
  error_code_<name>, Counter, "``ERROR`` frames by the individual codes that the families above merge: ``unavailable`` (0x1000), ``overloaded`` (0x1001), ``is_bootstrapping`` (0x1002), ``truncate_error`` (0x1003), ``write_timeout`` (0x1100), ``read_timeout`` (0x1200), ``read_failure`` (0x1300), ``function_failure`` (0x1400), ``write_failure`` (0x1500), ``cdc_write_failure`` (0x1600), ``cas_write_unknown`` (0x1700), ``invalid`` (0x2200), ``config_error`` (0x2300), ``already_exists`` (0x2400)"
  local_reply_total, Counter, Requests the filter answered itself instead of forwarding them
  response_buffers_owned, Counter, Buffers from the server that the filter wrote again instead of letting them pass
  topology_results_rewritten, Counter, Results of ``system.local`` / ``system.peers`` / ``system.peers_v2`` that were rewritten
  topology_rows_dropped_hidden, Counter, Peer rows removed because the node is not listed
  topology_rows_dropped_unknown, Counter, Peer rows removed because the node could not be identified
  topology_events_rewritten, Counter, Node events rewritten
  topology_events_dropped, Counter, Node events dropped
  topology_port_not_conveyed, Counter, "Results of the legacy ``system.peers`` that advertised a node whose port is not the contact port; the table cannot carry it"
  topology_local_unmapped, Counter, ``system.local`` results whose node could not be identified and that got the contact endpoint
  topology_unfiltered, Counter, Peer results without ``host_id`` and without address columns that passed unfiltered
  topology_rewrite_failed, Counter, Results or events that could not be rewritten; a result was replaced by an error and an event was dropped
  topology_request_overflow, Counter, Connections closed for having too many topology reads in flight
  topology_legacy_peers_only, Counter, Connections that read ``system.peers`` and never ``system.peers_v2``; such clients learn addresses but no ports
  topology_legacy_peers_unreachable, Counter, Those of them for which some node is advertised on another port than the contact port and so cannot be reached
  request_segments, Counter, Protocol version 5 segments from the client
  response_segments, Counter, Protocol version 5 segments from the server
  request_frames_per_segment, Histogram, Frames that end in a segment from the client
  response_frames_per_segment, Histogram, Frames that end in a segment from the server

There are no statistics by keyspace, table or role: their number is not bounded by the
configuration. The access log has those values.

.. _config_network_filters_cql_proxy_latency:

Latency
~~~~~~~

The filter reads the clock once for every buffer Envoy hands it, and every frame in that buffer
gets that time. Two durations are recorded for every request that got a response, in
microseconds:

* ``request_time`` runs from the buffer that held the first byte of the request to the buffer
  that held the last byte of its response. It is the time the request spent in and behind
  Envoy, including the time the client took to send a large request and the server and network
  took to deliver a large response.
* ``request_upstream_time`` runs from the buffer that held the last byte of the request, which
  is when the filter passed it on to ``tcp_proxy``, to the buffer that held the first byte of
  the response. It is the closest the filter gets to the server's time to first byte, and
  includes the network between Envoy and the node, the socket buffers on both sides and any time
  the response waited for Envoy's event loop.

The difference between the two is the time it took to receive the request and the response, not
the cost of the proxy. A network filter cannot measure what Envoy itself adds: it sees a byte
only once Envoy has read it from the socket, and hands it on before Envoy writes it. To learn
that, compare the latency a client measures with ``request_time``, or with and without the
proxy.

In protocol version 5 a frame is only known once its whole segment has arrived and its checksum
was verified. The start of a request or response is then the buffer that held the first byte of
that segment, and frames that share a segment share their times.

A request that was answered by the filter itself, that never got a response or whose stream id
was reused before the response has no sample.

Memory
~~~~~~

The filter keeps a small record for every request in flight on a connection. A connection can
have up to 32768; ``max_tracked_requests`` (1024 by default) bounds how many are followed.
Requests beyond that are forwarded as always and counted in ``request_untracked``.

.. _config_network_filters_cql_proxy_access_log:

Access log
----------

``access_log`` takes :ref:`access loggers <envoy_v3_api_msg_config.accesslog.v3.AccessLog>` as
``tcp_proxy`` does. Each gets one entry for every CQL request, written when the last byte of the
response has passed, and one for every ``EVENT`` the server pushes. A request without a response
gets its entry when the connection closes or when the client reuses its stream id. Formats can
use these commands next to Envoy's :ref:`own <config_access_log_format>`:

.. csv-table::
  :header: Command, Value
  :widths: 1, 3

  ``%CQL_OPCODE%``, "Opcode of the request by name (``QUERY``, ``EXECUTE``, ``BATCH``, ...); ``EVENT`` for an event"
  ``%CQL_STREAM%``, Stream id
  ``%CQL_PROTOCOL_VERSION%``, Protocol version of the request frame
  ``%CQL_ROLE%``, Role the connection authenticated as; not set before ``AUTH_SUCCESS``
  ``%CQL_KEYSPACE%``, Keyspace the connection is using when the entry is written
  ``%CQL_CONSISTENCY%``, "Consistency level of a ``QUERY`` or ``EXECUTE`` by name (``LOCAL_QUORUM``); not available for ``BATCH`` or in a compressed version 3 or 4 frame"
  ``%CQL_OUTCOME%``, "``response``, ``local_reply`` (answered by the filter), ``superseded`` (stream id reused), ``connection_closed`` or ``event``"
  ``%CQL_RESPONSE_OPCODE%``, "Opcode of the response by name (``RESULT``, ``ERROR``, ...)"
  ``%CQL_RESULT_KIND%``, "``Void``, ``Rows``, ``Set_keyspace``, ``Prepared`` or ``Schema_change``"
  ``%CQL_ERROR_CODE%``, "Code of an ``ERROR`` response, as ``0x1100``"
  ``%CQL_ERROR_NAME%``, "Its name, as ``Write_timeout``"
  ``%CQL_REQUEST_BYTES%``, "Size of the request frame, header included"
  ``%CQL_RESPONSE_BYTES%``, "Size of the response frame, header included"
  ``%CQL_DURATION%``, "Microseconds from the first byte of the request to the last byte of the response (``request_time``)"
  ``%CQL_UPSTREAM_DURATION%``, "Microseconds from the last byte of the request to the first byte of the response (``request_upstream_time``)"
  ``%CQL_START_TIME%``, "When the first byte of the request arrived: UTC, ISO 8601 with milliseconds"
  ``%CQL_PREPARED_ID%``, "Id of the prepared statement of an ``EXECUTE``, or the one a ``PREPARE`` returned, in hexadecimal"
  ``%CQL_TOPOLOGY_REWRITTEN%``, ``true`` if the response was replaced by topology rewriting
  ``%CQL_DRIVER_NAME%``, ``DRIVER_NAME`` of the connection's ``STARTUP``
  ``%CQL_DRIVER_VERSION%``, ``DRIVER_VERSION`` of the connection's ``STARTUP``
  ``%CQL_COMPRESSION%``, "``none``, ``lz4`` or ``snappy``"
  ``%CQL_NODE%``, ``host_id`` of the node the connection is bound to (mirrored mode)

A value that is not known prints as ``-``, and is ``null`` in a JSON format. Sizes, durations,
the stream id and the protocol version are numbers in JSON. The text of statements, bound values,
passwords and SASL tokens are not available to a format.

Envoy's own commands describe the connection the request arrived on, not the request:
``%UPSTREAM_HOST%`` is the node, ``%DOWNSTREAM_REMOTE_ADDRESS%`` the client,
``%DOWNSTREAM_PEER_URI_SAN%`` the identity of its certificate, and ``%START_TIME%``,
``%DURATION%``, ``%BYTES_RECEIVED%`` and ``%BYTES_SENT%`` are those of the connection so far. For
the same reason the ``filter`` of an access logger cannot select by anything of the request; use
``access_log_options`` for that.

There is no default format: a logger without ``log_format`` uses Envoy's default, which is made
for HTTP. A text format:

.. code-block:: yaml

  - name: envoy.filters.network.cql_proxy
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.filters.network.cql_proxy.v3alpha.CqlProxy
      stat_prefix: cassandra
      access_log:
      - name: envoy.access_loggers.file
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog
          path: /var/log/envoy/cql.log
          log_format:
            text_format_source:
              inline_string: "[%CQL_START_TIME%] %CQL_OPCODE% stream=%CQL_STREAM% v%CQL_PROTOCOL_VERSION% role=%CQL_ROLE% keyspace=%CQL_KEYSPACE% consistency=%CQL_CONSISTENCY% outcome=%CQL_OUTCOME% result=%CQL_RESULT_KIND% error=%CQL_ERROR_NAME% bytes=%CQL_REQUEST_BYTES%/%CQL_RESPONSE_BYTES% us=%CQL_DURATION%/%CQL_UPSTREAM_DURATION% client=%DOWNSTREAM_REMOTE_ADDRESS% san=%DOWNSTREAM_PEER_URI_SAN% upstream=%UPSTREAM_HOST% driver=%CQL_DRIVER_NAME%/%CQL_DRIVER_VERSION%\n"

.. code-block:: text

  [2026-12-17T10:21:04.512Z] EXECUTE stream=12 v5 role=app keyspace=shop consistency=LOCAL_QUORUM outcome=response result=Rows error=- bytes=74/1893 us=1840/1790 client=10.1.4.7:51324 san=spiffe://example.org/ns/shop/sa/app upstream=10.0.0.2:9042 driver=DataStax Java driver for Apache Cassandra(R)/4.17.0

And a JSON format, with options that keep the log to what failed or was slow:

.. code-block:: yaml

      access_log:
      - name: envoy.access_loggers.stdout
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog
          log_format:
            json_format:
              start: "%CQL_START_TIME%"
              opcode: "%CQL_OPCODE%"
              stream: "%CQL_STREAM%"
              version: "%CQL_PROTOCOL_VERSION%"
              role: "%CQL_ROLE%"
              keyspace: "%CQL_KEYSPACE%"
              consistency: "%CQL_CONSISTENCY%"
              outcome: "%CQL_OUTCOME%"
              result: "%CQL_RESULT_KIND%"
              error_code: "%CQL_ERROR_CODE%"
              error: "%CQL_ERROR_NAME%"
              request_bytes: "%CQL_REQUEST_BYTES%"
              response_bytes: "%CQL_RESPONSE_BYTES%"
              duration_us: "%CQL_DURATION%"
              upstream_us: "%CQL_UPSTREAM_DURATION%"
              prepared_id: "%CQL_PREPARED_ID%"
              driver: "%CQL_DRIVER_NAME%"
              driver_version: "%CQL_DRIVER_VERSION%"
              client: "%DOWNSTREAM_REMOTE_ADDRESS%"
              client_san: "%DOWNSTREAM_PEER_URI_SAN%"
              node: "%UPSTREAM_HOST%"
      access_log_options:
        errors_only: false
        min_duration: 0.25s
        sample_one_in: 1

``access_log_options`` selects the requests that are logged. With ``errors_only`` these are the
requests that got an ``ERROR`` or no response at all. ``min_duration`` drops requests whose
``%CQL_DURATION%`` is shorter, and events. ``sample_one_in: N`` keeps every Nth of what is left,
counted per connection. The conditions combine.

Without ``access_log`` the filter does no work for it. With it, the filter also reads the
consistency level and the prepared statement id from each ``QUERY`` and ``EXECUTE`` as they pass
(a few length fields are followed; nothing is copied or buffered), and formats one entry per
logged request. Formatting and writing the entry is the larger cost by far, so on a busy cluster
log a sample or only the slow and the failed requests.

Connection metadata
-------------------

The filter publishes what it knows about a connection as dynamic metadata in the namespace
``envoy.filters.network.cql_proxy``, so that the access log of ``tcp_proxy``, which has one
entry per connection, can carry it with ``%DYNAMIC_METADATA(envoy.filters.network.cql_proxy:role)%``:

.. csv-table::
  :header: Key, Type, Value
  :widths: 1, 1, 3

  role, string, Role the connection authenticated as
  keyspace, string, Keyspace the connection was using when it closed
  driver_name, string, ``DRIVER_NAME`` of ``STARTUP``
  driver_version, string, ``DRIVER_VERSION`` of ``STARTUP``
  protocol_version, number, Negotiated protocol version
  compression, string, "``none``, ``lz4`` or ``snappy``"
  node, string, ``host_id`` of the node the connection is bound to (mirrored mode)
  requests, number, Requests of the connection
  requests_failed, number, Those that got an ``ERROR`` or no response

The values are set when the server accepts ``STARTUP``, again at ``AUTH_SUCCESS`` and when the
connection closes. A key whose value is not known is absent.

Tracing
-------

The filter does not create trace spans. A request has no place to carry trace context to
Cassandra other than the custom payload of the frame, which a stock Cassandra ignores, so a span
could not be joined to anything on either side. The duration and outcome of every request are in
the access log.
