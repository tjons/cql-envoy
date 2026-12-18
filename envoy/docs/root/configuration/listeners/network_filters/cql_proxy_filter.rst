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
  that are not listed, or whose address is not known yet, are dropped.
* gocql keys its hosts by the internode address (``peer``, and ``broadcast_address`` in
  ``system.local``) and marks a host down by the address it connects to. On a gocql connection
  those two columns therefore carry the node's advertised address as well
  (``internode_address_mode``), if every node has an advertised address of its own; without
  that, gocql never notices by itself that a node it reaches through the proxy is gone. Other
  drivers get the columns unchanged: the Java driver sends ``peer`` back to Cassandra as a key.
  On a connection with advertised internode addresses, a read of ``system.peers`` or
  ``system.peers_v2`` with a ``WHERE`` clause is answered with an ``Invalid`` error, because the
  key the client has is not an address Cassandra knows; gocql sends no such statement.
* Which driver a connection belongs to is taken from the ``DRIVER_NAME`` of ``STARTUP``, which is
  only a hint; set ``internode_address_mode`` and ``event_address_mode`` where the drivers are
  known.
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

.. _config_network_filters_cql_proxy_discovery:

Nodes from service discovery
----------------------------

Instead of listing the nodes, ``endpoint_metadata`` takes them from the endpoints of ``cluster``,
as Envoy knows them. Whatever fills the cluster decides which nodes clients see: a ``STATIC`` or
``STRICT_DNS`` cluster with metadata on its endpoints, EDS from a file, or EDS from a management
server. The filter needs nothing from the platform Envoy runs on.

An endpoint is a node if its metadata, in the namespace ``envoy.filters.network.cql_proxy`` (or
the one configured), has:

.. csv-table::
  :header: Key, Type, Meaning
  :widths: 1, 1, 3

  host_id, string, The node's ``host_id``
  advertised_address, string, "The address clients are told to reach the node at (IPv4 or IPv6, no host names)"
  advertised_port, number or string, The port clients are told to reach it at; the contact port if absent

The endpoint's own address and port are the node's native address. An endpoint without the
metadata, or with values that cannot be used, is not a node: clients do not see it
(``hosts_without_metadata``, ``hosts_invalid``). When endpoints are added, removed or changed,
the node map changes with them, for all connections at once. A set of endpoints that makes no
usable map (two with one ``host_id`` or one advertised address and port, one advertised at the
contact endpoint, or nodes that share an address with ``require_address_per_node`` set) is not
applied: the last usable map stays, ``update_rejected`` counts it and the log says why.

With ``static_nodes`` a ``cluster`` can be named too. It then only tells the filter which nodes
are healthy; an endpoint is matched to a node by ``native_address``.

**One cluster, one listener.** With the metadata in the namespace ``envoy.lb``, the same
endpoint metadata serves the load balancer: a subset selector on ``host_id`` picks a node's
endpoint. ``route_by_local_address`` makes the filter ask for it. A connection whose local
address is a node's advertised endpoint gets the dynamic metadata ``envoy.lb``:
``{host_id: <the node's>}``, which ``tcp_proxy`` hands to the load balancer; a connection to the
contact endpoint gets none and is balanced over all nodes; a connection to any other address is
reset (``cx_unknown_local_address``). One listener on a wildcard address and one cluster then
serve every node, and a node that discovery adds needs no change to the configuration, only its
address on the host.

.. code-block:: yaml

  listeners:
  - name: cql
    address: {socket_address: {address: 0.0.0.0, port_value: 9042}}
    filter_chains:
    - filters:
      - name: envoy.filters.network.cql_proxy
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.cql_proxy.v3alpha.CqlProxy
          stat_prefix: cassandra
          reset_until_upstream_responds: true
          topology:
            mode: MIRRORED
            contact_address: 192.0.2.10
            contact_port: 9042
            cluster: cassandra
            endpoint_metadata:
              metadata_namespace: envoy.lb
            route_by_local_address: true
      - name: envoy.filters.network.tcp_proxy
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy
          stat_prefix: cassandra
          cluster: cassandra
          hash_policy: [{source_ip: {}}]
  clusters:
  - name: cassandra
    type: EDS
    connect_timeout: 1s
    lb_policy: MAGLEV
    eds_cluster_config:
      eds_config:
        resource_api_version: V3
        path_config_source: {path: /etc/envoy/eds/cassandra.yaml}
    lb_subset_config:
      fallback_policy: ANY_ENDPOINT
      subset_selectors:
      - keys: [host_id]
        fallback_policy: NO_FALLBACK
    health_checks:
    - {timeout: 0.25s, interval: 0.25s, no_traffic_interval: 0.25s, unhealthy_threshold: 2,
       healthy_threshold: 1, tcp_health_check: {}}
    close_connections_on_host_health_failure: true
    common_lb_config:
      healthy_panic_threshold: {value: 0}
      update_merge_window: 0s

.. code-block:: yaml

  # /etc/envoy/eds/cassandra.yaml
  version_info: "1"
  resources:
  - "@type": type.googleapis.com/envoy.config.endpoint.v3.ClusterLoadAssignment
    cluster_name: cassandra
    endpoints:
    - lb_endpoints:
      - endpoint: {address: {socket_address: {address: 10.0.0.1, port_value: 9042}}}
        metadata:
          filter_metadata:
            envoy.lb: {host_id: cbdb6f16-e759-4b1d-8cac-5c0513964d9a, advertised_address: 192.0.2.11}
      - endpoint: {address: {socket_address: {address: 10.0.0.2, port_value: 9042}}}
        metadata:
          filter_metadata:
            envoy.lb: {host_id: 92d54e83-b2fd-4a95-9f95-4ce7542c9ee6, advertised_address: 192.0.2.12}

Every driver takes the contact address for the address of the node its control connection
reached, so all connections of one client to the contact address should reach one node:
``hash_policy`` with ``source_ip`` on ``tcp_proxy`` and a consistent-hash ``lb_policy`` do that.

Where the address a client dialled is not the local address Envoy sees (address translation in
front of Envoy), ``route_by_local_address`` cannot be used. Give every node a filter chain of its
own there, matched by whatever tells the nodes apart, with ``metadata_match`` on its
``tcp_proxy`` (``envoy.lb``: ``{host_id: ...}``) or a cluster of its own.

.. _config_network_filters_cql_proxy_node_events:

Node health and events
----------------------

Cassandra tells clients that a node is down when its failure detector has convicted the node,
many seconds after it died. Envoy knows sooner: from active health checking, from outlier
detection, or from the discovery service. When ``cluster`` is set, the filter sends events of
its own to every client that has sent ``REGISTER`` for them:

.. csv-table::
  :header: What happens to a node of the cluster, Event
  :widths: 2, 1

  "Its host becomes unhealthy", "``STATUS_CHANGE`` ``DOWN``"
  "Its host becomes healthy again", "``STATUS_CHANGE`` ``UP``"
  "It enters the node map and is healthy (or becomes healthy for the first time)", "``TOPOLOGY_CHANGE`` ``NEW_NODE``"
  "It leaves the node map", "``TOPOLOGY_CHANGE`` ``REMOVED_NODE``"
  "Its advertised address or port changes", "``REMOVED_NODE`` for the old one, ``NEW_NODE`` for the new one"

An event names the node the way the server's own events do on that connection after rewriting:
by its advertised address and port, or, on a connection with ``KEEP_ORIGINAL`` events and
unchanged internode addresses, by the node's own address. It is written between two frames of
the server (two segments in protocol version 5), in the framing of the connection. What the
cluster has when the filter first sees it causes no events.

A change has to hold for ``node_events.delay`` (100 ms by default) before clients are told, so a
node that goes and comes back within that time causes nothing. A node that flaps more slowly is
a matter for the health checker's thresholds. When Cassandra's own event for the same change
arrives later, it is not forwarded a second time (``topology_events_suppressed``); an event of
the server that says something else is forwarded as always, and the filter does not repeat what
the server has already said (``topology_events_synthesized_redundant``).

For the events to be quick, the cluster needs to notice quickly: active health checking with a
short ``interval`` and ``no_traffic_interval`` (the latter defaults to 60 s and applies to a
cluster nobody has connected to yet), and ``update_merge_window: 0s`` in ``common_lb_config``,
which otherwise delays health changes by up to a second. With the settings above a node is
reported 0.35 to 0.6 s after it stops accepting connections. A TCP health check passes as soon
as the native transport port is open, which Cassandra opens when it is ready for clients.

**A node that is down must look down.** Drivers tell an orderly close from a reset: gocql gives
up on a host at once after a reset or a refused connection, and retries for three seconds after
an orderly close in the middle of a handshake. ``tcp_proxy`` closes the client's connection in
an orderly way when it has no healthy host for it or cannot connect. With
``reset_until_upstream_responds`` the filter sets the client's socket to close with a reset
(``SO_LINGER`` 0) until the first byte from the server has passed, so that in those cases the
client gets a TCP reset; after that, closes are orderly again. ``healthy_panic_threshold: 0``
makes a connection for a node that is known to be down fail at once instead of after a connect
attempt, and ``close_connections_on_host_health_failure`` ends the connections of a node that
fails its health check.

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
  cx_unknown_local_address, Counter, "Connections reset because their local address is neither the contact endpoint nor a node's (``route_by_local_address``)"
  cx_handshaking, Gauge, Connections on which the server has not accepted a ``STARTUP`` yet
  driver_<family>, Counter, "Connections by the ``DRIVER_NAME`` of the ``STARTUP`` the server accepted: ``gocql``, ``java``, ``python``, ``nodejs``, ``other``"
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
  error_code_<name>, Counter, "``ERROR`` frames by code, one counter each: ``server_error`` (0x0000), ``protocol_error`` (0x000A), ``bad_credentials`` (0x0100), ``unavailable`` (0x1000), ``overloaded`` (0x1001), ``is_bootstrapping`` (0x1002), ``truncate_error`` (0x1003), ``write_timeout`` (0x1100), ``read_timeout`` (0x1200), ``read_failure`` (0x1300), ``function_failure`` (0x1400), ``write_failure`` (0x1500), ``cdc_write_failure`` (0x1600), ``cas_write_unknown`` (0x1700), ``syntax_error`` (0x2000), ``unauthorized`` (0x2100), ``invalid`` (0x2200), ``config_error`` (0x2300), ``already_exists`` (0x2400), ``unprepared`` (0x2500), ``other``. They add up to ``response_error``"
  local_reply_total, Counter, Requests the filter answered itself instead of forwarding them
  response_buffers_owned, Counter, Buffers from the server that the filter wrote again instead of letting them pass
  topology_results_rewritten, Counter, Results of ``system.local`` / ``system.peers`` / ``system.peers_v2`` that were rewritten
  topology_rows_dropped_hidden, Counter, Peer rows removed because the node is not listed
  topology_rows_dropped_unknown, Counter, Peer rows removed because the node could not be identified
  topology_events_rewritten, Counter, Node events rewritten
  topology_events_dropped, Counter, Node events dropped
  topology_events_synthesized, Counter, Node events the filter sent to a client itself
  topology_events_synthesized_redundant, Counter, Node events the filter did not send because the client had been told the same
  topology_events_suppressed, Counter, Node events of the server that were not forwarded because the filter had told the client the same
  topology_events_unaddressable, Counter, "Node events the filter could not send because the node has no address the client would know it by (``KEEP_ORIGINAL`` events, node without ``native_address``)"
  topology_internode_advertised, Counter, Connections whose internode address columns carry advertised addresses (gocql)
  topology_peer_lookups_refused, Counter, "Reads of a peers table by key answered with ``Invalid`` on such a connection"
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

A cluster named in ``topology`` has statistics of its node map, rooted at
``cql_topology.<cluster>.``:

.. csv-table::
  :header: Name, Type, Description
  :widths: 1, 1, 2

  update_total, Counter, Times the cluster reported a change to its hosts
  update_rejected, Counter, Changes that were not applied because the hosts made no usable node map
  snapshot_updated, Counter, Times the node map shown to clients changed
  node_added, Counter, Nodes that became visible to clients
  node_removed, Counter, Nodes that stopped being visible
  node_down, Counter, Nodes that became unhealthy
  node_up, Counter, Nodes that became healthy again
  nodes, Gauge, Nodes visible to clients
  nodes_unhealthy, Gauge, Those of them whose host is unhealthy
  hosts_without_metadata, Gauge, Hosts of the cluster that carry none of the node metadata
  hosts_invalid, Gauge, Hosts whose node metadata cannot be used
  hosts_unlisted, Gauge, "With ``static_nodes``: hosts that are no listed node"
  cluster_present, Gauge, 1 while the cluster exists

**Prometheus.** Envoy does not know the stat names of this filter, so without a tag rule
``cql.contact.request_total`` becomes ``envoy_cql_contact_request_total``, one metric family for
every ``stat_prefix``. Add the rule below to the bootstrap to get
``envoy_cql_request_total{cql_stat_prefix="contact"}``. A ``stat_prefix`` must not contain a
dot: the prefix ends at the first one. The latency histograms are in microseconds, and Envoy's
default buckets are made for milliseconds (read as microseconds they end at 3.6 s and are
coarse above 10 ms); the second setting gives them buckets from 50 µs to 30 s.

.. code-block:: yaml

  stats_config:
    stats_tags:
    - tag_name: cql_stat_prefix
      regex: '^cql\.((.*?)\.)'
    histogram_bucket_settings:
    - match:
        safe_regex: {regex: '^cql\..*_time$'}
      buckets: [50, 100, 250, 500, 1000, 2500, 5000, 10000, 25000, 50000, 100000, 250000,
                500000, 1000000, 2500000, 5000000, 10000000, 30000000]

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
response has passed, and one for every ``EVENT`` the server pushes or the filter sends itself. A request without a response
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
  ``%CQL_OUTCOME%``, "``response``, ``local_reply`` (answered by the filter), ``superseded`` (stream id reused), ``connection_closed``, ``event`` or ``proxy_event`` (a node event the filter sent itself)"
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
