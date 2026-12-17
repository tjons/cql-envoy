.. _config_network_filters_cql_proxy:

CQL proxy
=========

The CQL proxy filter decodes the Cassandra native protocol (CQL binary protocol, versions 3, 4
and 5, including the checksummed segments of version 5) between a driver and a Cassandra node.
It is not a terminal filter: it must be followed by the
:ref:`TCP proxy <config_network_filters_tcp_proxy>`, which owns the upstream connection. Each
downstream connection is bound to one upstream connection, and the authentication handshake
passes through unchanged.

The filter observes the traffic and emits statistics. It keeps, per connection, the negotiated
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
  request_<opcode>, Counter, "Request frames by opcode: ``startup``, ``options``, ``query``, ``prepare``, ``execute``, ``batch``, ``register``, ``auth_response``, ``other``"
  response_total, Counter, Response frames from the server
  response_<opcode>, Counter, "Response frames by opcode: ``error``, ``ready``, ``authenticate``, ``supported``, ``result``, ``event``, ``auth_challenge``, ``auth_success``, ``other``"
  error_<family>, Counter, "``ERROR`` frames from the server by error code: ``server`` (0x0000), ``protocol`` (0x000A), ``bad_credentials`` (0x0100), ``unavailable`` (0x1000 to 0x1003), ``timeout`` (0x1100 and 0x1200), ``failure`` (0x1300 to 0x1700), ``syntax`` (0x2000), ``unauthorized`` (0x2100), ``invalid`` (0x2200 to 0x2400), ``unprepared`` (0x2500), ``other``"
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
