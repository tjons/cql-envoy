.. _config_network_filters_cql_proxy:

CQL proxy
=========

The CQL proxy filter decodes the Cassandra native protocol (CQL binary protocol, versions 3, 4
and 5, including the checksummed segments of version 5) between a driver and a Cassandra node.
It is not a terminal filter: it must be followed by the
:ref:`TCP proxy <config_network_filters_tcp_proxy>`, which owns the upstream connection. Each
downstream connection is bound to one upstream connection, and the authentication handshake
passes through unchanged.

In this version the filter observes the traffic and emits statistics. It keeps, per connection,
the negotiated protocol version, the role name of the SASL PLAIN token (trusted only after the
server answered ``AUTH_SUCCESS``) and the keyspace in use.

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
  request_segments, Counter, Protocol version 5 segments from the client
  response_segments, Counter, Protocol version 5 segments from the server
  request_frames_per_segment, Histogram, Frames that end in a segment from the client
  response_frames_per_segment, Histogram, Frames that end in a segment from the server
