#!/usr/bin/env python3
"""Writes grafana/dashboards/cql-proxy.json. The dashboard is kept as this script because 50
panels of JSON cannot be reviewed; change a query here and run it again.

    python3 observability/tools/gen_dashboard.py
    python3 observability/tools/check-metrics.py     # every metric it uses exists in the sample
"""
import json
import pathlib

OUT = pathlib.Path(__file__).resolve().parent.parent / "grafana/dashboards/cql-proxy.json"

PROM = {"type": "prometheus", "uid": "${datasource}"}
LOKI = {"type": "loki", "uid": "${loki}"}
# One cql_proxy filter (in mirrored mode: the contact listener or one node's).
F = 'instance=~"$instance", cql_stat_prefix=~"$prefix"'
# Envoy's own series.
E = 'instance=~"$instance"'
C = E + ', envoy_cluster_name=~"$cluster"'
R = "[$__rate_interval]"

panels = []
state = {"id": 0, "x": 0, "y": 0, "row_h": 0}


def place(w, h):
    if state["x"] + w > 24:
        state["x"] = 0
        state["y"] += state["row_h"]
        state["row_h"] = 0
    pos = {"h": h, "w": w, "x": state["x"], "y": state["y"]}
    state["x"] += w
    state["row_h"] = max(state["row_h"], h)
    state["id"] += 1
    return pos


def row(title):
    state["x"] = 24  # force a new line
    pos = place(24, 1)
    panels.append({"type": "row", "title": title, "id": state["id"], "gridPos": pos,
                   "collapsed": False, "panels": []})
    state["x"] = 24


def targets(queries, datasource=PROM, **extra):
    out = []
    for i, (expr, legend) in enumerate(queries):
        out.append(dict({"refId": chr(ord("A") + i), "datasource": datasource, "expr": expr,
                         "legendFormat": legend}, **extra))
    return out


def timeseries(title, queries, unit="short", w=8, h=8, description="", stack=False, min0=True):
    custom = {"fillOpacity": 10, "showPoints": "never", "lineWidth": 1}
    if stack:
        custom["stacking"] = {"mode": "normal", "group": "A"}
        custom["fillOpacity"] = 40
    defaults = {"unit": unit, "custom": custom}
    if min0:
        defaults["min"] = 0
    panels.append({
        "type": "timeseries", "title": title, "description": description, "datasource": PROM,
        "gridPos": place(w, h), "id": state["id"], "targets": targets(queries),
        "fieldConfig": {"defaults": defaults, "overrides": []},
        "options": {"legend": {"displayMode": "table", "placement": "bottom",
                               "calcs": ["lastNotNull", "max"]},
                    "tooltip": {"mode": "multi", "sort": "desc"}},
    })


def stat(title, queries, unit="short", w=4, h=4, description="", steps=None, decimals=None):
    defaults = {"unit": unit,
                "thresholds": {"mode": "absolute",
                               "steps": steps or [{"color": "text", "value": None}]}}
    if decimals is not None:
        defaults["decimals"] = decimals
    panels.append({
        "type": "stat", "title": title, "description": description, "datasource": PROM,
        "gridPos": place(w, h), "id": state["id"], "targets": targets(queries, instant=True),
        "fieldConfig": {"defaults": defaults, "overrides": []},
        "options": {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                    "colorMode": "value", "graphMode": "none", "textMode": "auto"},
    })


def text(title, content, w=24, h=5):
    panels.append({"type": "text", "title": title, "gridPos": place(w, h), "id": state["id"],
                   "options": {"mode": "markdown", "content": content}})


def heatmap(title, expr, w=12, h=9, description=""):
    panels.append({
        "type": "heatmap", "title": title, "description": description, "datasource": PROM,
        "gridPos": place(w, h), "id": state["id"],
        "targets": targets([(expr, "{{le}}")], format="heatmap"),
        "options": {"calculate": False, "yAxis": {"unit": "µs"},
                    "cellGap": 1, "color": {"mode": "scheme", "scheme": "Blues", "steps": 64},
                    "tooltip": {"mode": "single", "yHistogram": True},
                    "legend": {"show": True}},
    })


def table(title, queries, w=12, h=8, description="", datasource=PROM, unit="short"):
    panels.append({
        "type": "table", "title": title, "description": description, "datasource": datasource,
        "gridPos": place(w, h), "id": state["id"],
        "targets": targets(queries, datasource=datasource, instant=True, format="table",
                           **({"queryType": "instant"} if datasource is LOKI else {})),
        "fieldConfig": {"defaults": {"unit": unit}, "overrides": []},
        "transformations": [{"id": "merge", "options": {}},
                            {"id": "organize",
                             "options": {"excludeByName": {"Time": True, "job": True}}}],
        "options": {"showHeader": True},
    })


def rate_by(metric, by, selector=F, legend=None):
    return ("sum by (%s) (rate(%s{%s}%s))" % (by, metric, selector, R),
            legend or "{{%s}}" % by.split(",")[0].strip())


def quantile(q, metric, by=""):
    by_le = (by + ", le") if by else "le"
    return "histogram_quantile(%s, sum by (%s) (rate(%s_bucket{%s}%s)))" % (q, by_le, metric, F, R)


GREEN_RED = lambda warn, crit: [{"color": "green", "value": None},
                                {"color": "orange", "value": warn},
                                {"color": "red", "value": crit}]

# ------------------------------------------------------------------ overview
row("Overview")
stat("Requests / s", [("sum(rate(envoy_cql_request_total{%s}%s))" % (F, R), "")], unit="reqps")
stat("Error responses",
     [("sum(rate(envoy_cql_response_by_opcode{%s, cql_opcode=\"error\"}%s)) / sum(rate(envoy_cql_response_total{%s}%s))"
       % (F, R, F, R), "")],
     unit="percentunit", steps=GREEN_RED(0.01, 0.05), decimals=2,
     description="ERROR frames from Cassandra as a share of all response frames, client mistakes (syntax, invalid, unauthorized) included.")
stat("p50 request time", [(quantile(0.5, "envoy_cql_request_time"), "")], unit="µs")
stat("p99 request time", [(quantile(0.99, "envoy_cql_request_time"), "")], unit="µs",
     description="First byte of a request to last byte of its response, as the filter sees it. See the Latency row for what that includes.")
stat("Client connections", [("sum(envoy_cql_cx_active{%s})" % F, "")])
stat("Requests in flight", [("sum(envoy_cql_request_active{%s})" % F, "")],
     description="Received and not answered yet, summed over all connections.")

timeseries("Request rate by listener", [rate_by("envoy_cql_request_total", "cql_stat_prefix")],
           unit="reqps", stack=True,
           description="Request frames per second by stat prefix. In mirrored mode a prefix is the contact listener or one node's listener, so this is also the load per node as clients chose it.")
timeseries("Error rate", [
    ("sum by (cql_stat_prefix) (rate(envoy_cql_response_by_opcode{%s, cql_opcode=\"error\"}%s)) / sum by (cql_stat_prefix) (rate(envoy_cql_response_total{%s}%s))" % (F, R, F, R), "errors {{cql_stat_prefix}}"),
    ("sum by (cql_stat_prefix) (rate(envoy_cql_request_unanswered{%s}%s)) / sum by (cql_stat_prefix) (rate(envoy_cql_request_total{%s}%s))" % (F, R, F, R), "unanswered {{cql_stat_prefix}}"),
], unit="percentunit",
           description="ERROR responses as a share of responses, and requests whose connection closed before a response as a share of requests.")
timeseries("Request time p50 / p99", [
    (quantile(0.5, "envoy_cql_request_time"), "p50 total"),
    (quantile(0.99, "envoy_cql_request_time"), "p99 total"),
    (quantile(0.99, "envoy_cql_request_upstream_time"), "p99 upstream wait"),
], unit="µs",
           description="Total: first request byte to last response byte. Upstream wait: last request byte to first response byte. Neither includes what Envoy itself adds.")
timeseries("Active connections by protocol version", [
    ("sum by (cql_protocol_version) (envoy_cql_cx_active_by_protocol{%s})" % F, "v{{cql_protocol_version}}"),
    ("sum(envoy_cql_cx_active{%s}) - sum(envoy_cql_cx_active_by_protocol{%s})" % (F, F), "no STARTUP accepted yet"),
], stack=True, w=12,
           description="Connections on which the server accepted a STARTUP, by version. The rest are open but have not got that far: connecting, probing with OPTIONS, or not CQL at all.")
timeseries("Requests in flight", [("sum by (cql_stat_prefix) (envoy_cql_request_active{%s})" % F, "{{cql_stat_prefix}}")],
           w=12, description="A level, sampled at each scrape: short bursts between scrapes are not seen.")

# ------------------------------------------------------------------ protocol
row("Protocol")
timeseries("Requests by opcode", [rate_by("envoy_cql_request_by_opcode", "cql_opcode")], unit="reqps", stack=True)
timeseries("Responses by opcode", [rate_by("envoy_cql_response_by_opcode", "cql_opcode")], unit="ops", stack=True,
           description="EVENT frames are pushed by the server and answer no request.")
timeseries("RESULT responses by kind", [rate_by("envoy_cql_result_by_kind", "cql_result_kind")], unit="ops", stack=True)
timeseries("Errors by family", [rate_by("envoy_cql_error_by_family", "cql_error_family")], unit="ops", stack=True,
           description="Every ERROR frame from Cassandra is in exactly one family. unavailable: 0x1000-0x1003, timeout: 0x1100 and 0x1200, failure: 0x1300-0x1700, invalid: 0x2200-0x2400.")
timeseries("Errors by code", [rate_by("envoy_cql_error_by_code", "cql_error_code")], unit="ops",
           description="The individual codes that the families merge. Not every code has a counter (server, protocol, bad_credentials, syntax, unauthorized, unprepared are families of one code), so this does not add up to the families.")
timeseries("Frames the filter answered or could not handle", [
    rate_by("envoy_cql_local_reply_total", "cql_stat_prefix", legend="local replies {{cql_stat_prefix}}"),
    rate_by("envoy_cql_protocol_unsupported", "cql_stat_prefix", legend="unsupported version, forwarded {{cql_stat_prefix}}"),
    rate_by("envoy_cql_decoder_error_request", "cql_stat_prefix", legend="decoder error, client stream {{cql_stat_prefix}}"),
    rate_by("envoy_cql_decoder_error_response", "cql_stat_prefix", legend="decoder error, server stream {{cql_stat_prefix}}"),
], unit="ops",
           description="Unsupported version: frames above v5, which drivers send to probe for DSE and beta versions; forwarded untouched. A decoder error closes the connection.")
timeseries("New connections by compression", [rate_by("envoy_cql_cx_by_compression", "cql_compression")], unit="ops", stack=True,
           description="By the compression the accepted STARTUP asked for. Counted once per connection.")
timeseries("New connections by protocol version", [rate_by("envoy_cql_cx_by_protocol", "cql_protocol_version", legend="v{{cql_protocol_version}}")], unit="ops", stack=True)
timeseries("Bytes decoded", [
    ("sum(rate(envoy_cql_request_bytes{%s}%s))" % (F, R), "from clients"),
    ("sum(rate(envoy_cql_response_bytes{%s}%s))" % (F, R), "from Cassandra"),
], unit="Bps",
           description="Bytes of the two streams as the filter decoded them (compressed, if the client asked for compression).")
timeseries("Protocol v5 segments", [
    ("sum(rate(envoy_cql_request_segments{%s}%s))" % (F, R), "segments from clients"),
    ("sum(rate(envoy_cql_response_segments{%s}%s))" % (F, R), "segments from Cassandra"),
], unit="ops", w=12)
timeseries("Frames per v5 segment (mean)", [
    ("sum(rate(envoy_cql_request_frames_per_segment_sum{%s}%s)) / sum(rate(envoy_cql_request_frames_per_segment_count{%s}%s))" % (F, R, F, R), "from clients"),
    ("sum(rate(envoy_cql_response_frames_per_segment_sum{%s}%s)) / sum(rate(envoy_cql_response_frames_per_segment_count{%s}%s))" % (F, R, F, R), "from Cassandra"),
], w=12, description="How well drivers and nodes batch frames into segments. Below 1 when large frames span several segments.")
timeseries("Request tracking", [
    rate_by("envoy_cql_request_untracked", "cql_stat_prefix", legend="untracked {{cql_stat_prefix}}"),
    rate_by("envoy_cql_response_unmatched", "cql_stat_prefix", legend="response unmatched {{cql_stat_prefix}}"),
    rate_by("envoy_cql_request_unanswered", "cql_stat_prefix", legend="unanswered at close {{cql_stat_prefix}}"),
    rate_by("envoy_cql_request_superseded", "cql_stat_prefix", legend="stream id reused {{cql_stat_prefix}}"),
], unit="ops", w=24, h=7,
           description="Requests the latency figures do not cover. Untracked: beyond max_tracked_requests in flight on one connection; each also gives one unmatched response. Unanswered: the connection closed first. Superseded: the client reused the stream id before a response.")

# ------------------------------------------------------------------ latency
row("Latency")
text("What these numbers are", """\
**Total** (`request_time`) runs from the buffer that held the first byte of a request to the buffer that held the last byte of its response. It includes the time the client took to send a large request and the time Cassandra and the network took to deliver a large response.

**Upstream wait** (`request_upstream_time`) runs from the last byte of the request to the first byte of the response: the closest the filter gets to Cassandra's time to first byte. It includes the network between Envoy and the node.

**Total minus upstream wait is not the cost of the proxy.** It is the time it took to receive the request and the response. A network filter sees a byte only after Envoy has read it from the socket and hands it on before Envoy writes it, so what Envoy adds is in neither number; measure that at a client, with and without the proxy. Requests answered by the filter itself, never answered, or whose stream id was reused have no sample. In protocol v5, frames that share a segment share their times.

Percentiles are interpolated inside histogram buckets and are only as fine as the buckets (see `observability/envoy/stats-config.yaml`). With Envoy's default buckets anything above 3.6 s reads as 3.6 s.""", h=7)
timeseries("p99 total, by opcode", [(quantile(0.99, "envoy_cql_opcode_request_time", "cql_opcode"), "{{cql_opcode}}")], unit="µs", w=12)
timeseries("p99 upstream wait, by opcode", [(quantile(0.99, "envoy_cql_opcode_request_upstream_time", "cql_opcode"), "{{cql_opcode}}")], unit="µs", w=12)
timeseries("p50 total, by opcode", [(quantile(0.5, "envoy_cql_opcode_request_time", "cql_opcode"), "{{cql_opcode}}")], unit="µs", w=12)
timeseries("p50 upstream wait, by opcode", [(quantile(0.5, "envoy_cql_opcode_request_upstream_time", "cql_opcode"), "{{cql_opcode}}")], unit="µs", w=12)
heatmap("Total request time, all opcodes", "sum by (le) (rate(envoy_cql_request_time_bucket{%s}%s))" % (F, R))
heatmap("Upstream wait, all opcodes", "sum by (le) (rate(envoy_cql_request_upstream_time_bucket{%s}%s))" % (F, R))
timeseries("Mean time receiving request and response, by opcode", [
    ("(sum by (cql_opcode) (rate(envoy_cql_opcode_request_time_sum{%s}%s)) - sum by (cql_opcode) (rate(envoy_cql_opcode_request_upstream_time_sum{%s}%s))) / sum by (cql_opcode) (rate(envoy_cql_opcode_request_time_count{%s}%s))" % (F, R, F, R, F, R), "{{cql_opcode}}"),
], unit="µs", w=12, min0=False,
           description="Mean total minus mean upstream wait: how long requests and responses of this opcode take to arrive. Large for big results and batches. Not proxy overhead.")
timeseries("Requests with a latency sample", [
    ("sum(rate(envoy_cql_request_time_count{%s}%s)) / sum(rate(envoy_cql_request_total{%s}%s))" % (F, R, F, R), "sampled / all requests"),
    ("sum(rate(envoy_cql_request_upstream_time_count{%s}%s)) / sum(rate(envoy_cql_request_total{%s}%s))" % (F, R, F, R), "with upstream wait / all requests"),
], unit="percentunit", w=12,
           description="Coverage of the histograms. Below 100% when requests go untracked, unanswered or are answered by the filter.")

# ------------------------------------------------------------------ clients
row("Clients")
timeseries("Logins", [
    ("sum(rate(envoy_cql_auth_success{%s}%s))" % (F, R), "AUTH_SUCCESS"),
    ("sum(rate(envoy_cql_auth_failure{%s}%s))" % (F, R), "Bad_credentials"),
], unit="ops")
timeseries("Login failure ratio", [
    ("sum by (cql_stat_prefix) (rate(envoy_cql_auth_failure{%s}%s)) / (sum by (cql_stat_prefix) (rate(envoy_cql_auth_failure{%s}%s)) + sum by (cql_stat_prefix) (rate(envoy_cql_auth_success{%s}%s)))" % (F, R, F, R, F, R), "{{cql_stat_prefix}}"),
], unit="percentunit",
           description="Which clients: the access log has the address of each failed AUTH_RESPONSE. The role of a failed login is not known to the proxy.")
timeseries("New connections", [
    rate_by("envoy_cql_cx_total", "cql_stat_prefix"),
], unit="ops", description="Connections accepted by each cql_proxy filter. A sawtooth here with flat active connections is clients reconnecting.")
timeseries("Legacy system.peers clients", [
    ("sum(increase(envoy_cql_topology_legacy_peers_only{%s}%s))" % (F, R), "connections that read only system.peers"),
    ("sum(increase(envoy_cql_topology_legacy_peers_unreachable{%s}%s))" % (F, R), "of them, unable to reach some node"),
    ("sum(increase(envoy_cql_topology_port_not_conveyed{%s}%s))" % (F, R), "system.peers results that could not carry a node's port"),
], w=12,
           description="Clients that never read system.peers_v2 (the Node.js driver) learn addresses but no ports. The first two counters move when such a connection closes, the third at once. With an address per node all on one port, the last two stay at zero.")
table("Driver mix (from the connection log in Loki)", [
    ('sum by (driver, driver_version, version) (count_over_time({job="cql-envoy", log="cql_connection", instance=~"$instance"} [$__range]))', ""),
], w=12, datasource=LOKI,
      description="No statistic carries the driver: its name and version are free text from STARTUP. This counts closed connections in the dashboard's time range by DRIVER_NAME, DRIVER_VERSION and protocol version, from the tcp_proxy connection log (observability/envoy/access-log.yaml). Empty unless that log is shipped.")

# ------------------------------------------------------------------ topology
row("Topology rewriting (mirrored mode)")
timeseries("Results and events rewritten", [
    ("sum(rate(envoy_cql_topology_results_rewritten{%s}%s))" % (F, R), "system.local / peers results rewritten"),
    ("sum(rate(envoy_cql_topology_events_rewritten{%s}%s))" % (F, R), "node events rewritten"),
    ("sum(rate(envoy_cql_response_buffers_owned{%s}%s))" % (F, R), "server buffers written again"),
], unit="ops",
           description="Buffers written again: how often the filter had to take the response stream apart instead of letting it pass. High with many clients that sent REGISTER.")
timeseries("Peer rows dropped", [
    ("sum(rate(envoy_cql_topology_rows_dropped_hidden{%s}%s))" % (F, R), "node not listed (by design)"),
    ("sum(rate(envoy_cql_topology_rows_dropped_unknown{%s}%s))" % (F, R), "node could not be identified"),
], unit="ops",
           description="Hidden: the node is not in the topology, so clients are not told of it. Unknown should be zero.")
timeseries("Node events", [
    ("sum(rate(envoy_cql_topology_events_dropped{%s}%s))" % (F, R), "from Cassandra, dropped"),
    ("sum(rate(envoy_cql_topology_events_suppressed{%s}%s))" % (F, R), "from Cassandra, suppressed"),
    ("sum(rate(envoy_cql_topology_events_synthesized{%s}%s))" % (F, R), "sent by the filter"),
    ("sum(rate(envoy_cql_topology_events_synthesized_redundant{%s}%s))" % (F, R), "by the filter, redundant"),
    ("sum(rate(envoy_cql_topology_events_unaddressable{%s}%s))" % (F, R), "by the filter, no address for the node"),
], unit="ops",
           description="Dropped: events for nodes that are not listed or whose address is not known yet. The other four series come from stats that were being added to the filter while this dashboard was written and are not in its documentation yet; they stay empty on a build without them.")
timeseries("Failures", [
    ("sum by (cql_stat_prefix) (increase(envoy_cql_topology_rewrite_failed{%s}%s))" % (F, R), "rewrite failed {{cql_stat_prefix}}"),
    ("sum by (cql_stat_prefix) (increase(envoy_cql_topology_request_overflow{%s}%s))" % (F, R), "closed: too many topology reads {{cql_stat_prefix}}"),
    ("sum by (cql_stat_prefix) (increase(envoy_cql_topology_local_unmapped{%s}%s))" % (F, R), "system.local not mapped {{cql_stat_prefix}}"),
    ("sum by (cql_stat_prefix) (increase(envoy_cql_topology_unfiltered{%s}%s))" % (F, R), "peers passed unfiltered {{cql_stat_prefix}}"),
    ("sum by (cql_stat_prefix) (increase(envoy_cql_cx_unknown_local_address{%s}%s))" % (F, R), "closed: address is no node's {{cql_stat_prefix}}"),
], w=24, h=7,
           description="All of these should be flat at zero. Rewrite failed: the client got a Server_error in place of a system table result, or lost an event. Not mapped / unfiltered: the configured topology does not match the cluster.")

# ------------------------------------------------------------------ nodes
row("Cassandra nodes (Envoy cluster statistics)")
timeseries("Connections to Cassandra by cluster", [("sum by (envoy_cluster_name) (envoy_cluster_upstream_cx_active{%s})" % C, "{{envoy_cluster_name}}")],
           description="One upstream connection per client connection. In mirrored mode each node has a cluster of its own, next to the contact cluster.")
timeseries("Connections by upstream host", [("sum by (envoy_cluster_name, envoy_endpoint_address) (envoy_cluster_endpoint_cx_active{%s})" % C, "{{envoy_cluster_name}} {{envoy_endpoint_address}}")],
           description="Needs track_cluster_stats.per_endpoint_stats on the clusters; empty without.")
timeseries("Connect failures", [
    ("sum by (envoy_cluster_name) (rate(envoy_cluster_upstream_cx_connect_fail{%s}%s))" % (C, R), "failed {{envoy_cluster_name}}"),
    ("sum by (envoy_cluster_name) (rate(envoy_cluster_upstream_cx_connect_timeout{%s}%s))" % (C, R), "of them timed out {{envoy_cluster_name}}"),
    ("sum by (envoy_cluster_name) (rate(envoy_cluster_upstream_cx_none_healthy{%s}%s))" % (C, R), "no healthy host {{envoy_cluster_name}}"),
], unit="ops")
timeseries("Healthy members", [
    ("envoy_cluster_membership_healthy{%s}" % C, "healthy {{envoy_cluster_name}}"),
    ("envoy_cluster_membership_total{%s}" % C, "configured {{envoy_cluster_name}}"),
], description="Healthy differs from configured only if the cluster has health_checks or outlier_detection.")
timeseries("Health by upstream host", [("envoy_cluster_endpoint_healthy{%s}" % C, "{{envoy_cluster_name}} {{envoy_endpoint_address}}")],
           description="1 healthy, 0 not. Needs per_endpoint_stats.")
timeseries("Connect failures by upstream host", [("sum by (envoy_cluster_name, envoy_endpoint_address) (rate(envoy_cluster_endpoint_cx_connect_fail{%s}%s))" % (C, R), "{{envoy_cluster_name}} {{envoy_endpoint_address}}")],
           unit="ops", description="Needs per_endpoint_stats.")
timeseries("Time to connect to a node, p99", [("histogram_quantile(0.99, sum by (envoy_cluster_name, le) (rate(envoy_cluster_upstream_cx_connect_ms_bucket{%s}%s)))" % (C, R), "{{envoy_cluster_name}}")],
           unit="ms", description="TCP connect plus, with TLS to Cassandra, the handshake. Paid once per client connection.")
timeseries("Upstream connections closed with requests in flight", [
    ("sum by (envoy_cluster_name) (rate(envoy_cluster_upstream_cx_destroy_remote_with_active_rq{%s}%s))" % (C, R), "by the node {{envoy_cluster_name}}"),
    ("sum by (envoy_cluster_name) (rate(envoy_cluster_upstream_cx_destroy_local_with_active_rq{%s}%s))" % (C, R), "by Envoy {{envoy_cluster_name}}"),
], unit="ops", description="For tcp_proxy a connection is one long request, so this is every upstream connection that ended, by who ended it.")
timeseries("Bytes to and from Cassandra", [
    ("sum by (envoy_cluster_name) (rate(envoy_cluster_upstream_cx_tx_bytes_total{%s}%s))" % (C, R), "sent {{envoy_cluster_name}}"),
    ("sum by (envoy_cluster_name) (rate(envoy_cluster_upstream_cx_rx_bytes_total{%s}%s))" % (C, R), "received {{envoy_cluster_name}}"),
], unit="Bps")

# ------------------------------------------------------------------ TLS
row("TLS")
stat("Days until first certificate expires", [("min(envoy_server_days_until_first_cert_expiring{%s})" % E, "")],
     steps=[{"color": "red", "value": None}, {"color": "orange", "value": 3}, {"color": "green", "value": 14}],
     w=6, h=6, description="Over every certificate Envoy has loaded, CA certificates included. A very large number: no certificate is loaded.")
table("Certificates", [
    ("(envoy_cluster_ssl_certificate_expiration_unix_time_seconds{%s} - time()) / 86400" % E, ""),
    ("(envoy_listener_ssl_certificate_expiration_unix_time_seconds{%s} - time()) / 86400" % E, ""),
], w=18, h=6, unit="d",
      description="Days left per certificate and where it is used: a cluster (Envoy's client certificate and the CA the nodes are checked against) or a listener (Envoy's server certificate and the CA clients are checked against). Needs an Envoy that exports per-certificate expiry.")
timeseries("Handshakes", [
    ("sum by (envoy_listener_address) (rate(envoy_listener_ssl_handshake{%s}%s))" % (E, R), "with clients {{envoy_listener_address}}"),
    ("sum by (envoy_cluster_name) (rate(envoy_cluster_ssl_handshake{%s}%s))" % (C, R), "with nodes {{envoy_cluster_name}}"),
], unit="ops")
timeseries("TLS failures towards Cassandra", [
    ("sum by (envoy_cluster_name) (rate(envoy_cluster_ssl_connection_error{%s}%s))" % (C, R), "connection error {{envoy_cluster_name}}"),
    ("sum by (envoy_cluster_name) (rate(envoy_cluster_ssl_fail_verify_error{%s}%s))" % (C, R), "node certificate not trusted {{envoy_cluster_name}}"),
    ("sum by (envoy_cluster_name) (rate(envoy_cluster_ssl_fail_verify_san{%s}%s))" % (C, R), "node certificate SAN mismatch {{envoy_cluster_name}}"),
    ("sum by (envoy_cluster_name) (rate(envoy_cluster_ssl_fail_verify_no_cert{%s}%s))" % (C, R), "node sent no certificate {{envoy_cluster_name}}"),
    ("sum by (envoy_cluster_name) (rate(envoy_cluster_ssl_fail_verify_cert_hash{%s}%s))" % (C, R), "node certificate hash mismatch {{envoy_cluster_name}}"),
], unit="ops")
timeseries("TLS failures towards clients", [
    ("sum by (envoy_listener_address) (rate(envoy_listener_ssl_connection_error{%s}%s))" % (E, R), "connection error {{envoy_listener_address}}"),
    ("sum by (envoy_listener_address) (rate(envoy_listener_ssl_fail_verify_error{%s}%s))" % (E, R), "client certificate not trusted {{envoy_listener_address}}"),
    ("sum by (envoy_listener_address) (rate(envoy_listener_ssl_fail_verify_san{%s}%s))" % (E, R), "client certificate SAN mismatch {{envoy_listener_address}}"),
    ("sum by (envoy_listener_address) (rate(envoy_listener_ssl_fail_verify_no_cert{%s}%s))" % (E, R), "client sent no certificate {{envoy_listener_address}}"),
    ("sum by (envoy_listener_address) (rate(envoy_listener_ssl_fail_verify_cert_hash{%s}%s))" % (E, R), "client certificate hash mismatch {{envoy_listener_address}}"),
], unit="ops")
timeseries("SDS secret updates", [
    ("sum by (envoy_xds_resource_name) (increase(envoy_sds_update_success{%s}%s))" % (E, R), "loaded {{envoy_xds_resource_name}}"),
    ("sum by (envoy_xds_resource_name) (increase(envoy_sds_update_rejected{%s}%s))" % (E, R), "rejected {{envoy_xds_resource_name}}"),
    ("sum by (envoy_xds_resource_name) (increase(envoy_sds_update_failure{%s}%s))" % (E, R), "failed {{envoy_xds_resource_name}}"),
    ("sum by (envoy_xds_resource_name) (increase(envoy_sds_key_rotation_failed{%s}%s))" % (E, R), "key rotation failed {{envoy_xds_resource_name}}"),
], w=12, description="A rotation shows as one 'loaded' per secret. After a rejected or failed update Envoy keeps the previous secret.")
timeseries("TLS contexts rebuilt after an SDS update", [
    ("sum by (envoy_cluster_name) (increase(envoy_cluster_client_ssl_socket_factory_ssl_context_update_by_sds{%s}%s))" % (C, R), "cluster {{envoy_cluster_name}}"),
    ("sum by (envoy_listener_address) (increase(envoy_listener_server_ssl_socket_factory_ssl_context_update_by_sds{%s}%s))" % (E, R), "listener {{envoy_listener_address}}"),
], w=12, description="Confirms that a loaded secret reached the clusters and listeners that use it. New connections use the new certificate; open ones keep the old.")


def variable(name, label, query, multi=True):
    return {"type": "query", "name": name, "label": label, "datasource": PROM,
            "query": {"query": query, "refId": "var-" + name}, "definition": query,
            "refresh": 2, "sort": 1, "multi": multi, "includeAll": multi,
            "allValue": ".*" if multi else None,
            "current": {"selected": True, "text": ["All"], "value": ["$__all"]} if multi else {}}


dashboard = {
    "title": "CQL proxy",
    "uid": "cql-proxy",
    "description": "cql_proxy, the Envoy network filter for the Cassandra native protocol. Generated by observability/tools/gen_dashboard.py.",
    "tags": ["cql-proxy", "envoy", "cassandra"],
    "timezone": "browser",
    "schemaVersion": 39,
    "version": 1,
    "editable": True,
    "graphTooltip": 1,
    "refresh": "1m",
    "time": {"from": "now-3h", "to": "now"},
    "templating": {"list": [
        {"type": "datasource", "name": "datasource", "label": "Prometheus", "query": "prometheus",
         "current": {"selected": False, "text": "Prometheus", "value": "prometheus"}},
        {"type": "datasource", "name": "loki", "label": "Loki", "query": "loki",
         "current": {"selected": False, "text": "Loki", "value": "loki"}},
        variable("instance", "Envoy", "label_values(envoy_cql_cx_total, instance)"),
        variable("prefix", "Stat prefix",
                 'label_values(envoy_cql_cx_total{instance=~"$instance"}, cql_stat_prefix)'),
        variable("cluster", "Cluster",
                 'label_values(envoy_cluster_membership_total{instance=~"$instance"}, envoy_cluster_name)'),
    ]},
    "panels": panels,
}
OUT.write_text(json.dumps(dashboard, indent=1, ensure_ascii=False) + "\n")
print("wrote %s: %d panels in %d rows" % (
    OUT.name, sum(p["type"] != "row" for p in panels), sum(p["type"] == "row" for p in panels)))
