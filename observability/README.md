# Monitoring cql_proxy

Prometheus scrape configuration, recording rules, alerts, a Grafana dashboard and a Loki
pipeline for `cql_proxy`, the Envoy network filter in `envoy/`. Everything here was written
against the filter's stat list (`ALL_CQL_PROXY_STATS` in `cql_filter.h`) and its documentation
page, without a `cql_proxy` binary to scrape. [What was verified](#what-was-verified-and-what-was-not)
says exactly what that leaves open, and [`tools/check-metrics.py`](#checking-against-a-live-proxy)
closes it on the build VM in one command.

| Path | What it is |
|---|---|
| `envoy/stats-config.yaml` | Bootstrap additions: the tag rule that turns the stat prefix into a label, microsecond histogram buckets, per-endpoint stats |
| `envoy/access-log.yaml` | The JSON access log formats the Loki pipeline expects |
| `prometheus/scrape-config.yml` | Scrape job with the relabel rules that keep and fold the series |
| `prometheus/rules/cql-proxy.rules.yml` | Recording rules and the latency objective |
| `prometheus/rules/cql-proxy.alerts.yml` | 28 alerts |
| `prometheus/rules/tests/cql-proxy.test.yml` | `promtool test rules` file (generated) |
| `alloy/cql-proxy-metrics.alloy` | The same scrape for Grafana Alloy (generated) |
| `alloy/cql-proxy-logs.alloy` | Access logs to Loki |
| `grafana/dashboards/cql-proxy.json` | The dashboard (generated) |
| `grafana/provisioning/dashboards/cql-proxy.yaml` | A dashboard provider, if none reads the directory yet |
| `tools/` | Generators and the check script |
| `testdata/` | A sample `/stats/prometheus` output: Envoy's series observed, the filter's derived |

## How the filter's stats become Prometheus metrics

The filter roots its stats at `cql.<stat_prefix>.`; Envoy's `/stats/prometheus` prepends
`envoy_`, turns dots into underscores, and adds nothing to counter names (no `_total` unless
the stat is called that). So, out of the box:

    cql.contact.request_total            ->  envoy_cql_contact_request_total
    cql.node1.request_query_time (hist)  ->  envoy_cql_node1_request_query_time_bucket{le="..."}

One metric family per listener and per opcode: no query can be written once. Two steps fix it.

**1. In Envoy: the stat prefix becomes a label.** Envoy has tag rules for its own filters
(`tcp.<prefix>.` gives `envoy_tcp_prefix`) and none for a contrib filter it does not know, so
the bootstrap needs one (`envoy/stats-config.yaml`):

```yaml
stats_config:
  stats_tags:
  - tag_name: cql_stat_prefix
    regex: '^cql\.((.*?)\.)'
```

    cql.contact.request_total  ->  envoy_cql_request_total{cql_stat_prefix="contact"}

A `stat_prefix` must not contain a dot; the tag value ends at the first one.

**2. At scrape time: name parts become labels.** The opcode, error code and protocol version
are part of the stat name. A tag rule could cut them out, but only cut: `request_query_time`
minus `query_` is `request_time`, the histogram over all requests, and every sum would count
each request twice. The relabel rules of the scrape job rename as they fold:

| Envoy stat (`cql.<prefix>.`…) | Metric after the scrape rules | Labels added |
|---|---|---|
| `request_<opcode>` | `envoy_cql_request_by_opcode` | `cql_opcode` = startup, options, query, prepare, execute, batch, register, auth_response, other |
| `response_<opcode>` | `envoy_cql_response_by_opcode` | `cql_opcode` = error, ready, authenticate, supported, result, event, auth_challenge, auth_success, other |
| `result_<kind>` | `envoy_cql_result_by_kind` | `cql_result_kind` = void, rows, set_keyspace, prepared, schema_change |
| `error_<family>` | `envoy_cql_error_by_family` | `cql_error_family` = server, protocol, bad_credentials, unavailable, timeout, failure, syntax, unauthorized, invalid, unprepared, other |
| `error_code_<name>` | `envoy_cql_error_by_code` | `cql_error_code` = unavailable, overloaded, read_timeout, write_timeout, … |
| `compression_<algorithm>` | `envoy_cql_cx_by_compression` | `cql_compression` = none, lz4, snappy |
| `protocol_v<N>` | `envoy_cql_cx_by_protocol` | `cql_protocol_version` = 3, 4, 5 |
| `cx_active_v<N>` (gauge) | `envoy_cql_cx_active_by_protocol` | `cql_protocol_version` |
| `request_<opcode>_time` (histogram) | `envoy_cql_opcode_request_time_{bucket,sum,count}` | `cql_opcode`, `le` |
| `request_<opcode>_upstream_time` (histogram) | `envoy_cql_opcode_request_upstream_time_{bucket,sum,count}` | `cql_opcode`, `le` |
| everything else, e.g. `request_total`, `request_time`, `cx_active`, `auth_failure`, `topology_rewrite_failed` | `envoy_cql_<name>` unchanged | |

Every series also has `cql_stat_prefix`, and `job` and `instance` from the scrape.

Things to know when writing queries:

- **Do not add `envoy_cql_error_by_family` and `envoy_cql_error_by_code`.** Every ERROR frame is
  in exactly one family; the codes are a second, finer count of some of the same frames.
  `envoy_cql_response_by_opcode{cql_opcode="error"}` is the total.
- **Histograms are in microseconds** and Envoy does not convert units. The default buckets were
  made for milliseconds: as microseconds they end at 3.6 s and are coarse above 10 ms.
  `envoy/stats-config.yaml` sets buckets from 50 µs to 30 s for `cql.*_time`.
- **`request_time` is not the sum of the per-opcode histograms.** Opcodes outside the eight
  listed have a sample in `request_time` only.
- Envoy's own metrics use their own labels: `envoy_cluster_name`, `envoy_listener_address`
  (`0.0.0.0_9042`), `envoy_tcp_prefix`, `envoy_endpoint_address`, `envoy_tls_certificate`,
  `envoy_xds_resource_name` (the SDS secret).

## Wiring

**Envoy.** Merge `envoy/stats-config.yaml` into the bootstrap. Add
`track_cluster_stats: { per_endpoint_stats: true }` to the Cassandra clusters for the per-host
panels. The admin endpoint serves `/stats/prometheus`; keep it on loopback or a private
network, it can also stop Envoy.

**Prometheus.** Either add the job of `prometheus/scrape-config.yml` to `prometheus.yml`, or,
where Envoy's admin port stays on loopback and Alloy pushes, load
`alloy/cql-proxy-metrics.alloy` and point its `forward_to` at your `prometheus.remote_write`.
The two are the same rules; `tools/sync.py` writes the Alloy file from the YAML. The job name
must be `cql-envoy`: the rules select on it so they cannot collide with rules for another
Envoy (an existing `CertificateExpiringSoon` on `envoy_server_days_until_first_cert_expiring`
without a job matcher will also see this Envoy).

**Rules.** Copy `prometheus/rules/cql-proxy.rules.yml` and `cql-proxy.alerts.yml` into the
directory `rule_files` reads, then:

    promtool check rules prometheus/rules/cql-proxy.rules.yml prometheus/rules/cql-proxy.alerts.yml
    promtool check config prometheus/scrape-config.yml
    promtool test rules prometheus/rules/tests/cql-proxy.test.yml

**Grafana.** Copy `grafana/dashboards/cql-proxy.json` into a provisioned dashboard directory.
Its variables: `datasource` and `loki` (default to the datasource uids `prometheus` and
`loki`), `instance` (the Envoy), `prefix` (stat prefix), `cluster` (Envoy cluster).

**Logs.** Put the formats of `envoy/access-log.yaml` into the listeners, load
`alloy/cql-proxy-logs.alloy`, and point its `forward_to` at your `loki.write`.

## Alerts

All select `job="cql-envoy"` and carry `severity: critical` (clients are failing now) or
`warning`. Thresholds are starting points; each rule's comment says what it means and why.

| Alert | Fires when | For | Severity |
|---|---|---|---|
| `CqlProxyDown` | the scrape fails | 2m | critical |
| `CqlProxyStatsMissing` | Envoy is up but has no `envoy_cql_cx_total` (filter or tag rule missing) | 10m | warning |
| `CqlDecoderErrorFromServer` | any server stream could not be decoded in 10m | 0m | critical |
| `CqlDecoderErrorFromClients` | more than 10 client streams could not be decoded in 15m | 5m | warning |
| `CqlRequestsUntracked` | any requests are beyond `max_tracked_requests` | 10m | warning |
| `CqlRequestsUnanswered` | more than 0.1% of requests lose their connection before a response | 10m | warning |
| `CqlResponsesUnmatched` | unmatched responses exceed untracked requests by more than 5 in 10m | 10m | warning |
| `CqlAuthFailureRatioHigh` | more than 20% of logins fail, at least 5 in 5m | 10m | warning |
| `CqlAuthFailureBurst` | more than 100 failed logins in 5m | 0m | warning |
| `CqlUnavailableErrors` | more than 1% of requests answered Unavailable (0x1000) | 5m | critical |
| `CqlTimeoutErrors` | more than 1% of requests answered Read_timeout or Write_timeout | 10m | warning |
| `CqlOverloadedErrors` | more than 0.1 Overloaded (0x1001) per second | 5m | warning |
| `CqlServerErrors` | more than 1% of requests answered Server_error or a `*_failure` | 10m | warning |
| `CqlUnpreparedStorm` | more than 5% of EXECUTE answered Unprepared | 10m | warning |
| `CqlErrorRatioHigh` | more than 5% of responses are ERROR, of any code | 10m | warning |
| `CqlRequestLatencyP99High` | p99 of `request_time` of an opcode is above its objective, at 0.2 req/s or more | 10m | warning |
| `CqlTopologyRewriteFailed` | any topology result or event could not be rewritten in 10m | 0m | critical |
| `CqlTopologyRequestOverflow` | a connection was closed for more than 256 topology reads in flight | 0m | warning |
| `CqlTopologyNodeUnidentified` | a node could not be mapped to an advertised endpoint in 15m | 0m | warning |
| `CqlLegacyPeersClientsUnreachable` | a client that reads only `system.peers` could not learn a node's port, in 1h | 0m | warning |
| `CqlUpstreamConnectFailures` | more than 10% of connects to a cluster fail | 5m | warning |
| `CqlNodeUnhealthy` | a cluster has fewer healthy members than configured | 5m | warning |
| `CqlNoHealthyNodes` | a cluster has no healthy member | 1m | critical |
| `CqlCertificateExpiryImminent` | `envoy_server_days_until_first_cert_expiring` below 3 | 10m | critical |
| `CqlCertificateExpiringSoon` | a named certificate has less than 14 days | 1h | warning |
| `CqlSdsUpdateFailed` | an SDS secret update was rejected or failed in 30m | 0m | warning |
| `CqlUpstreamTlsVerifyFailures` | Envoy rejects a node's certificate | 5m | warning |
| `CqlDownstreamTlsVerifyFailures` | more than 0.1 rejected client certificates per second | 10m | warning |

**The latency objective** is itself a recorded series, `cql:request_time_objective_us`, one
per opcode, in `cql-proxy.rules.yml`: 100000 µs for `query`, `execute` and `batch` as shipped.
Change the numbers there, or add opcodes. Use a histogram bucket bound as the objective and the
comparison is exact rather than interpolated.

**Certificates.** Envoy's long-standing gauge is `server.days_until_first_cert_expiring`
(`envoy_server_days_until_first_cert_expiring`): whole days, the minimum over every loaded
certificate including CAs, no label to say which. Envoy v1.40.2 also exports
`envoy_cluster_ssl_certificate_expiration_unix_time_seconds` and
`envoy_listener_ssl_certificate_expiration_unix_time_seconds` with an `envoy_tls_certificate`
label (the SDS secret name), which `CqlCertificateExpiringSoon` and the dashboard's table use.
The Envoy commit the filter is built on has them in its source; the check script reports
whether they show up. For certificates that live hours or days, a threshold in days is useless: set it to a
fraction of the lifetime and rely on `CqlSdsUpdateFailed` for failed rotations.

**Health.** `CqlNodeUnhealthy` and `CqlNoHealthyNodes` need `health_checks` or
`outlier_detection` on the clusters; without them Envoy calls every member healthy.
`envoy/examples/envoy.yaml` has neither, the TLS examples have health checks.

## Access logs

`envoy/access-log.yaml` has two formats. The **request log** is the filter's own, one JSON
line per CQL request. The **connection log** is `tcp_proxy`'s, one line per connection, with
the role, driver and request totals the filter publishes as dynamic metadata.

Loki labels are `job`, `instance`, `log`, `listener`, and for requests `opcode` and `status`
(`ok`, `error`, `local_reply`, `superseded`, `connection_closed`, `event`). Role, keyspace,
driver, client address, node and error name are structured metadata. Stream id, prepared id
and client port stay in the line only.

Queries worth keeping:

```logql
# Errors by role and error name
sum by (role, cql_error) (
  count_over_time({job="cql-envoy", log="cql_request", status="error"} [5m]))

# The slowest requests: every line over 250 ms, then the worst per role, keyspace and opcode
{job="cql-envoy", log="cql_request"} | json duration_us, upstream_us | duration_us > 250000

topk(10, max by (role, keyspace, opcode) (
  max_over_time({job="cql-envoy", log="cql_request", status="ok"}
    | json duration_us | unwrap duration_us [5m])))

# Requests and connections by driver and version (connection log: one line per closed connection)
sum by (driver, driver_version) (
  sum_over_time({job="cql-envoy", log="cql_connection"} | json requests | unwrap requests [1h]))

sum by (driver, driver_version, version) (
  count_over_time({job="cql-envoy", log="cql_connection"} [1h]))

# Failed logins by client address
sum by (client) (
  count_over_time({job="cql-envoy", log="cql_request", opcode="AUTH_RESPONSE", status="error"}
    | cql_error="Bad_credentials" [15m]))

# One request, by what must never be a label
{job="cql-envoy", log="cql_request"} | json | prepared_id="5b2c…" | stream=12
```

**Volume.** A request line in this format is 600 to 700 bytes. At 1000 requests per second
that is about 55 GB of log a day before compression, per Envoy: not something to leave on. The
filter also says that formatting and writing the entry is by far the larger part of the cost
of logging. Use `access_log_options` on the filter:

- `errors_only: true`: requests that got an ERROR, a reply from the filter, or no response.
  The right default for production; the error queries above stay exact.
- `min_duration: 0.25s`: only requests at least that slow (and no events).
- `sample_one_in: N`: every Nth of what the other conditions left.

The conditions combine with AND. There is no "all errors plus one in a hundred of the rest";
choose one, and let the metrics carry the rates. Sampling counts **per connection**, starting
with the first request, so a connection that sends fewer than N requests still logs one:
short-lived connections are over-represented, and multiplying a sampled count by N
over-estimates. The connection log is not affected by any of this and costs one line per
connection, which is why the driver queries use it.

## Checking against a live proxy

`tools/check-metrics.py` reads a `/stats/prometheus` output, applies the relabel rules, and
checks that every metric and every label matcher in the rules and the dashboard exists. It
needs Python 3 and nothing else. On the build VM, with a proxy running and some traffic
through it:

    curl -s http://127.0.0.1:9901/stats/prometheus > /tmp/cql-stats.prom
    python3 observability/tools/check-metrics.py /tmp/cql-stats.prom

Expected, with the tag rule in the bootstrap (the numbers depend on the configuration):

    input: /tmp/cql-stats.prom
    series read: <N>, kept by the relabel rules: <about 130> metric names (64 of cql_proxy)
    stat prefixes: contact, node1, node2, node3
    metrics referenced by rules and dashboard: 94 Envoy, 10 recorded
    cql_proxy metrics no asset uses (6): envoy_cql_decoder_error, ...
    result: OK (0 failures, 0 warnings)

What other results mean:

- `FAIL … envoy_cql_* series have no cql_stat_prefix label`: the bootstrap lacks the tag rule
  (the harness's `scripts/proxied/envoy.yaml.tmpl` does, at the time of writing). Every other
  failure in that run follows from it.
- `FAIL <metric> is missing`: a panel or rule would be empty. Either the stat was renamed in
  the filter or the derivation here is wrong; fix the asset.
- `WARN <metric> is missing (needs …)`: the metric belongs to a feature this Envoy does not
  have configured (TLS, SDS, health checks, per-endpoint stats, per-certificate expiry). Run
  it against a `TLS_MODE=both TLS_SECRETS=sds` proxy to see those confirmed.
- `WARN … is new to the assets` / `… not in this output`: the filter's stat list has moved
  since `testdata/derived-cql-proxy.prom` was generated. Run `tools/make_sample.py`.

With no argument the script checks the sample in `testdata/`, which is what the repository can
verify without a binary. After changing anything:

    python3 observability/tools/make_sample.py      # re-read cql_filter.h
    python3 observability/tools/sync.py             # relabel rules -> Alloy, JSON
    python3 observability/tools/gen_dashboard.py
    python3 observability/tools/gen_rule_tests.py
    python3 observability/tools/check-metrics.py

## What was verified and what was not

| Claim | Status |
|---|---|
| A stat `cql.<prefix>.<name>` with the tag rule renders as `envoy_cql_<name>{cql_stat_prefix="<prefix>"}`; counters get no suffix | **Observed** on stock `envoyproxy/envoy:v1.40.2`, with a stock filter given the stat prefix `cql.contact.` |
| Histogram series are `<name>_bucket{le}`, `_sum`, `_count`; bounds are Envoy's defaults unless `histogram_bucket_settings` matches; a `safe_regex` on the full stat name works | **Observed**, same Envoy; on a stock microsecond histogram (`redis_proxy` with `latency_in_micros`) for the units |
| `envoy/stats-config.yaml` loads | **Observed**, same Envoy |
| Names and labels of every Envoy metric used (server, listener, cluster, per-endpoint, TLS, per-certificate expiry, SDS, tcp) | **Observed**, same Envoy with TLS, file SDS, health checks and per-endpoint stats; kept in `testdata/observed-envoy-v1.40.2.prom` |
| The same on the Envoy commit the filter is built on (`3509bdc`, 1.41.0-dev) | Output not observed. Read in that source: the per-certificate expiry gauge exists (`source/common/tls/stats.cc`), and the Prometheus formatter scales only `Percent` histograms, so microsecond values come out as recorded |
| Names of the `cql_proxy` metrics | **Derived** from `ALL_CQL_PROXY_STATS` by the rule above; no filter output was seen |
| Every metric and label matcher in the rules and the dashboard exists in that sample after relabelling | **Checked** by `tools/check-metrics.py` |
| Dashboard JSON | Parses; unique panel ids, no overlapping panels, balanced expressions. **Not loaded into a Grafana** |
| Rules and tests | YAML parses, expressions balanced, scenario arithmetic done by hand. **`promtool` has not run them**: none on this machine and none in a local image. Expect the first run to find something |
| Alloy files | **Not run**: no Alloy here. `alloy fmt` them first |
| LogQL | Not run |

## Not covered

- **No per-keyspace, per-table or per-role metrics.** The filter has none: their number is not
  bounded by the configuration. Role and keyspace are in the access log. Table and operation
  are nowhere; they need the statement analyzer, which is not wired in.
- **No tracing.** The filter creates no spans (see its documentation page for why).
- **Proxy overhead** cannot be read from these metrics. `request_time` minus
  `request_upstream_time` is transfer time, not what Envoy adds; the dashboard says so where
  it shows the numbers. The budget of PLAN.md §6.1 needs a client-side measurement.
- **Driver mix as a metric.** No stat carries the driver; the dashboard reads it from the
  connection log, if that is shipped.
- **Cassandra itself.** Nothing here scrapes the nodes.
- Envoy process health beyond `up` (memory, worker saturation, overload manager) and
  Alertmanager routing.
