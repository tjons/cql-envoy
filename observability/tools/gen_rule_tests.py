#!/usr/bin/env python3
"""Writes prometheus/rules/tests/cql-proxy.test.yml, the `promtool test rules` file.

promtool compares the annotations of a firing alert as whole strings, so the expected
annotations are rendered here from the templates in cql-proxy.alerts.yml: editing the wording
of an alert does not break its test, changing what it computes does. The scenarios (input
series, which alert fires, with which labels and value) are written out below by hand.

    python3 observability/tools/gen_rule_tests.py
    promtool test rules observability/prometheus/rules/tests/cql-proxy.test.yml

Needs PyYAML.
"""
import pathlib
import re

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
RULES = ROOT / "prometheus" / "rules"
OUT = RULES / "tests" / "cql-proxy.test.yml"

J = 'job="cql-envoy",instance="e1"'
P = J + ',cql_stat_prefix="contact"'
BASE = {"job": "cql-envoy", "instance": "e1"}
PFX = dict(BASE, cql_stat_prefix="contact")


def alert_rules():
    doc = yaml.safe_load((RULES / "cql-proxy.alerts.yml").read_text())
    return {r["alert"]: r for g in doc["groups"] for r in g["rules"]}


ALERTS = alert_rules()


def render(template, labels, value):
    """The subset of Prometheus' alert templating that cql-proxy.alerts.yml uses."""

    def sub(match):
        expr = match.group(1).strip()
        if expr.startswith("$labels."):
            return labels.get(expr[len("$labels."):], "")
        if expr == "$value":
            return "%g" % value
        m = re.fullmatch(r'\$value \| printf "(%\.\df)"', expr)
        if m:
            return m.group(1) % value
        if expr == "$value | humanizePercentage":
            return "%.4g%%" % (value * 100)
        raise SystemExit("template expression not supported by gen_rule_tests.py: " + expr)

    return re.sub(r"\{\{(.*?)\}\}", sub, template)


def fires(name, labels, value):
    """An expected alert: the alert's own labels plus those of the series that fired."""
    rule = ALERTS[name]
    return {
        "exp_labels": dict(labels, **rule.get("labels", {})),
        "exp_annotations": {
            k: render(v, labels, value) for k, v in rule.get("annotations", {}).items()
        },
    }


def check(at, name, *expected):
    return {"eval_time": at, "alertname": name, "exp_alerts": list(expected)}


def series(name, labels, values):
    return {"series": "%s{%s}" % (name, labels), "values": values}


def rate(per_second, samples=60):
    """A counter growing by per_second, sampled every 30 s."""
    step = per_second * 30
    return "0+%sx%d" % (("%g" % step), samples)


def traffic(requests=100, errors=0.1):
    """What a working proxy exports: 100 requests/s, 0.1% errors, logins that succeed."""
    return [
        series("up", J, "1x240"),
        series("envoy_cql_cx_total", P, rate(1)),
        series("envoy_cql_request_total", P, rate(requests)),
        series("envoy_cql_response_total", P, rate(requests)),
        series("envoy_cql_response_by_opcode", P + ',cql_opcode="error"', rate(errors)),
    ]


def histogram(metric, labels, buckets, samples=60):
    """buckets: [(le, cumulative requests per second)]; the last one is the total."""
    out = [series(metric + "_bucket", '%s,le="%s"' % (labels, le), rate(r, samples))
           for le, r in buckets]
    total = buckets[-1][1]
    out.append(series(metric + "_bucket", labels + ',le="+Inf"', rate(total, samples)))
    out.append(series(metric + "_count", labels, rate(total, samples)))
    return out


QUIET = ["CqlProxyDown", "CqlProxyStatsMissing", "CqlDecoderErrorFromServer",
         "CqlDecoderErrorFromClients", "CqlRequestsUntracked", "CqlRequestsUnanswered",
         "CqlResponsesUnmatched", "CqlAuthFailureRatioHigh", "CqlAuthFailureBurst",
         "CqlUnavailableErrors", "CqlTimeoutErrors", "CqlOverloadedErrors", "CqlServerErrors",
         "CqlUnpreparedStorm", "CqlErrorRatioHigh", "CqlRequestLatencyP99High",
         "CqlTopologyRewriteFailed", "CqlTopologyRequestOverflow", "CqlTopologyNodeUnidentified",
         "CqlLegacyPeersClientsUnreachable", "CqlUpstreamConnectFailures", "CqlNodeUnhealthy",
         "CqlNoHealthyNodes", "CqlCertificateExpiryImminent", "CqlCertificateExpiringSoon",
         "CqlSdsUpdateFailed", "CqlUpstreamTlsVerifyFailures", "CqlDownstreamTlsVerifyFailures"]

CLUSTER1 = J + ',envoy_cluster_name="cassandra_node1"'
CONTACT = J + ',envoy_cluster_name="cassandra_contact"'
LISTENER = J + ',envoy_listener_address="192.0.2.10_9042"'

tests = []

# 1. A healthy proxy: every counter that should stand still does, and nothing fires.
tests.append({
    "name": "healthy proxy, nothing fires",
    "interval": "30s",
    "input_series": traffic() + [
        series("envoy_cql_auth_success", P, rate(1)),
        series("envoy_cql_auth_failure", P, "0x60"),
        series("envoy_cql_request_by_opcode", P + ',cql_opcode="execute"', rate(90)),
        series("envoy_cql_error_by_family", P + ',cql_error_family="unprepared"', rate(0.1)),
        series("envoy_cql_error_by_family", P + ',cql_error_family="timeout"', "0x60"),
        series("envoy_cql_error_by_code", P + ',cql_error_code="unavailable"', "0x60"),
        series("envoy_cql_error_by_code", P + ',cql_error_code="overloaded"', "0x60"),
        series("envoy_cql_decoder_error_request", P, "0x60"),
        series("envoy_cql_decoder_error_response", P, "0x60"),
        series("envoy_cql_request_untracked", P, "0x60"),
        series("envoy_cql_request_unanswered", P, "0x60"),
        series("envoy_cql_response_unmatched", P, "0x60"),
        series("envoy_cql_topology_rewrite_failed", P, "0x60"),
        series("envoy_cql_topology_request_overflow", P, "0x60"),
        series("envoy_cql_topology_rows_dropped_unknown", P, "0x60"),
        series("envoy_cql_topology_local_unmapped", P, "0x60"),
        series("envoy_cql_topology_unfiltered", P, "0x60"),
        series("envoy_cql_topology_legacy_peers_unreachable", P, "0x60"),
        series("envoy_cluster_upstream_cx_total", CLUSTER1, rate(1)),
        series("envoy_cluster_upstream_cx_connect_fail", CLUSTER1, "0x60"),
        series("envoy_cluster_membership_total", CONTACT, "3x60"),
        series("envoy_cluster_membership_healthy", CONTACT, "3x60"),
        series("envoy_server_days_until_first_cert_expiring", J, "80x60"),
        # 80 days from the start of the test.
        series("envoy_cluster_ssl_certificate_expiration_unix_time_seconds",
               CONTACT + ',envoy_tls_certificate="envoy_client"', "6912000x60"),
        series("envoy_sds_update_rejected", J + ',envoy_xds_resource_name="envoy_client"', "0x60"),
        series("envoy_sds_update_failure", J + ',envoy_xds_resource_name="envoy_client"', "0x60"),
        series("envoy_sds_key_rotation_failed", J + ',envoy_xds_resource_name="envoy_client"', "0x60"),
    ] + histogram("envoy_cql_opcode_request_time", P + ',cql_opcode="execute"',
                  [("1000", 60), ("10000", 99.5), ("100000", 100)]),
    "alert_rule_test": [check("25m", name) for name in QUIET],
    "promql_expr_test": [
        {"expr": "cql:request:rate5m", "eval_time": "25m",
         "exp_samples": [{"labels": 'cql:request:rate5m{%s}' % P, "value": 100}]},
        # 99.5% of the requests are within 10 ms: the p99 lies in the bucket below 10000.
        {"expr": "cql:opcode_request_time_us:p99_5m < 10000", "eval_time": "25m",
         "exp_samples": [{"labels": 'cql:opcode_request_time_us:p99_5m{%s,cql_opcode="execute"}' % P,
                          "value": 9886.075949367088}]},
        {"expr": "cql:request_time_objective_us", "eval_time": "25m",
         "exp_samples": [
             {"labels": 'cql:request_time_objective_us{cql_opcode="batch"}', "value": 100000},
             {"labels": 'cql:request_time_objective_us{cql_opcode="execute"}', "value": 100000},
             {"labels": 'cql:request_time_objective_us{cql_opcode="query"}', "value": 100000},
         ]},
    ],
})

# 2. Cassandra errors by class, each against 100 requests/s.
tests.append({
    "name": "CQL errors by class",
    "interval": "30s",
    "input_series": traffic(errors=16) + [
        series("envoy_cql_error_by_code", P + ',cql_error_code="unavailable"', rate(2)),
        series("envoy_cql_error_by_code", P + ',cql_error_code="overloaded"', rate(0.5)),
        series("envoy_cql_error_by_family", P + ',cql_error_family="timeout"', rate(3)),
        series("envoy_cql_error_by_family", P + ',cql_error_family="server"', rate(1)),
        series("envoy_cql_error_by_family", P + ',cql_error_family="failure"', rate(1)),
        series("envoy_cql_error_by_family", P + ',cql_error_family="unprepared"', rate(10)),
        series("envoy_cql_request_by_opcode", P + ',cql_opcode="execute"', rate(80)),
    ],
    "alert_rule_test": [
        check("25m", "CqlUnavailableErrors",
              fires("CqlUnavailableErrors", dict(PFX, cql_error_code="unavailable"), 0.02)),
        check("25m", "CqlTimeoutErrors",
              fires("CqlTimeoutErrors", dict(PFX, cql_error_family="timeout"), 0.03)),
        check("25m", "CqlOverloadedErrors",
              fires("CqlOverloadedErrors", dict(PFX, cql_error_code="overloaded"), 0.5)),
        check("25m", "CqlServerErrors", fires("CqlServerErrors", PFX, 0.02)),
        check("25m", "CqlUnpreparedStorm", fires("CqlUnpreparedStorm", PFX, 0.125)),
        check("25m", "CqlErrorRatioHigh", fires("CqlErrorRatioHigh", PFX, 0.16)),
        # Not yet: the conditions hold from the first minute, the alerts wait out their `for`.
        check("4m", "CqlUnavailableErrors"),
        check("9m", "CqlErrorRatioHigh"),
    ],
})

# 3. Half of the logins fail, one per second.
tests.append({
    "name": "authentication failures",
    "interval": "30s",
    "input_series": traffic() + [
        series("envoy_cql_auth_success", P, rate(1)),
        series("envoy_cql_auth_failure", P, rate(1)),
    ],
    "alert_rule_test": [
        check("25m", "CqlAuthFailureRatioHigh", fires("CqlAuthFailureRatioHigh", PFX, 0.5)),
        check("25m", "CqlAuthFailureBurst", fires("CqlAuthFailureBurst", PFX, 300)),
    ],
})

# 3b. One client with a wrong password retrying every 30 s next to many good logins: 2 failures
#     a minute are neither a fifth of the logins nor a burst.
tests.append({
    "name": "one client with a wrong password is not an alert",
    "interval": "30s",
    "input_series": traffic() + [
        series("envoy_cql_auth_success", P, rate(1)),
        series("envoy_cql_auth_failure", P, "0+1x60"),
    ],
    "alert_rule_test": [
        check("25m", "CqlAuthFailureRatioHigh"),
        check("25m", "CqlAuthFailureBurst"),
    ],
})

# 4. Decoder errors and request tracking.
tests.append({
    "name": "decoder errors and request tracking",
    "interval": "30s",
    "input_series": traffic() + [
        series("envoy_cql_decoder_error_response", P, "0+1x60"),
        series("envoy_cql_decoder_error_request", P, "0+2x60"),
        series("envoy_cql_request_untracked", P, rate(1)),
        series("envoy_cql_request_unanswered", P, rate(1)),
        series("envoy_cql_response_unmatched", P, rate(2)),
    ],
    "alert_rule_test": [
        check("25m", "CqlDecoderErrorFromServer", fires("CqlDecoderErrorFromServer", PFX, 20)),
        check("25m", "CqlDecoderErrorFromClients", fires("CqlDecoderErrorFromClients", PFX, 60)),
        check("25m", "CqlRequestsUntracked", fires("CqlRequestsUntracked", PFX, 1)),
        check("25m", "CqlRequestsUnanswered", fires("CqlRequestsUnanswered", PFX, 0.01)),
        check("25m", "CqlResponsesUnmatched", fires("CqlResponsesUnmatched", PFX, 600)),
    ],
})

# 5. Latency against the objective of 100000 us. EXECUTE: 95% within 100 ms, all within
#    250 ms, so the p99 is 100000 + 150000 * (99 - 95) / (100 - 95) = 220000. QUERY is within
#    the objective. BATCH is slow but has one request every 10 s, too few to judge.
#    PREPARE is slow and busy but has no objective.
tests.append({
    "name": "p99 latency against the objective",
    "interval": "30s",
    "input_series": traffic()
    + histogram("envoy_cql_opcode_request_time", P + ',cql_opcode="execute"',
                [("50000", 90), ("100000", 95), ("250000", 100)])
    + histogram("envoy_cql_opcode_request_time", P + ',cql_opcode="query"',
                [("50000", 9), ("100000", 10), ("250000", 10)])
    + histogram("envoy_cql_opcode_request_time", P + ',cql_opcode="batch"',
                [("50000", 0), ("100000", 0), ("250000", 0.1)])
    + histogram("envoy_cql_opcode_request_time", P + ',cql_opcode="prepare"',
                [("50000", 0), ("100000", 0), ("250000", 5)]),
    "alert_rule_test": [
        check("25m", "CqlRequestLatencyP99High",
              fires("CqlRequestLatencyP99High", dict(PFX, cql_opcode="execute"), 220000)),
        check("8m", "CqlRequestLatencyP99High"),
    ],
})

# 6. Topology. The legacy-peers counter is judged over an hour, so this one runs longer.
tests.append({
    "name": "topology rewriting",
    "interval": "30s",
    "input_series": traffic() + [
        series("envoy_cql_topology_rewrite_failed", P, "0+1x200"),
        series("envoy_cql_topology_request_overflow", P, "0+1x200"),
        series("envoy_cql_topology_rows_dropped_unknown", P, "0+1x200"),
        series("envoy_cql_topology_local_unmapped", P, "0x200"),
        series("envoy_cql_topology_unfiltered", P, "0x200"),
        series("envoy_cql_topology_legacy_peers_unreachable", P, "0+1x200"),
    ],
    "alert_rule_test": [
        check("90m", "CqlTopologyRewriteFailed", fires("CqlTopologyRewriteFailed", PFX, 20)),
        check("90m", "CqlTopologyRequestOverflow", fires("CqlTopologyRequestOverflow", PFX, 20)),
        check("90m", "CqlTopologyNodeUnidentified", fires("CqlTopologyNodeUnidentified", PFX, 30)),
        check("90m", "CqlLegacyPeersClientsUnreachable",
              fires("CqlLegacyPeersClientsUnreachable", PFX, 120)),
    ],
})

# 7. Nodes, from Envoy's cluster statistics: a fifth of the connects to node 1 fail and its
#    cluster has no healthy member; the contact cluster has two of three.
tests.append({
    "name": "upstream connect failures and unhealthy nodes",
    "interval": "30s",
    "input_series": traffic() + [
        series("envoy_cluster_upstream_cx_total", CLUSTER1, rate(1)),
        series("envoy_cluster_upstream_cx_connect_fail", CLUSTER1, rate(0.2)),
        series("envoy_cluster_membership_total", CLUSTER1, "1x60"),
        series("envoy_cluster_membership_healthy", CLUSTER1, "0x60"),
        series("envoy_cluster_membership_total", CONTACT, "3x60"),
        series("envoy_cluster_membership_healthy", CONTACT, "2x60"),
    ],
    "alert_rule_test": [
        check("25m", "CqlUpstreamConnectFailures",
              fires("CqlUpstreamConnectFailures", dict(BASE, envoy_cluster_name="cassandra_node1"), 0.2)),
        check("25m", "CqlNodeUnhealthy",
              fires("CqlNodeUnhealthy", dict(BASE, envoy_cluster_name="cassandra_contact"), 2),
              fires("CqlNodeUnhealthy", dict(BASE, envoy_cluster_name="cassandra_node1"), 0)),
        check("25m", "CqlNoHealthyNodes",
              fires("CqlNoHealthyNodes", dict(BASE, envoy_cluster_name="cassandra_node1"), 0)),
    ],
})

# 8. TLS. Test time starts at the Unix epoch, so a certificate "expiring at 604800" has 7 days
#    left at the start and (604800 - 7200) / 86400 = 6.9 days at the 2 h mark. The listener's
#    certificate has 400 days.
SECRET = J + ',envoy_xds_resource_name="envoy_client"'
tests.append({
    "name": "certificates, SDS and TLS verification",
    "interval": "30s",
    "input_series": traffic() + [
        series("envoy_server_days_until_first_cert_expiring", J, "2x240"),
        series("envoy_cluster_ssl_certificate_expiration_unix_time_seconds",
               CONTACT + ',envoy_tls_certificate="envoy_client"', "604800x240"),
        series("envoy_listener_ssl_certificate_expiration_unix_time_seconds",
               LISTENER + ',envoy_tls_certificate="envoy_server"', "34560000x240"),
        series("envoy_sds_update_rejected", SECRET, "0+1x240"),
        series("envoy_sds_update_failure", SECRET, "0x240"),
        series("envoy_sds_key_rotation_failed", SECRET, "0x240"),
        series("envoy_cluster_ssl_fail_verify_error", CONTACT, rate(0.1, 240)),
        series("envoy_cluster_ssl_fail_verify_san", CONTACT, "0x240"),
        series("envoy_cluster_ssl_fail_verify_cert_hash", CONTACT, "0x240"),
        series("envoy_cluster_ssl_fail_verify_no_cert", CONTACT, "0x240"),
        series("envoy_listener_ssl_fail_verify_error", LISTENER, "0x240"),
        series("envoy_listener_ssl_fail_verify_san", LISTENER, rate(0.2, 240)),
        series("envoy_listener_ssl_fail_verify_cert_hash", LISTENER, "0x240"),
        series("envoy_listener_ssl_fail_verify_no_cert", LISTENER, "0x240"),
    ],
    "alert_rule_test": [
        check("2h", "CqlCertificateExpiryImminent", fires("CqlCertificateExpiryImminent", BASE, 2)),
        check("2h", "CqlCertificateExpiringSoon",
              fires("CqlCertificateExpiringSoon",
                    dict(BASE, envoy_cluster_name="cassandra_contact",
                         envoy_tls_certificate="envoy_client"), (604800 - 7200) / 86400)),
        check("2h", "CqlSdsUpdateFailed",
              fires("CqlSdsUpdateFailed", dict(BASE, envoy_xds_resource_name="envoy_client"), 60)),
        check("2h", "CqlUpstreamTlsVerifyFailures",
              fires("CqlUpstreamTlsVerifyFailures",
                    dict(BASE, envoy_cluster_name="cassandra_contact"), 0.1)),
        check("2h", "CqlDownstreamTlsVerifyFailures",
              fires("CqlDownstreamTlsVerifyFailures",
                    dict(BASE, envoy_listener_address="192.0.2.10_9042"), 0.2)),
    ],
})

# 9. The scrape itself: e2 does not answer; e3 answers but has no cql_proxy series (the filter
#    or the stats_tags rule is missing).
tests.append({
    "name": "scrape down, and up without cql_proxy statistics",
    "interval": "30s",
    "input_series": traffic() + [
        series("up", 'job="cql-envoy",instance="e2"', "0x60"),
        series("up", 'job="cql-envoy",instance="e3"', "1x60"),
        series("envoy_cql_contact_cx_total", 'job="cql-envoy",instance="e3"', rate(1)),
    ],
    "alert_rule_test": [
        check("25m", "CqlProxyDown",
              fires("CqlProxyDown", {"job": "cql-envoy", "instance": "e2"}, 0)),
        check("25m", "CqlProxyStatsMissing",
              fires("CqlProxyStatsMissing", {"job": "cql-envoy", "instance": "e3"}, 1)),
    ],
})

HEADER = """\
# Unit tests for cql-proxy.rules.yml and cql-proxy.alerts.yml.
#
#   promtool test rules observability/prometheus/rules/tests/cql-proxy.test.yml
#
# GENERATED by observability/tools/gen_rule_tests.py; edit the scenarios there. The expected
# annotations are rendered from the alert templates, the scenarios are written by hand.
"""

doc = {
    "rule_files": ["../cql-proxy.rules.yml", "../cql-proxy.alerts.yml"],
    "evaluation_interval": "30s",
    "tests": tests,
}
OUT.write_text(HEADER + yaml.safe_dump(doc, sort_keys=False, width=200))
print("wrote %s: %d tests, %d alert checks" % (
    OUT.relative_to(ROOT.parent), len(tests), sum(len(t["alert_rule_test"]) for t in tests)))
