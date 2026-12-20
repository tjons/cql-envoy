#!/usr/bin/env python3
"""Builds the sample /stats/prometheus output in testdata/ that the assets are validated against
where no cql_proxy binary can run.

  testdata/derived-cql-proxy.prom
      The cql_proxy series, DERIVED: every stat of ALL_CQL_PROXY_STATS in cql_filter.h, rendered
      the way Envoy renders a stat named cql.<stat_prefix>.<name> once the cql_stat_prefix tag
      rule is configured. Nobody has seen these lines come out of the filter; run
      tools/check-metrics.py against a live proxy to confirm them. Always rewritten.

  testdata/observed-envoy-v1.40.2.prom
      Envoy's own series, OBSERVED: cut from the output of a stock envoyproxy/envoy:v1.40.2
      with two TCP listeners (one with TLS), clusters with health checks, per-endpoint stats,
      upstream TLS and a file-based SDS secret. Only rewritten with --stock FILE, a fresh
      capture of such an Envoy.

    python3 observability/tools/make_sample.py [--stock capture.prom]
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
HEADER = ROOT.parent / "envoy/contrib/cql_proxy/filters/network/source/cql_filter.h"
TESTDATA = ROOT / "testdata"
PREFIXES = ["contact", "node1"]
# Envoy's default histogram buckets. They apply to every histogram unless
# stats_config.histogram_bucket_settings says otherwise, whatever the unit.
DEFAULT_BUCKETS = ["0.5", "1", "5", "10", "25", "50", "100", "250", "500", "1000", "2500", "5000",
                   "10000", "30000", "60000", "300000", "600000", "1800000", "3600000"]


def filter_stats():
    text = HEADER.read_text()
    block = text[text.index("#define ALL_CQL_PROXY_STATS"):text.index("struct CqlProxyStats")]
    return re.findall(r"\b(COUNTER|GAUGE|HISTOGRAM)\((\w+)", block)


def derived():
    out = ["# DERIVED, not observed: see observability/tools/make_sample.py.",
           "# Source: ALL_CQL_PROXY_STATS in envoy/contrib/cql_proxy/filters/network/source/cql_filter.h",
           "# Rule: cql.<stat_prefix>.<name> -> envoy_cql_<name>{cql_stat_prefix=\"<stat_prefix>\"}"]
    for kind, name in filter_stats():
        metric = "envoy_cql_" + name
        out.append("# TYPE %s %s" % (metric, kind.lower()))
        for prefix in PREFIXES:
            label = 'cql_stat_prefix="%s"' % prefix
            if kind != "HISTOGRAM":
                out.append("%s{%s} 0" % (metric, label))
                continue
            for le in DEFAULT_BUCKETS + ["+Inf"]:
                out.append('%s_bucket{%s,le="%s"} 0' % (metric, label, le))
            out.append("%s_sum{%s} 0" % (metric, label))
            out.append("%s_count{%s} 0" % (metric, label))
    return "\n".join(out) + "\n"


def observed(stock):
    keep = re.compile(json.loads((ROOT / "tools/relabel.json").read_text())
                      ["metric_relabel_configs"][0]["regex"])
    out = ["# OBSERVED: envoyproxy/envoy:v1.40.2 (stock, no cql_proxy), cut down to the series",
           "# that prometheus/scrape-config.yml keeps. See observability/tools/make_sample.py.",
           "#",
           "# The same Envoy had a filter with stats rooted at cql.<prefix>. (network RBAC with",
           "# stat_prefix \"cql.contact.\") and the cql_stat_prefix tag rule. It rendered",
           "#   cql.contact.rbac.allowed: 0",
           "# as",
           "#   envoy_cql_rbac_allowed{cql_stat_prefix=\"contact\"} 0",
           "# which is the rule the derived cql_proxy sample is built on."]
    for line in pathlib.Path(stock).read_text().splitlines():
        m = re.match(r"(?:# TYPE )?(envoy_[A-Za-z0-9_]+)", line)
        if not m or m.group(1).startswith("envoy_cql_"):
            continue
        name = m.group(1)
        if keep.fullmatch(name) or (line.startswith("# TYPE") and any(
                keep.fullmatch(name + s) for s in ("_bucket",))):
            out.append(line)
    return "\n".join(out) + "\n"


(TESTDATA / "derived-cql-proxy.prom").write_text(derived())
print("wrote testdata/derived-cql-proxy.prom: %d stats" % len(filter_stats()))
if "--stock" in sys.argv:
    text = observed(sys.argv[sys.argv.index("--stock") + 1])
    (TESTDATA / "observed-envoy-v1.40.2.prom").write_text(text)
    print("wrote testdata/observed-envoy-v1.40.2.prom: %d lines" % text.count("\n"))
