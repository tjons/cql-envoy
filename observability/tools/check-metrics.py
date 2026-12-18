#!/usr/bin/env python3
"""Checks that every metric the dashboard, the recording rules and the alerts refer to exists
in the /stats/prometheus output of an Envoy, after the relabel rules of the scrape job.

    curl -s http://127.0.0.1:9901/stats/prometheus > /tmp/stats.prom
    python3 observability/tools/check-metrics.py /tmp/stats.prom

    curl -s http://127.0.0.1:9901/stats/prometheus | python3 observability/tools/check-metrics.py -

Several files are read as one scrape. With no file it checks the sample in testdata/, which is
what can be validated without a cql_proxy binary.

Standard library only. It reads, next to itself: tools/relabel.json (the relabel rules, kept
in step with prometheus/scrape-config.yml by tools/sync.py), prometheus/rules/*.yml,
grafana/dashboards/*.json and testdata/derived-cql-proxy.prom (the stats the filter is
expected to have).

Exit status: 0 if every required metric and label is there, 1 if not.
  FAIL  a referenced metric or label is missing: a panel or rule would be empty
  WARN  a metric is missing that only exists with a feature this Envoy may not have configured
        (TLS, SDS, health checks, per-endpoint stats), or the filter's stats differ from the
        list the assets were written against
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

# Metrics that are only there with a feature configured. Missing ones are warnings.
OPTIONAL = [
    (r"envoy_cql_(cx_unknown_local_address|topology_events_(suppressed|synthesized|synthesized_redundant|unaddressable))",
     "added to the filter's working tree on 2026-12-18; a binary built before that lacks it"),
    (r"envoy_cluster_endpoint_.+",
     "needs track_cluster_stats.per_endpoint_stats on the clusters (envoy/stats-config.yaml)"),
    (r"envoy_(cluster|listener)_ssl_certificate_expiration_unix_time_seconds",
     "needs TLS on that hop and an Envoy that exports per-certificate expiry (seen in v1.40.2)"),
    (r"envoy_cluster_(ssl_.+|client_ssl_socket_factory_.+)", "needs TLS towards Cassandra"),
    (r"envoy_listener_(ssl_.+|server_ssl_socket_factory_.+)", "needs TLS towards clients"),
    (r"envoy_sds_.+", "needs certificates delivered by SDS"),
    (r"envoy_cluster_health_check_.+", "needs health_checks on the clusters"),
    (r"envoy_cluster_outlier_detection_.+", "needs outlier_detection on the clusters"),
]
# Labels that Prometheus adds, or that a rule adds itself.
ALWAYS_LABELS = {"job", "instance", "__name__"}

SERIES = re.compile(r"^([A-Za-z_:][A-Za-z0-9_:]*)(?:\{(.*)\})?\s+\S+")
LABEL = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)="((?:[^"\\]|\\.)*)"')


def parse_exposition(text):
    """[(name, {label: value})] of a Prometheus text exposition."""
    out = []
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        m = SERIES.match(line)
        if m:
            out.append((m.group(1), dict(LABEL.findall(m.group(2) or ""))))
    return out


def relabel(series, rules):
    """Prometheus metric_relabel_configs: the actions keep, drop and replace."""
    compiled = [(r, re.compile(r["regex"])) for r in rules]
    out = []
    for name, labels in series:
        labels = dict(labels, __name__=name)
        dropped = False
        for rule, regex in compiled:
            value = rule.get("separator", ";").join(
                labels.get(l, "") for l in rule["source_labels"])
            match = regex.fullmatch(value)
            action = rule.get("action", "replace")
            if action == "keep":
                dropped = match is None
            elif action == "drop":
                dropped = match is not None
            elif action == "replace":
                if match:
                    # Prometheus writes $1 and ${1}, Python \1 and \g<1>.
                    template = re.sub(r"\$\{?(\d+)\}?", r"\\g<\1>", rule.get("replacement", "$1"))
                    labels[rule["target_label"]] = match.expand(template)
            else:
                sys.exit("relabel action not supported by check-metrics.py: " + action)
            if dropped:
                break
        if not dropped:
            out.append((labels.pop("__name__"), labels))
    return out


def references(label_names):
    """{metric: {label, ...}} for every metric named in a rule or a panel, with the labels its
    selectors match on, and where it is used; and the names the recording rules define."""
    refs, where, recorded = {}, {}, set()
    sources = []
    for path in sorted((ROOT / "prometheus/rules").glob("*.yml")):
        text = path.read_text()
        recorded.update(re.findall(r"^\s*- record:\s*(\S+)", text, re.M))
        # Comments and annotations mention metrics too; only expressions count.
        exprs = re.findall(r"^\s*expr:\s*(\|\n(?:\s+.*\n?)+?(?=\s*\w+:)|.*)", text, re.M)
        sources += [(path.name, e) for e in exprs]
    for path in sorted((ROOT / "grafana/dashboards").glob("*.json")):
        dashboard = json.loads(path.read_text())
        for panel in walk_panels(dashboard.get("panels", [])):
            for target in panel.get("targets", []):
                if target.get("datasource", panel.get("datasource", {})).get("type") == "loki":
                    continue
                sources.append(("%s: %s" % (path.name, panel.get("title", "?")), target.get("expr", "")))
        for variable in dashboard.get("templating", {}).get("list", []):
            query = variable.get("query")
            if isinstance(query, dict):
                query = query.get("query", "")
            if variable.get("type") == "query":
                sources.append(("%s: variable %s" % (path.name, variable["name"]), query or ""))
    for origin, expr in sources:
        for m in re.finditer(r"\b(envoy_[A-Za-z0-9_]+|cql:[A-Za-z0-9_:]+)(\{[^}]*\})?", expr):
            name = m.group(1)
            if name in label_names:  # envoy_cluster_name in a by (...) clause
                continue
            labels = set(re.findall(r'([A-Za-z_][A-Za-z0-9_]*)\s*(?:=~|!~|!=|=)', m.group(2) or ""))
            refs.setdefault(name, set()).update(labels)
            where.setdefault(name, []).append(origin)
    return refs, where, recorded


def walk_panels(panels):
    for panel in panels:
        yield panel
        yield from walk_panels(panel.get("panels", []))


def main(argv):
    paths = argv[1:]
    sample = not paths
    if sample:
        paths = sorted(str(p) for p in (ROOT / "testdata").glob("*.prom"))
    text = "\n".join(sys.stdin.read() if p == "-" else pathlib.Path(p).read_text() for p in paths)
    raw = parse_exposition(text)
    rules = json.loads((ROOT / "tools/relabel.json").read_text())["metric_relabel_configs"]
    scraped = {}
    for name, labels in relabel(raw, rules):
        scraped.setdefault(name, set()).update(labels)
    refs, where, recorded = references({l for _, labels in raw for l in labels})
    fails, warns = [], []

    # 1. The stat prefix must be a label, or nothing below can match.
    cql_raw = [(n, l) for n, l in raw if n.startswith("envoy_cql_")]
    untagged = sorted({n for n, l in cql_raw if "cql_stat_prefix" not in l})
    if not cql_raw:
        fails.append("no envoy_cql_* series at all: is cql_proxy in a listener of this Envoy?")
    elif untagged:
        fails.append("%d envoy_cql_* series have no cql_stat_prefix label (e.g. %s): the "
                     "stats_tags rule of envoy/stats-config.yaml is not in the bootstrap"
                     % (len(untagged), untagged[0]))
    prefixes = sorted({l["cql_stat_prefix"] for n, l in cql_raw if "cql_stat_prefix" in l})

    # 2. Every referenced metric exists, with the labels its selectors use.
    for name in sorted(refs):
        if name.startswith("cql:"):
            if name not in recorded:
                fails.append("%s is used (%s) but no recording rule defines it" % (name, where[name][0]))
            continue
        if name not in scraped:
            reason = next((why for pattern, why in OPTIONAL if re.fullmatch(pattern, name)), None)
            (warns if reason else fails).append(
                "%s is missing%s; used by %s" % (name, " (" + reason + ")" if reason else "",
                                                 ", ".join(sorted(set(where[name]))[:3])))
            continue
        for label in sorted(refs[name] - scraped[name] - ALWAYS_LABELS):
            fails.append("%s has no label %s; used by %s" % (name, label, where[name][0]))

    # 3. The filter's stats against the list the assets were written for.
    expected_path = ROOT / "testdata/derived-cql-proxy.prom"
    expected = {n for n, _ in parse_exposition(expected_path.read_text())}
    live = {n for n, _ in cql_raw}
    if not untagged:
        for name in sorted(expected - live):
            warns.append("%s is in cql_filter.h as the assets know it but not in this output" % name)
        for name in sorted(live - expected):
            warns.append("%s is new to the assets: run tools/make_sample.py and look at whether "
                         "the scrape rules, the dashboard or an alert should use it" % name)

    cql_scraped = sorted(n for n in scraped if n.startswith("envoy_cql_"))
    unused = [n for n in cql_scraped if n not in refs]
    print("input: %s" % ("the sample in testdata/ (cql_proxy series derived, not observed)"
                         if sample else ", ".join(paths)))
    print("series read: %d, kept by the relabel rules: %d metric names (%d of cql_proxy)"
          % (len(raw), len(scraped), len(cql_scraped)))
    print("stat prefixes: %s" % (", ".join(prefixes) or "none"))
    print("metrics referenced by rules and dashboard: %d Envoy, %d recorded"
          % (sum(1 for n in refs if not n.startswith("cql:")),
             sum(1 for n in refs if n.startswith("cql:"))))
    if unused:
        print("cql_proxy metrics no asset uses (%d): %s" % (len(unused), ", ".join(unused)))
    for line in warns:
        print("WARN  " + line)
    for line in fails:
        print("FAIL  " + line)
    print("result: %s (%d failures, %d warnings)" % ("FAIL" if fails else "OK", len(fails), len(warns)))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
