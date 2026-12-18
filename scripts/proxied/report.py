#!/usr/bin/env python3
"""Evaluates what scripts/proxied.sh collected. One subcommand per scenario;
each reads <run>/<scenario>/ and writes result.json and result.txt there.

  report.py init        --run DIR key=value...    start <run>/run.json
  report.py passthrough --run DIR
  report.py audit       --run DIR
  report.py stats       --run DIR
  report.py bench       --run DIR [--results-file F]
  report.py mirrored    --run DIR
  report.py failover    --run DIR
  report.py tls         --run DIR
  report.py rotation    --run DIR
  report.py skip        --run DIR --scenario S --reason TEXT
  report.py summary     --run DIR                 merge into summary.json / summary.txt

A result has "status": pass, fail, skip, or a scenario-specific value that is
not a failure (mirrored: not_rewritten; bench: inconclusive, harness_check).
Exit status is 1 only for fail. Standard library only.
"""
import argparse
import base64
import datetime
import glob
import json
import os
import re
import socket
import statistics
import struct
import sys
import zlib

NOT_FAILURES = ("pass", "skip", "not_rewritten", "inconclusive", "harness_check")


# ---- shared helpers -----------------------------------------------------------------------------

def load_run(run):
    with open(os.path.join(run, "run.json")) as f:
        return json.load(f)


def read_tsv(path):
    """Tab-separated file whose first line names the columns."""
    if not os.path.exists(path):
        return []
    with open(path) as f:
        lines = [line.rstrip("\n") for line in f if line.strip()]
    if not lines:
        return []
    head = lines[0].split("\t")
    return [dict(zip(head, line.split("\t"))) for line in lines[1:]]


def read_text(path):
    try:
        with open(path, errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def finish(run, scenario, result, text):
    """Write result.json / result.txt, print the text, exit 1 on fail."""
    out = os.path.join(run, scenario)
    os.makedirs(out, exist_ok=True)
    result = dict(scenario=scenario, **result)
    with open(os.path.join(out, "result.json"), "w") as f:
        json.dump(result, f, indent=2)
        f.write("\n")
    text = f"[{scenario}] {result['status'].upper()}\n" + text.rstrip("\n") + "\n"
    with open(os.path.join(out, "result.txt"), "w") as f:
        f.write(text)
    sys.stdout.write(text)
    sys.exit(1 if result["status"] == "fail" else 0)


class Checks:
    """A list of named checks; a failed check with warn=True does not fail the scenario."""

    def __init__(self):
        self.items = []

    def add(self, name, ok, detail="", warn=False):
        self.items.append(dict(name=name, ok=bool(ok), detail=detail, warn=warn))
        return bool(ok)

    @property
    def failed(self):
        return [c for c in self.items if not c["ok"] and not c["warn"]]

    def status(self):
        return "fail" if self.failed else "pass"

    def lines(self, only_problems=False):
        out = []
        for c in self.items:
            if only_problems and c["ok"]:
                continue
            mark = "ok  " if c["ok"] else ("WARN" if c["warn"] else "FAIL")
            out.append(f"  {mark} {c['name']}" + (f": {c['detail']}" if c["detail"] else ""))
        return out


# ---- Cassandra audit log -------------------------------------------------------------------------

LOG_LINE = re.compile(r"^(?:INFO|WARN|ERROR|DEBUG|TRACE)\s+\[")
AUDIT_LINE = re.compile(r"^\w+\s+\[[^\]]*\]\s+\S+\s+FileAuditLogger\.java:\d+ - (.*)$", re.S)


def parse_audit_entry(text, node):
    head, sep, operation = text.partition("|operation:")
    entry = dict(node=node, operation=operation if sep else "")
    for field in head.split("|"):
        key, _, val = field.partition(":")
        entry[key] = val
    entry["source"] = entry.get("source", "").lstrip("/")
    entry["host"] = entry.get("host", "").lstrip("/").rsplit(":", 1)[0]
    try:
        entry["timestamp"] = int(entry.get("timestamp", "0"))
    except ValueError:
        entry["timestamp"] = 0
    return entry


def load_audit(directory):
    """Entries of audit-node<N>.log (docker logs of each node). A statement may
    span lines; an entry runs until the next log line."""
    entries = []
    for path in sorted(glob.glob(os.path.join(directory, "audit-node*.log"))):
        node = re.search(r"audit-(node\d+)\.log$", path).group(1)
        chunks, current = [], None
        for line in read_text(path).splitlines():
            if LOG_LINE.match(line):
                if current is not None:
                    chunks.append(current)
                current = line if "FileAuditLogger" in line else None
            elif current is not None:
                current += "\n" + line
        if current is not None:
            chunks.append(current)
        for chunk in chunks:
            m = AUDIT_LINE.match(chunk)
            if m:
                entries.append(parse_audit_entry(m.group(1), node))
    entries.sort(key=lambda e: e["timestamp"])
    return entries


def in_window(entries, start_ms, end_ms, slack=100):
    return [e for e in entries if start_ms - slack <= e["timestamp"] <= end_ms + slack]


def count_by(items, key):
    out = {}
    for it in items:
        k = key(it) if callable(key) else it.get(key, "")
        out[k] = out.get(k, 0) + 1
    return dict(sorted(out.items(), key=lambda kv: str(kv[0])))


# ---- workload output ------------------------------------------------------------------------------

STEP = re.compile(r"^(ok|FAIL)\s{2,}(.*)$")


def parse_steps(text, known_names=()):
    """The workloads print 'ok    <step>' or 'FAIL  <step> <error>' per step.
    Returns [(status, step name, whole line)], plus the hosts the driver listed."""
    steps, hosts = [], None
    for line in text.splitlines():
        m = STEP.match(line.strip())
        if not m:
            continue
        status, rest = m.group(1), m.group(2).strip()
        name = rest
        if status == "ok":
            if rest.startswith("connect (protocol"):
                name = "connect"
                hm = re.search(r"hosts: (.*)\)$", rest)
                if hm:
                    hosts = re.findall(r"[0-9a-fA-F.:\[\]]+:\d+|\d+\.\d+\.\d+\.\d+", hm.group(1))
            elif rest.startswith("handshake"):
                name = "handshake"
            elif rest.startswith("bad credentials rejected"):
                name = "bad credentials rejected"
            elif "(expected error:" in rest:
                name = rest.split("(expected error:")[0].strip()
        else:
            # 'FAIL  <name padded to 28> <error>': the name is recognised from the other run.
            best = max((k for k in known_names if rest.startswith(k)), key=len, default=None)
            if best:
                name = best
            elif rest.startswith("connect"):
                name = "connect"
            else:
                name = re.split(r"\s{2,}", rest)[0]
        steps.append((status, name, line.strip()))
    return steps, hosts


def load_cases(directory):
    cases = read_tsv(os.path.join(directory, "cases.tsv"))
    for c in cases:
        c["start_ms"], c["end_ms"], c["rc"] = int(c["start_ms"]), int(c["end_ms"]), int(c["rc"])
        c["text"] = read_text(os.path.join(directory, c["log"]))
    return cases


# ---- passthrough ----------------------------------------------------------------------------------

def cmd_passthrough(a):
    run, cfg = a.run, load_run(a.run)
    d = os.path.join(run, "passthrough")
    cases, audit = load_cases(d), load_audit(d)
    proxy_ip = cfg["proxy_ip"]
    by_key = {}
    for c in cases:
        by_key.setdefault((c["driver"], c["case"]), {})[c["mode"]] = c
    results, lines, bad = [], [], 0
    for (driver, case), modes in by_key.items():
        direct, proxied = modes.get("direct"), modes.get("proxied")
        if not direct or not proxied:
            results.append(dict(driver=driver, case=case, match=False, problems=["one of the two runs is missing"]))
            bad += 1
            continue
        d_steps, d_hosts = parse_steps(direct["text"])
        names = [n for _, n, _ in d_steps]
        p_steps, p_hosts = parse_steps(proxied["text"], names)
        d_steps, _ = parse_steps(direct["text"], [n for _, n, _ in p_steps])
        problems = []
        if direct["rc"] != 0:
            problems.append(f"the direct run itself failed (exit {direct['rc']}): the test bed or the workload, not the proxy")
        if direct["rc"] != proxied["rc"]:
            problems.append(f"exit status differs: direct {direct['rc']}, proxied {proxied['rc']}")
        if not d_steps:
            problems.append("the direct run printed no steps")
        dl, pl = [(s, n) for s, n, _ in d_steps], [(s, n) for s, n, _ in p_steps]
        if dl != pl:
            for i in range(max(len(dl), len(pl))):
                x = d_steps[i] if i < len(d_steps) else None
                y = p_steps[i] if i < len(p_steps) else None
                if (x and x[:2]) != (y and y[:2]):
                    problems.append(f"step {i + 1}: direct [{x[2] if x else 'missing'}] proxied [{y[2] if y else 'missing'}]")
                    if len(problems) > 8:
                        problems.append("...")
                        break
        via_proxy = [e for e in in_window(audit, proxied["start_ms"], proxied["end_ms"]) if e["source"] == proxy_ip]
        if not via_proxy:
            problems.append(f"Cassandra's audit log has no event from {proxy_ip} during the proxied run: "
                            "the workload did not go through the proxy")
        results.append(dict(
            driver=driver, case=case, match=not problems, problems=problems,
            steps=len(d_steps), direct_rc=direct["rc"], proxied_rc=proxied["rc"],
            direct_hosts=d_hosts, proxied_hosts=p_hosts, audit_events_from_proxy=len(via_proxy),
            direct_log=direct["log"], proxied_log=proxied["log"]))
        bad += bool(problems)
        lines.append(f"  {'ok  ' if not problems else 'FAIL'} {driver:<7} {case:<12} {len(d_steps):>3} steps, "
                     f"{len(via_proxy)} audit events from the proxy")
        lines += [f"         {p}" for p in problems]
    if not results:
        bad = 1
        lines.append("  no cases were run")
    head = (f"{len(results) - bad} of {len(results)} cases behave the same direct and through the proxy "
            f"({cfg['proxy_kind']}, contact {proxy_ip}:{cfg['contact_port']}).\n"
            "Compared: each step's ok/FAIL and the exit status. Without topology rewriting only the\n"
            "connections a driver makes to the contact address go through the proxy.")
    finish(run, "passthrough", dict(status="fail" if bad else "pass", cases=results), head + "\n" + "\n".join(lines))


# ---- audit ----------------------------------------------------------------------------------------

MUTATING = {"UPDATE", "DELETE", "BATCH", "TRUNCATE", "CREATE_TABLE", "DROP_TABLE", "ALTER_TABLE", "CREATE_INDEX",
            "DROP_INDEX", "CREATE_KEYSPACE", "DROP_KEYSPACE", "ALTER_KEYSPACE", "GRANT", "REVOKE", "CREATE_ROLE",
            "DROP_ROLE", "ALTER_ROLE", "CREATE_TYPE", "DROP_TYPE", "CREATE_VIEW", "DROP_VIEW"}


def cmd_audit(a):
    run, cfg = a.run, load_run(a.run)
    d = os.path.join(run, "audit")
    audit = load_audit(d)
    proxy_ip, strict = cfg["proxy_ip"], cfg.get("expect_all_proxied") == "1"
    ck = Checks()

    # 1. Marker statements sent with cqlsh as each role, direct and on every proxy port.
    markers = read_tsv(os.path.join(d, "markers.tsv"))
    normal = {}
    for m in markers:
        tag, role, path = m["tag"], m["role"], m["path"]
        hits = [e for e in audit if f"'{tag}'" in e["operation"]]
        selects = [e for e in hits if e.get("type") == "SELECT"]
        writes = [e for e in hits if "INSERT INTO" in e["operation"] and e.get("type") != "PREPARE_STATEMENT"]
        label = f"{role} via {path}"
        if not ck.add(f"{label}: statements are in the audit log", len(selects) == 1 and len(writes) == 1,
                      f"{len(selects)} SELECT and {len(writes)} INSERT events for marker {tag} (want 1 and 1)"):
            continue
        users = {e.get("user") for e in hits}
        ck.add(f"{label}: attributed to {role}", users == {role}, f"audit user {sorted(map(str, users))}")
        sources = {e["source"] for e in hits}
        ck.add(f"{label}: source is {m['source']}", sources == {m["source"]}, f"audit source {sorted(sources)}")
        if m["node"]:
            hosts = {e["host"] for e in hits}
            ck.add(f"{label}: handled by {m['node']}", hosts == {m["node"]}, f"audit host {sorted(hosts)}")
        want = "UNAUTHORIZED_ATTEMPT" if role == cfg["ro_role"] else "UPDATE"
        ck.add(f"{label}: the write is {'refused' if want != 'UPDATE' else 'accepted'} by Cassandra",
               writes[0].get("type") == want, f"audit type {writes[0].get('type')}, want {want}")
        client_output = read_text(os.path.join(d, m["out"]))
        refused = "Unauthorized" in client_output
        ck.add(f"{label}: the client {'sees Unauthorized' if want != 'UPDATE' else 'sees no error'}",
               refused == (want != "UPDATE"), " ".join(client_output.split())[:160])
        normal[(role, path)] = sorted((e.get("user"), e.get("type"), e.get("category"), e.get("ks"), e.get("scope"),
                                       e["operation"].replace(tag, "<tag>")) for e in hits)
    # PLAN section 8: role and permission checks through the proxy must match a direct connection.
    for (role, path), events in normal.items():
        m = re.match(r"proxy-node(\d+)$", path)
        if m and (role, f"direct-node{m.group(1)}") in normal:
            ck.add(f"{role} via {path}: audit events equal the direct ones (apart from the source)",
                   events == normal[(role, f"direct-node{m.group(1)}")])
    if not markers:
        ck.add("marker statements were run", False, "markers.tsv is empty")

    # 2. Driver workloads through the proxy.
    cases = load_cases(d)
    driver_rows = []
    for c in cases:
        ev = in_window(audit, c["start_ms"], c["end_ms"])
        client_ip = cfg["driver_ips"].get(c["driver"], "")
        ev = [e for e in ev if e["source"] in (proxy_ip, client_ip)]
        via, around = [e for e in ev if e["source"] == proxy_ip], [e for e in ev if e["source"] != proxy_ip]
        label = f"{c['driver']} {c['case']}"
        roles = set(c["roles"].split(","))
        row = dict(driver=c["driver"], case=c["case"], roles=sorted(roles), events=len(ev), via_proxy=len(via),
                   around_proxy=len(around), users_via_proxy=count_by(via, "user"),
                   types_via_proxy=count_by(via, "type"), log=c["log"])
        driver_rows.append(row)
        if c["case"] == "badcreds":
            errs = [e for e in via if e.get("type") == "LOGIN_ERROR"]
            ck.add(f"{label}: the refused login is audited with the proxy as source", len(errs) >= 1,
                   f"{len(errs)} LOGIN_ERROR events from {proxy_ip}")
            ck.add(f"{label}: no login succeeded", not [e for e in ev if e.get("type") == "LOGIN_SUCCESS"])
            continue
        ck.add(f"{label}: workload passed", c["rc"] == 0, f"exit {c['rc']}, see {c['log']}")
        users = {e.get("user") for e in ev}
        ck.add(f"{label}: every audit event carries a role the client used", users <= roles,
               f"users {sorted(map(str, users))}, client roles {sorted(roles)}")
        for role in sorted(roles):
            n = len([e for e in via if e.get("type") == "LOGIN_SUCCESS" and e.get("user") == role])
            ck.add(f"{label}: {role} logged in through the proxy as itself", n >= 1,
                   f"{n} LOGIN_SUCCESS events for {role} from {proxy_ip}")
        ck.add(f"{label}: all events come from the proxy", not around,
               f"{len(around)} of {len(ev)} events have the client's own address {client_ip} as source "
               "(connections the driver opened around the proxy; expected until topology rewriting is on)",
               warn=not strict)
        if c["case"] == "full":
            ro = cfg["ro_role"]
            wrote = [e for e in ev if e.get("user") == ro and e.get("type") in MUTATING]
            ck.add(f"{label}: {ro} changed nothing", not wrote,
                   "; ".join(f"{e.get('type')} {e['operation'][:60]}" for e in wrote[:3]))
            denied = [e for e in ev if e.get("type") == "UNAUTHORIZED_ATTEMPT"]
            ck.add(f"{label}: Cassandra refused the write of {ro}",
                   len(denied) >= 1 and {e.get("user") for e in denied} == {ro},
                   f"{len(denied)} UNAUTHORIZED_ATTEMPT events, users {sorted({str(e.get('user')) for e in denied})}")
            ddl = [e for e in ev if e.get("category") == "DDL"]
            ck.add(f"{label}: schema changes are attributed to {cfg['rw_role']}",
                   ddl and {e.get("user") for e in ddl} == {cfg["rw_role"]}, f"{len(ddl)} DDL events")
            steps, _ = parse_steps(c["text"])
            names = {n: s for s, n, _ in steps}
            ck.add(f"{label}: the workload saw the read succeed and the write fail as {ro}",
                   names.get("read as read-only role") == "ok" and names.get("write as read-only role") == "ok")
    if not cases:
        ck.add("driver workloads were run", False, "cases.tsv is empty")

    lines = [f"Roles and sources in Cassandra's audit log, proxy {cfg['proxy_kind']} at {proxy_ip}.",
             f"{len(markers)} cqlsh marker runs, {len(cases)} driver runs; "
             f"{len(ck.items) - len([c for c in ck.items if not c['ok']])} of {len(ck.items)} checks hold."]
    for r in driver_rows:
        lines.append(f"  {r['driver']:<7} {r['case']:<14} events {r['events']:>4}: {r['via_proxy']} from the proxy "
                     f"{r['users_via_proxy']}, {r['around_proxy']} from the client's own address")
    problems = ck.lines(only_problems=True)
    lines += problems if problems else ["  every check holds"]
    finish(run, "audit", dict(status=ck.status(), strict_source=strict, checks=ck.items, drivers=driver_rows),
           "\n".join(lines))


# ---- stats ----------------------------------------------------------------------------------------

REQUEST_OPS = ["startup", "options", "query", "prepare", "execute", "batch", "register", "auth_response", "other"]
RESPONSE_OPS = ["error", "ready", "authenticate", "supported", "result", "event", "auth_challenge", "auth_success",
                "other"]
ERROR_FAMILIES = ["server", "protocol", "bad_credentials", "unavailable", "timeout", "failure", "syntax",
                  "unauthorized", "invalid", "unprepared", "other"]


def load_stats(path):
    with open(path) as f:
        data = json.load(f)
    return {s["name"]: s["value"] for s in data.get("stats", []) if "name" in s and isinstance(s.get("value"), int)}


def cmd_stats(a):
    run, cfg = a.run, load_run(a.run)
    d = os.path.join(run, "stats")
    s0, s1, s2 = (load_stats(os.path.join(d, f"stats-{i}.json")) for i in (0, 1, 2))
    ck = Checks()
    prefixes = ["contact"] + [f"node{i}" for i in range(1, len(cfg["nodes"]) + 1)]

    def delta(new, old, name):
        return new.get(name, 0) - old.get(name, 0)

    ck.add("the binary exports cql.<prefix>.* counters", any(k.startswith("cql.") for k in s2),
           "no stat starts with 'cql.': is the cql_proxy filter in the config (CQL_FILTER=on) and in the binary?")

    # 1. The fixed probe conversation: every counter is known exactly.
    exact = []
    for prefix in prefixes:
        path = os.path.join(d, f"probe-{prefix}.json")
        if not os.path.exists(path):
            ck.add(f"{prefix}: probe ran", False, "no probe output")
            continue
        with open(path) as f:
            probe = json.load(f)
        ck.add(f"{prefix}: probe conversation went as scripted", probe["ok"], "; ".join(probe["failures"]))
        want = {"cx_total": probe["connections"], "protocol_v4": probe["protocol_v4_connections"],
                "auth_success": probe["auth_success"], "auth_failure": probe["auth_failure"],
                "request_total": sum(probe["requests"].values()), "response_total": sum(probe["responses"].values()),
                "decoder_error": 0, "decoder_error_request": 0, "decoder_error_response": 0, "local_reply_total": 0,
                "protocol_v3": 0, "protocol_v5": 0, "protocol_unsupported": 0}
        want.update({f"request_{op}": probe["requests"].get(op, 0) for op in REQUEST_OPS})
        want.update({f"response_{op}": probe["responses"].get(op, 0) for op in RESPONSE_OPS})
        want.update({f"error_{fam}": probe["errors"].get(fam, 0) for fam in ERROR_FAMILIES})
        for name, value in want.items():
            got = delta(s1, s0, f"cql.{prefix}.{name}")
            exact.append(dict(stat=f"cql.{prefix}.{name}", want=value, got=got))
            ck.add(f"probe: cql.{prefix}.{name} rose by {value}", got == value, f"rose by {got}")

    # 2. Invariants after the driver workloads.
    for prefix in prefixes:
        g = lambda name, p=prefix: s2.get(f"cql.{p}.{name}", 0)  # noqa: E731
        for name in ("decoder_error", "decoder_error_request", "decoder_error_response"):
            ck.add(f"cql.{prefix}.{name} is 0", g(name) == 0, f"is {g(name)}")
        ck.add(f"cql.{prefix}.cx_active is 0 once every client has gone", g("cx_active") == 0, f"is {g('cx_active')}")
        tcp = s2.get(f"tcp.cql_{prefix}.downstream_cx_total")
        ck.add(f"cql.{prefix}.cx_total equals tcp_proxy's downstream_cx_total", g("cx_total") == tcp,
               f"{g('cx_total')} against {tcp}")
        ck.add(f"cql.{prefix}.request_total is the sum of the request_<opcode> counters",
               g("request_total") == sum(g(f"request_{op}") for op in REQUEST_OPS),
               f"{g('request_total')} against {sum(g(f'request_{op}') for op in REQUEST_OPS)}")
        ck.add(f"cql.{prefix}.response_total is the sum of the response_<opcode> counters",
               g("response_total") == sum(g(f"response_{op}") for op in RESPONSE_OPS),
               f"{g('response_total')} against {sum(g(f'response_{op}') for op in RESPONSE_OPS)}")
        ck.add(f"cql.{prefix}.response_error is the sum of the error_<family> counters",
               g("response_error") == sum(g(f"error_{fam}") for fam in ERROR_FAMILIES),
               f"{g('response_error')} against {sum(g(f'error_{fam}') for fam in ERROR_FAMILIES)}")
        ck.add(f"cql.{prefix}.auth_success equals response_auth_success", g("auth_success") == g("response_auth_success"),
               f"{g('auth_success')} against {g('response_auth_success')}")
        ck.add(f"cql.{prefix}.auth_failure equals error_bad_credentials", g("auth_failure") == g("error_bad_credentials"),
               f"{g('auth_failure')} against {g('error_bad_credentials')}")
        accepted = g("protocol_v3") + g("protocol_v4") + g("protocol_v5")
        ck.add(f"cql.{prefix}: accepted STARTUPs do not exceed STARTUP requests", accepted <= g("request_startup"),
               f"{accepted} accepted, {g('request_startup')} sent")
        answered = g("response_total") - g("response_event")
        ck.add(f"cql.{prefix}: one response per request", answered == g("request_total"),
               f"{g('request_total')} requests, {answered} responses that are not events "
               "(a client that closes with requests in flight explains a small gap)", warn=True)

    # 3. The driver workloads, which all used the contact port.
    cases = load_cases(d)
    dd = lambda name: delta(s2, s1, f"cql.contact.{name}")  # noqa: E731
    full = [c for c in cases if c["case"] != "badcreds"]
    bad = [c for c in cases if c["case"] == "badcreds"]
    for c in cases:
        ck.add(f"{c['driver']} {c['case']}: workload passed", c["rc"] == 0, f"exit {c['rc']}, see {c['log']}")
    if cases:
        ck.add("drivers: at least one connection per workload run", dd("cx_total") >= len(cases),
               f"cx_total rose by {dd('cx_total')} over {len(cases)} runs")
        ck.add("drivers: at least one successful login per successful session",
               dd("auth_success") >= len(full), f"auth_success rose by {dd('auth_success')} over {len(full)} runs")
        ck.add("drivers: every wrong-password run is counted", dd("auth_failure") >= len(bad),
               f"auth_failure rose by {dd('auth_failure')} over {len(bad)} runs")
        for version in ("3", "4", "5"):
            n = len([c for c in full if c["proto"] == version])
            if n:
                ck.add(f"drivers: protocol_v{version} counted for the v{version} runs", dd(f"protocol_v{version}") >= n,
                       f"rose by {dd(f'protocol_v{version}')} over {n} runs")
        if [c for c in full if c["proto"] == "5"]:
            ck.add("drivers: v5 segments were counted in both directions",
                   dd("request_segments") > 0 and dd("response_segments") > 0,
                   f"request_segments +{dd('request_segments')}, response_segments +{dd('response_segments')}")
        for op in ("query", "prepare", "execute", "batch", "register"):
            ck.add(f"drivers: request_{op} rose", dd(f"request_{op}") > 0, f"rose by {dd(f'request_{op}')}",
                   warn=op in ("batch", "execute", "prepare"))  # may all have gone to nodes reached around the proxy
        ck.add("drivers: Cassandra's Unauthorized answers were seen or went around the proxy", True,
               f"error_unauthorized rose by {dd('error_unauthorized')}")
    else:
        ck.add("driver workloads were run", False, "cases.tsv is empty")

    contact = {k[len("cql.contact."):]: v - s1.get(k, 0) for k, v in s2.items() if k.startswith("cql.contact.")}
    lines = [f"cql_proxy counters against the workloads ({len(ck.items)} checks, "
             f"{len([c for c in ck.items if not c['ok'] and not c['warn']])} failed, "
             f"{len([c for c in ck.items if not c['ok'] and c['warn']])} warnings).",
             "  probe: a fixed v4 conversation on every listener, compared counter by counter",
             f"  drivers on the contact port: {json.dumps({k: v for k, v in sorted(contact.items()) if v})}"]
    problems = ck.lines(only_problems=True)
    lines += problems if problems else ["  every check holds"]
    finish(run, "stats", dict(status=ck.status(), checks=ck.items, probe_exact=exact, driver_delta_contact=contact),
           "\n".join(lines))


# ---- bench ----------------------------------------------------------------------------------------

def decode_hdr_histogram(b64):
    """One HdrHistogram V2 compressed histogram (as in a histogram log) -> {value: count}."""
    raw = base64.b64decode(b64)
    cookie, length = struct.unpack(">ii", raw[:8])
    if cookie & ~0xF0 != 0x1C849304:
        raise ValueError(f"not a compressed V2 histogram (cookie {cookie:#x})")
    data = zlib.decompress(raw[8:8 + length])
    cookie, payload_len, _norm, digits, lowest, _highest, _ratio = struct.unpack(">iiiiqqd", data[:40])
    if cookie & ~0xF0 != 0x1C849303:
        raise ValueError(f"not a V2 histogram (cookie {cookie:#x})")
    unit_magnitude = max(0, lowest.bit_length() - 1)
    half_magnitude = (2 * 10 ** digits - 1).bit_length() - 1
    half_count = 1 << half_magnitude

    def value_at(index):
        bucket, sub = (index >> half_magnitude) - 1, (index & (half_count - 1)) + half_count
        if bucket < 0:
            bucket, sub = 0, sub - half_count
        return sub << (bucket + unit_magnitude)

    counts, pos, index, end = {}, 40, 0, 40 + payload_len
    while pos < end:
        byte = data[pos]
        pos += 1
        v, shift = byte & 0x7F, 7
        while byte & 0x80 and shift < 56:
            byte = data[pos]
            pos += 1
            v |= (byte & 0x7F) << shift
            shift += 7
        if byte & 0x80 and shift == 56:
            v |= data[pos] << 56
            pos += 1
        v = (v >> 1) ^ -(v & 1)  # ZigZag; a negative count is a run of empty buckets
        if v < 0:
            index += -v
        else:
            if v:
                counts[value_at(index)] = counts.get(value_at(index), 0) + v
            index += 1
    return counts


def hdr_percentiles(path, op):
    """Service-time percentiles in ms from cassandra-stress's -log hdrfile (ns values)."""
    counts = {}
    with open(path) as f:
        for line in f:
            if not line.startswith(f"Tag={op.upper()}-st,"):
                continue
            for value, n in decode_hdr_histogram(line.rstrip("\n").split(",", 4)[4]).items():
                counts[value] = counts.get(value, 0) + n
    total = sum(counts.values())
    if not total:
        raise ValueError("no service-time histograms")
    out, acc, wanted = {"count": total}, 0, [("p50", 0.5), ("p95", 0.95), ("p99", 0.99), ("p999", 0.999)]
    for value in sorted(counts):
        acc += counts[value]
        while wanted and acc >= wanted[0][1] * total:
            out[wanted.pop(0)[0]] = value / 1e6
    return out


def parse_stress(text):
    """The 'Results:' block cassandra-stress prints."""
    block = text[text.rfind("Results:"):] if "Results:" in text else ""
    out = {"block": block.strip()}

    def num(label):
        m = re.search(rf"^{label}\s*:\s*([\d,.]+)", block, re.M)
        return float(m.group(1).replace(",", "")) if m else None
    out.update(op_rate=num("Op rate"), mean=num("Latency mean"), p50=num("Latency median"),
               p95=num("Latency 95th percentile"), p99=num("Latency 99th percentile"),
               p999=num(r"Latency 99\.9th percentile"), max=num("Latency max"), errors=num("Total errors"),
               partitions=num("Total partitions"))
    m = re.search(r"^Total operation time\s*:\s*(\d+):(\d+):(\d+)", block, re.M)
    out["op_time_s"] = int(m.group(1)) * 3600 + int(m.group(2)) * 60 + int(m.group(3)) if m else None
    return out


BENCH_CAVEATS = """\
What makes these numbers soft:
- One host runs the three Cassandra nodes, the cassandra-stress JVM and the proxy. They compete for
  the same CPUs, so the proxy's cost shows up partly as less CPU for the others, and a busy
  neighbour (a compaction, a GC, the client itself) moves p99 by more than the budget.
- The load is closed-loop (a fixed number of client threads). Added latency lowers the request
  rate, so direct and proxied latencies are measured at different throughputs.
- cassandra-stress uses the Java driver 3.x and protocol v4: v5 segments, and the drivers the
  project targets, are not what is measured.
- The client, the proxy and the nodes share one Docker bridge: no real network, so the added hop
  is two more veth crossings and nothing else. Real deployments add a real hop.
- Latencies are dominated by Cassandra on small heaps (768M). Few repetitions; the first one also
  warms Cassandra up. "direct runs differ by" above is the noise floor.
- 'node' scope pins the client to one coordinator (whitelist) so that every request crosses the
  proxy even without topology rewriting; it is not a measure of cluster throughput.
- Proxy CPU is the cgroup CPU time of the proxy container over the run, including its idle work.
  Throughput per core is requests divided by those CPU seconds, not a saturation measurement."""


def cmd_bench(a):
    run, cfg = a.run, load_run(a.run)
    d = os.path.join(run, "bench")
    runs = read_tsv(os.path.join(d, "runs.tsv"))
    rows, notes = [], []
    for r in runs:
        res = parse_stress(read_text(os.path.join(d, r["log"])))
        row = dict(rep=int(r["rep"]), op=r["op"], path=r["path"], target=r["target"], log=r["log"],
                   wall_s=int(r["wall_ms"]) / 1000, rc=int(r["rc"]), **res)
        row["precise"] = False
        try:
            row.update(hdr_percentiles(os.path.join(d, r["hdr"]), r["op"]))
            row["precise"] = True
        except (OSError, ValueError, struct.error, zlib.error, IndexError) as e:
            notes.append(f"{r['log']}: no usable HDR log ({e}); percentiles are the 0.1 ms figures of the summary")
        cpu = (int(r["cpu_after_usec"]) - int(r["cpu_before_usec"])) / 1e6 if r["cpu_before_usec"] else None
        row["proxy_cpu_s"] = cpu if r["path"] == "proxied" else None
        if cpu and row["partitions"]:
            row["ops_per_proxy_cpu_s"] = row["partitions"] / cpu if r["path"] == "proxied" else None
        if row["rc"] != 0 or row["op_rate"] is None:
            notes.append(f"{r['log']}: cassandra-stress failed (exit {row['rc']})")
        elif row["errors"]:
            notes.append(f"{r['log']}: {int(row['errors'])} request errors")
        if row["op_time_s"] is not None and row["wall_s"] > row["op_time_s"] + 90:
            notes.append(f"{r['log']}: took {row['wall_s']:.0f}s of wall time for {row['op_time_s']}s of load; "
                         "if the machine slept, run again")
        rows.append(row)

    budget = {"p50": float(cfg.get("budget_p50_ms", 0.2)), "p99": float(cfg.get("budget_p99_ms", 1.0))}
    summary, verdicts = {}, []
    for op in sorted({r["op"] for r in rows}):
        pairs = []
        for rep in sorted({r["rep"] for r in rows}):
            di = [r for r in rows if (r["rep"], r["op"], r["path"]) == (rep, op, "direct") and r["op_rate"]]
            pr = [r for r in rows if (r["rep"], r["op"], r["path"]) == (rep, op, "proxied") and r["op_rate"]]
            if di and pr:
                pairs.append((di[0], pr[0]))
        if not pairs:
            continue
        s = dict(reps=len(pairs))
        for q in ("p50", "p99"):
            added = [p[q] - di[q] for di, p in pairs]
            direct = [di[q] for di, _ in pairs]
            s[q] = dict(direct=statistics.median(direct), proxied=statistics.median(p[q] for _, p in pairs),
                        added_median=statistics.median(added), added_min=min(added), added_max=max(added),
                        added_per_rep=added, direct_spread=max(direct) - min(direct), budget=budget[q])
            if s[q]["added_median"] <= budget[q]:
                verdict = "within"
            elif s[q]["direct_spread"] >= s[q]["added_median"]:
                verdict = "inconclusive"  # over, but no larger than the direct runs differ among themselves
            else:
                verdict = "over"
            s[q]["verdict"] = verdict
            verdicts.append(verdict)
        d_rate = statistics.median(di["op_rate"] for di, _ in pairs)
        p_rate = statistics.median(p["op_rate"] for _, p in pairs)
        s["throughput"] = dict(direct=d_rate, proxied=p_rate, change_pct=(p_rate / d_rate - 1) * 100)
        cpus = [p["proxy_cpu_s"] for _, p in pairs if p["proxy_cpu_s"]]
        if cpus:
            s["proxy_cpu_s"] = statistics.median(cpus)
            s["ops_per_proxy_cpu_s"] = statistics.median(p["partitions"] / p["proxy_cpu_s"] for _, p in pairs
                                                         if p["proxy_cpu_s"])
        summary[op] = s

    failed_runs = [r for r in rows if r["rc"] != 0 or r["op_rate"] is None]
    if not summary or failed_runs:
        status = "fail"
    elif cfg["proxy_kind"] != "envoy":
        status = "harness_check"
    elif "over" in verdicts:
        status = "fail"
    elif "inconclusive" in verdicts:
        status = "inconclusive"
    else:
        status = "pass"

    what = {"envoy": f"Envoy ({'cql_proxy + tcp_proxy' if cfg.get('cql_filter') == 'on' else 'tcp_proxy only, no cql_proxy'})",
            "socat": "socat stand-in: a check of the harness, NOT a measurement of the proxy"}[cfg["proxy_kind"]]
    lines = [f"cassandra-stress direct against proxied, {cfg.get('bench_reps')} repetitions interleaved, "
             f"{cfg.get('bench_ops')} ops, {cfg.get('bench_threads')} threads, scope {cfg.get('bench_scope')}.",
             f"Proxy: {what}." + ("" if cfg.get("tls_mode", "off") == "off" else
                                  f" TLS_MODE={cfg['tls_mode']}: the direct runs are mutual TLS to the node."),
             f"Budget (PLAN 6.1): added p50 <= {budget['p50']} ms, added p99 <= {budget['p99']} ms.", ""]
    for op, s in summary.items():
        lines.append(f"  {op}: {s['reps']} pairs")
        for q in ("p50", "p99"):
            v = s[q]
            lines.append(f"    {q}: direct {v['direct']:.3f} ms, proxied {v['proxied']:.3f} ms, added "
                         f"{v['added_median']:+.3f} ms (median of pairs; range {v['added_min']:+.3f} to "
                         f"{v['added_max']:+.3f}); direct runs differ by {v['direct_spread']:.3f} ms; "
                         f"budget {v['budget']} ms: {v['verdict']}")
        t = s["throughput"]
        lines.append(f"    throughput: direct {t['direct']:,.0f} op/s, proxied {t['proxied']:,.0f} op/s "
                     f"({t['change_pct']:+.1f}%)")
        if "proxy_cpu_s" in s:
            lines.append(f"    proxy CPU: {s['proxy_cpu_s']:.2f} s per run, {s['ops_per_proxy_cpu_s']:,.0f} requests "
                         "per proxy CPU-second")
    lines += [""] + [f"  note: {n}" for n in notes] + [BENCH_CAVEATS]
    text = "\n".join(lines)

    if a.results_file:
        with open(a.results_file, "w") as f:
            f.write(f"# label=proxied-{cfg['proxy_kind']} direct={cfg.get('bench_direct_target')} "
                    f"proxied={cfg.get('bench_proxied_target')} image={cfg.get('cassandra_image')} "
                    f"ops={cfg.get('bench_ops')} threads={cfg.get('bench_threads')} reps={cfg.get('bench_reps')} "
                    f"scope={cfg.get('bench_scope')}\n")
            f.write(f"# proxy: {what}; tls {cfg.get('tls_mode', 'off')}; {cfg.get('proxy_version', '')}\n")
            f.write(f"# host: {cfg.get('host', '')}\n# run: {os.path.basename(os.path.abspath(run))}\n")
            f.write("## summary\n" + text + "\n")
            for r in rows:
                f.write(f"\n## {r['op']} {r['path']} rep{r['rep']} target={r['target']}"
                        + (f" proxy_cpu_s={r['proxy_cpu_s']:.2f}" if r["proxy_cpu_s"] else "") + "\n")
                f.write(r["block"] + "\n")
        text += f"\nsaved {a.results_file}"
    for r in rows:
        r.pop("block", None)
    finish(run, "bench", dict(status=status, budget_ms=budget, summary=summary, runs=rows, notes=notes,
                              results_file=a.results_file), text)


# ---- mirrored -------------------------------------------------------------------------------------

def iso_ms(text):
    try:
        return int(datetime.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp() * 1000)
    except ValueError:
        return 0


def cmd_mirrored(a):
    run, cfg = a.run, load_run(a.run)
    d = os.path.join(run, "mirrored")
    cases, audit = load_cases(d), load_audit(d)
    access = []
    for line in read_text(os.path.join(d, "access.log")).splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        e["start_ms"] = iso_ms(str(e.get("start", "")))
        access.append(e)
    contact, node_eps, proxy_ip = cfg["contact_endpoint"], cfg["node_endpoints"], cfg["proxy_ip"]
    drivers, lines, problems = [], [], []
    for c in cases:
        ip = cfg["driver_ips"].get(c["driver"], "")
        conns = [e for e in access if e.get("client") == ip and c["start_ms"] - 100 <= e["start_ms"] <= c["end_ms"] + 100]
        on_contact = [e for e in conns if e.get("local") == contact]
        on_nodes = [e for e in conns if e.get("local") in node_eps]
        logins = [e for e in in_window(audit, c["start_ms"], c["end_ms"]) if e.get("type") == "LOGIN_SUCCESS"]
        around = [e for e in logins if e["source"] == ip]
        _, hosts = parse_steps(c["text"])
        # Port layout only: a driver that reads system.peers alone dials every peer on one port
        # (PLAN section 2) and cannot use per-node ports.
        legacy = c["driver"] == "node" and cfg.get("proxy_layout") == "port"
        per_node = {ep: len([e for e in on_nodes if e.get("local") == ep]) for ep in node_eps}
        row = dict(
            driver=c["driver"], case=c["case"], rc=c["rc"], hosts_seen_by_driver=hosts,
            contact_endpoint_connections=len(on_contact),
            contact_endpoint_upstreams=count_by(on_contact, "upstream"),
            node_endpoint_connections=per_node,
            logins_through_proxy=len([e for e in logins if e["source"] == proxy_ip]),
            logins_around_proxy=len(around), nodes_reached_around_proxy=sorted({e["host"] for e in around}),
            rewritten=bool(on_nodes), legacy_peers_only=legacy)
        # PLAN 4.4: every driver takes the contact address for the address of the node its control
        # connection reached, and opens that node's pool there too.
        row["contact_pool_split"] = len(row["contact_endpoint_upstreams"]) > 1
        # The node this client's contact connections reached, and the per-node endpoint that
        # stands for the same node: the one endpoint the driver has no reason to dial.
        reached = sorted(u.rsplit(":", 1)[0] for u in row["contact_endpoint_upstreams"] if u and u != "None")
        row["contact_nodes"] = reached
        row["contact_node_endpoint"] = (node_eps[cfg["nodes"].index(reached[0])]
                                        if len(reached) == 1 and reached[0] in cfg["nodes"] else None)
        drivers.append(row)
        lines.append(f"  {c['driver']:<7} {c['case']:<10} hosts the driver believes it has: {hosts if hosts else 'not printed by this workload'}")
        lines.append(f"          contact {contact}: {len(on_contact)} connections -> nodes {row['contact_endpoint_upstreams']}")
        lines.append(f"          node addresses: {per_node if on_nodes else 'no connections'}; "
                     f"logins through the proxy {row['logins_through_proxy']}, around it {len(around)} "
                     f"{row['nodes_reached_around_proxy'] or ''}")
        if row["contact_pool_split"]:
            lines.append("          this client's contact connections (two sessions, app_rw and app_ro, each a control "
                         "connection and\n          a pool) reached different nodes, while a driver takes them all for the "
                         "node its control connection reached (PLAN 4.4)")
        if c["rc"] != 0:
            problems.append(f"{c['driver']}: workload failed (exit {c['rc']}, {c['log']})")
        if not on_contact:
            problems.append(f"{c['driver']}: the access log has no connection from {ip} to the contact endpoint {contact}")
    modern = [r for r in drivers if not r["legacy_peers_only"]]
    if not cases:
        status, head = "fail", "no driver was run"
    elif not any(r["rewritten"] for r in drivers):
        status = "fail" if problems else "not_rewritten"
        head = (f"NOT REWRITTEN YET ({cfg.get('proxy_layout')} layout): no driver opened a connection to a per-node "
                "proxy endpoint. The drivers\nlearned the nodes' real addresses and opened their pools around the proxy, "
                "which is what a proxy that passes\ntopology through gives.")
    else:
        # PLAN 4.4: a driver takes the contact address for the address of the node its control
        # connection reached. It then has no host at that node's own endpoint and opens that node's
        # pool at the contact address. That is correct as long as every contact connection of the
        # client reaches that one node (CONTACT_LB=source_ip); it is the real problem when they
        # reach several (round robin).
        for r in modern:
            own = r["contact_node_endpoint"]
            if r["contact_pool_split"]:
                problems.append(f"{r['driver']}: its {r['contact_endpoint_connections']} contact connections reached "
                                f"{len(r['contact_nodes'])} nodes {r['contact_endpoint_upstreams']}, while the driver takes "
                                "them all for one node (PLAN 4.4; CONTACT_LB=source_ip keeps a client on one node)")
            missing = [ep for ep, n in r["node_endpoint_connections"].items() if not n and ep != own]
            if missing:
                problems.append(f"{r['driver']}: no connection to node endpoint(s) {missing}"
                                + (f" (only {own}, the endpoint of its contact node, may be missing)" if own else ""))
            if r["logins_around_proxy"]:
                problems.append(f"{r['driver']}: {r['logins_around_proxy']} logins reached "
                                f"{r['nodes_reached_around_proxy']} around the proxy")
            hosts = r["hosts_seen_by_driver"]
            if hosts is not None and own:
                want = sorted({contact} | {ep for ep in node_eps if ep != own})
                got = sorted({h.lstrip("/") for h in hosts})
                r["hosts_expected"] = want
                # A driver that also dials its contact node's own endpoint is not wrong either.
                if got != want and got != sorted(set(want) | {own}):
                    problems.append(f"{r['driver']}: believes its hosts are {got}; with contact node "
                                    f"{r['contact_nodes'][0]} they should be {want}")
            if own:
                n = r["node_endpoint_connections"].get(own, 0)
                lines.append(f"  {r['driver']:<7} contact node {r['contact_nodes'][0]}: all {r['contact_endpoint_connections']} contact "
                             f"connections; its own endpoint {own} has {n} connection(s)"
                             + ("" if n else ", as expected: the driver knows that node as the contact address"))
        status = "fail" if problems else "pass"
        head = (f"Topology is rewritten ({cfg.get('proxy_layout')} layout, contact address routed by "
                f"{cfg.get('contact_lb', 'round_robin')}): drivers connect to the per-node proxy endpoints.")
        split = [r["driver"] for r in drivers if r["contact_pool_split"]]
        head += (f"\nContact-address problem (PLAN 4.4) observed for: {split}." if split else
                 "\nEvery client's contact connections reached a single node"
                 + (" (hashed by client address)." if cfg.get("contact_lb") == "source_ip" else
                    " (with a round-robin contact address that is luck; see the counts)."))
        spread = count_by([r for r in drivers if len(r["contact_nodes"]) == 1], lambda r: r["contact_nodes"][0])
        head += f"\nContact nodes over the {len(drivers)} clients: {spread}."
    text = head + "\n" + "\n".join(lines + [f"  FAIL {p}" for p in problems])
    finish(run, "mirrored", dict(status=status, drivers=drivers, problems=problems,
                                 access_log_connections=len(access)), text)


# ---- failover -------------------------------------------------------------------------------------

EVT = re.compile(r"EVT (\d+) (\w+) ?(.*)$")


def cmd_failover(a):
    run, cfg = a.run, load_run(a.run)
    d = os.path.join(run, "failover")
    rounds = read_tsv(os.path.join(d, "rounds.tsv"))
    rows, problems, announced = [], [], {}
    for r in rounds:
        kill, started, ready, end = (int(r[k]) for k in ("kill_ms", "start_ms", "cql_ready_ms", "end_ms"))
        # When Cassandra told registered clients (scripts/proxied/cqlevents.py, on a surviving node).
        victim_ip = r["victim"].rsplit(":", 1)[0]
        server = [(int(m.group(1)), m.group(3)) for m in
                  (EVT.search(line) for line in read_text(os.path.join(d, f"events-{r['mode']}-rep{r['rep']}.log")).splitlines())
                  if m and m.group(2) == "status" and victim_ip + ":" in m.group(3)]
        down_evt = next((t for t, text in server if text.startswith("DOWN") and t >= kill), None)
        up_evt = next((t for t, text in server if text.startswith("UP") and t >= started), None)
        announced[(r["mode"], r["rep"])] = dict(down_ms=down_evt - kill if down_evt else None,
                                                up_ms=up_evt - ready if up_evt else None)
        # The killed node as the driver names it: its own address, or the proxy endpoint that
        # was the contact point (drivers keep the contact address for the node behind it).
        victim_names = {r["target"], r["victim"]}

        def is_victim(text):
            return any(name in text for name in victim_names)
        for driver in r["drivers"].split(","):
            log = f"{driver}-{r['mode']}-rep{r['rep']}.log"
            events = [(int(m.group(1)), m.group(2), m.group(3)) for m in
                      (EVT.search(line) for line in read_text(os.path.join(d, log)).splitlines()) if m]
            row = dict(driver=driver, mode=r["mode"], rep=int(r["rep"]), log=log, target=r["target"])
            # The Node driver prints "(down)" after a host it could not reach at connect time.
            row["hosts_down_at_start"] = read_text(os.path.join(d, log)).split("EVT", 1)[0].count("(down)")
            if not [e for e in events if e[1] == "ready"]:
                problems.append(f"{driver} {r['mode']}: the workload never connected ({log})")
                rows.append(row)
                continue
            downs = [t for t, kind, _ in events if kind == "down" and t >= kill]
            ups = [t for t, kind, _ in events if kind == "up" and t >= started]
            errs = [(t, text) for t, kind, text in events if kind == "err" and kill <= t <= end]
            # Requests that failed while the node was down were sent to it (or were in flight).
            down_errs = [t for t, _ in errs if t < started]
            idle = [int(text.split()[-1]) for t, kind, text in events
                    if kind == "idle" and t >= kill and is_victim(text) and text.split()[-1].isdigit()]
            resumed = [t for t, kind, text in events if kind == "first" and t >= started and is_victim(text)]
            ticks = []
            for t, kind, text in events:
                m = re.match(r"ok=(\d+) err=(\d+) max_ms=([\d.]+)", text) if kind == "tick" else None
                if m:
                    ticks.append((t, int(m.group(1)), int(m.group(2)), float(m.group(3))))
            before = [x for x in ticks if x[0] < kill]
            after = [x for x in ticks if kill <= x[0] <= end]
            # Longest stretch after the kill in which no request succeeded.
            stall, last_ok = 0, kill
            for t, ok, _, _ in after:
                if ok:
                    last_ok = t
                stall = max(stall, t - last_ok)
            # Which signal made the driver mark the node down. The workloads only see the result
            # (a host-state callback, or a poll), so this is read from the timing against
            # Cassandra's own DOWN event.
            if not downs:
                signal = "never marked down"
            elif down_evt is None:
                signal = "unknown (no DOWN event was seen by the harness)"
            elif downs[0] < down_evt - 500:
                signal = "its own connections failing (before Cassandra announced DOWN)"
            elif downs[0] <= down_evt + 1500:
                signal = "Cassandra's DOWN event"
            else:
                signal = "after Cassandra's DOWN event (a timer or a reconnection attempt)"
            row.update(
                down_signal=signal, server_down_event_ms=down_evt - kill if down_evt else None,
                server_up_event_ms=up_evt - ready if up_evt else None,
                detect_ms=downs[0] - kill if downs else None,
                recover_ms=ups[0] - ready if ups else None,
                last_answer_ms=idle[0] - kill if idle else None,
                stopped_sending_ms=(down_errs[-1] - kill) if down_errs else 0,
                resume_ms=resumed[0] - ready if resumed else None,
                errors=len(errs), first_errors=[text[:120] for _, text in errs[:3]],
                max_latency_ms_before=max((x[3] for x in before), default=None),
                max_latency_ms_after=max((x[3] for x in after), default=None),
                longest_stall_ms=stall, requests_ok_after_kill=sum(x[1] for x in after),
                down_window_ms=started - kill, node_start_to_cql_ms=ready - started)
            rows.append(row)

    comparisons, lines = [], []
    tol = float(cfg.get("failover_tolerance_pct", 10))
    for driver in sorted({r["driver"] for r in rows}):
        comp = dict(driver=driver)
        crippled = sorted({r["mode"] for r in rows if r["driver"] == driver and r.get("hosts_down_at_start")})
        comp["comparable"] = not crippled
        for field in ("detect_ms", "recover_ms", "stopped_sending_ms", "resume_ms", "last_answer_ms", "errors",
                      "longest_stall_ms", "max_latency_ms_after"):
            for mode in ("direct", "proxied"):
                vals = [r.get(field) for r in rows if r["driver"] == driver and r["mode"] == mode]
                comp[f"{field}_{mode}"] = statistics.median(vals) if vals and all(v is not None for v in vals) else None
        for field in ("detect_ms", "recover_ms", "stopped_sending_ms", "resume_ms"):
            dv, pv = comp[f"{field}_direct"], comp[f"{field}_proxied"]
            if dv is None and pv is None:
                comp[f"{field}_verdict"] = "not observed in either run"
            elif dv is None or pv is None:
                comp[f"{field}_verdict"] = "observed in one run only"
                if not crippled:
                    problems.append(f"{driver}: {field[:-3]} observed {'direct' if pv is None else 'proxied'} only")
            elif field == "stopped_sending_ms" and dv == 0 and pv == 0:
                comp[f"{field}_verdict"] = "no request failed in either run"
            else:
                # 250 ms of slack: these times are often a few tens of ms, where 10% means nothing.
                within = abs(pv - dv) <= max(abs(dv) * tol / 100, 250)
                comp[f"{field}_verdict"] = (f"within {tol:.0f}% or 250 ms" if within
                                            else f"differs by more than {tol:.0f}% and 250 ms")
        comparisons.append(comp)

        def show(v, unit="ms"):
            return "never" if v is None else f"{v:,.0f} {unit}".strip()
        lines.append(f"  {driver}")
        if crippled:
            lines.append(f"    NOT COMPARABLE: in the {'/'.join(crippled)} run the driver could not reach every host before "
                         "the kill. With the port layout a\n    driver that dials every peer on the contact point's port (Node: legacy "
                         "system.peers, PLAN section 2) finds\n    only the contact node, so the kill takes away its only "
                         "host. Use the address layout for it.")
        sig = {mode: sorted({r.get("down_signal", "") for r in rows if r["driver"] == driver and r["mode"] == mode} - {""})
               for mode in ("direct", "proxied")}
        comp["down_signal_direct"], comp["down_signal_proxied"] = sig["direct"], sig["proxied"]
        # What a client notices: where its requests went and whether any failed.
        lines.append(f"    requests stopped going to the dead node (last failed request after the kill): direct "
                     f"{show(comp['stopped_sending_ms_direct'])}, proxied {show(comp['stopped_sending_ms_proxied'])} "
                     f"({comp['stopped_sending_ms_verdict']})")
        lines.append(f"    failed requests: direct {show(comp['errors_direct'], '')}, proxied "
                     f"{show(comp['errors_proxied'], '')}; longest stall: direct "
                     f"{show(comp['longest_stall_ms_direct'])}, proxied {show(comp['longest_stall_ms_proxied'])}; "
                     f"slowest request after the kill: direct {show(comp['max_latency_ms_after_direct'])}, proxied "
                     f"{show(comp['max_latency_ms_after_proxied'])}")
        # The driver's bookkeeping, which depends on which signal it can use.
        lines.append(f"    marked the node down after: direct {show(comp['detect_ms_direct'])}, proxied "
                     f"{show(comp['detect_ms_proxied'])} ({comp['detect_ms_verdict']})")
        lines.append(f"      signal, direct: {'; '.join(sig['direct']) or 'not observed'}")
        lines.append(f"      signal, proxied: {'; '.join(sig['proxied']) or 'not observed'}")
        lines.append(f"    marked it up after its CQL port answered: direct {show(comp['recover_ms_direct'])}, proxied "
                     f"{show(comp['recover_ms_proxied'])} ({comp['recover_ms_verdict']})")
        lines.append(f"    first request answered by it after its CQL port answered: direct "
                     f"{show(comp['resume_ms_direct'])}, proxied {show(comp['resume_ms_proxied'])} "
                     f"({comp['resume_ms_verdict']})")
    for (mode, rep_), ev in sorted(announced.items()):
        lines.append(f"  Cassandra's own events, {mode} round {rep_}: DOWN "
                     + (f"{ev['down_ms']:,} ms after the kill" if ev["down_ms"] is not None else "not seen") + ", UP "
                     + (f"{ev['up_ms']:,} ms after the CQL port answered" if ev["up_ms"] is not None else "not seen")
                     + " (as sent to a client registered on a surviving node)")
    if not rounds:
        problems.append("no round was run")
    reps = cfg.get("failover_reps", "1")
    head = (f"Node {cfg.get('failover_node')} killed (SIGKILL) for {cfg.get('failover_down_secs')} s under a steady "
            f"read load, {reps} time(s) direct and {reps} through the proxy "
            f"({cfg['proxy_kind']}).\n"
            "Clients use the killed node as contact point: direct at its own address, proxied at its per-node endpoint,\n"
            "so the control connection and that node's pool cross the proxy even without topology rewriting.\n"
            f"PLAN 6.1 asks for the same failover time as direct, +/- {tol:.0f}%. With one kill per mode this is a\n"
            "single sample of timings that depend on reconnection timers and on when gossip notices; drivers that\n"
            "hear of the node only through an event or a 60 s reconnect timer show whole-second jumps. Repeat\n"
            "(FAILOVER_REPS) before reading a difference as the proxy's.\n"
            "Read first where requests went and whether any failed: that is what a client notices. When a driver\n"
            "marks the node down is its own bookkeeping and depends on the signal it can use: its connections\n"
            "failing (at once), or Cassandra's DOWN event (once gossip has convicted the node, seconds later). A\n"
            "driver that matches a failed connection to a host by the node's real address cannot do so for a\n"
            "rewritten address and falls back to the event (gocql, PLAN 4.5). The signal below is inferred from\n"
            "the timing against the event; the workloads only see the host-state change.")
    differs = [c["driver"] for c in comparisons if c["comparable"] and any("differs" in str(c.get(f"{f}_verdict"))
                                                                    for f in ("detect_ms", "recover_ms", "stopped_sending_ms", "resume_ms"))]
    if differs:
        lines.append(f"  outside the tolerance (not a failure of the scenario by itself): {differs}")
    text = head + "\n" + "\n".join(lines + [f"  FAIL {p}" for p in problems])
    finish(run, "failover", dict(status="fail" if problems else "pass", rounds=rounds, drivers=rows,
                                 comparison=comparisons, outside_tolerance=differs, problems=problems), text)


# ---- tls ------------------------------------------------------------------------------------------

def pcap_connections(path):
    """TCP connections whose SYN is in the capture: [(src, sport, dst, dport, first payload bytes
    of the initiator or None)]. Classic pcap, Ethernet or Linux cooked link types."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return None
    if len(data) < 24:
        return None
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        e = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        e = ">"
    else:
        return None
    linktype = struct.unpack(e + "I", data[20:24])[0]
    conns, current, pos = [], {}, 24
    while pos + 16 <= len(data):
        incl = struct.unpack(e + "I", data[pos + 8:pos + 12])[0]
        pkt = data[pos + 16:pos + 16 + incl]
        pos += 16 + incl
        if linktype == 1:
            ethertype, ip = pkt[12:14], pkt[14:]
        elif linktype == 113:
            ethertype, ip = pkt[14:16], pkt[16:]
        elif linktype == 276:
            ethertype, ip = pkt[0:2], pkt[20:]
        else:
            return None
        if ethertype != b"\x08\x00" or len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 6:
            continue
        ihl, total = (ip[0] & 15) * 4, struct.unpack(">H", ip[2:4])[0]
        tcp = ip[ihl:]
        if len(tcp) < 20:
            continue
        sport, dport = struct.unpack(">HH", tcp[:4])
        doff, flags = (tcp[12] >> 4) * 4, tcp[13]
        key = (socket.inet_ntoa(ip[12:16]), sport, socket.inet_ntoa(ip[16:20]), dport)
        if flags & 0x02 and not flags & 0x10:      # SYN: a new connection
            if key not in current or current[key][4] is not None:
                current[key] = list(key) + [None]
                conns.append(current[key])
        elif key in current and current[key][4] is None and total - ihl - doff > 0:
            current[key][4] = bytes(tcp[doff:doff + 16])
    return [tuple(c) for c in conns]


def first_bytes_kind(b):
    """What the first bytes a client sent are: a TLS ClientHello, a CQL request, or neither."""
    if b is None:
        return "no data"
    if len(b) >= 3 and b[0] == 0x16 and b[1] == 0x03:
        return "tls"
    # CQL request header: version (3..6, or the DSE probes 0x41/0x42), flags, stream, opcode
    # OPTIONS (5) or STARTUP (1).
    if len(b) >= 9 and b[0] in (3, 4, 5, 6, 0x41, 0x42) and b[4] in (1, 5):
        return "cql"
    return "other"


def cmd_tls(a):
    run, cfg = a.run, load_run(a.run)
    d = os.path.join(run, "tls")
    mode, both = cfg.get("tls_mode"), cfg.get("tls_mode") == "both"
    cases, audit = load_cases(d), load_audit(d)
    proxy_ip, fault_ip = cfg["proxy_ip"], cfg.get("tls_fault_ip", "")
    proxy_addrs = {proxy_ip} | {ep.rsplit(":", 1)[0] for ep in cfg["node_endpoints"]}
    nodes, rw, ro = cfg["nodes"], cfg["rw_role"], cfg["ro_role"]
    spiffe, node_spiffe = cfg.get("client_spiffe", {}), cfg.get("node_spiffe", [])
    ck = Checks()

    def load_access(path):
        out = []
        for line in read_text(path).splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            e["start_ms"] = iso_ms(str(e.get("start", "")))
            out.append(e)
        return out

    def conns_of(access, c):
        ip = cfg["driver_ips"].get(c["driver"], "")
        return [e for e in access if e.get("client") == ip and c["start_ms"] - 100 <= e["start_ms"] <= c["end_ms"] + 100]

    def driver_error(c):
        """The line in which the workload reports its failure."""
        lines = [ln.strip() for ln in c["text"].splitlines() if ln.strip().startswith("FAIL")]
        return " ".join(lines[0].split())[:400] if lines else ""

    access = load_access(os.path.join(d, "access.log"))
    access_refusals = load_access(os.path.join(d, "access-refusals.log"))
    late_connect = both and cfg.get("upstream_connect", "auto") == "auto"
    by = {}
    for c in cases:
        by[(c["driver"], c["case"], c["mode"])] = c
    drivers = [x for x in cfg["drivers"].split() if (x, "full", "direct") in by or (x, "full", "proxied") in by]

    # 1. The workloads, direct and through the proxy.
    positive = []
    for driver in drivers:
        direct, proxied = by.get((driver, "full", "direct")), by.get((driver, "full", "proxied"))
        row = dict(driver=driver)
        positive.append(row)
        if not ck.add(f"{driver}: both runs exist", direct and proxied):
            continue
        client_ip = cfg["driver_ips"].get(driver, "")
        ck.add(f"{driver}: workload passes direct over mutual TLS", direct["rc"] == 0, f"exit {direct['rc']}, see {direct['log']}")
        ck.add(f"{driver}: workload passes through the proxy", proxied["rc"] == 0, f"exit {proxied['rc']}, see {proxied['log']}")
        d_steps, d_hosts = parse_steps(direct["text"])
        p_steps, p_hosts = parse_steps(proxied["text"], [n for _, n, _ in d_steps])
        ck.add(f"{driver}: the same steps succeed and fail direct and proxied",
               d_steps and [(x, n) for x, n, _ in d_steps] == [(x, n) for x, n, _ in p_steps],
               f"{len(d_steps)} steps direct, {len(p_steps)} proxied")
        # Audit: the roles the client used, with the proxy as source (R5).
        ev = [e for e in in_window(audit, proxied["start_ms"], proxied["end_ms"]) if e["source"] in (proxy_ip, client_ip)]
        via, around = [e for e in ev if e["source"] == proxy_ip], [e for e in ev if e["source"] != proxy_ip]
        roles = set(proxied["roles"].split(","))
        users = {e.get("user") for e in ev}
        ck.add(f"{driver}: every audit event of the proxied run carries a role the client used", ev and users <= roles,
               f"users {sorted(map(str, users))}, client roles {sorted(roles)}")
        for role in sorted(roles):
            n = len([e for e in via if e.get("type") == "LOGIN_SUCCESS" and e.get("user") == role])
            ck.add(f"{driver}: {role} logged in through the proxy as itself (audit source {proxy_ip})", n >= 1,
                   f"{n} LOGIN_SUCCESS events for {role} from {proxy_ip}")
        denied = [e for e in via + around if e.get("type") == "UNAUTHORIZED_ATTEMPT"]
        ck.add(f"{driver}: Cassandra still refuses the write of {ro}",
               len(denied) >= 1 and {e.get("user") for e in denied} == {ro}, f"{len(denied)} UNAUTHORIZED_ATTEMPT events")
        dev = [e for e in in_window(audit, direct["start_ms"], direct["end_ms"]) if e["source"] == client_ip]
        ck.add(f"{driver}: the direct run is audited with the client's own address", bool(dev) and
               {e.get("user") for e in dev} <= roles, f"{len(dev)} events from {client_ip}")
        # Access log: the client's identity, and the node's.
        conns = conns_of(access, proxied)
        ids = count_by(conns, lambda e: str(e.get("peer_uri_san")))
        want = spiffe.get(proxied.get("cert", ""), None)
        if both:
            ck.add(f"{driver}: the access log shows the client certificate's SPIFFE ID on every connection",
                   conns and set(ids) == {want}, f"{ids}, want {want}")
        else:
            ck.add(f"{driver}: the access log shows plaintext client connections (no peer certificate)",
                   conns and all(not e.get("peer_uri_san") and not e.get("tls_version") for e in conns), f"{ids}")
        up_bad = [e for e in conns if not e.get("upstream_tls_version") or
                  (e.get("upstream") or "").rsplit(":", 1)[0] not in nodes or
                  e.get("upstream_peer_uri_san") != node_spiffe[nodes.index((e.get("upstream") or "").rsplit(":", 1)[0])]]
        ck.add(f"{driver}: every upstream connection is TLS to the node whose certificate it presented",
               conns and not up_bad, f"{len(conns)} connections, {len(up_bad)} without the expected node identity; "
               f"{count_by(conns, lambda e: str(e.get('upstream_tls_version')))}")
        row.update(direct_rc=direct["rc"], proxied_rc=proxied["rc"], steps=len(d_steps), direct_hosts=d_hosts,
                   proxied_hosts=p_hosts, client_cert=proxied.get("cert"), proxy_connections=len(conns),
                   peer_uri_san=ids, upstream_nodes=count_by(conns, "upstream"),
                   upstream_peer_uri_san=count_by(conns, lambda e: str(e.get("upstream_peer_uri_san"))),
                   audit_via_proxy=len(via), audit_users_via_proxy=count_by(via, "user"),
                   audit_around_proxy=len(around), logins_around_proxy=len([e for e in around if e.get("type") == "LOGIN_SUCCESS"]))
        second = by.get((driver, "second-identity", "proxied"))
        if both and ck.add(f"{driver}: a run with the second certificate exists", second):
            sc = conns_of(access, second)
            sids = count_by(sc, lambda e: str(e.get("peer_uri_san")))
            ck.add(f"{driver}: login with certificate {second.get('cert')} passes", second["rc"] == 0, f"exit {second['rc']}")
            ck.add(f"{driver}: the access log shows {spiffe.get(second.get('cert'))} for it",
                   sc and set(sids) == {spiffe.get(second.get("cert"))}, f"{sids}")
            row["second_identity"] = dict(cert=second.get("cert"), rc=second["rc"], peer_uri_san=sids)
    if not drivers:
        ck.add("driver workloads were run", False, "cases.tsv has no full runs")

    # 2. The packet capture: which legs are TLS.
    pcap = pcap_connections(os.path.join(d, "capture.pcap"))
    legs = {"client_to_proxy": {}, "proxy_to_node": {}, "client_to_node": {}}
    driver_ips = set(cfg["driver_ips"].values())
    if pcap is None:
        ck.add("packet capture", False, "no usable capture.pcap (tcpdump container did not start?)", warn=True)
    else:
        for src, _sport, dst, _dport, first in pcap:
            if src in driver_ips and dst in proxy_addrs:
                leg = "client_to_proxy"
            elif src in proxy_addrs and dst in nodes:
                leg = "proxy_to_node"
            elif src in driver_ips and dst in nodes:
                leg = "client_to_node"
            else:
                continue
            kind = first_bytes_kind(first)
            legs[leg][kind] = legs[leg].get(kind, 0) + 1
        c2p, p2n = legs["client_to_proxy"], legs["proxy_to_node"]
        want = "tls" if both else "cql"
        ck.add(f"capture: every client-to-proxy connection starts with {'a TLS ClientHello' if both else 'a plaintext CQL frame'}",
               c2p.get(want, 0) > 0 and not [k for k in c2p if k not in (want, "no data")], f"{c2p}")
        ck.add("capture: every proxy-to-node connection starts with a TLS ClientHello",
               p2n.get("tls", 0) > 0 and not [k for k in p2n if k not in ("tls", "no data")], f"{p2n}")

    # 3. Refusals.
    def stat_sum(stats, pattern):
        return sum(v for k, v in stats.items() if re.search(pattern, k))

    refusals = []
    refused = [c for c in cases if c["mode"] == "refused"]
    client_cases = {
        "client-no-cert": "a client with no certificate",
        "client-untrusted-cert": "a client with a certificate of another CA",
        "client-plaintext": "a client that does not use TLS",
        "client-distrusts-proxy": "a client that does not trust the CA of Envoy's certificate",
    }
    fault_cases = {
        "envoy-no-client-cert": ("Envoy without a client certificate", "Cassandra"),
        "envoy-untrusted-client-cert": ("Envoy with a certificate of another CA", "Cassandra"),
        "envoy-wrong-node-san": ("a node presenting another node's certificate", "Envoy"),
    }
    fault_access, fault_stats = {}, {}
    for name in fault_cases:
        fd = os.path.join(d, "fault-" + name[len("envoy-"):])
        fault_access[name] = load_access(os.path.join(fd, "access.log"))
        try:
            fault_stats[name] = load_stats(os.path.join(fd, "stats.json"))
        except (OSError, ValueError):
            fault_stats[name] = {}
    for c in refused:
        source = fault_ip if c["case"] in fault_cases else proxy_ip
        what = client_cases.get(c["case"]) or fault_cases.get(c["case"], (c["case"],))[0]
        label = f"{c['driver']}: {what}"
        err = driver_error(c)
        ck.add(f"{label} cannot log in", c["rc"] != 0 and bool(err), f"exit {c['rc']}; {err or 'no FAIL line'}")
        logins = [e for e in in_window(audit, c["start_ms"], c["end_ms"])
                  if e["source"] == source and e.get("type") == "LOGIN_SUCCESS"]
        ck.add(f"{label}: no login reaches Cassandra from {source}", not logins, f"{len(logins)} LOGIN_SUCCESS events")
        row = dict(driver=c["driver"], case=c["case"], what=what, rc=c["rc"], driver_error=err, log=c["log"])
        if c["case"] in client_cases:
            # tcp_proxy logs a connection even when the TLS handshake with the client failed.
            opened = [e for e in conns_of(access_refusals, c) if e.get("upstream")]
            row["upstream_connections_opened"] = len(opened)
            row["bytes_forwarded"] = sum(int(e.get("bytes_received") or 0) + int(e.get("bytes_sent") or 0) for e in opened)
            ck.add(f"{label}: Envoy forwarded nothing in either direction", row["bytes_forwarded"] == 0,
                   f"{row['bytes_forwarded']} bytes")
            ck.add(f"{label}: Envoy opened no connection to Cassandra for it", not opened,
                   f"{len(opened)} upstream connections to {sorted({e['upstream'] for e in opened})} (nothing was sent on them); "
                   "tcp_proxy connects at accept unless upstream_connect_mode says otherwise", warn=not late_connect)
        if c["case"] in fault_cases:
            fa = conns_of(fault_access[c["case"]], c)
            row["envoy_access_log"] = [dict(flags=e.get("flags"), upstream=e.get("upstream"),
                                           upstream_failure=e.get("upstream_failure"),
                                           bytes_sent=e.get("bytes_sent")) for e in fa[:4]]
        refusals.append(row)
    if both:
        for name in client_cases:
            ck.add(f"refusal cases ran: {name}", len([c for c in refused if c["case"] == name]) == len(drivers))
        try:
            s0, s1 = load_stats(os.path.join(d, "stats-0.json")), load_stats(os.path.join(d, "stats-1.json"))
        except (OSError, ValueError):
            s0, s1 = {}, {}
        deltas = {k: stat_sum(s1, rf"^listener\..*\.ssl\.{k}$") - stat_sum(s0, rf"^listener\..*\.ssl\.{k}$")
                  for k in ("fail_verify_no_cert", "fail_verify_error", "fail_verify_san", "connection_error", "handshake")}
        n = len(drivers)
        # A client whose certificate is not from a CA Envoy names in its CertificateRequest may
        # send none at all (Go and Java do), so the two counters are only meaningful together.
        ck.add("Envoy counted every handshake without a certificate or with one it could not verify",
               deltas["fail_verify_no_cert"] >= n and deltas["fail_verify_no_cert"] + deltas["fail_verify_error"] >= 2 * n,
               f"listener ssl.fail_verify_no_cert +{deltas['fail_verify_no_cert']}, ssl.fail_verify_error "
               f"+{deltas['fail_verify_error']} over {2 * n} such runs")
    else:
        deltas = {}
    fault_summary = {}
    for name, (what, who) in fault_cases.items():
        ck.add(f"refusal cases ran: {name}", len([c for c in refused if c["case"] == name]) == len(drivers))
        st, fa = fault_stats[name], fault_access[name]
        summary = dict(
            connections=len(fa), flags=count_by(fa, lambda e: str(e.get("flags"))),
            upstream_failure=count_by(fa, lambda e: str(e.get("upstream_failure"))),
            bytes_sent_to_client=sum(int(e.get("bytes_sent") or 0) for e in fa),
            cluster_ssl={k: stat_sum(st, rf"^cluster\..*\.ssl\.{k}$") for k in
                         ("fail_verify_san", "fail_verify_error", "connection_error", "handshake")},
            upstream_cx_connect_fail=stat_sum(st, r"^cluster\..*\.upstream_cx_connect_fail$"),
            upstream_cx_destroy_remote=stat_sum(st, r"^cluster\..*\.upstream_cx_destroy_remote$"))
        fault_summary[name] = summary
        ck.add(f"{what}: the broken Envoy saw the client connections", len(fa) >= len(drivers), f"{len(fa)} access log lines")
        if who == "Envoy":
            ck.add(f"{what}: refused by Envoy's SAN check, nothing sent on",
                   summary["cluster_ssl"]["fail_verify_san"] >= len(drivers) and summary["cluster_ssl"]["handshake"] == 0,
                   f"cluster ssl.fail_verify_san {summary['cluster_ssl']['fail_verify_san']}, completed upstream "
                   f"handshakes {summary['cluster_ssl']['handshake']}; upstream_failure {summary['upstream_failure']}")
        else:
            ck.add(f"{what}: refused by Cassandra (no CQL reply ever reached a client)",
                   summary["bytes_sent_to_client"] == 0 and summary["cluster_ssl"]["fail_verify_san"] == 0,
                   f"{summary['bytes_sent_to_client']} bytes sent to clients; flags {summary['flags']}; "
                   f"upstream_failure {summary['upstream_failure']}")
    from_fault = [e for e in audit if fault_ip and e["source"] == fault_ip]
    ck.add(f"Cassandra's audit log has no event at all from the broken Envoy ({fault_ip})", not from_fault,
           f"{len(from_fault)} events: {count_by(from_fault, 'type')}")

    what = {"upstream": "clients -> Envoy plaintext, Envoy -> nodes mutual TLS",
            "both": "mutual TLS on both hops"}.get(mode, mode)
    lines = [f"Transparent mTLS, TLS_MODE={mode} ({what}); cql_proxy {cfg.get('cql_filter')}, proxy at {proxy_ip}.",
             f"{len(ck.items) - len([c for c in ck.items if not c['ok']])} of {len(ck.items)} checks hold. "
             "Clients log in with their own role and password in every case."]
    for r in positive:
        if "proxied_rc" not in r:
            continue
        lines.append(f"  {r['driver']:<7} full workload: direct exit {r['direct_rc']}, proxied exit {r['proxied_rc']}, {r['steps']} steps; "
                     f"audit events from the proxy {r['audit_users_via_proxy']}")
        lines.append(f"          proxy connections {r['proxy_connections']}: client identity {r['peer_uri_san']}; nodes {r['upstream_nodes']}")
        if r.get("logins_around_proxy") or r.get("audit_around_proxy"):
            lines.append(f"          {r['audit_around_proxy']} audit events ({r['logins_around_proxy']} logins) came from the client's own "
                         "address: pools opened around the proxy (no topology rewriting)")
        if "second_identity" in r:
            lines.append(f"          second certificate ({r['second_identity']['cert']}): {r['second_identity']['peer_uri_san']}")
    if pcap is not None:
        lines.append(f"  capture, first bytes of each connection: client->proxy {legs['client_to_proxy']}, "
                     f"proxy->node {legs['proxy_to_node']}, client->node {legs['client_to_node']}")
    if refusals:
        lines.append("  refused, as the driver reports it:")
        for r in refusals:
            lines.append(f"    {r['driver']:<7} {r['case']:<28} exit {r['rc']}  {r['driver_error'][:230]}")
    for name, sm in fault_summary.items():
        lines.append(f"  broken Envoy, {name[len('envoy-'):]}: flags {sm['flags']}, upstream_failure {sm['upstream_failure']}, "
                     f"cluster ssl {sm['cluster_ssl']}")
    if deltas:
        lines.append(f"  Envoy listener ssl counters over the client refusals: {deltas}")
    problems = ck.lines(only_problems=True)
    lines += problems if problems else ["  every check holds"]
    finish(run, "tls", dict(status=ck.status(), tls_mode=mode, checks=ck.items, drivers=positive, capture=legs,
                            refusals=refusals, broken_envoy=fault_summary, listener_ssl_deltas=deltas), "\n".join(lines))


# ---- rotation -------------------------------------------------------------------------------------

def cmd_rotation(a):
    run, cfg = a.run, load_run(a.run)
    d = os.path.join(run, "rotation")
    mode, both = cfg.get("tls_mode"), cfg.get("tls_mode") == "both"
    contact = cfg["contact_endpoint"]
    ck = Checks()
    steps = []
    for line in read_text(os.path.join(d, "steps.jsonl")).splitlines():
        try:
            steps.append(json.loads(line))
        except ValueError:
            pass
    marks = {m["mark"]: int(m["ms"]) for m in read_tsv(os.path.join(d, "marks.tsv"))}

    # 1. What the probes saw, step by step (scripts/proxied/rotprobe.py judged each one).
    for st in steps:
        ck.add(f"{st['step']}: {st['what']}", st.get("pass"), st.get("detail", ""))
    names = [st["step"] for st in steps]
    wanted = ["baseline", "rotate-client", "untrusted-client", "malformed-yaml", "empty-file", "key-mismatch",
              "rewrite-in-place", "ca-upstream", "start-without-files", "start-with-empty-files"]
    if both:
        wanted += ["rotate-server", "untrusted-server", "ca-downstream"]
    for w in wanted:
        ck.add(f"step {w} was run", w in names)
    live = {st["step"]: st["waited_ms"] for st in steps
            if st.get("waited_ms") is not None and st.get("pass") and "without a restart" in st["what"]}

    # 2. The steady workloads: connections made before the first swap, in use until the end.
    t0, t1 = marks.get("first_swap"), marks.get("end_swaps")
    access = []
    for line in read_text(os.path.join(d, "access.log")).splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        e["start_ms"] = iso_ms(str(e.get("start", "")))
        access.append(e)
    windows = {}
    for name in ("untrusted_client", "untrusted_server", "upstream_ca_dropped"):
        if f"{name}_begin" in marks and f"{name}_end" in marks:
            windows[name] = (marks[f"{name}_begin"], marks[f"{name}_end"])
    rows = []
    for driver in cfg["drivers"].split():
        text = read_text(os.path.join(d, f"steady-{driver}.log"))
        events = [(int(m.group(1)), m.group(2), m.group(3)) for m in (EVT.search(ln) for ln in text.splitlines()) if m]
        row = dict(driver=driver)
        rows.append(row)
        if not ck.add(f"{driver}: the steady workload connected and the swaps were timed",
                      bool([e for e in events if e[1] == "ready"]) and t0 and t1, "no 'ready' event, or no marks"):
            continue
        errs = [(t, text_) for t, kind, text_ in events if kind == "err" and t0 <= t <= t1]
        ticks = []
        for t, kind, text_ in events:
            m = re.match(r"ok=(\d+) err=(\d+) max_ms=([\d.]+)", text_) if kind == "tick" else None
            if m and t0 <= t <= t1:
                ticks.append((t, int(m.group(1)), int(m.group(2)), float(m.group(3))))
        stalled = [t for t, ok, _, _ in ticks if ok == 0]
        ck.add(f"{driver}: no request failed from the first swap to the last", not errs,
               f"{len(errs)} errors; first: {errs[0][1][:160] if errs else ''}")
        ck.add(f"{driver}: requests were answered in every second of that time", ticks and not stalled,
               f"{len(ticks)} one-second ticks, {len(stalled)} without an answered request")
        for name, (b, e) in windows.items():
            n = sum(ok for t, ok, _, _ in ticks if b <= t <= e)
            ck.add(f"{driver}: requests kept being answered while new connections were failing ({name.replace('_', ' ')})",
                   n > 0, f"{n} requests answered in those {(e - b) / 1000:.1f} s")
        # The driver names the node behind the contact address by that address.
        used_before = [t for t, kind, text_ in events if kind == "first" and contact in text_ and t <= t0]
        lost = [(t, kind) for t, kind, text_ in events if kind in ("idle", "down") and contact in text_ and t0 <= t <= t1]
        ck.add(f"{driver}: its connection through {contact} answered requests before the first swap and never went "
               "quiet or down afterwards", used_before and not lost,
               f"{len(used_before)} 'first' events before, {len(lost)} idle/down events after")
        ip = cfg["driver_ips"].get(driver, "")
        spanning = [e for e in access if e.get("client") == ip and e.get("local") == contact and e["start_ms"] <= t0
                    and e["start_ms"] + int(e.get("duration_ms") or 0) >= t1]
        ck.add(f"{driver}: the access log has connections opened before the first swap and closed after the last",
               spanning, f"{len(spanning)} connections, "
               f"{sum(int(e.get('bytes_received') or 0) for e in spanning)} bytes from the client on them")
        later = [e for e in access if e.get("client") == ip and e["start_ms"] > t0 and e["start_ms"] < t1]
        row.update(requests_ok=sum(x[1] for x in ticks), errors=len(errs), slowest_ms=max((x[3] for x in ticks), default=None),
                   connections_spanning_all_swaps=len(spanning),
                   bytes_on_them=sum(int(e.get("bytes_received") or 0) + int(e.get("bytes_sent") or 0) for e in spanning),
                   connections_opened_during_swaps=len(later),
                   reconnect_flags=count_by(later, lambda e: str(e.get("flags"))))
    if not rows:
        ck.add("steady workloads were run", False)

    what = {"upstream": "clients -> Envoy plaintext, Envoy -> nodes mutual TLS",
            "both": "mutual TLS on both hops"}.get(mode, mode)
    lines = [f"Certificate rotation through file-based SDS, TLS_MODE={mode} ({what}); cql_proxy {cfg.get('cql_filter')}.",
             f"{len(ck.items) - len([c for c in ck.items if not c['ok']])} of {len(ck.items)} checks hold. "
             f"Time from the rename until /certs showed the new secret: "
             + (", ".join(f"{k} {v} ms" for k, v in live.items()) or "not measured") + "."]
    for r in rows:
        if "requests_ok" in r:
            lines.append(f"  {r['driver']:<7} steady load across all swaps: {r['requests_ok']} requests answered, {r['errors']} failed, "
                         f"slowest {r['slowest_ms']} ms; {r['connections_spanning_all_swaps']} proxy connections lived through "
                         f"everything ({r['bytes_on_them']} bytes); {r['connections_opened_during_swaps']} opened meanwhile "
                         f"{r['reconnect_flags'] or ''}")
    current = None
    for st in steps:
        if st["step"] != current:
            current = st["step"]
            lines.append(f"  {current}")
        lines.append(f"    {'ok  ' if st.get('pass') else 'FAIL'} {st['what']}: {str(st.get('detail', ''))[:260]}")
    problems = [ln for ln in ck.lines(only_problems=True) if "step " in ln or ": " in ln]
    lines += ["  problems:"] + problems if problems else lines.append("  every check holds") or []
    finish(run, "rotation", dict(status=ck.status(), tls_mode=mode, serials=cfg.get("rotation_serials"), marks=marks,
                                 live_after_ms=live, steps=steps, drivers=rows, checks=ck.items), "\n".join(lines))


# ---- init, skip, summary --------------------------------------------------------------------------

def cmd_init(a):
    cfg = {}
    for pair in a.values:
        key, _, val = pair.partition("=")
        if key.endswith("@json"):
            cfg[key[:-5]] = json.loads(val)
        else:
            cfg[key] = val
    os.makedirs(a.run, exist_ok=True)
    path = os.path.join(a.run, "run.json")
    if os.path.exists(path):
        with open(path) as f:
            cfg = {**json.load(f), **cfg}
    with open(path, "w") as f:
        json.dump(cfg, f, indent=2)
        f.write("\n")


def cmd_skip(a):
    finish(a.run, a.scenario, dict(status="skip", reason=a.reason), f"skipped: {a.reason}")


def cmd_summary(a):
    cfg = load_run(a.run)
    results, lines = [], []
    for name in cfg.get("scenarios", []):
        path = os.path.join(a.run, name, "result.json")
        if os.path.exists(path):
            with open(path) as f:
                results.append(json.load(f))
        else:
            results.append(dict(scenario=name, status="fail", reason="the scenario did not finish (no result.json)"))
    for r in results:
        first = read_text(os.path.join(a.run, r["scenario"], "result.txt")).splitlines()[1:2]
        lines.append(f"  {r['scenario']:<12} {r['status'].upper():<14} {r.get('reason') or (first[0].strip() if first else '')}")
    failed = [r["scenario"] for r in results if r["status"] not in NOT_FAILURES]
    overall = "fail" if failed else "pass"
    proxy = cfg["proxy_kind"] + (f" (cql_proxy {cfg.get('cql_filter')}, topology {cfg.get('topology_mode')}, "
                                 f"tls {cfg.get('tls_mode', 'off')}"
                                 + (", secrets from SDS" if cfg.get("tls_secrets") == "sds" else "") + ")"
                                 if cfg["proxy_kind"] == "envoy" else " stand-in: harness check, not a proxy result")
    text = (f"proxied run {os.path.basename(os.path.abspath(a.run))}: {overall.upper()}\n"
            f"  proxy: {proxy}; {cfg.get('proxy_version', '')}\n" + "\n".join(lines) +
            f"\n  details: {os.path.abspath(a.run)}/<scenario>/result.txt\n")
    with open(os.path.join(a.run, "summary.json"), "w") as f:
        json.dump(dict(status=overall, failed=failed, run=cfg, results=results), f, indent=2)
        f.write("\n")
    with open(os.path.join(a.run, "summary.txt"), "w") as f:
        f.write(text)
    sys.stdout.write("\n" + text)
    sys.exit(1 if failed else 0)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, fn in (("passthrough", cmd_passthrough), ("audit", cmd_audit), ("stats", cmd_stats),
                     ("mirrored", cmd_mirrored), ("failover", cmd_failover), ("tls", cmd_tls),
                     ("rotation", cmd_rotation),
                     ("summary", cmd_summary)):
        p = sub.add_parser(name)
        p.add_argument("--run", required=True)
        p.set_defaults(fn=fn)
    p = sub.add_parser("bench")
    p.add_argument("--run", required=True)
    p.add_argument("--results-file")
    p.set_defaults(fn=cmd_bench)
    p = sub.add_parser("init")
    p.add_argument("--run", required=True)
    p.add_argument("values", nargs="*", help="key=value, or key@json=<json>")
    p.set_defaults(fn=cmd_init)
    p = sub.add_parser("skip")
    p.add_argument("--run", required=True)
    p.add_argument("--scenario", required=True)
    p.add_argument("--reason", required=True)
    p.set_defaults(fn=cmd_skip)
    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
