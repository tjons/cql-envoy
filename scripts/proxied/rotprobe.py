#!/usr/bin/env python3
"""Probes for the rotation and discovery scenarios of scripts/proxied.sh.
Each call makes one observation, compares it with what the caller expects and
appends one JSON line to --record: {"step", "what", "pass", "detail", "t_ms", ...}.
Exit status 0 whatever the outcome (the scenario goes on; report.py judges),
2 for a usage error.

  rotprobe.py certs    --admin URL [--want-chain S] [--not-chain S] [--want-ca S] [--not-ca S]
                       [--wait SECONDS]
      Envoy's /certs. Waits until every --want serial is loaded in some TLS
      context and no --not serial is left in any, and records how long that took.
  rotprobe.py stats    --admin URL --name REGEX [--baseline FILE] [--expect NAME=DELTA ...]
      Counters matching REGEX; with --baseline (a file this command wrote before,
      --save FILE) the change since then, compared with the expected changes
      (NAME=+1, NAME=0, NAME=>0).
  rotprobe.py cql      --host H --port P [TLS options] --expect ok|fail [--want-server-serial S]
      (--retry SECONDS: with --expect ok, try again until it works, and record how long that took.)
      A new connection that sends a CQL OPTIONS frame and wants SUPPORTED back:
      the whole path client -> Envoy -> Cassandra works for a connection made now.
      With TLS it also records the serial of the certificate Envoy presented.
  rotprobe.py upstream --host H --port P [TLS options] --expect-serial S
      A new connection through the probe listener, behind which a test TLS server
      (openssl s_server -www) echoes the client certificate it was shown: the
      serial of the certificate Envoy presents upstream right now.
  rotprobe.py hosts    --admin URL --cluster NAME [--present ADDR] [--absent ADDR]
                       [--healthy ADDR] [--unhealthy ADDR] [--wait SECONDS]
      The hosts of a cluster as Envoy has them (/clusters): waits until every
      expectation holds and records how long that took. (The discovery scenario.)
  rotprobe.py note     --pass true|false --detail TEXT
      Records an observation the caller made itself.

TLS options: --tls-ca FILE [--tls-cert FILE --tls-key FILE]; without --tls-ca the
connection is plaintext. Needs the openssl command for `upstream` only.
Standard library only.
"""
import argparse
import json
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.request


def now_ms():
    return int(time.time() * 1000)


def norm(serial):
    return serial.strip().lower().lstrip("0") if serial else ""


def record(a, **fields):
    entry = dict(step=a.step, what=a.what or a.cmd, t_ms=now_ms(), **fields)
    if a.record:
        with open(a.record, "a") as f:
            f.write(json.dumps(entry) + "\n")
    mark = "ok  " if entry.get("pass") else "FAIL"
    print(f"  {mark} {entry['step']}: {entry['what']}: {entry.get('detail', '')}"[:400], file=sys.stderr)


def get(url, timeout=5):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return r.read().decode()


def loaded_serials(admin):
    chain, ca = set(), set()
    for c in json.loads(get(admin + "/certs")).get("certificates", []):
        chain |= {norm(x.get("serial_number")) for x in c.get("cert_chain", [])}
        ca |= {norm(x.get("serial_number")) for x in c.get("ca_cert", [])}
    return chain, ca


def cmd_certs(a):
    want_chain, not_chain = {norm(s) for s in a.want_chain}, {norm(s) for s in a.not_chain}
    want_ca, not_ca = {norm(s) for s in a.want_ca}, {norm(s) for s in a.not_ca}
    start, chain, ca, ok, err = time.time(), set(), set(), False, ""
    while True:
        try:
            chain, ca = loaded_serials(a.admin)
            ok = want_chain <= chain and not (not_chain & chain) and want_ca <= ca and not (not_ca & ca)
            err = ""
        except (OSError, ValueError) as e:
            err = f"{type(e).__name__}: {e}"
        if ok or time.time() - start >= a.wait:
            break
        time.sleep(0.02)
    ms = int((time.time() - start) * 1000)
    detail = (f"certificates {sorted(chain)}, CAs {sorted(ca)}" +
              (f"; as expected after {ms} ms" if ok and a.wait else "") +
              ("" if ok else f"; NOT as expected after {ms} ms (want chain {sorted(want_chain)} without "
                             f"{sorted(not_chain)}, CA {sorted(want_ca)} without {sorted(not_ca)})") +
              (f"; {err}" if err else ""))
    record(a, **{"pass": ok, "detail": detail, "chain": sorted(chain), "ca": sorted(ca), "waited_ms": ms})


def cmd_stats(a):
    values = {}
    for line in get(a.admin + "/stats").splitlines():
        name, _, val = line.partition(": ")
        if re.search(a.name, name) and val.strip().isdigit():
            values[name] = int(val)
    base = {}
    if a.baseline:
        with open(a.baseline) as f:
            base = json.load(f)
    if a.save:
        with open(a.save, "w") as f:
            json.dump(values, f)
    if a.save and not a.baseline and not a.expect:
        return   # only a baseline for a later comparison
    delta = {k: v - base.get(k, 0) for k, v in values.items() if v - base.get(k, 0)}
    ok, problems = True, []
    for exp in a.expect:
        name, _, want = exp.partition("=")
        got = sum(v - base.get(k, 0) for k, v in values.items() if re.search(name, k))
        good = got > 0 if want == ">0" else got == int(want)
        ok = ok and good
        if not good:
            problems.append(f"{name} changed by {got}, want {want}")
    record(a, **{"pass": ok, "detail": f"changed: {delta}" + (f"; {'; '.join(problems)}" if problems else ""),
                 "delta": delta})


def connect(a):
    """A connected socket to --host:--port, TLS if --tls-ca; and the server certificate's serial."""
    sock = socket.create_connection((a.host, a.port), timeout=a.timeout)
    sock.settimeout(a.timeout)
    if not a.tls_ca:
        return sock, None, None
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=a.tls_ca)
    if a.tls_cert:
        ctx.load_cert_chain(a.tls_cert, a.tls_key)
    tls = ctx.wrap_socket(sock, server_hostname=a.host)
    return tls, norm((tls.getpeercert() or {}).get("serialNumber", "")), tls.version()


def cmd_cql(a):
    """With --retry, a connection that should work is tried again until it does (a cluster
    with a health check serves again only after the next check has passed)."""
    start = time.time()
    while True:
        entry = cql_once(a)
        if entry["pass"] or a.expect != "ok" or time.time() - start >= a.retry:
            break
        time.sleep(0.25)
    if a.retry and a.expect == "ok":
        entry["after_ms"] = int((time.time() - start) * 1000)
        entry["detail"] += f"; {entry['after_ms']} ms after the first attempt" if entry["after_ms"] > 300 else ""
    record(a, **entry)


def cql_once(a):
    serial, version, err, reply = None, None, "", b""
    try:
        sock, serial, version = connect(a)
        sock.sendall(bytes([4, 0, 0, 0, 5, 0, 0, 0, 0]))   # v4 OPTIONS, stream 0, empty body
        while len(reply) < 9:
            chunk = sock.recv(4096)
            if not chunk:
                break
            reply += chunk
        sock.close()
    except (OSError, ssl.SSLError) as e:
        err = f"{type(e).__name__}: {e}"
    supported = len(reply) >= 9 and reply[0] == 0x84 and reply[4] == 0x06
    if not supported and not err:
        err = f"connection closed after {len(reply)} bytes" if len(reply) < 9 else f"unexpected reply {reply[:9].hex()}"
    ok = supported == (a.expect == "ok")
    if ok and a.want_server_serial and supported:
        ok = serial == norm(a.want_server_serial)
    detail = ("SUPPORTED received" if supported else f"no CQL reply ({err})") + f"; expected {a.expect}"
    if serial:
        detail += f"; Envoy presented serial {serial} ({version})"
        if a.want_server_serial:
            detail += f", want {norm(a.want_server_serial)}"
    return {"pass": ok, "detail": detail, "works": supported, "server_serial": serial, "error": err}


def cmd_upstream(a):
    seen, protocol, err, body = "", "", "", b""
    try:
        sock, _, _ = connect(a)
        sock.sendall(b"GET / HTTP/1.0\r\n\r\n")
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            body += chunk
        sock.close()
    except (OSError, ssl.SSLError) as e:
        err = f"{type(e).__name__}: {e}"
    text = body.decode(errors="replace")
    m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.S)
    if m:
        out = subprocess.run(["openssl", "x509", "-noout", "-serial"], input=m.group(0).encode(), capture_output=True)
        seen = norm(out.stdout.decode().partition("=")[2])
    pm = re.search(r"Protocol\s*:\s*(\S+)", text)
    protocol = pm.group(1) if pm else ""
    ok = bool(seen) and seen == norm(a.expect_serial)
    detail = (f"the test server was shown client certificate serial {seen} ({protocol})" if seen else
              f"the test server showed no client certificate ({len(body)} bytes; {err})") + f"; want {norm(a.expect_serial)}"
    record(a, **{"pass": ok, "detail": detail, "client_serial": seen, "protocol": protocol, "error": err})


def cluster_hosts(admin, cluster):
    """{address: health flags} of one cluster, from /clusters."""
    hosts = {}
    for line in get(admin + "/clusters").splitlines():
        m = re.match(rf"{re.escape(cluster)}::([0-9a-fA-F.:\[\]]+):\d+::health_flags::(\S+)", line)
        if m:
            hosts[m.group(1)] = m.group(2)
    return hosts


def cmd_hosts(a):
    start, hosts, ok, err = time.time(), {}, False, ""
    while True:
        try:
            hosts = cluster_hosts(a.admin, a.cluster)
            ok = (all(x in hosts for x in a.present) and not any(x in hosts for x in a.absent)
                  and all(hosts.get(x) == "healthy" for x in a.healthy)
                  and all(x in hosts and hosts[x] != "healthy" for x in a.unhealthy))
            err = ""
        except (OSError, ValueError) as e:
            err = f"{type(e).__name__}: {e}"
        if ok or time.time() - start >= a.wait:
            break
        time.sleep(0.02)
    ms = int((time.time() - start) * 1000)
    record(a, **{"pass": ok, "waited_ms": ms, "hosts": hosts,
                 "detail": f"hosts {hosts}; " + (f"as expected after {ms} ms" if ok else f"NOT as expected after {ms} ms")
                 + (f"; {err}" if err else "")})


def cmd_note(a):
    record(a, **{"pass": a.passed == "true", "detail": a.detail})


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p, net=False):
        p.add_argument("--record", help="file to append the JSON line to")
        p.add_argument("--step", required=True, help="which step of the scenario this belongs to")
        p.add_argument("--what", help="one line saying what is being observed")
        if net:
            p.add_argument("--host", required=True)
            p.add_argument("--port", type=int, required=True)
            p.add_argument("--timeout", type=float, default=4.0)
            p.add_argument("--tls-ca")
            p.add_argument("--tls-cert")
            p.add_argument("--tls-key")
        return p

    p = common(sub.add_parser("certs"))
    p.add_argument("--admin", required=True)
    for opt in ("--want-chain", "--not-chain", "--want-ca", "--not-ca"):
        p.add_argument(opt, action="append", default=[])
    p.add_argument("--wait", type=float, default=0)
    p.set_defaults(fn=cmd_certs)
    p = common(sub.add_parser("stats"))
    p.add_argument("--admin", required=True)
    p.add_argument("--name", required=True)
    p.add_argument("--baseline")
    p.add_argument("--save")
    p.add_argument("--expect", action="append", default=[])
    p.set_defaults(fn=cmd_stats)
    p = common(sub.add_parser("cql"), net=True)
    p.add_argument("--expect", choices=["ok", "fail"], required=True)
    p.add_argument("--want-server-serial")
    p.add_argument("--retry", type=float, default=0, help="with --expect ok: keep trying for this many seconds")
    p.set_defaults(fn=cmd_cql)
    p = common(sub.add_parser("upstream"), net=True)
    p.add_argument("--expect-serial", required=True)
    p.set_defaults(fn=cmd_upstream)
    p = common(sub.add_parser("hosts"))
    p.add_argument("--admin", required=True)
    p.add_argument("--cluster", required=True)
    for opt in ("--present", "--absent", "--healthy", "--unhealthy"):
        p.add_argument(opt, action="append", default=[])
    p.add_argument("--wait", type=float, default=0)
    p.set_defaults(fn=cmd_hosts)
    p = common(sub.add_parser("note"))
    p.add_argument("--pass", dest="passed", choices=["true", "false"], required=True)
    p.add_argument("--detail", default="")
    p.set_defaults(fn=cmd_note)
    a = ap.parse_args()
    try:
        a.fn(a)
    except Exception as e:  # noqa: BLE001 - an observation that could not be made is a failed one
        record(a, **{"pass": False, "detail": f"probe failed: {type(e).__name__}: {e}"})


if __name__ == "__main__":
    main()
