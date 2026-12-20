#!/usr/bin/env python3
"""A fixed, driver-free CQL conversation over protocol v4, for checking proxy
counters against a workload whose frames are known exactly.

  cqlprobe.py --host 172.30.42.50 --port 19001 --tag run1

A driver decides for itself how many connections and frames it sends, so its
traffic can only bound the proxy's counters. This sends a fixed list of frames
on three connections and prints, as JSON, what it sent and what came back; the
stats scenario of scripts/proxied.sh compares the delta of the proxy's
cql.<prefix>.* counters with it one to one.

  connection 1 (--user, default app_rw): OPTIONS, STARTUP, AUTH_RESPONSE,
      REGISTER, 2 QUERY, PREPARE, 2 EXECUTE, BATCH, then a QUERY with a syntax
      error and one on a table that does not exist
  connection 2 (--ro-user, default app_ro): STARTUP, AUTH_RESPONSE, a QUERY
      that reads, a QUERY that writes (Cassandra answers Unauthorized)
  connection 3 (--user with a wrong password): STARTUP, AUTH_RESPONSE
      (Cassandra answers Bad_credentials and closes)

Writes go to testbed.proxied_probe (id text PRIMARY KEY, v text), which the
harness creates. --tag is put into the statements as a literal, so they can be
found in Cassandra's audit log. Standard library only.
"""
import argparse
import json
import socket
import ssl
import struct
import sys

OPCODES = {0x00: "error", 0x01: "startup", 0x02: "ready", 0x03: "authenticate", 0x05: "options",
           0x06: "supported", 0x07: "query", 0x08: "result", 0x09: "prepare", 0x0A: "execute",
           0x0B: "register", 0x0C: "event", 0x0D: "batch", 0x0E: "auth_challenge",
           0x0F: "auth_response", 0x10: "auth_success"}
BY_NAME = {v: k for k, v in OPCODES.items()}
# The families of the proxy's error_<family> counters (cql_proxy docs page).
ERROR_FAMILIES = [((0x0000, 0x0000), "server"), ((0x000A, 0x000A), "protocol"), ((0x0100, 0x0100), "bad_credentials"),
                  ((0x1000, 0x1003), "unavailable"), ((0x1100, 0x1100), "timeout"), ((0x1200, 0x1200), "timeout"),
                  ((0x1300, 0x1700), "failure"), ((0x2000, 0x2000), "syntax"), ((0x2100, 0x2100), "unauthorized"),
                  ((0x2200, 0x2400), "invalid"), ((0x2500, 0x2500), "unprepared")]
LOCAL_QUORUM = 0x0006


def error_family(code):
    for (lo, hi), name in ERROR_FAMILIES:
        if lo <= code <= hi:
            return name
    return "other"


def string(s):
    b = s.encode()
    return struct.pack(">H", len(b)) + b


def long_string(s):
    b = s.encode()
    return struct.pack(">i", len(b)) + b


def value(b):
    return struct.pack(">i", len(b)) + b


class Conn:
    """One connection; counts every frame sent and received."""

    def __init__(self, host, port, timeout, tls=None):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        if tls is not None:  # the frames are the same; only the transport differs
            self.sock = tls.wrap_socket(self.sock, server_hostname=host)
        self.stream = 0
        self.sent, self.received, self.errors = {}, {}, {}
        self.transcript = []

    def close(self):
        self.sock.close()

    def _read(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError(f"connection closed after {len(buf)} of {n} bytes")
            buf += chunk
        return buf

    def request(self, opcode_name, body=b"", note=""):
        """Send one frame and return (opcode name, body) of the answer."""
        self.stream += 1
        self.sock.sendall(struct.pack(">BBhBi", 0x04, 0, self.stream, BY_NAME[opcode_name], len(body)) + body)
        self.sent[opcode_name] = self.sent.get(opcode_name, 0) + 1
        while True:
            version, _flags, stream, opcode, length = struct.unpack(">BBhBi", self._read(9))
            payload = self._read(length)
            name = OPCODES.get(opcode, "other")
            self.received[name] = self.received.get(name, 0) + 1
            if version != 0x84:
                raise ConnectionError(f"unexpected response version 0x{version:02x}")
            if stream == self.stream:
                break
            # An EVENT (stream -1) may arrive between a request and its answer.
        detail = name
        if name == "error":
            code = struct.unpack(">i", payload[:4])[0]
            family = error_family(code)
            self.errors[family] = self.errors.get(family, 0) + 1
            detail = f"error 0x{code:04x} ({family})"
        self.transcript.append(f"{opcode_name}{' ' + note if note else ''} -> {detail}")
        return name, payload

    def expect(self, got, want, what):
        if got != want:
            raise RuntimeError(f"{what}: expected {want.upper()}, got {got.upper()} ({self.transcript[-1]})")

    def handshake(self, user, password, options_first=False):
        """Returns True on AUTH_SUCCESS, False on Bad_credentials."""
        if options_first:
            self.expect(self.request("options")[0], "supported", "OPTIONS")
        name, _ = self.request("startup", struct.pack(">H", 1) + string("CQL_VERSION") + string("3.0.0"))
        self.expect(name, "authenticate", "STARTUP (is PasswordAuthenticator on?)")
        token = b"\0" + user.encode() + b"\0" + password.encode()
        name, _ = self.request("auth_response", value(token), note=user)
        return name == "auth_success"

    def query(self, cql, note=""):
        return self.request("query", long_string(cql) + struct.pack(">HB", LOCAL_QUORUM, 0), note=note or cql[:50])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, default=9042)
    ap.add_argument("--tag", default="probe", help="literal put into the statements (letters, digits, - and _)")
    ap.add_argument("--user", default="app_rw")
    ap.add_argument("--pass", dest="password", default="app_rw_pw")
    ap.add_argument("--ro-user", default="app_ro")
    ap.add_argument("--ro-pass", default="app_ro_pw")
    ap.add_argument("--timeout", type=float, default=15.0)
    ap.add_argument("--tls-ca", help="PEM CA file: talk TLS (the proxy terminates it, TLS_MODE=both)")
    ap.add_argument("--tls-cert", help="PEM client certificate")
    ap.add_argument("--tls-key", help="PEM key of --tls-cert")
    a = ap.parse_args()
    tls = None
    if a.tls_ca:
        tls = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=a.tls_ca)
        if a.tls_cert:
            tls.load_cert_chain(a.tls_cert, a.tls_key)
    if not a.tag.replace("-", "").replace("_", "").isalnum():
        sys.exit("cqlprobe: --tag may hold letters, digits, - and _ only")

    conns, failures = [], []

    def check(cond, text):
        if not cond:
            failures.append(text)

    def connect():
        c = Conn(a.host, a.port, a.timeout, tls)
        conns.append(c)
        return c

    try:
        # Connection 1: the read-write role.
        c = connect()
        check(c.handshake(a.user, a.password, options_first=True), f"{a.user} could not log in")
        name, _ = c.request("register", struct.pack(">H", 1) + string("STATUS_CHANGE"))
        c.expect(name, "ready", "REGISTER")
        c.expect(c.query("SELECT cluster_name FROM system.local")[0], "result", "QUERY system.local")
        c.expect(c.query(f"INSERT INTO testbed.proxied_probe (id, v) VALUES ('{a.tag}', 'query')")[0],
                 "result", "QUERY insert")
        name, body = c.request("prepare", long_string("SELECT v FROM testbed.proxied_probe WHERE id = ?"))
        c.expect(name, "result", "PREPARE")
        id_len = struct.unpack(">H", body[4:6])[0]
        prepared_id = body[6:6 + id_len]
        for _ in range(2):
            execute = (struct.pack(">H", id_len) + prepared_id + struct.pack(">HBH", LOCAL_QUORUM, 0x01, 1)
                       + value(a.tag.encode()))
            c.expect(c.request("execute", execute)[0], "result", "EXECUTE")
        batch = struct.pack(">BH", 1, 2)  # unlogged, two statements, no bound values
        for i in (1, 2):
            batch += b"\0" + long_string(
                f"INSERT INTO testbed.proxied_probe (id, v) VALUES ('{a.tag}', 'batch{i}')") + struct.pack(">H", 0)
        batch += struct.pack(">HB", LOCAL_QUORUM, 0)
        c.expect(c.request("batch", batch)[0], "result", "BATCH")
        c.expect(c.query("SELEC 1")[0], "error", "syntax error")
        c.expect(c.query("SELECT * FROM testbed.no_such_table")[0], "error", "missing table")
        c.close()

        # Connection 2: the read-only role may read and may not write.
        c = connect()
        check(c.handshake(a.ro_user, a.ro_pass), f"{a.ro_user} could not log in")
        c.expect(c.query(f"SELECT v FROM testbed.proxied_probe WHERE id = '{a.tag}'")[0], "result", "read as ro")
        name, _ = c.query(f"INSERT INTO testbed.proxied_probe (id, v) VALUES ('{a.tag}', 'ro')")
        check(name == "error" and c.errors.get("unauthorized") == 1,
              f"write as {a.ro_user} was not refused with Unauthorized ({c.transcript[-1]})")
        c.close()

        # Connection 3: a wrong password.
        c = connect()
        check(not c.handshake(a.user, "definitely-wrong") and c.errors.get("bad_credentials") == 1,
              f"a wrong password was not refused with Bad_credentials ({c.transcript[-1]})")
        c.close()
    except (OSError, RuntimeError, struct.error) as e:
        failures.append(f"{type(e).__name__}: {e}")

    def total(field):
        out = {}
        for c in conns:
            for k, v in getattr(c, field).items():
                out[k] = out.get(k, 0) + v
        return out

    print(json.dumps({
        "target": f"{a.host}:{a.port}", "tag": a.tag, "ok": not failures, "failures": failures,
        "connections": len(conns), "protocol_v4_connections": len(conns),
        "auth_success": total("received").get("auth_success", 0),
        "auth_failure": total("errors").get("bad_credentials", 0),
        "requests": total("sent"), "responses": total("received"), "errors": total("errors"),
        "transcript": [c.transcript for c in conns],
    }, indent=2))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
