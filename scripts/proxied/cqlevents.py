#!/usr/bin/env python3
"""Listens for Cassandra's cluster events on one node and prints when each
arrived, for the failover scenario of scripts/proxied.sh: the moment a node is
announced DOWN or UP to registered clients is what tells a driver's own
detection (its connections failed) from one that waited for the event.

  cqlevents.py --host 172.30.42.11 [--port 9042] [--user app_rw --pass app_rw_pw]
               [--tls-ca ca.pem --tls-cert c.pem --tls-key k.pem]

Connects straight to the node (not through the proxy), logs in, sends REGISTER
for STATUS_CHANGE and TOPOLOGY_CHANGE and prints, until it is killed or the
connection ends:

  EVT <epoch ms> registered
  EVT <epoch ms> status DOWN 172.30.42.12:9042
  EVT <epoch ms> topology NEW_NODE 172.30.42.12:9042

Protocol v4, standard library only (the framing is cqlprobe.py's).
"""
import argparse
import os
import ssl
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cqlprobe import Conn, string  # noqa: E402


def evt(text):
    print(f"EVT {int(time.time() * 1000)} {text}", flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, default=9042)
    ap.add_argument("--user", default="app_rw")
    ap.add_argument("--pass", dest="password", default="app_rw_pw")
    ap.add_argument("--tls-ca")
    ap.add_argument("--tls-cert")
    ap.add_argument("--tls-key")
    a = ap.parse_args()
    tls = None
    if a.tls_ca:
        tls = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=a.tls_ca)
        if a.tls_cert:
            tls.load_cert_chain(a.tls_cert, a.tls_key)
    c = Conn(a.host, a.port, 15, tls)
    if not c.handshake(a.user, a.password):
        sys.exit(f"cqlevents: {a.user} could not log in at {a.host}:{a.port}")
    kinds = ["STATUS_CHANGE", "TOPOLOGY_CHANGE"]
    name, _ = c.request("register", struct.pack(">H", len(kinds)) + b"".join(string(k) for k in kinds))
    if name != "ready":
        sys.exit(f"cqlevents: REGISTER answered {name}")
    evt("registered")
    c.sock.settimeout(None)
    try:
        while True:
            _version, _flags, _stream, opcode, length = struct.unpack(">BBhBi", c._read(9))
            body = c._read(length)
            if opcode != 0x0C:
                continue
            # EVENT: <string kind> <string change> <inet: [byte n][n bytes address][int port]>
            pos, out = 0, []
            for _ in range(2):
                n = struct.unpack(">H", body[pos:pos + 2])[0]
                out.append(body[pos + 2:pos + 2 + n].decode())
                pos += 2 + n
            n = body[pos]
            raw = body[pos + 1:pos + 1 + n]
            port = struct.unpack(">i", body[pos + 1 + n:pos + 5 + n])[0]
            addr = ".".join(str(b) for b in raw) if n == 4 else raw.hex()
            evt(f"{'status' if out[0] == 'STATUS_CHANGE' else 'topology'} {out[1]} {addr}:{port}")
    except (ConnectionError, OSError) as e:
        evt(f"closed {type(e).__name__}: {e}")


if __name__ == "__main__":
    main()
