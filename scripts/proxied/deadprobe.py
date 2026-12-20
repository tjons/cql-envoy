#!/usr/bin/env python3
"""Connects to one address again and again and prints how each attempt ended,
for the failover scenario of scripts/proxied.sh: what a client gets that
connects to the proxy address of a node that has just died. Drivers act on the
difference between a reset and an orderly close.

  deadprobe.py --host 172.30.42.52 --port 9042 [--duration 60] [--interval-ms 100]
               [--tls-ca ca.pem --tls-cert c.pem --tls-key k.pem]

Each attempt opens a connection, sends a CQL OPTIONS frame (v4) and waits for
the answer. One line per attempt:

  EVT <epoch ms at start> connect <outcome> <ms it took> <detail>

  reply     SUPPORTED came back: the node behind the address answers
  reset     the connection was reset (RST): at connect, on send or on receive
  refused   the connect itself was refused (RST to the SYN: nothing listens)
  closed    an orderly close (FIN) before any answer
  timeout   nothing within --timeout seconds
  other     anything else; the detail says what

With TLS the handshake comes first; a reset or an end of file in it is reported
the same way (reset / closed). Standard library only.
"""
import argparse
import errno
import socket
import ssl
import sys
import time


def attempt(a, ctx):
    start = time.time()
    outcome, detail = "other", ""
    sock = None
    try:
        sock = socket.create_connection((a.host, a.port), timeout=a.timeout)
        sock.settimeout(a.timeout)
        if ctx is not None:
            sock = ctx.wrap_socket(sock, server_hostname=a.host)
        sock.sendall(bytes([4, 0, 0, 0, 5, 0, 0, 0, 0]))
        data = sock.recv(9)
        if len(data) >= 5 and data[0] == 0x84:
            outcome = "reply"
        elif not data:
            outcome, detail = "closed", "end of file before any answer"
        else:
            detail = f"unexpected bytes {data.hex()}"
    except ConnectionRefusedError as e:
        outcome, detail = "refused", str(e)
    except (ConnectionResetError, BrokenPipeError) as e:
        outcome, detail = "reset", f"{type(e).__name__}: {e}"
    except ssl.SSLEOFError as e:
        outcome, detail = "closed", f"end of file in the TLS handshake: {e}"
    except (socket.timeout, TimeoutError) as e:
        outcome, detail = "timeout", str(e)
    except OSError as e:
        if e.errno == errno.ECONNRESET:
            outcome = "reset"
        detail = f"{type(e).__name__}: {e}"
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    print(f"EVT {int(start * 1000)} connect {outcome} {(time.time() - start) * 1000:.0f} {detail}".rstrip(), flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, default=9042)
    ap.add_argument("--duration", type=float, default=60)
    ap.add_argument("--interval-ms", type=int, default=100)
    ap.add_argument("--timeout", type=float, default=3.0)
    ap.add_argument("--tls-ca")
    ap.add_argument("--tls-cert")
    ap.add_argument("--tls-key")
    a = ap.parse_args()
    ctx = None
    if a.tls_ca:
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=a.tls_ca)
        if a.tls_cert:
            ctx.load_cert_chain(a.tls_cert, a.tls_key)
    end = time.time() + a.duration
    while time.time() < end:
        attempt(a, ctx)
        time.sleep(a.interval_ms / 1000)
    return 0


if __name__ == "__main__":
    sys.exit(main())
