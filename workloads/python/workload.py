#!/usr/bin/env python3
"""Python-driver workload: drives a CQL cluster through a fixed sequence of
operations to produce protocol fixtures and functional checks for the Envoy
CQL proxy. It mirrors workloads/gocql/main.go step for step: handshake/auth,
USE, DDL + schema agreement, simple (unprepared) and prepared statements,
batches (logged, unlogged, counter, oversized -> warning), paging, LWT,
counters, IN, ALLOW FILTERING, token ranges, SAI, INSERT JSON, tracing and the
main error classes (syntax, invalid, unauthorized, bad credentials).

Driver-specific shapes worth having in fixtures:
  * SimpleStatement parameters are interpolated client-side, so "simple with
    parameters" reaches the wire as a QUERY with literals and no bound values.
  * With --proto 0 the driver starts at its highest known version (a DSE one)
    and steps down on each ProtocolError until the server accepts.

Steps that are expected to fail log their error and continue; any unexpected
failure exits non-zero.
"""
import argparse
import datetime
import logging
import ssl
import sys
import time
import uuid

from cassandra import ConsistencyLevel, InvalidRequest, Unauthorized
from cassandra.auth import PlainTextAuthProvider
from cassandra.cluster import EXEC_PROFILE_DEFAULT, Cluster, ExecutionProfile, NoHostAvailable
from cassandra.policies import DCAwareRoundRobinPolicy, HostStateListener, TokenAwarePolicy
from cassandra.protocol import SyntaxException
from cassandra.query import BatchStatement, BatchType, SimpleStatement

# Fixed IDs keep fixtures as reproducible as the protocol allows.
ORDER_A = uuid.UUID("11111111-1111-1111-1111-111111111111")
ORDER_B = uuid.UUID("22222222-2222-2222-2222-222222222222")
USER_ID = uuid.UUID("33333333-3333-3333-3333-333333333333")

INSERT_LINE = "INSERT INTO line_items (tenant_id, order_id, line, sku, qty) VALUES (?, ?, ?, ?, ?)"

args = None
failed = False


def log(msg):
    print(msg, file=sys.stderr, flush=True)


def new_cluster(user, password):
    profile = ExecutionProfile(
        load_balancing_policy=TokenAwarePolicy(DCAwareRoundRobinPolicy(local_dc=args.dc)),
        consistency_level=ConsistencyLevel.LOCAL_QUORUM,
        serial_consistency_level=ConsistencyLevel.LOCAL_SERIAL,
        request_timeout=10.0,
    )
    kw = dict(
        contact_points=args.hosts.split(","),
        port=args.port,
        auth_provider=PlainTextAuthProvider(username=user, password=password),
        execution_profiles={EXEC_PROFILE_DEFAULT: profile},
        connect_timeout=10.0,
        # False disables compression; a name asks for that algorithm only.
        compression=False if args.compress == "none" else args.compress,
    )
    if args.proto:
        kw["protocol_version"] = args.proto  # explicit version: no downgrade
    if args.tls_ca:
        # The chain is always verified. With --tls-verify-host the driver also
        # checks the name: --tls-server-name if set, otherwise the address of
        # each connection (contact point or discovered peer), so the
        # certificate needs an IP SAN for every such address.
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=args.tls_ca)
        ctx.check_hostname = args.tls_verify_host
        if args.tls_cert:
            ctx.load_cert_chain(args.tls_cert, args.tls_key)
        kw["ssl_context"] = ctx
        if args.tls_server_name:
            kw["ssl_options"] = {"server_hostname": args.tls_server_name}
    return Cluster(**kw)


def must(name, f):
    """Run a step that is expected to succeed."""
    global failed
    try:
        f()
    except Exception as e:  # noqa: BLE001 - every failure is reported the same way
        log(f"FAIL  {name:<28} {type(e).__name__}: {e}")
        failed = True
        return
    log(f"ok    {name}")


def expect_err(name, f, exc):
    """Run a step that is expected to fail (error-path fixtures)."""
    global failed
    try:
        f()
    except exc as e:
        log(f"ok    {name:<28} (expected error: {type(e).__name__}: {str(e)[:100]})")
        return
    except Exception as e:  # noqa: BLE001
        log(f"FAIL  {name:<28} wrong error {type(e).__name__}: {e}")
        failed = True
        return
    log(f"FAIL  {name:<28} expected an error, got none")
    failed = True


class Runner:
    def __init__(self, session):
        self.s = session
        self._prepared = {}

    def prep(self, cql):
        if cql not in self._prepared:
            self._prepared[cql] = self.s.prepare(cql)
        return self._prepared[cql]

    def pexec(self, cql, *values, **kw):
        """Prepared statement: PREPARE once, then EXECUTE."""
        return self.s.execute(self.prep(cql).bind(values), **kw)

    def schema(self):
        # DDL goes out as unprepared QUERY; the driver then waits for schema
        # agreement and refreshes its metadata over the control connection.
        for t in ("line_items", "users", "page_views"):
            must("drop " + t, lambda t=t: self.s.execute("DROP TABLE IF EXISTS " + t))
        # Composite partition key: the shape partition-key authz must handle.
        must("create line_items", lambda: self.s.execute(
            """CREATE TABLE line_items (
                tenant_id text, order_id uuid, line int, sku text, qty int,
                PRIMARY KEY ((tenant_id, order_id), line))"""))
        must("create users", lambda: self.s.execute(
            "CREATE TABLE users (id uuid PRIMARY KEY, name text, email text)"))
        must("create users SAI index", lambda: self.s.execute(
            "CREATE INDEX users_email_idx ON users (email) USING 'sai'"))
        must("create page_views", lambda: self.s.execute(
            """CREATE TABLE page_views (
                tenant_id text, day date, hits counter, PRIMARY KEY (tenant_id, day))"""))

    def writes(self):
        def insert_prepared():
            for i in range(1, 26):
                self.pexec(INSERT_LINE, "acme", ORDER_A, i, f"sku-{i}", i % 5)
            self.pexec(INSERT_LINE, "globex", ORDER_B, 1, "sku-g", 7)
        must("insert prepared", insert_prepared)
        # Simple statements: literals only, and %s parameters (interpolated by
        # the driver before sending, so both are plain QUERY frames).
        must("insert simple (literals)", lambda: self.s.execute(
            "INSERT INTO line_items (tenant_id, order_id, line, sku, qty) "
            "VALUES ('initech', 22222222-2222-2222-2222-222222222222, 1, 'sku-i', 9)"))
        must("insert simple (%s params)", lambda: self.s.execute(
            "INSERT INTO line_items (tenant_id, order_id, line, sku, qty) VALUES (%s, %s, %s, %s, %s)",
            ("initech", ORDER_B, 2, "sku-i2", 8)))
        must("insert json", lambda: self.pexec(
            "INSERT INTO users JSON ?",
            '{"id": "%s", "name": "Ada", "email": "ada@example.com"}' % USER_ID))
        must("update prepared", lambda: self.pexec(
            "UPDATE line_items SET qty = ? WHERE tenant_id = ? AND order_id = ? AND line = ?",
            42, "acme", ORDER_A, 1))
        must("delete prepared", lambda: self.pexec(
            "DELETE FROM line_items WHERE tenant_id = ? AND order_id = ? AND line = ?",
            "acme", ORDER_A, 25))

    def reads(self):
        def paged_prepared():
            bound = self.prep(
                "SELECT line, sku, qty FROM line_items WHERE tenant_id = ? AND order_id = ?").bind(("acme", ORDER_A))
            bound.fetch_size = 5
            n = sum(1 for _ in self.s.execute(bound))
            if n != 24:
                raise RuntimeError(f"got {n} rows, want 24")
        must("select paged (page size 5)", paged_prepared)

        def paged_simple():
            st = SimpleStatement(
                "SELECT line, sku, qty FROM line_items WHERE tenant_id = 'acme' "
                "AND order_id = 11111111-1111-1111-1111-111111111111", fetch_size=10)
            n = sum(1 for _ in self.s.execute(st))
            if n != 24:
                raise RuntimeError(f"got {n} rows, want 24")
        must("select paged simple (page 10)", paged_simple)
        must("select IN on partition key", lambda: list(self.pexec(
            "SELECT * FROM line_items WHERE tenant_id = ? AND order_id IN (?, ?)", "acme", ORDER_A, ORDER_B)))
        must("select ALLOW FILTERING scan", lambda: list(self.pexec(
            "SELECT * FROM line_items WHERE qty > ? ALLOW FILTERING", 3)))
        must("select token range", lambda: list(self.pexec(
            "SELECT * FROM line_items WHERE token(tenant_id, order_id) > ? LIMIT 5", -9223372036854775807)))
        must("select via SAI index", lambda: list(self.pexec(
            "SELECT * FROM users WHERE email = ?", "ada@example.com")))
        must("select json", lambda: list(self.pexec("SELECT JSON * FROM users WHERE id = ?", USER_ID)))

    def batches(self):
        ins = self.prep(INSERT_LINE)

        def logged():
            b = BatchStatement(batch_type=BatchType.LOGGED)
            b.add(ins, ("acme", ORDER_B, 1, "b-1", 1))
            b.add(ins, ("acme", ORDER_B, 2, "b-2", 2))
            b.add(self.prep("UPDATE users SET name = ? WHERE id = ?"), ("Ada L.", USER_ID))
            self.s.execute(b)
        must("logged batch", logged)

        def unlogged():
            b = BatchStatement(batch_type=BatchType.UNLOGGED)
            b.add(ins, ("acme", ORDER_B, 3, "b-3", 3))
            b.add(SimpleStatement(
                "INSERT INTO line_items (tenant_id, order_id, line, sku, qty) "
                "VALUES ('acme', 22222222-2222-2222-2222-222222222222, 4, 'b-4', 4)"))
            self.s.execute(b)
        must("unlogged batch", unlogged)

        # Above batch_size_warn_threshold (5 KiB) and spanning several
        # partitions (Cassandra skips the size check for single-partition
        # batches): the response carries the warning flag.
        def oversized():
            b = BatchStatement(batch_type=BatchType.UNLOGGED)
            pad = "x" * 400
            for i in range(100, 120):
                b.add(ins, (f"bulk-{i}", ORDER_A, i, pad, 0))
            rs = self.s.execute(b)
            # Warnings exist from protocol v4 on.
            if self.s.cluster.protocol_version >= 4 and not rs.response_future.warnings:
                raise RuntimeError("expected a server warning")
        must("oversized batch (warning)", oversized)

    def lwt_and_counters(self):
        lwt = "INSERT INTO users (id, name, email) VALUES (?, ?, ?) IF NOT EXISTS"

        def applied():
            rs = self.pexec(lwt, uuid.UUID("44444444-4444-4444-4444-444444444444"), "Grace", "grace@example.com")
            if not rs.was_applied:
                raise RuntimeError("expected applied=true")
        must("LWT insert (applied)", applied)

        # Not applied: the response returns the existing row (the "LWT read leak").
        def not_applied():
            rs = self.pexec(lwt, USER_ID, "Mallory", "m@example.com")
            if rs.was_applied:
                raise RuntimeError("expected applied=false")
        must("LWT insert (not applied)", not_applied)

        def lwt_update():
            rs = self.pexec("UPDATE users SET name = ? WHERE id = ? IF name = ?", "Ada Lovelace", USER_ID, "Ada L.")
            if not rs.was_applied:
                raise RuntimeError("expected applied=true")
        must("LWT update (IF name = ?)", lwt_update)

        cnt = "UPDATE page_views SET hits = hits + 1 WHERE tenant_id = ? AND day = ?"
        must("counter update", lambda: self.pexec(cnt, "acme", datetime.date(2026, 12, 1)))

        def counter_batch():
            b = BatchStatement(batch_type=BatchType.COUNTER)
            b.add(self.prep("UPDATE page_views SET hits = hits + 2 WHERE tenant_id = ? AND day = ?"),
                  ("acme", datetime.date(2026, 12, 2)))
            b.add(self.prep("UPDATE page_views SET hits = hits + 3 WHERE tenant_id = ? AND day = ?"),
                  ("globex", datetime.date(2026, 12, 2)))
            self.s.execute(b)
        must("counter batch", counter_batch)
        must("counter read", lambda: list(self.pexec(
            "SELECT hits FROM page_views WHERE tenant_id = ? AND day = ?", "acme", datetime.date(2026, 12, 2))))

    def use_keyspace(self):
        # Explicit USE on top of the one sent at connect: the driver runs it on
        # one connection and then replays it on every pooled connection.
        must("USE system", lambda: self.s.set_keyspace("system"))
        must("select local (after USE)", lambda: list(self.s.execute("SELECT cluster_name FROM local")))
        must("USE testbed", lambda: self.s.execute("USE testbed"))

    def tracing(self):
        def traced():
            rs = self.pexec("SELECT * FROM users WHERE id = ?", USER_ID, trace=True)
            list(rs)
            trace = rs.get_query_trace(max_wait_sec=10.0)
            if args.verbose and trace:
                for e in trace.events:
                    log(f"      trace {e.source} {e.description}")
        must("traced select", traced)

    def error_paths(self):
        expect_err("syntax error", lambda: self.s.execute("SELEC * FROM users"), SyntaxException)
        expect_err("invalid (no such table)", lambda: self.s.execute(
            "SELECT * FROM no_such_table WHERE id = %s", (USER_ID,)), InvalidRequest)
        expect_err("invalid on PREPARE", lambda: self.s.prepare(
            "SELECT * FROM no_such_table WHERE id = ?"), InvalidRequest)


def unauthorized():
    global failed
    cluster = new_cluster(args.ro_user, args.ro_pass)
    try:
        ro = cluster.connect("testbed")
    except Exception as e:  # noqa: BLE001
        log(f"FAIL  connect as {args.ro_user}: {e}")
        failed = True
        return
    try:
        must("read as read-only role", lambda: list(ro.execute(
            ro.prepare("SELECT * FROM users WHERE id = ?").bind((USER_ID,)))))
        expect_err("write as read-only role", lambda: ro.execute(
            ro.prepare("INSERT INTO users (id, name) VALUES (?, ?)").bind(
                (uuid.UUID("55555555-5555-5555-5555-555555555555"), "Eve"))), Unauthorized)
    finally:
        cluster.shutdown()


def evt(msg):
    log(f"EVT {int(time.time() * 1000)} {msg}")


class StateLogger(HostStateListener):
    def on_up(self, host):
        evt(f"up {host.endpoint}")

    def on_down(self, host):
        evt(f"down {host.endpoint}")

    def on_add(self, host):
        evt(f"added {host.endpoint}")

    def on_remove(self, host):
        evt(f"removed {host.endpoint}")


def failover(cluster, session):
    """One prepared read after another for --duration seconds, reporting what
    the driver sees, for scripts/proxied.sh failover (which kills a node
    meanwhile). Lines are "EVT <epoch ms> <kind> ...":
      ready hosts=<n>                   session connected
      down <addr> / up <addr>           the driver's view of a host changed
      removed <addr> / added <addr>     a host left or entered the driver's host list
      err <ms> <error>                  a request failed after <ms>
      tick ok=<n> err=<n> max_ms=<x>    once a second
      first <addr>                      <addr> answered a request, its first or the first in over a second
      idle <addr> <epoch ms>            <addr> has answered nothing for a second; its last answer was then
    The table testbed.failover_probe is created by the harness."""
    cluster.register_listener(StateLogger())
    evt(f"ready hosts={len(cluster.metadata.all_hosts())}")
    ps = session.prepare("SELECT v FROM failover_probe WHERE id = ?")
    end = time.time() + args.duration
    ok = errs = i = 0
    max_ms = 0.0
    next_tick = time.time() + 1
    last, idle = {}, set()  # when each host last answered
    while time.time() < end:
        start = time.time()
        try:
            rs = session.execute(ps.bind((i % 64,)))
            ok += 1
            ms = (time.time() - start) * 1000
            now = int(time.time() * 1000)
            host = rs.response_future.coordinator_host
            if host is not None:
                h = str(host.endpoint)
                if now - last.get(h, 0) > 1000:
                    evt(f"first {h}")
                last[h] = now
                idle.discard(h)
        except Exception as e:  # noqa: BLE001 - every failure is an event
            ms = (time.time() - start) * 1000
            errs += 1
            text = " ".join(str(e).split())[:200]
            evt(f"err {ms:.1f} {type(e).__name__}: {text}")
        i += 1
        max_ms = max(max_ms, ms)
        now = int(time.time() * 1000)
        for h, t in last.items():
            if now - t > 1000 and h not in idle:
                evt(f"idle {h} {t}")
                idle.add(h)
        if time.time() > next_tick:
            evt(f"tick ok={ok} err={errs} max_ms={max_ms:.1f}")
            ok = errs = 0
            max_ms = 0.0
            next_tick += 1
        time.sleep(args.interval_ms / 1000)


def main():
    global args
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--hosts", default="172.30.42.11", help="comma-separated contact points")
    ap.add_argument("--port", type=int, default=9042)
    ap.add_argument("--dc", default="dc1", help="local datacenter")
    ap.add_argument("--proto", type=int, default=4, help="native protocol version (0 = driver default negotiation)")
    ap.add_argument("--compress", default="none", choices=["none", "snappy", "lz4"])
    ap.add_argument("--user", default="app_rw")
    ap.add_argument("--pass", dest="password", default="app_rw_pw")
    ap.add_argument("--ro-user", default="app_ro")
    ap.add_argument("--ro-pass", default="app_ro_pw")
    ap.add_argument("--scenario", default="full", choices=["full", "badcreds", "handshake", "failover"])
    ap.add_argument("--duration", type=int, default=600, help="failover scenario: seconds to run")
    ap.add_argument("--interval-ms", type=int, default=20, help="failover scenario: pause between requests")
    ap.add_argument("-v", "--verbose", action="store_true", help="driver debug log and query traces")
    ap.add_argument("--tls-ca", help="PEM file with the CA(s) that issued the server certificates; enables TLS")
    ap.add_argument("--tls-cert", help="PEM client certificate (mutual TLS)")
    ap.add_argument("--tls-key", help="PEM private key of --tls-cert")
    ap.add_argument("--tls-server-name", help="name to verify in every server certificate, also sent as SNI "
                                              "(default: the address of the connection)")
    ap.add_argument("--tls-verify-host", default="true", choices=["true", "false"],
                    help="check the server certificate against the address or --tls-server-name")
    args = ap.parse_args()
    args.tls_verify_host = args.tls_verify_host == "true"
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.ERROR,
                        format="      %(name)s %(levelname)s %(message)s")
    if not args.verbose:
        # Expected failures (bad credentials, downgrade) are reported by the steps.
        logging.getLogger("cassandra").setLevel(logging.CRITICAL)

    if args.scenario == "badcreds":
        cluster = new_cluster(args.user, "definitely-wrong")
        try:
            cluster.connect("testbed")
        except NoHostAvailable as e:
            log(f"ok    bad credentials rejected: {str(e)[:200]}")
            return 0
        finally:
            cluster.shutdown()
        log("FAIL  bad credentials were accepted")
        return 1

    cluster = new_cluster(args.user, args.password)
    try:
        session = cluster.connect("testbed")
    except Exception as e:  # noqa: BLE001
        log(f"FAIL  connect: {type(e).__name__}: {e}")
        cluster.shutdown()
        return 1
    log(f"ok    connect (protocol v{cluster.protocol_version}, "
        f"{len(cluster.metadata.all_hosts())} hosts: "
        f"{sorted(str(h.endpoint) for h in cluster.metadata.all_hosts())})")
    try:
        if args.scenario == "handshake":
            log("ok    handshake")
            return 0
        if args.scenario == "failover":
            failover(cluster, session)
            log("workload complete")
            return 0
        r = Runner(session)
        r.schema()
        r.writes()
        r.reads()
        r.batches()
        r.lwt_and_counters()
        r.tracing()
        r.error_paths()
        r.use_keyspace()
        unauthorized()
    finally:
        cluster.shutdown()
    if failed:
        return 1
    log("workload complete")
    return 0


if __name__ == "__main__":
    sys.exit(main())
