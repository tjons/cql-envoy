// Command gocql-workload drives a CQL cluster through a fixed sequence of
// operations to produce protocol fixtures and functional checks for the
// Envoy CQL proxy. It covers every request shape the proxy must understand:
// handshake/auth, DDL + schema agreement, PREPARE/EXECUTE, unprepared QUERY,
// batches (logged, unlogged, counter, oversized -> warning), paging, LWT,
// counters, IN, ALLOW FILTERING, token ranges, SAI, INSERT JSON, tracing and
// the main error classes (syntax, invalid, unauthorized, bad credentials).
//
// Steps that are expected to fail log their error and continue; any
// unexpected failure exits non-zero.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"sort"
	"strings"
	"time"

	gocql "github.com/apache/cassandra-gocql-driver/v2"
	"github.com/apache/cassandra-gocql-driver/v2/lz4"
	"github.com/apache/cassandra-gocql-driver/v2/snappy"
)

var (
	hosts     = flag.String("hosts", "172.30.42.11", "comma-separated contact points")
	proto     = flag.Int("proto", 4, "native protocol version (0 = negotiate)")
	compress  = flag.String("compress", "none", "none | snappy | lz4")
	user      = flag.String("user", "app_rw", "read-write role")
	pass      = flag.String("pass", "app_rw_pw", "read-write role password")
	roUser    = flag.String("ro-user", "app_ro", "read-only role (for the unauthorized step)")
	roPass    = flag.String("ro-pass", "app_ro_pw", "read-only role password")
	scenario  = flag.String("scenario", "full", "full | badcreds | handshake | failover")
	duration  = flag.Int("duration", 600, "failover scenario: seconds to run")
	interval  = flag.Int("interval-ms", 20, "failover scenario: pause between requests")
	verbose   = flag.Bool("v", false, "print query traces")
	driverLog = flag.String("driver-log", "", "print the driver's own log from this level up: error | warn | info | debug (lines \"ERR gocql: ...\")")

	// TLS: off unless -tls-ca is given. gocql verifies the certificate chain
	// always, and with -tls-verify-host also the name: -tls-server-name if set,
	// otherwise the address it dialed (contact point or a discovered peer), so
	// the certificate needs an IP SAN for every such address.
	tlsCA         = flag.String("tls-ca", "", "PEM file with the CA(s) that issued the server certificates; enables TLS")
	tlsCert       = flag.String("tls-cert", "", "PEM client certificate (mutual TLS)")
	tlsKey        = flag.String("tls-key", "", "PEM private key of -tls-cert")
	tlsServerName = flag.String("tls-server-name", "", "name to verify in every server certificate, also sent as SNI (default: the address dialed)")
	tlsVerifyHost = flag.Bool("tls-verify-host", true, "check the server certificate against the address or -tls-server-name")
)

func tlsOptions() *gocql.SslOptions {
	if *tlsCA == "" {
		return nil
	}
	pem, err := os.ReadFile(*tlsCA)
	if err != nil {
		log.Fatalf("FAIL  tls: %v", err)
	}
	cfg := &tls.Config{RootCAs: x509.NewCertPool(), ServerName: *tlsServerName}
	if !cfg.RootCAs.AppendCertsFromPEM(pem) {
		log.Fatalf("FAIL  tls: no certificate in %s", *tlsCA)
	}
	if *tlsCert != "" {
		pair, err := tls.LoadX509KeyPair(*tlsCert, *tlsKey)
		if err != nil {
			log.Fatalf("FAIL  tls: %v", err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	// With EnableHostVerification false gocql sets InsecureSkipVerify, which
	// would skip the chain too; keep the chain check and drop only the name.
	if !*tlsVerifyHost {
		cfg.InsecureSkipVerify = true
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			opts := x509.VerifyOptions{Roots: cfg.RootCAs, Intermediates: x509.NewCertPool()}
			for _, c := range cs.PeerCertificates[1:] {
				opts.Intermediates.AddCert(c)
			}
			_, err := cs.PeerCertificates[0].Verify(opts)
			return err
		}
	}
	return &gocql.SslOptions{Config: cfg, EnableHostVerification: *tlsVerifyHost}
}

// Fixed IDs keep fixtures as reproducible as the protocol allows.
var (
	orderA = mustUUID("11111111-1111-1111-1111-111111111111")
	orderB = mustUUID("22222222-2222-2222-2222-222222222222")
	userID = mustUUID("33333333-3333-3333-3333-333333333333")
)

func mustUUID(s string) gocql.UUID {
	u, err := gocql.ParseUUID(s)
	if err != nil {
		panic(err)
	}
	return u
}

func newCluster(u, p string) *gocql.ClusterConfig {
	c := gocql.NewCluster(strings.Split(*hosts, ",")...)
	c.ProtoVersion = *proto
	c.Keyspace = "testbed"
	c.NumConns = 1
	c.Timeout = 10 * time.Second
	c.ConnectTimeout = 10 * time.Second
	c.Consistency = gocql.LocalQuorum
	c.PoolConfig.HostSelectionPolicy = gocql.TokenAwareHostPolicy(gocql.RoundRobinHostPolicy())
	c.Authenticator = gocql.PasswordAuthenticator{Username: u, Password: p}
	c.SslOpts = tlsOptions()
	// The driver's log shows what it made of a dead node: which error its
	// connections got (a reset, or an end of file) and when it gave up on a host.
	switch *driverLog {
	case "":
	case "error":
		c.Logger = gocql.NewLogger(gocql.LogLevelError)
	case "warn":
		c.Logger = gocql.NewLogger(gocql.LogLevelWarn)
	case "info":
		c.Logger = gocql.NewLogger(gocql.LogLevelInfo)
	case "debug":
		c.Logger = gocql.NewLogger(gocql.LogLevelDebug)
	default:
		log.Fatalf("unknown -driver-log %q", *driverLog)
	}
	switch *compress {
	case "none":
	case "snappy":
		c.Compressor = snappy.SnappyCompressor{}
	case "lz4":
		c.Compressor = lz4.LZ4Compressor{}
	default:
		log.Fatalf("unknown -compress %q", *compress)
	}
	return c
}

type runner struct {
	s      *gocql.Session
	failed bool
}

// must runs a step that is expected to succeed.
func (r *runner) must(name string, f func() error) {
	if err := f(); err != nil {
		log.Printf("FAIL  %-28s %v", name, err)
		r.failed = true
		return
	}
	log.Printf("ok    %s", name)
}

// expectErr runs a step that is expected to fail (error-path fixtures).
func (r *runner) expectErr(name string, f func() error) {
	err := f()
	if err == nil {
		log.Printf("FAIL  %-28s expected an error, got none", name)
		r.failed = true
		return
	}
	log.Printf("ok    %-28s (expected error: %v)", name, err)
}

// logHosts prints the hosts the driver believes it has, in the line the other
// workloads print ("ok    connect (protocol ..., N hosts: [...])"), and per
// host what it would dial (the connect address), what the node reported
// (rpc_address) and its host id. Behind the proxy the connect addresses must
// be the proxy's, with the contact address standing for one node.
func logHosts(s *gocql.Session) {
	hosts := s.GetHosts()
	eps := make([]string, 0, len(hosts))
	for _, h := range hosts {
		eps = append(eps, h.ConnectAddressAndPort())
	}
	sort.Strings(eps)
	version := "negotiated"
	if *proto != 0 {
		version = fmt.Sprintf("v%d", *proto)
	}
	log.Printf("ok    connect (protocol %s, %d hosts: [%s])", version, len(eps), strings.Join(eps, ", "))
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].ConnectAddressAndPort() < hosts[j].ConnectAddressAndPort() })
	for _, h := range hosts {
		log.Printf("      host connectAddress=%s rpc_address=%s host_id=%s", h.ConnectAddressAndPort(), h.RPCAddress(), h.HostID())
	}
}

func main() {
	flag.Parse()
	log.SetFlags(0)

	switch *scenario {
	case "badcreds":
		_, err := newCluster(*user, "definitely-wrong").CreateSession()
		if err == nil {
			log.Fatal("FAIL  bad credentials were accepted")
		}
		log.Printf("ok    bad credentials rejected: %v", err)
		return
	case "handshake":
		s, err := newCluster(*user, *pass).CreateSession()
		if err != nil {
			log.Fatalf("FAIL  connect: %v", err)
		}
		logHosts(s)
		s.Close()
		log.Print("ok    handshake")
		return
	case "failover":
		failover()
		return
	case "full":
	default:
		log.Fatalf("unknown -scenario %q", *scenario)
	}

	s, err := newCluster(*user, *pass).CreateSession()
	if err != nil {
		log.Fatalf("FAIL  connect: %v", err)
	}
	defer s.Close()
	logHosts(s)
	r := &runner{s: s}

	r.schema()
	r.writes()
	r.reads()
	r.batches()
	r.lwtAndCounters()
	r.tracing()
	r.errorPaths()
	r.unauthorized()

	if r.failed {
		os.Exit(1)
	}
	log.Print("workload complete")
}

func (r *runner) exec(stmt string, args ...interface{}) error {
	return r.s.Query(stmt, args...).Exec()
}

func (r *runner) schema() {
	for _, t := range []string{"line_items", "users", "page_views"} {
		t := t
		r.must("drop "+t, func() error { return r.exec("DROP TABLE IF EXISTS " + t) })
	}
	// Composite partition key: the shape partition-key authz must handle.
	r.must("create line_items", func() error {
		return r.exec(`CREATE TABLE line_items (
			tenant_id text, order_id uuid, line int, sku text, qty int,
			PRIMARY KEY ((tenant_id, order_id), line))`)
	})
	r.must("create users", func() error {
		return r.exec(`CREATE TABLE users (id uuid PRIMARY KEY, name text, email text)`)
	})
	r.must("create users SAI index", func() error {
		return r.exec(`CREATE INDEX users_email_idx ON users (email) USING 'sai'`)
	})
	r.must("create page_views", func() error {
		return r.exec(`CREATE TABLE page_views (
			tenant_id text, day date, hits counter, PRIMARY KEY (tenant_id, day))`)
	})
}

func (r *runner) writes() {
	r.must("insert prepared", func() error {
		for i := 1; i <= 25; i++ {
			if err := r.exec(`INSERT INTO line_items (tenant_id, order_id, line, sku, qty) VALUES (?, ?, ?, ?, ?)`,
				"acme", orderA, i, fmt.Sprintf("sku-%d", i), i%5); err != nil {
				return err
			}
		}
		return r.exec(`INSERT INTO line_items (tenant_id, order_id, line, sku, qty) VALUES (?, ?, ?, ?, ?)`,
			"globex", orderB, 1, "sku-g", 7)
	})
	r.must("insert json", func() error {
		return r.exec(`INSERT INTO users JSON ?`,
			fmt.Sprintf(`{"id": "%s", "name": "Ada", "email": "ada@example.com"}`, userID))
	})
	r.must("update prepared", func() error {
		return r.exec(`UPDATE line_items SET qty = ? WHERE tenant_id = ? AND order_id = ? AND line = ?`,
			42, "acme", orderA, 1)
	})
	r.must("delete prepared", func() error {
		return r.exec(`DELETE FROM line_items WHERE tenant_id = ? AND order_id = ? AND line = ?`,
			"acme", orderA, 25)
	})
}

func (r *runner) reads() {
	r.must("select paged (page size 5)", func() error {
		iter := r.s.Query(`SELECT line, sku, qty FROM line_items WHERE tenant_id = ? AND order_id = ?`,
			"acme", orderA).PageSize(5).Iter()
		var line, qty int
		var sku string
		n := 0
		for iter.Scan(&line, &sku, &qty) {
			n++
		}
		if err := iter.Close(); err != nil {
			return err
		}
		if n != 24 {
			return fmt.Errorf("got %d rows, want 24", n)
		}
		return nil
	})
	r.must("select IN on partition key", func() error {
		return r.s.Query(`SELECT * FROM line_items WHERE tenant_id = ? AND order_id IN (?, ?)`,
			"acme", orderA, orderB).Iter().Close()
	})
	r.must("select ALLOW FILTERING scan", func() error {
		return r.s.Query(`SELECT * FROM line_items WHERE qty > ? ALLOW FILTERING`, 3).Iter().Close()
	})
	r.must("select token range", func() error {
		return r.s.Query(`SELECT * FROM line_items WHERE token(tenant_id, order_id) > ? LIMIT 5`,
			int64(-9223372036854775807)).Iter().Close()
	})
	r.must("select via SAI index", func() error {
		return r.s.Query(`SELECT * FROM users WHERE email = ?`, "ada@example.com").Iter().Close()
	})
	r.must("select json", func() error {
		return r.s.Query(`SELECT JSON * FROM users WHERE id = ?`, userID).Iter().Close()
	})
}

func (r *runner) batches() {
	r.must("logged batch", func() error {
		b := r.s.Batch(gocql.LoggedBatch)
		b.Query(`INSERT INTO line_items (tenant_id, order_id, line, sku, qty) VALUES (?, ?, ?, ?, ?)`, "acme", orderB, 1, "b-1", 1)
		b.Query(`INSERT INTO line_items (tenant_id, order_id, line, sku, qty) VALUES (?, ?, ?, ?, ?)`, "acme", orderB, 2, "b-2", 2)
		b.Query(`UPDATE users SET name = ? WHERE id = ?`, "Ada L.", userID)
		return b.Exec()
	})
	r.must("unlogged batch", func() error {
		b := r.s.Batch(gocql.UnloggedBatch)
		b.Query(`INSERT INTO line_items (tenant_id, order_id, line, sku, qty) VALUES (?, ?, ?, ?, ?)`, "acme", orderB, 3, "b-3", 3)
		b.Query(`INSERT INTO line_items (tenant_id, order_id, line, sku, qty) VALUES ('acme', 22222222-2222-2222-2222-222222222222, 4, 'b-4', 4)`)
		return b.Exec()
	})
	// Above batch_size_warn_threshold (5 KiB) and spanning several partitions
	// (Cassandra skips the size check for single-partition batches): the
	// response carries the warning flag.
	r.must("oversized batch (warning)", func() error {
		b := r.s.Batch(gocql.UnloggedBatch)
		pad := strings.Repeat("x", 400)
		for i := 100; i < 120; i++ {
			b.Query(`INSERT INTO line_items (tenant_id, order_id, line, sku, qty) VALUES (?, ?, ?, ?, ?)`,
				fmt.Sprintf("bulk-%d", i), orderA, i, pad, 0)
		}
		return b.Exec()
	})
}

func (r *runner) lwtAndCounters() {
	r.must("LWT insert (applied)", func() error {
		applied, err := r.s.Query(`INSERT INTO users (id, name, email) VALUES (?, ?, ?) IF NOT EXISTS`,
			mustUUID("44444444-4444-4444-4444-444444444444"), "Grace", "grace@example.com").MapScanCAS(map[string]interface{}{})
		if err == nil && !applied {
			err = errors.New("expected applied=true")
		}
		return err
	})
	// Not applied: the response returns the existing row (the "LWT read leak").
	r.must("LWT insert (not applied)", func() error {
		applied, err := r.s.Query(`INSERT INTO users (id, name, email) VALUES (?, ?, ?) IF NOT EXISTS`,
			userID, "Mallory", "m@example.com").MapScanCAS(map[string]interface{}{})
		if err == nil && applied {
			err = errors.New("expected applied=false")
		}
		return err
	})
	r.must("counter update", func() error {
		return r.exec(`UPDATE page_views SET hits = hits + 1 WHERE tenant_id = ? AND day = ?`, "acme", "2026-12-01")
	})
	r.must("counter batch", func() error {
		b := r.s.Batch(gocql.CounterBatch)
		b.Query(`UPDATE page_views SET hits = hits + 2 WHERE tenant_id = ? AND day = ?`, "acme", "2026-12-02")
		b.Query(`UPDATE page_views SET hits = hits + 3 WHERE tenant_id = ? AND day = ?`, "globex", "2026-12-02")
		return b.Exec()
	})
}

func (r *runner) tracing() {
	var w io.Writer = io.Discard
	if *verbose {
		w = os.Stderr
	}
	r.must("traced select", func() error {
		return r.s.Query(`SELECT * FROM users WHERE id = ?`, userID).
			Trace(gocql.NewTraceWriter(r.s, w)).Iter().Close()
	})
}

func (r *runner) errorPaths() {
	// Not a DML prefix, so gocql sends it as an unprepared QUERY -> SyntaxError.
	r.expectErr("syntax error", func() error { return r.exec(`SELEC * FROM users`) })
	r.expectErr("invalid (no such table)", func() error {
		return r.s.Query(`SELECT * FROM no_such_table WHERE id = ?`, userID).Iter().Close()
	})
}

func (r *runner) unauthorized() {
	ro, err := newCluster(*roUser, *roPass).CreateSession()
	if err != nil {
		log.Printf("FAIL  connect as %s: %v", *roUser, err)
		r.failed = true
		return
	}
	defer ro.Close()
	r.must("read as read-only role", func() error {
		return ro.Query(`SELECT * FROM users WHERE id = ?`, userID).Iter().Close()
	})
	r.expectErr("write as read-only role", func() error {
		return ro.Query(`INSERT INTO users (id, name) VALUES (?, ?)`,
			mustUUID("55555555-5555-5555-5555-555555555555"), "Eve").Exec()
	})
}

// failover runs one prepared read after another for -duration seconds and
// reports what the driver sees, for scripts/proxied.sh failover (which kills a
// node meanwhile). Lines are "EVT <epoch ms> <kind> ...":
//
//	ready hosts=<n>                   session connected
//	down <addr> / up <addr>           the driver's view of a host changed
//	removed <addr> / added <addr>     a host left or entered the driver's host list
//	err <ms> <error>                  a request failed after <ms>
//	tick ok=<n> err=<n> max_ms=<x>    once a second
//	first <addr>                      <addr> answered a request, its first or the first in over a second
//	idle <addr> <epoch ms>            <addr> has answered nothing for a second; its last answer was then
//
// gocql has no host-state callback that fires for its own detection, so host
// state is polled every 25 ms from Session.GetHosts. The table
// testbed.failover_probe is created by the harness.
func failover() {
	evt := func(format string, a ...interface{}) {
		log.Printf("EVT %d %s", time.Now().UnixMilli(), fmt.Sprintf(format, a...))
	}
	s, err := newCluster(*user, *pass).CreateSession()
	if err != nil {
		log.Fatalf("FAIL  connect: %v", err)
	}
	defer s.Close()
	evt("ready hosts=%d", len(s.GetHosts()))

	end := time.Now().Add(time.Duration(*duration) * time.Second)
	go func() {
		up := map[string]bool{}
		for _, h := range s.GetHosts() {
			up[h.ConnectAddressAndPort()] = true
		}
		for time.Now().Before(end) {
			present := map[string]bool{}
			for _, h := range s.GetHosts() {
				a, now := h.ConnectAddressAndPort(), h.IsUp()
				present[a] = true
				if was, seen := up[a]; !seen {
					evt("added %s", a)
				} else if was != now {
					if now {
						evt("up %s", a)
					} else {
						evt("down %s", a)
					}
				}
				up[a] = now
			}
			for a := range up {
				if !present[a] {
					evt("removed %s", a)
					delete(up, a)
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
	}()

	ok, errs, maxMs, id := 0, 0, 0.0, 0
	// When each host last answered, so the harness sees when the driver stops
	// using a node and when it uses it again.
	last, idle := map[string]int64{}, map[string]bool{}
	nextTick := time.Now().Add(time.Second)
	for time.Now().Before(end) {
		start := time.Now()
		var v string
		iter := s.Query(`SELECT v FROM failover_probe WHERE id = ?`, id%64).Iter()
		iter.Scan(&v)
		coordinator := iter.Host()
		err := iter.Close()
		ms := float64(time.Since(start).Microseconds()) / 1000
		now := time.Now().UnixMilli()
		if err == nil && coordinator != nil {
			h := coordinator.ConnectAddressAndPort()
			if t, seen := last[h]; !seen || now-t > 1000 {
				evt("first %s", h)
			}
			last[h], idle[h] = now, false
		}
		for h, t := range last {
			if now-t > 1000 && !idle[h] {
				evt("idle %s %d", h, t)
				idle[h] = true
			}
		}
		id++
		if ms > maxMs {
			maxMs = ms
		}
		if err != nil && !errors.Is(err, gocql.ErrNotFound) {
			errs++
			evt("err %.1f %s", ms, strings.ReplaceAll(err.Error(), "\n", " "))
		} else {
			ok++
		}
		if time.Now().After(nextTick) {
			evt("tick ok=%d err=%d max_ms=%.1f", ok, errs, maxMs)
			ok, errs, maxMs = 0, 0, 0
			nextTick = nextTick.Add(time.Second)
		}
		time.Sleep(time.Duration(*interval) * time.Millisecond)
	}
	log.Print("workload complete")
}
