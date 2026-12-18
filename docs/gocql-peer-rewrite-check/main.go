// What must a proxy put in `peer` and `broadcast_address` for gocql to notice a dead node
// by itself? Runs a real gocql session (the module version in go.mod) against the fake
// cluster in server.go, once per candidate rewrite and contact style, and reports what
// gocql did: ring contents, token-aware routing, ring refresh, event matching, and how
// long it took to mark a killed node down.
//
//	go run . [-v] [-mode name] [-contact node|alias]
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	gocql "github.com/apache/cassandra-gocql-driver/v2"
)

var modes = []rowMode{
	// What gocql sees connected directly: native, internode and listen address are one.
	{name: "direct", direct: true},
	// The proxy today: native address advertised, peer and broadcast_address real.
	{name: "peer-kept", localBroadcast: "real"},
	// Candidate (a): peer -> advertised address; the local row untouched.
	{name: "peer-advertised", peerAdvertised: true, localBroadcast: "real"},
	// Candidate (b1): plus broadcast_address of the local row -> the bound node's advertised address.
	{name: "peer+local-advertised", peerAdvertised: true, localBroadcast: "advertised"},
	// Candidate (b2): plus broadcast_address of the local row -> the address the client dialed.
	{name: "peer+local-dialed", peerAdvertised: true, localBroadcast: "dialed"},
}

type hostEvent struct {
	at   time.Time
	kind string // up, down, new, removed
	id   string
	addr string
}

type recorder struct {
	mu     sync.Mutex
	events []hostEvent
}

func (r *recorder) add(kind string, h *gocql.HostInfo) {
	r.mu.Lock()
	r.events = append(r.events, hostEvent{time.Now(), kind, h.HostID(), h.ConnectAddress().String()})
	r.mu.Unlock()
}
func (r *recorder) OnHostUp(e gocql.HostUpEvent)           { r.add("up", e.Host) }
func (r *recorder) OnHostDown(e gocql.HostDownEvent)       { r.add("down", e.Host) }
func (r *recorder) OnNewHost(e gocql.NewHostEvent)         { r.add("new", e.Host) }
func (r *recorder) OnRemovedHost(e gocql.RemovedHostEvent) { r.add("removed", e.Host) }

// waitFor returns how long after `since` an event of `kind` for host `id` was recorded.
func (r *recorder) waitFor(kind, id string, since time.Time, limit time.Duration) (time.Duration, bool) {
	deadline := since.Add(limit)
	for {
		r.mu.Lock()
		for _, e := range r.events {
			if e.kind == kind && e.id == id && !e.at.Before(since) {
				r.mu.Unlock()
				return e.at.Sub(since), true
			}
		}
		r.mu.Unlock()
		if time.Now().After(deadline) {
			return 0, false
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// count returns the events of the given kinds recorded since `since`.
func (r *recorder) count(since time.Time, kinds ...string) (n int, what []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.events {
		for _, k := range kinds {
			if e.kind == k && !e.at.Before(since) {
				n++
				what = append(what, k+" "+e.addr)
			}
		}
	}
	return
}

func uuidString(b [16]byte) string {
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

type result struct {
	mode, contact string
	lines         []string
	// Headline facts, for the summary table.
	tokenHosts                  int
	refreshStable               bool
	downEvtAdv, downEvtReal     string
	killOther, killControl      string
	farewell                    string
	upEvtAdv, upEvtReal         string
	failedRequests, sentRequest int
}

func (r *result) logf(format string, a ...interface{}) {
	r.lines = append(r.lines, fmt.Sprintf(format, a...))
}

func ms(d time.Duration, ok bool) string {
	if !ok {
		return "never"
	}
	return fmt.Sprintf("%d ms", d.Milliseconds())
}

func ringString(s *gocql.Session) string {
	var out []string
	for _, h := range s.GetHosts() {
		state := "down"
		if h.IsUp() {
			state = "up"
		}
		out = append(out, fmt.Sprintf("%s(connect=%s peer=%v broadcast=%v %s)", h.HostID()[:2], h.ConnectAddress(),
			h.Peer(), h.BroadcastAddress(), state))
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

// tokenAware runs keyed queries and reports how many nodes served them and how many keys
// were served by more than one node (0 when routing follows the token ring).
func tokenAware(c *cluster, s *gocql.Session) (nodes, spread, failed int) {
	c.resetCounters()
	for round := 0; round < 2; round++ {
		for key := 0; key < 150; key++ {
			var v string
			if err := s.Query(userQuery, key).Scan(&v); err != nil {
				failed++
			}
		}
	}
	for _, n := range c.nodes {
		n.mu.Lock()
		if n.executes > 0 {
			nodes++
		}
		n.mu.Unlock()
	}
	c.mu.Lock()
	for _, served := range c.firstNode {
		if len(served) > 1 {
			spread++
		}
	}
	c.mu.Unlock()
	return
}

// eventMatch sends DOWN then UP for node n with the given address and reports whether
// gocql applied them to that host.
func eventMatch(c *cluster, rec *recorder, n *node, addr net.IP) string {
	id := uuidString(n.hostID)
	t := time.Now()
	if c.event("STATUS_CHANGE", "DOWN", addr) == 0 {
		return "no registered connection"
	}
	d, ok := rec.waitFor("down", id, t, 2500*time.Millisecond)
	if !ok {
		// Send UP anyway so a late effect cannot leak into the next step.
		c.event("STATUS_CHANGE", "UP", addr)
		time.Sleep(2500 * time.Millisecond)
		return "DOWN ignored"
	}
	t2 := time.Now()
	c.event("STATUS_CHANGE", "UP", addr)
	// gocql sleeps 10 s before acting on UP for any Cassandra version whose minor is below 2
	// (cassVersion.nodeUpDelay), which includes 5.0.
	u, ok2 := rec.waitFor("up", id, t2, 12*time.Second)
	return fmt.Sprintf("DOWN applied after %s, UP after %s", ms(d, ok), ms(u, ok2))
}

func run(mode rowMode, contact string, farewell string, reset, verbose bool) (*result, error) {
	res := &result{mode: mode.name, contact: contact}
	c, err := newCluster(mode, reset)
	if err != nil {
		return nil, err
	}
	contactAddr := "127.0.1.11" // node 0's own advertised address
	if contact == "alias" {
		contactAddr = "127.0.1.10" // a separate contact address that reaches node 0
	}
	rec := &recorder{}
	cfg := gocql.NewCluster(contactAddr)
	cfg.Port = c.port
	cfg.ProtoVersion = 4
	cfg.NumConns = 1
	cfg.Timeout = 2 * time.Second
	cfg.ConnectTimeout = 2 * time.Second
	cfg.PoolConfig.HostSelectionPolicy = gocql.TokenAwareHostPolicy(gocql.RoundRobinHostPolicy())
	cfg.Metadata.HostListener.HostStateChangeListener = rec
	cfg.Metadata.HostListener.TopologyChangeListener = rec
	if verbose {
		cfg.Logger = gocql.NewLogger(gocql.LogLevelInfo)
	}
	s, err := cfg.CreateSession()
	if err != nil {
		return nil, fmt.Errorf("create session: %w", err)
	}
	defer s.Close()
	time.Sleep(300 * time.Millisecond)
	res.logf("ring after init: %s", ringString(s))

	// Token-aware routing.
	nodes, spread, failed := tokenAware(c, s)
	res.tokenHosts = nodes
	res.logf("token-aware: 300 keyed queries served by %d nodes, %d keys served by more than one node, %d failed",
		nodes, spread, failed)

	// Ring refresh: does every host keep its identity?
	t := time.Now()
	c.event("TOPOLOGY_CHANGE", "NEW_NODE", c.nodes[2].advertised)
	time.Sleep(2500 * time.Millisecond)
	n, what := rec.count(t, "new", "removed")
	res.refreshStable = n == 0
	res.logf("ring refresh (triggered by a topology event): %d hosts removed or re-added %v", n, what)

	// STATUS_CHANGE matching for a node that is not the control node.
	res.downEvtAdv = eventMatch(c, rec, c.nodes[2], c.nodes[2].advertised)
	res.logf("STATUS_CHANGE with the advertised address %s: %s", c.nodes[2].advertised, res.downEvtAdv)
	if !mode.direct {
		res.downEvtReal = eventMatch(c, rec, c.nodes[2], c.nodes[2].real)
		res.logf("STATUS_CHANGE with the node's real address %s: %s", c.nodes[2].real, res.downEvtReal)
	}

	// A steady load for the kills, as in the VM failover scenario.
	ctx, stop := context.WithCancel(context.Background())
	var loadWG sync.WaitGroup
	var loadMu sync.Mutex
	loadWG.Add(1)
	go func() {
		defer loadWG.Done()
		for key := 0; ctx.Err() == nil; key++ {
			var v string
			err := s.Query(userQuery, key%150).Scan(&v)
			loadMu.Lock()
			res.sentRequest++
			if err != nil {
				res.failedRequests++
			}
			loadMu.Unlock()
			time.Sleep(2 * time.Millisecond)
		}
	}()

	// Kill a node that is not the control node. No event is sent: Cassandra's own DOWN
	// event arrives only when gossip convicts the node, many seconds later.
	other := c.nodes[1]
	t = time.Now()
	c.kill(other)
	d, ok := rec.waitFor("down", uuidString(other.hostID), t, 4*time.Second)
	res.killOther = ms(d, ok)
	res.logf("kill node 1 (not the control node), no event: marked down after %s", res.killOther)
	res.logf("ring: %s", ringString(s))

	// Bring it back and see what marks it up.
	c.revive(other)
	if !ok {
		// Never marked down: the pool refills by itself on the next pick.
		time.Sleep(500 * time.Millisecond)
		res.upEvtAdv, res.upEvtReal = "n/a (never down)", "n/a (never down)"
	} else {
		t = time.Now()
		c.event("STATUS_CHANGE", "UP", other.advertised)
		u, okUp := rec.waitFor("up", uuidString(other.hostID), t, 12*time.Second)
		res.upEvtAdv = ms(u, okUp)
		res.logf("node 1 back, UP event with the advertised address: marked up after %s", res.upEvtAdv)
		if !okUp && !mode.direct {
			t = time.Now()
			c.event("STATUS_CHANGE", "UP", other.real)
			u, okUp = rec.waitFor("up", uuidString(other.hostID), t, 12*time.Second)
			res.upEvtReal = ms(u, okUp)
			res.logf("node 1 back, UP event with the real address: marked up after %s", res.upEvtReal)
		}
		if !okUp {
			res.logf("node 1 stays down until gocql's ReconnectInterval (60 s) retries it")
		}
	}

	// Kill the control node (the contact point), as the VM scenario did.
	control := c.nodes[0]
	t = time.Now()
	if farewell != "" {
		// The proxy writes a DOWN event on the control connection before closing it.
		addr := control.advertised
		if farewell == "real" {
			addr = control.real
		} else if farewell == "dialed" {
			addr = net.ParseIP(contactAddr).To4()
		}
		c.event("STATUS_CHANGE", "DOWN", addr)
	}
	c.kill(control)
	d, ok = rec.waitFor("down", uuidString(control.hostID), t, 4*time.Second)
	res.killControl = ms(d, ok)
	if farewell != "" {
		res.farewell = farewell
	}
	res.logf("kill node 0 (control node, contact %s), farewell event %q: marked down after %s", contactAddr, farewell,
		res.killControl)
	time.Sleep(2500 * time.Millisecond) // control connection moves, ring refreshes
	n, what = rec.count(t, "new", "removed")
	res.logf("after the control connection moved: %d hosts removed or re-added %v", n, what)
	res.logf("ring: %s", ringString(s))

	stop()
	loadWG.Wait()
	// Node 0's keys now fall back to the other two, so keys are no longer pinned to one node.
	nodes, _, failed = tokenAware(c, s)
	res.logf("with node 0 dead: 300 keyed queries served by %d nodes, %d failed", nodes, failed)
	res.logf("load during the kills: %d requests, %d failed", res.sentRequest, res.failedRequests)
	c.mu.Lock()
	var qs []string
	for q := range c.queries {
		if strings.Contains(strings.ToLower(q), "peer") || strings.Contains(strings.ToLower(q), "local") {
			qs = append(qs, q)
		}
	}
	c.mu.Unlock()
	sort.Strings(qs)
	res.logf("topology statements gocql sent: %q", qs)
	return res, nil
}

func main() {
	verbose := flag.Bool("v", false, "gocql info logging")
	only := flag.String("mode", "", "run one row mode")
	onlyContact := flag.String("contact", "", "node or alias")
	farewell := flag.String("farewell", "", "DOWN event written on the control connection before it is closed: advertised, real or dialed")
	reset := flag.Bool("reset", false, "close a dead node's connections with RST instead of FIN")
	flag.Parse()

	var results []*result
	for _, m := range modes {
		if *only != "" && m.name != *only {
			continue
		}
		for _, contact := range []string{"node", "alias"} {
			if *onlyContact != "" && contact != *onlyContact {
				continue
			}
			r, err := run(m, contact, *farewell, *reset, *verbose)
			if err != nil {
				fmt.Fprintf(os.Stderr, "%s/%s: %v\n", m.name, contact, err)
				os.Exit(1)
			}
			fmt.Printf("== rows: %s, contact point: %s, dead node closes with %s\n", r.mode, r.contact,
				map[bool]string{false: "FIN", true: "RST"}[*reset])
			for _, l := range r.lines {
				fmt.Println("   " + l)
			}
			results = append(results, r)
		}
	}
	fmt.Println()
	fmt.Printf("%-22s %-7s %-6s %-8s %-46s %-46s %-12s %-12s %-9s\n", "rows", "contact", "hosts", "refresh", "event, advertised addr",
		"event, real addr", "kill other", "kill control", "up event")
	for _, r := range results {
		stable := "stable"
		if !r.refreshStable {
			stable = "CHURN"
		}
		fmt.Printf("%-22s %-7s %-6d %-8s %-46s %-46s %-12s %-12s %-9s\n", r.mode, r.contact, r.tokenHosts, stable, r.downEvtAdv,
			r.downEvtReal, r.killOther, r.killControl, r.upEvtAdv)
	}
}
