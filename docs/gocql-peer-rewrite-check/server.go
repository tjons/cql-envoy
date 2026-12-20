// A fake three-node Cassandra cluster as a client sees it through the CQL proxy in
// address-per-node mode: each node on a loopback address of its own, one shared port,
// protocol v4. It answers what gocql asks (handshake, system.local, system.peers_v2,
// system.peers, one prepared SELECT) and can push EVENT frames. How the address columns
// of the topology rows are filled is the variable under test (rowMode).
package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// What the address columns carry.
type rowMode struct {
	name string
	// native_address / rpc_address: the advertised (dialable) address. False: the real one,
	// which for the "direct" baseline is made equal to the dialable address.
	direct bool
	// peer (peers rows): advertised address instead of the real internode address.
	peerAdvertised bool
	// broadcast_address (local row): "real", "advertised" (the bound node's advertised
	// address) or "dialed" (the address this connection was accepted on).
	localBroadcast string
}

type node struct {
	idx        int
	hostID     [16]byte
	advertised net.IP // what clients dial (the proxy's per-node address)
	real       net.IP // the node's own address, native and internode; never dialable here
	token      string

	mu        sync.Mutex
	down      bool
	listeners []net.Listener
	conns     map[net.Conn]bool
	executes  int
}

type cluster struct {
	mode  rowMode
	reset bool // a dead node's connections are closed with RST instead of FIN
	port  int
	nodes []*node

	mu         sync.Mutex
	subscriber map[net.Conn]*sync.Mutex // connections that sent REGISTER -> write lock
	firstNode  map[int32]map[int]bool   // bound key -> nodes that executed it
	queries    map[string]int           // statements seen (QUERY and PREPARE)
}

func newCluster(mode rowMode, reset bool) (*cluster, error) {
	c := &cluster{mode: mode, reset: reset, subscriber: map[net.Conn]*sync.Mutex{}, firstNode: map[int32]map[int]bool{},
		queries: map[string]int{}}
	tokens := []string{"-3074457345618258603", "3074457345618258602", "9223372036854775807"}
	for i := 0; i < 3; i++ {
		n := &node{idx: i, advertised: net.IPv4(127, 0, 1, byte(11+i)).To4(), real: net.IPv4(10, 9, 0, byte(11+i)).To4(),
			token: tokens[i], conns: map[net.Conn]bool{}}
		for j := range n.hostID {
			n.hostID[j] = byte(0x10*(i+1) + j)
		}
		c.nodes = append(c.nodes, n)
	}
	// One port on every address.
	for attempt := 0; attempt < 20; attempt++ {
		l, err := net.Listen("tcp4", "127.0.1.11:0")
		if err != nil {
			return nil, err
		}
		c.port = l.Addr().(*net.TCPAddr).Port
		ls := []net.Listener{l}
		ok := true
		for _, a := range []string{"127.0.1.12", "127.0.1.13", "127.0.1.10"} {
			l2, err := net.Listen("tcp4", fmt.Sprintf("%s:%d", a, c.port))
			if err != nil {
				ok = false
				break
			}
			ls = append(ls, l2)
		}
		if !ok {
			for _, l := range ls {
				l.Close()
			}
			continue
		}
		// 127.0.1.10 is a contact alias for node 0.
		owners := []*node{c.nodes[0], c.nodes[1], c.nodes[2], c.nodes[0]}
		for i, l := range ls {
			owners[i].listeners = append(owners[i].listeners, l)
			go c.accept(owners[i], l)
		}
		return c, nil
	}
	return nil, fmt.Errorf("no free port on all loopback addresses")
}

func (c *cluster) accept(n *node, l net.Listener) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		n.mu.Lock()
		if n.down {
			// What the proxy does when the node is unreachable: the per-node address still
			// accepts, the upstream connect fails, the client connection is closed.
			n.mu.Unlock()
			go c.refuse(conn)
			continue
		}
		n.conns[conn] = true
		n.mu.Unlock()
		go c.serve(n, conn)
	}
}

// refuse closes a connection to a dead node the way the cluster is configured to: with a
// reset, or cleanly (FIN) once the client's first frame has arrived, so that the client
// reads EOF rather than a reset caused by unread data.
func (c *cluster) refuse(conn net.Conn) {
	if c.reset {
		conn.(*net.TCPConn).SetLinger(0)
		conn.Close()
		return
	}
	conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	io.Copy(io.Discard, io.LimitReader(conn, 9))
	conn.Close()
}

// kill makes the node unreachable: open connections are closed, new ones are closed on accept.
func (c *cluster) kill(n *node) {
	n.mu.Lock()
	n.down = true
	for conn := range n.conns {
		if c.reset {
			conn.(*net.TCPConn).SetLinger(0)
		}
		conn.Close()
	}
	n.conns = map[net.Conn]bool{}
	n.mu.Unlock()
}

func (c *cluster) revive(n *node) {
	n.mu.Lock()
	n.down = false
	n.mu.Unlock()
}

// ---- wire helpers (protocol v4) ----

type buf struct{ b []byte }

func (w *buf) u8(v byte)      { w.b = append(w.b, v) }
func (w *buf) u16(v int)      { w.b = binary.BigEndian.AppendUint16(w.b, uint16(v)) }
func (w *buf) i32(v int32)    { w.b = binary.BigEndian.AppendUint32(w.b, uint32(v)) }
func (w *buf) str(s string)   { w.u16(len(s)); w.b = append(w.b, s...) }
func (w *buf) bytes(v []byte) { w.i32(int32(len(v))); w.b = append(w.b, v...) }
func (w *buf) null()          { w.i32(-1) }
func (w *buf) text(s string)  { w.bytes([]byte(s)) }
func (w *buf) int(v int32)    { w.i32(4); w.i32(v) }
func (w *buf) textSet(s string) {
	var e buf
	e.i32(1)
	e.bytes([]byte(s))
	w.bytes(e.b)
}

const (
	opError     = 0x00
	opStartup   = 0x01
	opReady     = 0x02
	opOptions   = 0x05
	opSupported = 0x06
	opQuery     = 0x07
	opResult    = 0x08
	opPrepare   = 0x09
	opExecute   = 0x0A
	opRegister  = 0x0B
	opEvent     = 0x0C

	tInt     = 0x09
	tUUID    = 0x0C
	tVarchar = 0x0D
	tInet    = 0x10
	tSet     = 0x22
)

func writeFrame(conn net.Conn, lock *sync.Mutex, stream int16, op byte, body []byte) error {
	h := make([]byte, 9, 9+len(body))
	h[0] = 0x84
	binary.BigEndian.PutUint16(h[2:], uint16(stream))
	h[4] = op
	binary.BigEndian.PutUint32(h[5:], uint32(len(body)))
	lock.Lock()
	defer lock.Unlock()
	_, err := conn.Write(append(h, body...))
	return err
}

type col struct {
	name string
	typ  int // tSet means set<varchar>
}

func rowsHeader(w *buf, keyspace, table string, cols []col, rows int) {
	w.i32(2) // Rows
	w.i32(1) // global tables spec
	w.i32(int32(len(cols)))
	w.str(keyspace)
	w.str(table)
	for _, c := range cols {
		w.str(c.name)
		w.u16(c.typ)
		if c.typ == tSet {
			w.u16(tVarchar)
		}
	}
	w.i32(int32(rows))
}

var schemaVersion = []byte{0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0x4a, 0xaa, 0x8a, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa}

// native address a client is told for node n.
func (c *cluster) native(n *node) net.IP { return n.advertised }

// internode address of node n as the mode presents it in peers rows.
func (c *cluster) peerOf(n *node) net.IP {
	if c.mode.direct || c.mode.peerAdvertised {
		return n.advertised
	}
	return n.real
}

func (c *cluster) localRows(n *node, dialed net.IP, onlySchema bool) []byte {
	var w buf
	if onlySchema {
		rowsHeader(&w, "system", "local", []col{{"schema_version", tUUID}}, 1)
		w.bytes(schemaVersion)
		return w.b
	}
	broadcast := n.real
	switch {
	case c.mode.direct, c.mode.localBroadcast == "advertised":
		broadcast = n.advertised
	case c.mode.localBroadcast == "dialed":
		broadcast = dialed
	}
	rowsHeader(&w, "system", "local", []col{{"key", tVarchar}, {"broadcast_address", tInet}, {"broadcast_port", tInt},
		{"cluster_name", tVarchar}, {"data_center", tVarchar}, {"host_id", tUUID}, {"listen_address", tInet},
		{"partitioner", tVarchar}, {"rack", tVarchar}, {"release_version", tVarchar}, {"rpc_address", tInet},
		{"rpc_port", tInt}, {"schema_version", tUUID}, {"tokens", tSet}}, 1)
	w.text("local")
	w.bytes(broadcast)
	w.int(7000)
	w.text("fake")
	w.text("dc1")
	w.bytes(n.hostID[:])
	// listen_address is not rewritten by the proxy in any mode.
	if c.mode.direct {
		w.bytes(n.advertised)
	} else {
		w.bytes(n.real)
	}
	w.text("org.apache.cassandra.dht.Murmur3Partitioner")
	w.text("rack1")
	w.text("5.0.2")
	w.bytes(c.native(n))
	w.int(int32(c.port))
	w.bytes(schemaVersion)
	w.textSet(n.token)
	return w.b
}

func (c *cluster) peersRows(n *node, v2 bool) []byte {
	var w buf
	if v2 {
		rowsHeader(&w, "system", "peers_v2", []col{{"peer", tInet}, {"peer_port", tInt}, {"data_center", tVarchar},
			{"host_id", tUUID}, {"native_address", tInet}, {"native_port", tInt}, {"preferred_ip", tInet},
			{"preferred_port", tInt}, {"rack", tVarchar}, {"release_version", tVarchar}, {"schema_version", tUUID},
			{"tokens", tSet}}, len(c.nodes)-1)
	} else {
		rowsHeader(&w, "system", "peers", []col{{"peer", tInet}, {"data_center", tVarchar}, {"host_id", tUUID},
			{"preferred_ip", tInet}, {"rack", tVarchar}, {"release_version", tVarchar}, {"rpc_address", tInet},
			{"schema_version", tUUID}, {"tokens", tSet}}, len(c.nodes)-1)
	}
	for _, p := range c.nodes {
		if p == n {
			continue
		}
		w.bytes(c.peerOf(p))
		if v2 {
			w.int(7000)
		}
		w.text("dc1")
		w.bytes(p.hostID[:])
		if v2 {
			w.bytes(c.native(p))
			w.int(int32(c.port))
			w.null()
			w.null()
		} else {
			w.null()
		}
		w.text("rack1")
		w.text("5.0.2")
		if !v2 {
			w.bytes(c.native(p))
		}
		w.bytes(schemaVersion)
		w.textSet(p.token)
	}
	return w.b
}

func emptyRows() []byte {
	var w buf
	w.i32(2)
	w.i32(0)
	w.i32(0)
	w.i32(0)
	return w.b
}

const userQuery = "SELECT v FROM ks.t WHERE id = ?"

func preparedResult(query string) []byte {
	var w buf
	w.i32(4) // Prepared
	id := []byte(fmt.Sprintf("%016x", fnv(query)))
	w.u16(len(id))
	w.b = append(w.b, id...)
	if query == userQuery {
		w.i32(1) // global spec
		w.i32(1) // one bind marker
		w.i32(1) // one partition key column
		w.u16(0)
		w.str("ks")
		w.str("t")
		w.str("id")
		w.u16(tInt)
		w.i32(1) // result metadata: global spec
		w.i32(1)
		w.str("ks")
		w.str("t")
		w.str("v")
		w.u16(tVarchar)
	} else {
		w.i32(0)
		w.i32(0)
		w.i32(0)
		w.i32(0) // result metadata: no columns
		w.i32(0)
	}
	return w.b
}

func fnv(s string) uint64 {
	h := uint64(1469598103934665603)
	for i := 0; i < len(s); i++ {
		h = (h ^ uint64(s[i])) * 1099511628211
	}
	return h
}

func (c *cluster) serve(n *node, conn net.Conn) {
	lock := &sync.Mutex{}
	defer func() {
		conn.Close()
		n.mu.Lock()
		delete(n.conns, conn)
		n.mu.Unlock()
		c.mu.Lock()
		delete(c.subscriber, conn)
		c.mu.Unlock()
	}()
	dialed := conn.LocalAddr().(*net.TCPAddr).IP.To4()
	userID := fmt.Sprintf("%016x", fnv(userQuery))
	hdr := make([]byte, 9)
	for {
		if _, err := io.ReadFull(conn, hdr); err != nil {
			return
		}
		stream := int16(binary.BigEndian.Uint16(hdr[2:]))
		body := make([]byte, binary.BigEndian.Uint32(hdr[5:]))
		if _, err := io.ReadFull(conn, body); err != nil {
			return
		}
		var op byte = opResult
		var out []byte
		switch hdr[4] {
		case opOptions:
			var w buf
			w.u16(2)
			w.str("CQL_VERSION")
			w.u16(1)
			w.str("3.4.7")
			w.str("PROTOCOL_VERSIONS")
			w.u16(2)
			w.str("3/v3")
			w.str("4/v4")
			op, out = opSupported, w.b
		case opStartup:
			op = opReady
		case opRegister:
			c.mu.Lock()
			c.subscriber[conn] = lock
			c.mu.Unlock()
			op = opReady
		case opQuery, opPrepare:
			q := string(body[4 : 4+binary.BigEndian.Uint32(body)])
			c.mu.Lock()
			c.queries[q]++
			c.mu.Unlock()
			if hdr[4] == opPrepare {
				out = preparedResult(q)
				break
			}
			lq := strings.ToLower(q)
			switch {
			case strings.Contains(lq, "system.local"):
				out = c.localRows(n, dialed, strings.Contains(lq, "select schema_version"))
			case strings.Contains(lq, "system.peers_v2"):
				out = c.peersRows(n, true)
			case strings.Contains(lq, "system.peers"):
				out = c.peersRows(n, false)
			default:
				out = emptyRows()
			}
		case opExecute:
			idLen := int(binary.BigEndian.Uint16(body))
			id := string(body[2 : 2+idLen])
			if id != userID {
				out = emptyRows()
				break
			}
			rest := body[2+idLen:] // consistency, flags, [n values]
			var key int32 = -1
			if rest[2]&0x01 != 0 && binary.BigEndian.Uint16(rest[3:]) == 1 {
				key = int32(binary.BigEndian.Uint32(rest[9:]))
			}
			n.mu.Lock()
			n.executes++
			n.mu.Unlock()
			c.mu.Lock()
			if c.firstNode[key] == nil {
				c.firstNode[key] = map[int]bool{}
			}
			c.firstNode[key][n.idx] = true
			c.mu.Unlock()
			var w buf
			rowsHeader(&w, "ks", "t", []col{{"v", tVarchar}}, 1)
			w.text(fmt.Sprintf("node%d", n.idx))
			out = w.b
		default:
			var w buf
			w.i32(0x000A)
			w.str("unsupported by the fake server")
			op, out = opError, w.b
		}
		if err := writeFrame(conn, lock, stream, op, out); err != nil {
			return
		}
	}
}

// event pushes a STATUS_CHANGE or TOPOLOGY_CHANGE to every registered connection and
// returns how many got it.
func (c *cluster) event(kind, change string, addr net.IP) int {
	var w buf
	w.str(kind)
	w.str(change)
	w.u8(byte(len(addr)))
	w.b = append(w.b, addr...)
	w.i32(int32(c.port))
	c.mu.Lock()
	defer c.mu.Unlock()
	sent := 0
	for conn, lock := range c.subscriber {
		if writeFrame(conn, lock, -1, opEvent, w.b) == nil {
			sent++
		}
	}
	return sent
}

// resetCounters clears the per-node execute counts and the key -> node record.
func (c *cluster) resetCounters() {
	c.mu.Lock()
	c.firstNode = map[int32]map[int]bool{}
	c.mu.Unlock()
	for _, n := range c.nodes {
		n.mu.Lock()
		n.executes = 0
		n.mu.Unlock()
	}
}
