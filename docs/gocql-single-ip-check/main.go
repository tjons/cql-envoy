package main

import (
	"fmt"
	"net"

	gocql "github.com/apache/cassandra-gocql-driver/v2"
)

func hosts(sameIP bool) []*gocql.HostInfo {
	var out []*gocql.HostInfo
	for i := 1; i <= 3; i++ {
		native := fmt.Sprintf("10.0.0.%d", i)
		port := 9042
		if sameIP {
			native = "192.0.2.10"
			port = 19000 + i
		}
		h, err := gocql.NewTestHostInfoFromRow(map[string]interface{}{
			"peer":           net.ParseIP(fmt.Sprintf("10.0.0.%d", i)),
			"native_address": net.ParseIP(native),
			"native_port":    port,
			"host_id":        gocql.MustRandomUUID(),
			"data_center":    "dc1",
			"rack":           "r1",
			"tokens":         []string{fmt.Sprint(i * 1000)},
		})
		if err != nil {
			panic(err)
		}
		out = append(out, h)
	}
	return out
}

func count(p gocql.HostSelectionPolicy, hs []*gocql.HostInfo) int {
	for _, h := range hs {
		p.AddHost(h)
	}
	seen := map[string]bool{}
	for n := 0; n < 20; n++ {
		it := p.Pick(nil)
		for h := it(); h != nil; h = it() {
			seen[h.Info().HostID()] = true
		}
	}
	return len(seen)
}

func main() {
	for _, same := range []bool{false, true} {
		fmt.Printf("sameIP=%v roundrobin distinct hosts picked: %d of 3\n", same, count(gocql.RoundRobinHostPolicy(), hosts(same)))
		fmt.Printf("sameIP=%v dcaware    distinct hosts picked: %d of 3\n", same, count(gocql.DCAwareRoundRobinPolicy("dc1"), hosts(same)))
		hs := hosts(same)
		fmt.Printf("  connect addrs: %s %s %s\n", hs[0].ConnectAddressAndPort(), hs[1].ConnectAddressAndPort(), hs[2].ConnectAddressAndPort())
		rr := gocql.RoundRobinHostPolicy()
		for _, h := range hs {
			rr.AddHost(h)
		}
		rr.HostDown(hs[1])
		n := 0
		it := rr.Pick(nil)
		for h := it(); h != nil; h = it() {
			n++
		}
		fmt.Printf("  after HostDown(one host): %d hosts left in round robin\n", n)
	}
}
