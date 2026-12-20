#!/usr/bin/env bash
# Run test scenarios through a proxy in front of the test bed, and compare with
# a direct connection.
#
#   scripts/proxied.sh <scenario>...        one proxy start for all of them
#   scripts/proxied.sh all                  passthrough audit stats mirrored bench failover
#                                           (and tls, when TLS_MODE is not off; and rotation,
#                                           when TLS_SECRETS=sds)
#
#   passthrough  every driver workload (gocql, python, java, node; each protocol
#                version and compression it supports) direct and through the
#                contact port; the workloads' own ok/FAIL lines are compared
#                step by step
#   audit        Cassandra's audit log shows the client's role and the proxy's
#                address, and Cassandra still refuses what a role may not do
#   stats        the proxy's cql.<prefix>.* counters against a scripted
#                conversation (exact) and against driver workloads (bounds)
#   mirrored     which proxy addresses each driver connected to and how many
#                connections each got (access log), and the host list the
#                driver believes it has; says "not rewritten yet" while the
#                drivers still learn the real addresses. With rewriting on it
#                passes when every login went through the proxy, each client's
#                contact connections reached one node, and the only per-node
#                address a driver did not dial is that node's (a driver knows
#                its contact node by the contact address, PLAN 4.4)
#   bench        cassandra-stress direct and proxied, interleaved, against the
#                PLAN 6.1 budget, with the proxy's CPU time
#   failover     one node killed under load, direct and proxied: when requests stop
#                going to it and how many fail, then when each driver marks it down
#                (and on which signal: its own connections, or Cassandra's DOWN event,
#                timed by a listener on a surviving node), marks it up and uses it again
#   requestlog   (REQUEST_LOG=json, with the filter) cql_proxy's per-request access
#                log against what was sent: the scripted conversation on every
#                listener entry by entry (opcodes and counts, roles only after
#                AUTH_SUCCESS, error codes, consistency, prepared ids, durations),
#                the driver workloads (driver name and version, roles, the refused
#                write, the wrong password), the connection lines of tcp_proxy with
#                the filter's metadata, and that no line holds a password, a bound
#                value or statement text
#   discovery    (DISCOVERY=eds) under a steady read load from every driver, the
#                endpoints file is replaced by rename: one node removed, added
#                again, marked UNHEALTHY, healthy again, and an invalid set (two
#                nodes with one host id). Recorded: when Envoy's cluster follows,
#                when each driver drops and regains the host and whether that came
#                with the proxy's own event, and that the invalid set is rejected
#   tls          transparent mTLS (PLAN 4.7), for the TLS_MODE of the run: every
#                driver workload direct (mTLS to the node) and through the proxy;
#                the audit log still shows the client's role, with the proxy as
#                source; a packet capture shows which legs are TLS; in "both"
#                the access log shows each client certificate's SPIFFE ID; and
#                what must be refused is refused: a client with no certificate,
#                one from another CA, a plaintext client (Envoy, "both"); Envoy
#                with no certificate or an untrusted one (Cassandra); a node
#                with another node's certificate (Envoy). The last three run
#                against a second, deliberately broken Envoy at TLS_FAULT_IP.
#   rotation     certificate rotation through file-based SDS (TLS_SECRETS=sds), for
#                the TLS_MODE of the run, under a steady read load from every driver:
#                Envoy's client certificate, its server certificate ("both") and the
#                CA bundles are replaced the way a deploy hook does it (new file,
#                renamed over the old). Checked: Envoy loads the new secret without a
#                restart (/certs, sds.* counters); connections made afterwards use it
#                (a test TLS server behind an extra listener shows the client
#                certificate Envoy presents; a fresh handshake shows its server
#                certificate); connections made before stay up and keep answering; a
#                certificate the peer does not trust breaks new connections only, and
#                putting a good one back repairs them; a malformed secret file is
#                rejected and the previous secret stays in use; and what an Envoy
#                does that is started before its secret files are there.
#
# Needs the test bed up and initialised (README quick start), docker, python3,
# curl, and go when gocql is among DRIVERS. Uses no sudo. It always stops the
# proxy and every client container it started, and restarts a node it killed.
# It leaves behind what the workloads and bench.sh always left: their tables
# in keyspace testbed and cassandra-stress's keyspace1.
#
# The proxy
#   PROXY_KIND=envoy (default)
#     ENVOY_BIN     the binary under test. Default /srv/envoy-build/envoy-contrib,
#                   where the build VM has it after
#                     envoy-build run 'cp -L bazel-bin/contrib/exe/envoy-static /build/envoy-contrib'
#                   (bazel-bin itself only resolves inside the build container).
#                   "image" means the envoy binary inside ENVOY_IMAGE.
#     ENVOY_IMAGE   image the binary runs in; any glibc image as new as the
#                   build container's works. Default: the test bed's Cassandra
#                   image, because it is already there.
#     CQL_FILTER    on (default) | off. off generates tcp_proxy-only listeners:
#                   a stock Envoy accepts that, and in bench it separates the
#                   cost of the hop from the cost of cql_proxy.
#     TOPOLOGY_MODE passthrough (default) | mirrored. mirrored writes the
#                   topology block (host ids read from the nodes); the filter
#                   rejects it until rewriting is wired in.
#     CONTACT_LB    source_ip (default) | round_robin: which node a connection to the
#                   contact address gets. source_ip: a consistent hash of the client's
#                   address (tcp_proxy hash_policy, MAGLEV cluster, a TCP health check so
#                   that a dead node leaves the hash), so that all connections of one
#                   client reach one node: drivers take the contact address for the
#                   address of the node their control connection reached (PLAN 4.4).
#                   round_robin: per connection in turn, which shows that problem.
#     HEALTH_CHECK  0.25s (default) | another interval | off: a TCP health check on every
#                   cluster (interval, timeout and no_traffic_interval; two failures take a
#                   node out, one success brings it back), healthy_panic_threshold 0 and
#                   update_merge_window 0s. off: none, as before 2026-12-18 on the node clusters.
#     CLOSE_ON_UNHEALTHY  on (default) | off: close_connections_on_host_health_failure
#     STATS_CONFIG  on (default) | off: the stats tag rule and histogram buckets of
#                   observability/envoy/stats-config.yaml, and per-endpoint cluster stats
#     With the filter (CQL_FILTER=on):
#     NODE_EVENTS   on (default) | off: in mirrored mode the topology block names the contact
#                   cluster, and cql_proxy sends STATUS_CHANGE and TOPOLOGY_CHANGE events
#                   itself from that cluster's host health
#     RESET_ON_DEAD on (default) | off: reset_until_upstream_responds, so that a client sent
#                   to a dead node gets a TCP reset and not an orderly close
#     EVENT_ADDRESS_MODE, INTERNODE_ADDRESS_MODE   passed to the topology block when set
#                   (BY_DRIVER | REWRITE | KEEP_ORIGINAL; INTERNODE_BY_DRIVER |
#                   INTERNODE_KEEP | INTERNODE_ADVERTISE); default: the filter decides by driver
#     REQUEST_LOG   off (default) | json: cql_proxy's access_log, one JSON line per request
#                   and event in <run>/access.log.requests. REQUEST_LOG_ERRORS_ONLY=on,
#                   REQUEST_LOG_MIN_DURATION=0.1s and REQUEST_LOG_SAMPLE=N go to
#                   access_log_options. The tcp_proxy line per connection in <run>/access.log
#                   carries the filter's connection metadata either way.
#     DISCOVERY     static (default): a listener and a cluster per node.
#                   eds: one wildcard listener and one cluster "cassandra" whose endpoints
#                   Envoy reads from <run>/eds/cassandra.yaml (host id and advertised address
#                   in each endpoint's envoy.lb metadata; replaced by rename), subset load
#                   balancing on host_id and route_by_local_address. Address layout only.
#                   Without the filter nothing asks for a node, so every address is the
#                   contact address.
#     ENVOY_CONCURRENCY  worker threads (default: Envoy's, one per CPU)
#     ENVOY_ARGS    extra command-line arguments, e.g. "-l debug"
#   PROXY_KIND=socat
#     Plain TCP forwarders (alpine/socat) on the same address and ports, the
#     contact endpoint going to node 1. For dry runs of this harness where the
#     Envoy binary cannot run; stats and mirrored are skipped. socat here
#     neither originates nor terminates TLS: with TLS_MODE other than off every
#     scenario is skipped.
#
# TLS (PLAN 4.7; Cassandra's authentication is untouched, clients still log in
# with their own role and password)
#   TLS_MODE=off (default)   plaintext on both hops; needs the plain test bed
#   TLS_MODE=upstream        clients -> Envoy plaintext, Envoy -> nodes mutual TLS
#   TLS_MODE=both            mutual TLS on both hops; Envoy logs the client's SPIFFE ID
#     upstream and both need the TLS variant of the test bed:
#       testbed/tls/gen-certs.sh
#       docker compose -f testbed/docker-compose.yml -f testbed/docker-compose.tls.yml \
#         up -d --wait cassandra1 cassandra2 cassandra3
#     There every scenario's direct leg is mutual TLS to the node, and every
#     scenario runs with the mode's transport sockets around its listeners and
#     clusters (scripts/proxied/envoy.yaml.tmpl says what they check).
#   TLS_DIR=testbed/tls/certs      certificates, from testbed/tls/gen-certs.sh (run here if
#                                  something is missing; it must be what the nodes have)
#   CLIENT_CERT=orders             client certificate of the workloads (TLS_DIR/clients/)
#   CLIENT_CERT_2=billing          a second identity, used once per driver by tls
#   TLS_FAULT_IP=172.30.42.60      where tls starts its broken Envoy (contact port, port layout)
#   UPSTREAM_CONNECT=auto          when tcp_proxy connects to the node. auto: after the client's TLS
#                                  handshake in "both" (tcp_proxy's upstream_connect_mode), so a client
#                                  Envoy refuses never causes a connection to Cassandra; at accept
#                                  otherwise. immediate: always at accept, Envoy's default.
#   TLS_SECRETS=static (default)   certificates and CA are files named in the Envoy config,
#                                  read once at startup
#   TLS_SECRETS=sds                file-based SDS: one secret file per certificate and CA bundle
#                                  in <run>/sds (written with testbed/tls/publish-sds-secret.sh),
#                                  watched by Envoy. Every scenario runs with it; rotation needs it.
#   PROBE_IP=172.30.42.61          rotation: the test TLS server (openssl s_server) that shows which
#   PROBE_PORT=19100               client certificate Envoy presents; reached through an extra
#                                  listener on PROXY_IP:PROBE_PORT
#   OPENSSL_IMAGE                  image with the openssl command for it (default: the Python
#                                  workload image, built if missing)
#   ROTATION_WARM_SECS=10 ROTATION_HOLD_SECS=4   load before the first swap; how long a broken
#                                  secret is left in place
#   Envoy's server certificate has to cover every address a driver dials: PROXY_IP,
#   PROXY_NODE_IPS and TLS_FAULT_IP. gen-certs.sh is called with these.
#
#   Either way the proxy is one container on the test bed network (cqltb), not a
#   process on the host. A host process would reach Cassandra from the bridge
#   gateway 172.30.42.1, the same address as any other host process, and the
#   audit scenario could not tell the proxy's connections from a client's. In a
#   container the Envoy binary also does not depend on the host's libraries,
#   and its CPU time can be read from its cgroup. The config is generated from
#   scripts/proxied/envoy.yaml.tmpl (listener addresses, ports, admin port and
#   access log path are parameters).
#
# Addresses (PLAN 4.4: mirrored mode is address-per-node)
#   PROXY_LAYOUT=address (default)
#     PROXY_IP=172.30.42.50        the contact address
#     PROXY_NODE_IPS="172.30.42.51 172.30.42.52 172.30.42.53"   one per node
#     all on CONTACT_PORT. Docker gives a container one address per network,
#     so the container starts with PROXY_IP and the node addresses are added to
#     its interface from a helper container that shares its network namespace
#     (docker run --network container:<proxy> --cap-add NET_ADMIN ... ip addr
#     add). That needs neither sudo nor a privileged proxy: Envoy itself runs
#     as the invoking user with no extra capability. Its listeners bind their
#     own address with freebind, because the addresses arrive after it starts.
#     Connections to Cassandra leave from PROXY_IP, the primary address, so
#     that is the source the audit log shows whichever address the client used.
#     Docker's address management does not know the extra addresses; they must
#     be free on the network (checked) and stay unused by other containers.
#   PROXY_LAYOUT=port
#     One address, PROXY_IP: the contact port and NODE_PORT_BASE+i-1 for node
#     i. Still a supported configuration for Python and Java; gocql (hosts
#     keyed by address) and Node (one port for all peers) cannot use it.
#   TOPOLOGY_TEMPLATE, optional: a file with replacement "topology" and
#   "topology_node" sections, should the proto change before envoy.yaml.tmpl does.
#
# Other settings (environment)
#   CONTACT_PORT=9042  NODE_PORT_BASE=19001 (port layout only)  ADMIN_PORT=9901
#   NETNS_IMAGE                    image with `ip` for the helper container (default: the Cassandra image)
#   DRIVERS="gocql python java node"
#   RESULTS_ROOT=bench/runs        each run gets <UTC time>-<proxy kind>/ below it
#   PASSTHROUGH_CASES=<regex>      only matching cases, e.g. 'v5|badcreds'
#   CASE_TIMEOUT=300               seconds before a workload run is killed
#   BENCH_OPS=200000 BENCH_THREADS=32 BENCH_REPS=3
#   BENCH_REQUEST_LOG=off          on: a third leg through a second Envoy (at TLS_FAULT_IP) that is
#                                  the same but writes the per-request log, measured against the
#                                  proxied leg: what logging every request costs
#   DISCOVERY_NODE=3 DISCOVERY_HOLD_SECS=15   discovery: the node that is removed, and how long
#                                  each state is left in place
#   BENCH_SCOPE=node               node: client pinned to node 1 (whitelist), direct at the node,
#                                  proxied at its per-node endpoint, so every request crosses the proxy.
#                                  cluster: bench.sh's own invocation, proxied at the contact endpoint;
#                                  only meaningful once topology is rewritten.
#   FAILOVER_NODE=2 FAILOVER_DOWN_SECS=30 FAILOVER_WARM_SECS=15 FAILOVER_RECOVER_SECS=120 FAILOVER_REPS=1
#
# Results: <run>/summary.json and summary.txt; per scenario <run>/<scenario>/
# result.json, result.txt and the raw logs. bench also writes
# bench/results/<date>-proxied-<kind>[-N].txt (never over an existing file).
# Exit status: 0 if no scenario failed, 1 otherwise, 2 for usage or a missing
# prerequisite.
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
lib="$root/scripts/proxied"
report="$lib/report.py"

PROXY_KIND="${PROXY_KIND:-envoy}"
ENVOY_BIN="${ENVOY_BIN:-/srv/envoy-build/envoy-contrib}"
CASSANDRA_IMAGE="${CASSANDRA_IMAGE:-cassandra:5.0}"
ENVOY_IMAGE="${ENVOY_IMAGE:-$CASSANDRA_IMAGE}"
SOCAT_IMAGE="${SOCAT_IMAGE:-alpine/socat}"
NETNS_IMAGE="${NETNS_IMAGE:-$CASSANDRA_IMAGE}"
CQL_FILTER="${CQL_FILTER:-on}"
TOPOLOGY_MODE="${TOPOLOGY_MODE:-passthrough}"
CONTACT_LB="${CONTACT_LB:-source_ip}"
HEALTH_CHECK="${HEALTH_CHECK:-0.25s}"
CLOSE_ON_UNHEALTHY="${CLOSE_ON_UNHEALTHY:-on}"
STATS_CONFIG="${STATS_CONFIG:-on}"
NODE_EVENTS="${NODE_EVENTS:-on}"
RESET_ON_DEAD="${RESET_ON_DEAD:-on}"
EVENT_ADDRESS_MODE="${EVENT_ADDRESS_MODE:-}"
INTERNODE_ADDRESS_MODE="${INTERNODE_ADDRESS_MODE:-}"
REQUEST_LOG="${REQUEST_LOG:-off}"
REQUEST_LOG_ERRORS_ONLY="${REQUEST_LOG_ERRORS_ONLY:-off}"
REQUEST_LOG_MIN_DURATION="${REQUEST_LOG_MIN_DURATION:-}"
REQUEST_LOG_SAMPLE="${REQUEST_LOG_SAMPLE:-0}"
DISCOVERY="${DISCOVERY:-static}"
BENCH_REQUEST_LOG="${BENCH_REQUEST_LOG:-off}"
DISCOVERY_NODE="${DISCOVERY_NODE:-3}"
DISCOVERY_HOLD_SECS="${DISCOVERY_HOLD_SECS:-15}"
EDS_ARGS=()                        # what gen-envoy-config.py --emit endpoints needs; set by start_proxy
ENVOY_CONCURRENCY="${ENVOY_CONCURRENCY:-}"
ENVOY_ARGS="${ENVOY_ARGS:-}"
NETWORK=cqltb
PROXY_LAYOUT="${PROXY_LAYOUT:-address}"
PROXY_IP="${PROXY_IP:-172.30.42.50}"
PROXY_NODE_IPS="${PROXY_NODE_IPS:-172.30.42.51 172.30.42.52 172.30.42.53}"
NETWORK_PREFIX="${NETWORK_PREFIX:-24}"
TOPOLOGY_TEMPLATE="${TOPOLOGY_TEMPLATE:-}"
CONTACT_PORT="${CONTACT_PORT:-9042}"
NODE_PORT_BASE="${NODE_PORT_BASE:-19001}"
ADMIN_PORT="${ADMIN_PORT:-9901}"
DRIVERS="${DRIVERS:-gocql python java node}"
RESULTS_ROOT="${RESULTS_ROOT:-$root/bench/runs}"
PASSTHROUGH_CASES="${PASSTHROUGH_CASES:-.}"
CASE_TIMEOUT="${CASE_TIMEOUT:-300}"
BENCH_OPS="${BENCH_OPS:-200000}"
BENCH_THREADS="${BENCH_THREADS:-32}"
BENCH_REPS="${BENCH_REPS:-3}"
BENCH_SCOPE="${BENCH_SCOPE:-node}"
FAILOVER_NODE="${FAILOVER_NODE:-2}"
FAILOVER_DOWN_SECS="${FAILOVER_DOWN_SECS:-30}"
FAILOVER_WARM_SECS="${FAILOVER_WARM_SECS:-15}"
FAILOVER_RECOVER_SECS="${FAILOVER_RECOVER_SECS:-120}"
FAILOVER_REPS="${FAILOVER_REPS:-1}"
TLS_MODE="${TLS_MODE:-off}"
TLS_DIR="${TLS_DIR:-$root/testbed/tls/certs}"
TLS_STORE_PASS=cqltb-test          # of every .p12 testbed/tls/gen-certs.sh writes
CLIENT_CERT="${CLIENT_CERT:-orders}"
CLIENT_CERT_2="${CLIENT_CERT_2:-billing}"
TLS_FAULT_IP="${TLS_FAULT_IP:-172.30.42.60}"
UPSTREAM_CONNECT="${UPSTREAM_CONNECT:-auto}"
TLS_SECRETS="${TLS_SECRETS:-static}"
PROBE_IP="${PROBE_IP:-172.30.42.61}"
PROBE_PORT="${PROBE_PORT:-19100}"
OPENSSL_IMAGE="${OPENSSL_IMAGE:-cqltb-workload-python}"
ROTATION_WARM_SECS="${ROTATION_WARM_SECS:-10}"
ROTATION_HOLD_SECS="${ROTATION_HOLD_SECS:-4}"
SDS_HOST_DIR=""                    # the directory Envoy gets as /sds; set where it is started
TESTBED_TLS=0                      # set by preflight: the nodes serve CQL over TLS only

# The test bed (testbed/docker-compose.yml) and the fixed client addresses the
# capture scripts already use.
NODE_IPS=(172.30.42.11 172.30.42.12 172.30.42.13)
NODE_CONTAINERS=(cqltb-cassandra1-1 cqltb-cassandra2-1 cqltb-cassandra3-1)
NODE_CQL_PORT=9042
declare -A DRIVER_IP=([gocql]=172.30.42.20 [python]=172.30.42.21 [java]=172.30.42.22 [node]=172.30.42.23)
STRESS_IP=172.30.42.30
CQLSH_IP=172.30.42.31
RW_ROLE=app_rw RW_PASS=app_rw_pw RO_ROLE=app_ro RO_PASS=app_ro_pw

read -r -a PROXY_NODE_IP <<<"$PROXY_NODE_IPS"

label="cqltb.proxied=$$"
proxy_name="cqltb-px-$$-proxy"
fault_name="cqltb-px-$$-fault"
capture_name="cqltb-px-$$-capture"
probe_name="cqltb-px-$$-tlsprobe"
want_rotation() { [[ "$TLS_MODE" != off && "$TLS_SECRETS" == sds && " ${scenarios[*]} " == *" rotation "* ]]; }
proxy_started=0
RUN=""

say()  { echo "proxied.sh: $*" >&2; }
die()  { say "$*"; exit 2; }
now_ms() { date +%s%3N; }
# Where clients reach node <1-based number> through the proxy.
node_ep_host() { if [[ "$PROXY_LAYOUT" == address ]]; then echo "${PROXY_NODE_IP[$1-1]}"; else echo "$PROXY_IP"; fi; }
node_ep_port() { if [[ "$PROXY_LAYOUT" == address ]]; then echo "$CONTACT_PORT"; else echo $(( NODE_PORT_BASE + $1 - 1 )); fi; }
node_ep() { echo "$(node_ep_host "$1"):$(node_ep_port "$1")"; }
has_driver() { [[ " $DRIVERS " == *" $1 "* ]]; }
top_proto() { if [[ "$1" == node ]]; then echo 4; else echo 5; fi; }   # the Node driver has no v5

usage() { sed -n '2,/^set -uo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 2; }

# Does a client have to use TLS to reach <host>? A node: when the test bed is the TLS variant.
# Anything else is a proxy address: when the proxy terminates TLS.
needs_tls() {
  local ip
  for ip in "${NODE_IPS[@]}"; do
    if [[ "$1" == "$ip" ]]; then (( TESTBED_TLS )); return; fi
  done
  [[ "$TLS_MODE" == both ]]
}
# The URI SAN of a certificate: its SPIFFE ID.
spiffe_id() { openssl x509 -in "$1" -noout -ext subjectAltName 2>/dev/null | grep -o 'URI:[^,]*' | head -1 | cut -d: -f2-; }

# ---- cleanup --------------------------------------------------------------------------------------

stop_proxy() {
  (( proxy_started )) || return 0
  proxy_started=0
  docker stop -t 5 "$proxy_name" >/dev/null 2>&1 || true
  [[ -n "$RUN" ]] && docker logs "$proxy_name" >"$RUN/proxy.stdout.log" 2>&1 || true
}

# Wait until a node's container reports healthy (it serves CQL again).
wait_node_healthy() {
  local c="$1" i
  for (( i = 0; i < 120; i++ )); do
    [[ "$(docker inspect -f '{{.State.Health.Status}}' "$c" 2>/dev/null)" == healthy ]] && return 0
    sleep 3
  done
  return 1
}

cleanup() {
  local rc=$? ids c
  trap - EXIT INT TERM
  stop_proxy
  # Everything this run started carries the label, whatever it was doing.
  ids="$(docker ps -aq --filter "label=$label" 2>/dev/null)"
  [[ -n "$ids" ]] && docker rm -f $ids >/dev/null 2>&1
  # All three nodes were running at the start (preflight); put back any that is not.
  if [[ -n "$RUN" ]]; then
    for c in "${NODE_CONTAINERS[@]}"; do
      if [[ "$(docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null)" != true ]]; then
        say "restarting $c, which this run had stopped"
        docker start "$c" >/dev/null 2>&1 && wait_node_healthy "$c" || say "WARNING: $c did not come back; check the test bed"
      fi
    done
  fi
  exit "$rc"
}

# ---- prerequisites --------------------------------------------------------------------------------

preflight() {
  local tool c i
  for tool in docker python3 curl; do
    command -v "$tool" >/dev/null || die "missing prerequisite: $tool"
  done
  docker info >/dev/null 2>&1 || die "cannot talk to the docker daemon (is it running, and is $(id -un) in the docker group?)"
  if has_driver gocql; then
    command -v go >/dev/null || die "missing prerequisite: go, to build workloads/gocql (or leave it out: DRIVERS=\"python java node\")"
  fi
  local d
  for d in $DRIVERS; do
    [[ -n "${DRIVER_IP[$d]:-}" ]] || die "unknown driver '$d' in DRIVERS (want: gocql python java node)"
  done
  docker network inspect "$NETWORK" >/dev/null 2>&1 || die "docker network '$NETWORK' does not exist: start the test bed first:
  docker compose -f testbed/docker-compose.yml up -d --wait cassandra1 cassandra2 cassandra3
  docker compose -f testbed/docker-compose.yml run --rm init     # first start only"
  for c in "${NODE_CONTAINERS[@]}"; do
    [[ "$(docker inspect -f '{{.State.Health.Status}}' "$c" 2>/dev/null)" == healthy ]] ||
      die "test bed node $c is not running and healthy: start the test bed first:
  docker compose -f testbed/docker-compose.yml up -d --wait cassandra1 cassandra2 cassandra3"
  done
  [[ "$PROXY_LAYOUT" == address || "$PROXY_LAYOUT" == port ]] || die "PROXY_LAYOUT must be address or port"
  [[ "$TLS_MODE" == off || "$TLS_MODE" == upstream || "$TLS_MODE" == both ]] || die "TLS_MODE must be off, upstream or both"
  [[ "$UPSTREAM_CONNECT" == auto || "$UPSTREAM_CONNECT" == immediate ]] || die "UPSTREAM_CONNECT must be auto or immediate"
  [[ "$TLS_SECRETS" == static || "$TLS_SECRETS" == sds ]] || die "TLS_SECRETS must be static or sds"
  [[ "$TLS_SECRETS" == static || "$TLS_MODE" != off ]] || die "TLS_SECRETS=sds needs TLS_MODE=upstream or both"
  docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "${NODE_CONTAINERS[0]}" 2>/dev/null | grep -q '^CQLTB_TLS=required$' && TESTBED_TLS=1
  local tls_up="docker compose -f testbed/docker-compose.yml -f testbed/docker-compose.tls.yml up -d --wait cassandra1 cassandra2 cassandra3"
  if [[ "$TLS_MODE" == off ]]; then
    (( ! TESTBED_TLS )) || die "the test bed is the TLS variant, which a proxy without TLS cannot reach: set TLS_MODE=upstream or both, or go back to the plain test bed:
  docker compose -f testbed/docker-compose.yml up -d --wait cassandra1 cassandra2 cassandra3"
  else
    (( TESTBED_TLS )) || die "TLS_MODE=$TLS_MODE needs the TLS variant of the test bed (its containers are recreated, data is kept):
  testbed/tls/gen-certs.sh && $tls_up"
    command -v openssl >/dev/null || die "missing prerequisite: openssl"
    # A no-op when complete; re-issues Envoy's server certificate if it does not cover the addresses.
    PROXY_SANS="$PROXY_IP ${PROXY_NODE_IPS} $TLS_FAULT_IP" "$root/testbed/tls/gen-certs.sh" || die "testbed/tls/gen-certs.sh failed"
    [[ "$(readlink -f "$TLS_DIR")" == "$(readlink -f "$root/testbed/tls/certs")" || -s "$TLS_DIR/ca.crt" ]] || die "TLS_DIR=$TLS_DIR has no ca.crt"
    for c in "$CLIENT_CERT" "$CLIENT_CERT_2" admin; do
      [[ -s "$TLS_DIR/clients/$c.crt" && -s "$TLS_DIR/clients/$c.p12" ]] || die "no client certificate $TLS_DIR/clients/$c.{crt,key,p12}"
    done
    # The nodes read their keystores when they start: a CA generated after that is not theirs.
    local served
    served="$(echo | openssl s_client -connect "${NODE_IPS[0]}:$NODE_CQL_PORT" -CAfile "$TLS_DIR/ca.crt" \
      -cert "$TLS_DIR/clients/admin.crt" -key "$TLS_DIR/clients/admin.key" 2>&1 | grep -m1 'Verify return code')"
    [[ "$served" == *"0 (ok)"* ]] || die "${NODE_IPS[0]}:$NODE_CQL_PORT does not present a certificate of $TLS_DIR/ca.crt (${served:-no TLS handshake}).
  If the certificates were regenerated after the test bed started, recreate its containers:  $tls_up --force-recreate"
  fi
  local used ip wanted=("$PROXY_IP")
  [[ "$TLS_MODE" != off && " ${scenarios[*]} " == *" tls "* ]] && wanted+=("$TLS_FAULT_IP")
  if [[ "$BENCH_REQUEST_LOG" == on && " ${scenarios[*]} " == *" bench "* && " ${wanted[*]} " != *" $TLS_FAULT_IP "* ]]; then
    wanted+=("$TLS_FAULT_IP")
  fi
  if want_rotation; then
    [[ " ${wanted[*]} " == *" $TLS_FAULT_IP "* ]] || wanted+=("$TLS_FAULT_IP")
    wanted+=("$PROBE_IP")
  fi
  if [[ "$PROXY_LAYOUT" == address ]]; then
    (( ${#PROXY_NODE_IP[@]} == ${#NODE_IPS[@]} )) || die "PROXY_NODE_IPS needs ${#NODE_IPS[@]} addresses, one per node"
    wanted+=("${PROXY_NODE_IP[@]}")
    docker image inspect "$NETNS_IMAGE" >/dev/null 2>&1 || die "image NETNS_IMAGE=$NETNS_IMAGE (any image with the ip command) is not present"
  fi
  used="$(docker network inspect "$NETWORK" -f '{{range .Containers}}{{.IPv4Address}} {{end}}')"
  for ip in "${wanted[@]}"; do
    if grep -qF "$ip/" <<<"$used"; then
      die "$ip is already in use on network $NETWORK (a proxy left from another run? docker ps --filter label=cqltb.proxied)"
    fi
    # An address a previous proxy added by hand is not in Docker's list; nothing may answer on it.
    if wait_tcp "$ip" "$CONTACT_PORT" 0.5; then die "something already answers on $ip:$CONTACT_PORT"; fi
  done
  case "$PROXY_KIND" in
    envoy)
      [[ "$CQL_FILTER" == on || "$CQL_FILTER" == off ]] || die "CQL_FILTER must be on or off"
      [[ "$CONTACT_LB" == source_ip || "$CONTACT_LB" == round_robin ]] || die "CONTACT_LB must be source_ip or round_robin"
      local onoff
      for onoff in CLOSE_ON_UNHEALTHY STATS_CONFIG NODE_EVENTS RESET_ON_DEAD REQUEST_LOG_ERRORS_ONLY BENCH_REQUEST_LOG; do
        [[ "${!onoff}" == on || "${!onoff}" == off ]] || die "$onoff must be on or off"
      done
      [[ "$REQUEST_LOG" == off || "$REQUEST_LOG" == json ]] || die "REQUEST_LOG must be off or json"
      [[ "$DISCOVERY" == static || "$DISCOVERY" == eds ]] || die "DISCOVERY must be static or eds"
      [[ "$DISCOVERY" == static || "$PROXY_LAYOUT" == address ]] || die "DISCOVERY=eds needs PROXY_LAYOUT=address (one listener serves every address on one port)"
      [[ "$DISCOVERY" == static || " ${scenarios[*]} " != *" rotation "* ]] || die "the rotation scenario needs DISCOVERY=static (its probe listener)"
      [[ "$REQUEST_LOG" == off || "$CQL_FILTER" == on ]] || die "REQUEST_LOG=json needs CQL_FILTER=on: the per-request log is cql_proxy's"
      [[ "$BENCH_REQUEST_LOG" == off || "$CQL_FILTER" == on ]] || die "BENCH_REQUEST_LOG=on needs CQL_FILTER=on"
      if [[ "$ENVOY_BIN" != image ]]; then
        [[ -f "$ENVOY_BIN" && -x "$ENVOY_BIN" ]] || die "ENVOY_BIN=$ENVOY_BIN is not an executable file.
  On the build VM, after the contrib build:  envoy-build run 'cp -L bazel-bin/contrib/exe/envoy-static /build/envoy-contrib'
  Where the binary cannot run (the arm64 laptop), dry-run the harness with PROXY_KIND=socat."
      fi
      docker image inspect "$ENVOY_IMAGE" >/dev/null 2>&1 || die "image ENVOY_IMAGE=$ENVOY_IMAGE is not present (docker pull it, or set ENVOY_IMAGE)" ;;
    socat)
      [[ "$TLS_MODE" != off ]] ||
        docker image inspect "$SOCAT_IMAGE" >/dev/null 2>&1 || die "image $SOCAT_IMAGE is not present: docker pull $SOCAT_IMAGE" ;;
    *) die "PROXY_KIND must be envoy or socat, not '$PROXY_KIND'" ;;
  esac
  # The harness talks to the nodes and to the proxy's admin port from this host.
  wait_tcp "${NODE_IPS[0]}" "$NODE_CQL_PORT" 5 ||
    die "this host cannot reach ${NODE_IPS[0]}:$NODE_CQL_PORT on the test bed bridge (needs native Linux docker)"
  # Roles exist only after the init step; this also creates the two tables the scenarios use.
  local out
  out="$(ensure_probe_table)"
  [[ -z "$out" ]] || die "the test bed does not accept $RW_ROLE (first start?  docker compose -f testbed/docker-compose.yml run --rm init):
$(echo "$out" | head -5)"
}

# ---- small tools ----------------------------------------------------------------------------------

# cqlsh in a container on the test bed network: cqlsh_run <host> <port> <user> <password> <statements>
cqlsh_run() {
  local tls=() mount=()
  if needs_tls "$1"; then  # as clients/admin; cqlsh checks the chain, not the name
    tls=(--ssl --cqlshrc /tls/cqlshrc); mount=(--security-opt label=disable -v "$TLS_DIR:/tls:ro")
  fi
  docker run --rm --label "$label" --network "$NETWORK" --ip "$CQLSH_IP" "${mount[@]}" "$CASSANDRA_IMAGE" \
    cqlsh "${tls[@]}" "$1" "$2" -u "$3" -p "$4" --connect-timeout 20 --request-timeout 30 -e "$5" 2>&1 |
    grep -v -e 'Using a password on the command line' -e 'use the credentials file' || true
}

ensure_probe_table() {
  cqlsh_run "${NODE_IPS[0]}" "$NODE_CQL_PORT" "$RW_ROLE" "$RW_PASS" \
    "CREATE TABLE IF NOT EXISTS testbed.proxied_probe (id text PRIMARY KEY, v text);
     CREATE TABLE IF NOT EXISTS testbed.failover_probe (id int PRIMARY KEY, v text);"
}

wait_tcp() {  # wait_tcp <host> <port> <seconds>
  python3 - "$1" "$2" "$3" <<'EOF'
import socket, sys, time
host, port, limit = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
end = time.time() + limit
while time.time() < end:
    try:
        socket.create_connection((host, port), timeout=1).close()
        sys.exit(0)
    except OSError:
        time.sleep(0.2)
sys.exit(1)
EOF
}

# Audit events of every node since <epoch seconds>, into <dir>/audit-node<N>.log.
collect_audit() {
  local since="$1" dir="$2" i
  sleep 2   # let the last events reach the log
  for i in 1 2 3; do
    docker logs --since "$since" "${NODE_CONTAINERS[i-1]}" 2>&1 |
      awk '/^(INFO|WARN|ERROR|DEBUG|TRACE) /{keep = /FileAuditLogger/} keep' >"$dir/audit-node$i.log"
  done
}

# ---- workloads ------------------------------------------------------------------------------------

build_workloads() {
  local d
  mkdir -p "$RUN/bin"
  for d in $DRIVERS; do
    if [[ "$d" == gocql ]]; then
      # Built here, run in a container: a static binary needs nothing from the image, and the
      # container gives the client a fixed address like the other drivers.
      (cd "$root/workloads/gocql" && CGO_ENABLED=0 go build -o "$RUN/bin/gocql-workload" .) ||
        { say "building workloads/gocql failed"; return 1; }
    else
      docker build -q -t "cqltb-workload-$d" "$root/workloads/$d" >/dev/null ||
        { say "building workloads/$d failed (docker build workloads/$d)"; return 1; }
    fi
  done
}

# workload_container <driver> <container name> <host> <port> <args...>: docker run arguments on stdout
# are awkward to quote, so this runs it; extra docker options come from DOCKER_OPTS (an array).
DOCKER_OPTS=()
# TLS of the client: by default what the target needs (needs_tls), as CLIENT_CERT, trusting the
# test CA, with the driver checking the server certificate against the address it dials. The
# negative cases of the tls scenario change that:
CASE_TLS=auto     # auto | off: plaintext whatever the target expects
CASE_CERT=""      # client certificate (TLS_DIR/clients/<name>); "none": TLS without one; "": CLIENT_CERT
CASE_CA=ca        # ca | other-ca: which CA the client trusts
case_cert_used() {  # <host>: for cases.tsv
  if [[ "$CASE_TLS" == off ]] || ! needs_tls "$1"; then echo "-"; else echo "${CASE_CERT:-$CLIENT_CERT}"; fi
}
workload_container() {
  local driver="$1" name="$2" host="$3" port="$4"; shift 4
  local common=(--name "$name" --label "$label" --network "$NETWORK" --ip "${DRIVER_IP[$driver]}" "${DOCKER_OPTS[@]}")
  local tls=() cert
  cert="$(case_cert_used "$host")"
  if [[ "$cert" != "-" ]]; then
    common+=(--security-opt label=disable -v "$TLS_DIR:/tls:ro")
    if [[ "$driver" == java ]]; then
      # allow-dns-reverse-lookup-san stays off (the workload's default, not the driver's): with it
      # the driver verifies the name reverse DNS gives for the address, here a container name.
      tls=(--tls-truststore /tls/truststore.p12 --tls-store-pass "$TLS_STORE_PASS")
      [[ "$CASE_CA" == other-ca ]] && tls[1]=/tls/other-truststore.p12
      [[ "$cert" == none ]] || tls+=(--tls-keystore "/tls/clients/$cert.p12")
    else
      tls=(--tls-ca "/tls/$CASE_CA.crt")
      [[ "$cert" == none ]] || tls+=(--tls-cert "/tls/clients/$cert.crt" --tls-key "/tls/clients/$cert.key")
    fi
  fi
  if [[ "$driver" == gocql ]]; then
    # Go's flag package takes --flag as well as -flag; gocql takes host:port as a contact point.
    docker run "${common[@]}" --security-opt label=disable -v "$RUN/bin:/w:ro" --entrypoint /w/gocql-workload \
      "$CASSANDRA_IMAGE" --hosts "$host:$port" "${tls[@]}" "$@"
  else
    docker run "${common[@]}" "cqltb-workload-$driver" --hosts "$host" --port "$port" "${tls[@]}" "$@"
  fi
}

# run_case <dir> <driver> <case> <mode> <host> <port> <roles> <proto> <workload args...>
# One workload run to completion; appends a line to <dir>/cases.tsv.
run_case() {
  local dir="$1" driver="$2" case="$3" mode="$4" host="$5" port="$6" roles="$7" proto="$8"; shift 8
  local log="$driver-$case.$mode.log" name="cqltb-px-$$-$driver" start rc=0
  [[ -f "$dir/cases.tsv" ]] || printf 'driver\tcase\tmode\ttarget\troles\tproto\tstart_ms\tend_ms\trc\tlog\tcert\n' >"$dir/cases.tsv"
  start="$(now_ms)"
  DOCKER_OPTS=(--rm)
  ( workload_container "$driver" "$name" "$host" "$port" --proto "$proto" "$@" ) >"$dir/$log" 2>&1 &
  local pid=$! waited=0
  while kill -0 "$pid" 2>/dev/null; do
    if (( waited >= CASE_TIMEOUT * 2 )); then
      echo "FAIL  killed by proxied.sh after ${CASE_TIMEOUT}s" >>"$dir/$log"
      docker rm -f "$name" >/dev/null 2>&1
      break
    fi
    sleep 0.5; waited=$(( waited + 1 ))
  done
  wait "$pid" || rc=$?
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$driver" "$case" "$mode" "$host:$port" "$roles" "$proto" \
    "$start" "$(now_ms)" "$rc" "$log" "$(case_cert_used "$host")" >>"$dir/cases.tsv"
  printf '  %-7s %-14s %-8s exit %s\n' "$driver" "$case" "$mode" "$rc" >&2
}

# The cases of the passthrough scenario, as <name>:<proto>:<compression>:<workload scenario>.
# Same matrix as scripts/capture-all.sh: the Node driver has no v5 and no compression.
matrix() {
  if [[ "$1" == node ]]; then
    echo "v3:3:none:full v4:4:none:full negotiate:0:none:handshake v4-badcreds:4:none:badcreds"
  else
    echo "v3:3:none:full v4:4:none:full v5:5:none:full negotiate:0:none:handshake" \
         "v4-snappy:4:snappy:full v4-lz4:4:lz4:full v5-lz4:5:lz4:full v4-badcreds:4:none:badcreds v5-badcreds:5:none:badcreds"
  fi
}

# ---- the proxy ------------------------------------------------------------------------------------

node_host_ids() {  # comma-separated host_id of each node, for the mirrored topology block
  local c id out=""
  for c in "${NODE_CONTAINERS[@]}"; do
    id="$(docker exec "$c" nodetool info 2>/dev/null | awk -F': *' '/^ID/{print $2}')"
    [[ -n "$id" ]] || { say "cannot read the host id of $c (nodetool info)"; return 1; }
    out+="${out:+,}$id"
  done
  echo "$out"
}

# The per-node addresses of the address layout: added to the running proxy container's interface
# from a helper container in the same network namespace. Docker only; no sudo.
add_proxy_addresses() {
  local ip
  [[ "$PROXY_LAYOUT" == address ]] || return 0
  for ip in "${PROXY_NODE_IP[@]}"; do
    docker run --rm --label "$label" --network "container:$proxy_name" --cap-add NET_ADMIN \
      --entrypoint ip "$NETNS_IMAGE" addr add "$ip/$NETWORK_PREFIX" dev eth0 ||
      { say "could not add $ip to the proxy container (docker run --network container:... --cap-add NET_ADMIN)"; return 1; }
  done
}

# launch_envoy <container name> <address> <directory> <command to run once it is started, or ":"> <gen-envoy-config arguments...>
# Writes <directory>/envoy.yaml and starts Envoy with it in a container at <address>; the access
# log and Envoy's own log go to the same directory. Returns when the admin endpoint says LIVE.
# Sets envoy_version.
envoy_version=""
launch_envoy() {
  local name="$1" ip="$2" dir="$3" after="$4" i; shift 4
  local behaviour=(--health-check "$HEALTH_CHECK" --close-on-unhealthy "$CLOSE_ON_UNHEALTHY" --stats-config "$STATS_CONFIG"
                   --node-events "$NODE_EVENTS" --reset-on-dead "$RESET_ON_DEAD")
  [[ -n "$EVENT_ADDRESS_MODE" ]] && behaviour+=(--event-address-mode "$EVENT_ADDRESS_MODE")
  [[ -n "$INTERNODE_ADDRESS_MODE" ]] && behaviour+=(--internode-address-mode "$INTERNODE_ADDRESS_MODE")
  python3 "$lib/gen-envoy-config.py" "$@" --admin-port "$ADMIN_PORT" --access-log /run-dir/access.log \
    --cql-filter "$CQL_FILTER" --tls-mode "$TLS_MODE" --tls-dir /tls --upstream-connect "$UPSTREAM_CONNECT" \
    --tls-secrets "$TLS_SECRETS" --sds-dir /sds --contact-lb "$CONTACT_LB" "${behaviour[@]}" >"$dir/envoy.yaml" ||
    { say "generating the Envoy config failed"; return 1; }
  local bin=envoy mount=()
  # --discovery eds: the endpoints file lives in <dir>/eds, mounted as a directory so that Envoy
  # sees a new file being renamed into place.
  [[ " $* " == *" --discovery eds "* ]] && mount+=(-v "$dir/eds:/eds")
  if [[ "$ENVOY_BIN" != image ]]; then
    bin=/envoy-under-test
    mount=(-v "$(readlink -f "$ENVOY_BIN"):$bin:ro")
  fi
  if [[ "$TLS_MODE" != off && "$TLS_SECRETS" == sds ]]; then
    # The directory, not the files: Envoy has to see a file being renamed into place. Nothing
    # else of the PKI is mounted; every certificate and CA comes through SDS.
    mount+=(-v "$SDS_HOST_DIR:/sds")
  elif [[ "$TLS_MODE" != off ]]; then
    mount+=(-v "$TLS_DIR:/tls:ro")
  fi
  # As the invoking user, so the log files in the run directory are ours. label=disable: the
  # bind mounts must stay readable under SELinux without relabelling the host's files.
  local run=(--label "$label" --network "$NETWORK" --user "$(id -u):$(id -g)" --security-opt label=disable
             -v "$dir:/run-dir" "${mount[@]}" --entrypoint "$bin" "$ENVOY_IMAGE")
  if ! envoy_version="$(docker run --rm "${run[@]}" --version 2>&1)"; then
    say "the Envoy binary does not run in $ENVOY_IMAGE:"; echo "$envoy_version" | head -5 >&2
    say "wrong architecture, or the image's libc is older than the build container's: try another ENVOY_IMAGE"
    return 1
  fi
  envoy_version="$(echo "$envoy_version" | grep -m1 version | sed 's/^ *//')"
  if [[ -z "${LAUNCH_SKIP_VALIDATE:-}" ]] && ! docker run --rm "${run[@]}" --mode validate -c /run-dir/envoy.yaml >"$dir/envoy-validate.log" 2>&1; then
    say "Envoy rejects the generated config ($dir/envoy.yaml):"
    grep -E 'critical|error' "$dir/envoy-validate.log" | cut -c1-600 | head -5 >&2
    grep -q "could not find @type.*cql_proxy" "$dir/envoy-validate.log" &&
      say "this binary has no cql_proxy filter: use the contrib build with the overlay, or CQL_FILTER=off"
    return 1
  fi
  local args=(-c /run-dir/envoy.yaml --log-path /run-dir/envoy.log --disable-hot-restart --file-flush-interval-msec 500)
  [[ -n "$ENVOY_CONCURRENCY" ]] && args+=(--concurrency "$ENVOY_CONCURRENCY")
  # shellcheck disable=SC2206
  [[ -n "$ENVOY_ARGS" ]] && args+=($ENVOY_ARGS)
  docker run -d --name "$name" --ip "$ip" "${run[@]}" "${args[@]}" >/dev/null ||
    { say "could not start the Envoy container $name"; return 1; }
  "$after" || return 1
  # Ready when the admin endpoint says so (listeners are bound before it answers LIVE).
  for (( i = 0; i < 100; i++ )); do
    [[ "$(curl -s -m 2 "http://$ip:$ADMIN_PORT/ready" 2>/dev/null)" == LIVE* ]] && return 0
    [[ "$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null)" == true ]] || break
    sleep 0.2
  done
  say "Envoy did not become ready at http://$ip:$ADMIN_PORT/ready; last log lines:"
  { tail -n 15 "$dir/envoy.log" 2>/dev/null; docker logs --tail 15 "$name" 2>&1; } | cut -c1-400 >&2
  return 1
}

# The SDS secret files of a normal start, from the test PKI: publish_secrets <directory>.
publish_secrets() {
  local pub="$root/testbed/tls/publish-sds-secret.sh"
  "$pub" "$1" upstream_ca ca "$TLS_DIR/ca.crt" &&
  "$pub" "$1" envoy_client cert "$TLS_DIR/envoy/client.crt" "$TLS_DIR/envoy/client.key" &&
  "$pub" "$1" envoy_client_untrusted cert "$TLS_DIR/envoy/untrusted-client.crt" "$TLS_DIR/envoy/untrusted-client.key" &&
  "$pub" "$1" downstream_ca ca "$TLS_DIR/ca.crt" &&
  "$pub" "$1" envoy_server cert "$TLS_DIR/envoy/server.crt" "$TLS_DIR/envoy/server.key"
}

# The deliberately broken Envoy of the tls scenario: start_fault_proxy <fault> <directory>.
# One address, the contact port and a port per node; stopped with stop_fault_proxy.
start_fault_proxy() { start_aux_proxy "$2" --tls-fault "$1"; }
# A second Envoy at TLS_FAULT_IP with the settings of the run plus <gen-envoy-config arguments>:
# start_aux_proxy <directory> <arguments...>. One address, the contact port and a port per node.
start_aux_proxy() {
  local d="$1" nodes="" listen="" i; shift
  for i in 1 2 3; do
    nodes+="${nodes:+,}${NODE_IPS[i-1]}:$NODE_CQL_PORT"
    listen+="${listen:+,}0.0.0.0:$(( NODE_PORT_BASE + i - 1 ))"
  done
  mkdir -p "$d"; : >"$d/access.log"
  launch_envoy "$fault_name" "$TLS_FAULT_IP" "$d" : --nodes "$nodes" --node-listen "$listen" \
    --contact-listen "0.0.0.0:$CONTACT_PORT" "$@" || return 1
  wait_tcp "$TLS_FAULT_IP" "$CONTACT_PORT" 15 || { say "the second proxy does not accept connections on $TLS_FAULT_IP:$CONTACT_PORT"; return 1; }
}
# The endpoints file of DISCOVERY=eds, replaced the way a discovery agent must do it (new file,
# renamed over the old): publish_endpoints <directory> [--eds-omit N | --eds-unhealthy N | ...]
publish_endpoints() {
  local d="$1"; shift
  mkdir -p "$d"
  python3 "$lib/gen-envoy-config.py" "${EDS_ARGS[@]}" --emit endpoints "$@" >"$d/.cassandra.yaml.new" &&
    mv -f "$d/.cassandra.yaml.new" "$d/cassandra.yaml"
}
stop_fault_proxy() {  # <directory>
  docker stop -t 5 "$fault_name" >/dev/null 2>&1 || true
  docker logs "$fault_name" >"$1/proxy.stdout.log" 2>&1 || true
  docker rm -f "$fault_name" >/dev/null 2>&1 || true
}

# A packet capture on the test bed bridge, into <file> (tcpdump in the testbed/capture image, host
# network; the first bytes of each segment are enough to tell CQL from TLS).
capture_started=0 capture_pid=""
start_capture() {
  local bridge i
  capture_started=0
  docker image inspect cqltb-capture >/dev/null 2>&1 || docker build -q -t cqltb-capture "$root/testbed/capture" >/dev/null 2>&1 ||
    { say "no cqltb-capture image and it cannot be built: no packet capture"; return 0; }
  bridge="$(docker network inspect "$NETWORK" -f '{{index .Options "com.docker.network.bridge.name"}}')"
  docker run --rm --name "$capture_name" --label "$label" --network host --cap-add NET_RAW --cap-add NET_ADMIN \
    cqltb-capture -i "${bridge:-cqltb0}" -U -s 160 -w - 'tcp' >"$1" 2>"$1.err" &
  capture_pid=$!
  for (( i = 0; i < 50; i++ )); do grep -q "listening on" "$1.err" 2>/dev/null && { capture_started=1; return 0; }; sleep 0.2; done
  say "tcpdump did not start ($(head -1 "$1.err")): no packet capture"
}
stop_capture() {
  (( capture_started )) || return 0
  sleep 1   # let the last packets land
  docker stop -t 2 "$capture_name" >/dev/null 2>&1 || true
  wait "$capture_pid" 2>/dev/null || true
  capture_started=0
}

start_proxy() {
  local nodes="" listen="" advertise="$PROXY_IP:$CONTACT_PORT" i version=""
  for i in 1 2 3; do
    nodes+="${nodes:+,}${NODE_IPS[i-1]}:$NODE_CQL_PORT"
    advertise+=",$(node_ep "$i")"
    if [[ "$PROXY_LAYOUT" == address ]]; then listen+="${listen:+,}$(node_ep "$i")"; else listen+="${listen:+,}0.0.0.0:$(node_ep_port "$i")"; fi
  done
  if [[ "$PROXY_KIND" == socat ]]; then
    # One forwarder per proxy endpoint, each bound to its own address; the contact endpoint goes
    # to node 1. nodelay on both legs: without it Nagle's algorithm is what the benchmark measures.
    local script="" opts="fork,reuseaddr,nodelay"
    if [[ "$PROXY_LAYOUT" == address ]]; then
      for i in 1 2 3; do  # the addresses arrive after the container has started
        script+="until ip -4 -o addr show | grep -q ' $(node_ep_host "$i")/'; do sleep 0.1; done; "
      done
    fi
    script+="socat tcp-listen:$CONTACT_PORT,bind=$PROXY_IP,$opts tcp-connect:${NODE_IPS[0]}:$NODE_CQL_PORT,nodelay & "
    for i in 1 2 3; do
      script+="socat tcp-listen:$(node_ep_port "$i"),bind=$(node_ep_host "$i"),$opts tcp-connect:${NODE_IPS[i-1]}:$NODE_CQL_PORT,nodelay & "
    done
    docker run -d --name "$proxy_name" --label "$label" --network "$NETWORK" --ip "$PROXY_IP" \
      --entrypoint sh "$SOCAT_IMAGE" -c "$script wait" >/dev/null || { say "could not start the socat stand-in"; return 1; }
    proxy_started=1
    add_proxy_addresses || return 1
    version="$(docker run --rm --entrypoint socat "$SOCAT_IMAGE" -V 2>/dev/null | sed -n 2p)"
  else
    local gen=(--nodes "$nodes" --node-listen "$listen" --topology-mode "$TOPOLOGY_MODE")
    if [[ "$PROXY_LAYOUT" == address ]]; then
      gen+=(--contact-listen "$PROXY_IP:$CONTACT_PORT" --freebind)
    else
      gen+=(--contact-listen "0.0.0.0:$CONTACT_PORT")
    fi
    if [[ "$TOPOLOGY_MODE" != passthrough || "$DISCOVERY" == eds ]]; then
      local ids; ids="$(node_host_ids)" || return 1
      gen+=(--advertise "$advertise" --host-ids "$ids")
      [[ -n "$TOPOLOGY_TEMPLATE" ]] && gen+=(--topology-template "$TOPOLOGY_TEMPLATE")
    fi
    if [[ "$DISCOVERY" == eds ]]; then
      gen+=(--discovery eds --eds-path /eds/cassandra.yaml)
      EDS_ARGS=("${gen[@]}" --access-log /dev/null --tls-mode "$TLS_MODE")
      publish_endpoints "$RUN/eds" || { say "writing the endpoints file failed"; return 1; }
    fi
    if [[ "$REQUEST_LOG" == json ]]; then
      gen+=(--request-log /run-dir/access.log.requests)
      [[ "$REQUEST_LOG_ERRORS_ONLY" == on ]] && gen+=(--request-log-errors-only)
      [[ -n "$REQUEST_LOG_MIN_DURATION" ]] && gen+=(--request-log-min-duration "$REQUEST_LOG_MIN_DURATION")
      (( REQUEST_LOG_SAMPLE > 1 )) && gen+=(--request-log-sample "$REQUEST_LOG_SAMPLE")
      : >"$RUN/access.log.requests"
    fi
    if [[ "$TLS_MODE" != off && "$TLS_SECRETS" == sds ]]; then
      SDS_HOST_DIR="$RUN/sds"
      publish_secrets "$SDS_HOST_DIR" || { say "writing the SDS secret files failed"; return 1; }
    fi
    if want_rotation; then
      if [[ "$PROXY_LAYOUT" == address ]]; then gen+=(--probe "$PROXY_IP:$PROBE_PORT,$PROBE_IP:$NODE_CQL_PORT,DNS:cassandra1")
      else gen+=(--probe "0.0.0.0:$PROBE_PORT,$PROBE_IP:$NODE_CQL_PORT,DNS:cassandra1"); fi
    fi
    : >"$RUN/access.log"
    proxy_started=1
    launch_envoy "$proxy_name" "$PROXY_IP" "$RUN" add_proxy_addresses "${gen[@]}" || return 1
    version="$envoy_version"
  fi
  wait_tcp "$PROXY_IP" "$CONTACT_PORT" 15 || { say "the proxy does not accept connections on $PROXY_IP:$CONTACT_PORT"; return 1; }
  for i in 1 2 3; do
    wait_tcp "$(node_ep_host "$i")" "$(node_ep_port "$i")" 15 ||
      { say "the proxy does not accept connections on $(node_ep "$i")"; return 1; }
  done
  python3 "$report" init --run "$RUN" "proxy_version=$version"
  say "proxy up: $PROXY_KIND, contact $PROXY_IP:$CONTACT_PORT, nodes $(node_ep 1) $(node_ep 2) $(node_ep 3) ($version)"
}

proxy_alive() {
  [[ "$(docker inspect -f '{{.State.Running}}' "$proxy_name" 2>/dev/null)" == true ]] ||
    { say "the proxy container is no longer running (see $RUN/envoy.log, $RUN/proxy.stdout.log)"; return 1; }
}

proxy_cpu_usec() {  # CPU time a proxy container (default: the proxy) has used, from its cgroup (v2, then v1)
  docker exec "${1:-$proxy_name}" sh -c '
    if [ -r /sys/fs/cgroup/cpu.stat ]; then awk "/^usage_usec/{print \$2}" /sys/fs/cgroup/cpu.stat
    elif [ -r /sys/fs/cgroup/cpuacct/cpuacct.usage ]; then echo $(( $(cat /sys/fs/cgroup/cpuacct/cpuacct.usage) / 1000 ))
    fi' 2>/dev/null
}

scrape_stats() { curl -sf -m 10 "http://$PROXY_IP:$ADMIN_PORT/stats?format=json" -o "$1" || { say "cannot read the proxy's /stats"; return 1; }; }

# ---- scenarios ------------------------------------------------------------------------------------
# Each runs in a subshell with set -e; a scenario fails by exiting non-zero.

scenario_passthrough() {
  local dir="$RUN/passthrough" since driver c name proto compress wl
  mkdir -p "$dir"; since="$(date +%s)"
  for driver in $DRIVERS; do
    for c in $(matrix "$driver"); do
      IFS=: read -r name proto compress wl <<<"$c"
      [[ "$name" =~ $PASSTHROUGH_CASES ]] || continue
      run_case "$dir" "$driver" "$name" direct  "${NODE_IPS[0]}" "$NODE_CQL_PORT" "$RW_ROLE,$RO_ROLE" "$proto" --compress "$compress" --scenario "$wl"
      run_case "$dir" "$driver" "$name" proxied "$PROXY_IP" "$CONTACT_PORT"      "$RW_ROLE,$RO_ROLE" "$proto" --compress "$compress" --scenario "$wl"
    done
  done
  collect_audit "$since" "$dir"
  proxy_alive
  python3 "$report" passthrough --run "$RUN"
}

scenario_audit() {
  local dir="$RUN/audit" since tag path host port source node role pass i driver proto out
  mkdir -p "$dir"; since="$(date +%s)"
  ensure_probe_table
  # 1. Statements that carry a marker literal, as each role, on every path. cqlsh keeps to the one
  #    host it is given, so all of its statements cross the proxy.
  printf 'tag\tpath\trole\ttarget\tsource\tnode\tout\n' >"$dir/markers.tsv"
  local paths=()
  for i in 1 2 3; do paths+=("direct-node$i:${NODE_IPS[i-1]}:$NODE_CQL_PORT:$CQLSH_IP:${NODE_IPS[i-1]}"); done
  paths+=("proxy-contact:$PROXY_IP:$CONTACT_PORT:$PROXY_IP:")
  for i in 1 2 3; do paths+=("proxy-node$i:$(node_ep_host "$i"):$(node_ep_port "$i"):$PROXY_IP:${NODE_IPS[i-1]}"); done
  for path in "${paths[@]}"; do
    IFS=: read -r path host port source node <<<"$path"
    for role in cassandra "$RW_ROLE" "$RO_ROLE"; do
      case "$role" in cassandra) pass=cassandra ;; "$RW_ROLE") pass="$RW_PASS" ;; *) pass="$RO_PASS" ;; esac
      tag="m$$-$path-$role"; out="marker-$path-$role.out"
      cqlsh_run "$host" "$port" "$role" "$pass" \
        "SELECT v FROM testbed.proxied_probe WHERE id = '$tag'; INSERT INTO testbed.proxied_probe (id, v) VALUES ('$tag', 'w');" >"$dir/$out"
      printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$tag" "$path" "$role" "$host:$port" "$source" "$node" "$out" >>"$dir/markers.tsv"
    done
    printf '  markers %-14s done\n' "$path" >&2
  done
  # 2. Driver workloads through the contact port: the full workload (app_rw, and app_ro for its
  #    last two steps), a login as each other role, and a wrong password.
  for driver in $DRIVERS; do
    proto="$(top_proto "$driver")"
    run_case "$dir" "$driver" full        proxied "$PROXY_IP" "$CONTACT_PORT" "$RW_ROLE,$RO_ROLE" "$proto" --scenario full
    run_case "$dir" "$driver" login-ro    proxied "$PROXY_IP" "$CONTACT_PORT" "$RO_ROLE" "$proto" --scenario handshake --user "$RO_ROLE" --pass "$RO_PASS"
    run_case "$dir" "$driver" login-super proxied "$PROXY_IP" "$CONTACT_PORT" cassandra  "$proto" --scenario handshake --user cassandra --pass cassandra
    run_case "$dir" "$driver" badcreds    proxied "$PROXY_IP" "$CONTACT_PORT" "$RW_ROLE" "$proto" --scenario badcreds
  done
  collect_audit "$since" "$dir"
  proxy_alive
  python3 "$report" audit --run "$RUN"
}

scenario_stats() {
  local dir="$RUN/stats" i driver proto
  mkdir -p "$dir"
  ensure_probe_table
  scrape_stats "$dir/stats-0.json"
  # 1. The scripted conversation on every listener (from this host; any client address will do).
  local ptls=()
  needs_tls "$PROXY_IP" && ptls=(--tls-ca "$TLS_DIR/ca.crt" --tls-cert "$TLS_DIR/clients/$CLIENT_CERT.crt" --tls-key "$TLS_DIR/clients/$CLIENT_CERT.key")
  python3 "$lib/cqlprobe.py" --host "$PROXY_IP" --port "$CONTACT_PORT" --tag "s$$-contact" "${ptls[@]}" >"$dir/probe-contact.json" || true
  for i in 1 2 3; do
    python3 "$lib/cqlprobe.py" --host "$(node_ep_host "$i")" --port "$(node_ep_port "$i")" --tag "s$$-node$i" "${ptls[@]}" >"$dir/probe-node$i.json" || true
  done
  sleep 1
  scrape_stats "$dir/stats-1.json"
  # 2. Driver workloads on the contact port.
  for driver in $DRIVERS; do
    proto="$(top_proto "$driver")"
    run_case "$dir" "$driver" full     proxied "$PROXY_IP" "$CONTACT_PORT" "$RW_ROLE,$RO_ROLE" "$proto" --scenario full
    run_case "$dir" "$driver" badcreds proxied "$PROXY_IP" "$CONTACT_PORT" "$RW_ROLE" "$proto" --scenario badcreds
  done
  sleep 2
  scrape_stats "$dir/stats-2.json"
  # The same stats as Prometheus would scrape them, checked against what the dashboards, rules
  # and alerts of observability/ refer to.
  curl -sf -m 10 "http://$PROXY_IP:$ADMIN_PORT/stats/prometheus" -o "$dir/stats.prom" || say "cannot read /stats/prometheus"
  if [[ -s "$dir/stats.prom" && -f "$root/observability/tools/check-metrics.py" ]]; then
    python3 "$root/observability/tools/check-metrics.py" "$dir/stats.prom" >"$dir/check-metrics.txt" 2>&1
    echo "$?" >"$dir/check-metrics.rc"
  fi
  proxy_alive
  python3 "$report" stats --run "$RUN"
}

scenario_mirrored() {
  local dir="$RUN/mirrored" since driver
  mkdir -p "$dir"; since="$(date +%s)"
  for driver in $DRIVERS; do
    run_case "$dir" "$driver" full proxied "$PROXY_IP" "$CONTACT_PORT" "$RW_ROLE,$RO_ROLE" "$(top_proto "$driver")" --scenario full
  done
  sleep 3   # access log lines are written when a connection closes and flushed every 500 ms
  cp "$RUN/access.log" "$dir/access.log"
  scrape_stats "$dir/stats.json"
  collect_audit "$since" "$dir"
  proxy_alive
  python3 "$report" mirrored --run "$RUN"
}

# stress <log> <hdr file name> <op> <host> <port> <whitelist: yes|no>
stress() {
  local log="$1" hdr="$2" op="$3" host="$4" port="$5" node=(-node "$host")
  [[ "$6" == yes ]] && node=(-node whitelist "$host")
  local tls=() mount=()
  if needs_tls "$host"; then
    mount=(-v "$TLS_DIR:/tls:ro")
    tls=(-transport "truststore=/tls/truststore.p12" "truststore-password=$TLS_STORE_PASS"
         "keystore=/tls/clients/admin.p12" "keystore-password=$TLS_STORE_PASS")
  fi
  # The same workload as scripts/bench.sh, plus the HDR log (the summary rounds to 0.1 ms, half
  # of the p50 budget). HOME: cassandra-stress writes there and the image's is not ours.
  docker run --rm --name "cqltb-px-$$-stress" --label "$label" --network "$NETWORK" --ip "$STRESS_IP" \
    --user "$(id -u):$(id -g)" --security-opt label=disable -v "$RUN/bench:/out" "${mount[@]}" \
    -e MAX_HEAP_SIZE=512M -e HEAP_NEWSIZE=128M -e HOME=/tmp "$CASSANDRA_IMAGE" \
    /opt/cassandra/tools/bin/cassandra-stress "$op" n="$BENCH_OPS" cl=LOCAL_QUORUM \
      -rate threads="$BENCH_THREADS" "${node[@]}" -port native="$port" \
      -mode native cql3 user=cassandra password=cassandra \
      -schema "replication(strategy=NetworkTopologyStrategy,dc1=3)" "${tls[@]}" \
      -log hdrfile="/out/$hdr" >"$log" 2>&1
}

scenario_bench() {
  local dir="$RUN/bench" rep op path order host port whitelist cpu0 cpu1 start rc log hdr out n
  mkdir -p "$dir"
  local dhost="${NODE_IPS[0]}" dport="$NODE_CQL_PORT" phost="$PROXY_IP" pport
  if [[ "$BENCH_SCOPE" == node ]]; then
    phost="$(node_ep_host 1)"; pport="$(node_ep_port 1)"; whitelist=yes
  elif [[ "$BENCH_SCOPE" == cluster ]]; then
    pport="$CONTACT_PORT"; whitelist=no
  else
    say "BENCH_SCOPE must be node or cluster"; return 1
  fi
  python3 "$report" init --run "$RUN" "bench_ops=$BENCH_OPS" "bench_threads=$BENCH_THREADS" "bench_reps=$BENCH_REPS" \
    "bench_scope=$BENCH_SCOPE" "bench_direct_target=$dhost:$dport" "bench_proxied_target=$phost:$pport"
  printf 'rep\top\tpath\ttarget\tlog\thdr\tcpu_before_usec\tcpu_after_usec\twall_ms\trc\n' >"$dir/runs.tsv"
  # Optional third leg: the same proxy with the per-request log on, as a second Envoy.
  local lhost="$TLS_FAULT_IP" lport="$CONTACT_PORT" third="" cname
  if [[ "$BENCH_REQUEST_LOG" == on ]]; then
    local largs=(--request-log /run-dir/access.log.requests --topology-mode "$TOPOLOGY_MODE")
    if [[ "$TOPOLOGY_MODE" != passthrough ]]; then
      local ids adv="$TLS_FAULT_IP:$CONTACT_PORT" i; ids="$(node_host_ids)"
      for i in 1 2 3; do adv+=",$TLS_FAULT_IP:$(( NODE_PORT_BASE + i - 1 ))"; done
      largs+=(--advertise "$adv" --host-ids "$ids")
    fi
    start_aux_proxy "$dir/logleg" "${largs[@]}"
    [[ "$BENCH_SCOPE" == node ]] && lport="$NODE_PORT_BASE"
    third=" proxied-log"
    python3 "$report" init --run "$RUN" "bench_log_target=$lhost:$lport"
  fi
  local flip=0
  for (( rep = 1; rep <= BENCH_REPS; rep++ )); do
    for op in write read; do
      # Interleave, and swap the order every time, so drift (compaction, caches, a neighbour)
      # does not always land on the same side: write D P, read P D, write D P, ... With an odd
      # number of operations per repetition the order of each operation also alternates by rep.
      if (( flip )); then order="$third proxied direct"; else order="direct proxied$third"; fi
      flip=$(( 1 - flip ))
      for path in $order; do
        cname="$proxy_name"
        case "$path" in
          direct) host="$dhost"; port="$dport" ;;
          proxied) host="$phost"; port="$pport" ;;
          proxied-log) host="$lhost"; port="$lport"; cname="$fault_name" ;;
        esac
        log="$op-$path-rep$rep.log"; hdr="$op-$path-rep$rep.hdr"; rc=0
        cpu0="$(proxy_cpu_usec "$cname")"; start="$(now_ms)"
        stress "$dir/$log" "$hdr" "$op" "$host" "$port" "$whitelist" || rc=$?
        cpu1="$(proxy_cpu_usec "$cname")"
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$rep" "$op" "$path" "$host:$port" "$log" "$hdr" \
          "$cpu0" "$cpu1" "$(( $(now_ms) - start ))" "$rc" >>"$dir/runs.tsv"
        printf '  rep %s %-5s %-11s exit %s  %s\n' "$rep" "$op" "$path" "$rc" \
          "$(grep -E '^(Op rate|Latency median|Latency 99th)' "$dir/$log" | sed 's/ *\[.*//; s/  */ /g' | paste -sd';')" >&2
      done
    done
  done
  if [[ -n "$third" ]]; then
    wc -l <"$dir/logleg/access.log.requests" >"$dir/logleg/request-log-lines.txt" 2>/dev/null || true
    stop_fault_proxy "$dir/logleg"
    rm -f "$dir/logleg/access.log.requests"   # hundreds of megabytes; the line count is kept
  fi
  proxy_alive
  # In the style of bench/results/, never over an existing file (the baseline stays).
  local base="$root/bench/results/$(date +%Y-%m-%d)-proxied-$PROXY_KIND"
  if [[ "$PROXY_KIND" == envoy && "$CQL_FILTER" == off ]]; then base+="-nofilter"; fi
  [[ "$TLS_MODE" == off ]] || base+="-tls-$TLS_MODE"
  out="$base.txt"; n=2
  while [[ -e "$out" ]]; do out="$base-$n.txt"; n=$(( n + 1 )); done
  python3 "$report" bench --run "$RUN" --results-file "$out"
}

scenario_failover() {
  local dir="$RUN/failover" n="$FAILOVER_NODE" rep mode host port driver t_kill t_start t_ready t_end i started deadline
  [[ "$n" =~ ^[123]$ ]] || { say "FAILOVER_NODE must be 1, 2 or 3"; return 1; }
  local victim="${NODE_CONTAINERS[n-1]}" victim_ip="${NODE_IPS[n-1]}"
  mkdir -p "$dir"
  python3 "$report" init --run "$RUN" "failover_node=$n" "failover_down_secs=$FAILOVER_DOWN_SECS" "failover_reps=$FAILOVER_REPS"
  ensure_probe_table
  printf 'rep\tmode\ttarget\tvictim\tdrivers\tkill_ms\tstart_ms\tcql_ready_ms\tend_ms\n' >"$dir/rounds.tsv"
  for (( rep = 1; rep <= FAILOVER_REPS; rep++ )); do
    for mode in direct proxied; do
      # The victim is the contact point, so its connections are the ones that cross the proxy.
      if [[ "$mode" == direct ]]; then host="$victim_ip"; port="$NODE_CQL_PORT"; else host="$(node_ep_host "$n")"; port="$(node_ep_port "$n")"; fi
      started=""
      for driver in $DRIVERS; do
        DOCKER_OPTS=(-d)
        # gocql's own log says which error its connections got (a reset, or an end of file).
        local dlog=(); [[ "$driver" == gocql ]] && dlog=(--driver-log info)
        workload_container "$driver" "cqltb-px-$$-fo-$driver" "$host" "$port" --proto "$(top_proto "$driver")" \
          --scenario failover --duration 3600 "${dlog[@]}" >/dev/null
        started+="${started:+,}$driver"
      done
      # Cassandra's own DOWN and UP events, as a client registered on a surviving node gets them
      # (straight from the node): the reference for which signal each driver acted on.
      local survivor="${NODE_IPS[n % 3]}" etls=() epid
      needs_tls "$survivor" && etls=(--tls-ca "$TLS_DIR/ca.crt" --tls-cert "$TLS_DIR/clients/admin.crt" --tls-key "$TLS_DIR/clients/admin.key")
      python3 "$lib/cqlevents.py" --host "$survivor" --port "$NODE_CQL_PORT" --user "$RW_ROLE" --pass "$RW_PASS" "${etls[@]}" \
        >"$dir/events-$mode-rep$rep.log" 2>&1 &
      epid=$!
      # What a client gets that connects to the victim's address, ten times a second, from before
      # the kill until after the restart: a reset or an orderly close (drivers tell them apart).
      local ctls=() ppid="" dpid s_node=$(( n % 3 + 1 ))
      needs_tls "$host" && ctls=(--tls-ca "$TLS_DIR/ca.crt" --tls-cert "$TLS_DIR/clients/$CLIENT_CERT.crt" --tls-key "$TLS_DIR/clients/$CLIENT_CERT.key")
      python3 "$lib/deadprobe.py" --host "$host" --port "$port" --interval-ms 100 --timeout 3 "${ctls[@]}" \
        --duration $(( FAILOVER_WARM_SECS + FAILOVER_DOWN_SECS + 45 )) >"$dir/deadprobe-$mode-rep$rep.log" 2>&1 &
      dpid=$!
      if [[ "$mode" == proxied && "$PROXY_KIND" == envoy ]]; then
        # The same registration through the proxy, at a surviving node's address: with node events
        # on, the proxy's own DOWN arrives here long before Cassandra's.
        python3 "$lib/cqlevents.py" --host "$(node_ep_host "$s_node")" --port "$(node_ep_port "$s_node")" \
          --user "$RW_ROLE" --pass "$RW_PASS" "${ctls[@]}" >"$dir/events-proxy-$mode-rep$rep.log" 2>&1 &
        ppid=$!
        scrape_stats "$dir/stats-$mode-rep$rep-0.json" || true
      fi
      say "failover $mode rep $rep: $started reading through $host:$port; warming up ${FAILOVER_WARM_SECS}s"
      sleep "$FAILOVER_WARM_SECS"
      t_kill="$(now_ms)"; docker kill "$victim" >/dev/null
      say "failover $mode rep $rep: killed $victim, down for ${FAILOVER_DOWN_SECS}s"
      sleep "$FAILOVER_DOWN_SECS"
      t_start="$(now_ms)"; docker start "$victim" >/dev/null
      wait_tcp "$victim_ip" "$NODE_CQL_PORT" 300 || { say "$victim did not open its CQL port again"; return 1; }
      t_ready="$(now_ms)"
      say "failover $mode rep $rep: $victim serves CQL again after $(( (t_ready - t_start) / 1000 ))s; waiting up to ${FAILOVER_RECOVER_SECS}s for the drivers"
      # Stop early once every driver has had a request answered by the node again (it names the
      # node by its own address or by the proxy endpoint it was given as contact point).
      deadline=$(( $(date +%s) + FAILOVER_RECOVER_SECS ))
      while (( $(date +%s) < deadline )); do
        i=0
        for driver in $DRIVERS; do
          docker logs "cqltb-px-$$-fo-$driver" 2>&1 |
            awk -v t="$t_start" -v a="$victim_ip:$NODE_CQL_PORT" -v b="$host:$port" \
              '$1 == "EVT" && $3 == "first" && $2 >= t && (index($4, a) || index($4, b)) {found = 1} END {exit !found}' || i=1
        done
        (( i == 0 )) && break
        sleep 2
      done
      sleep 3; t_end="$(now_ms)"
      for driver in $DRIVERS; do
        docker logs "cqltb-px-$$-fo-$driver" >"$dir/$driver-$mode-rep$rep.log" 2>&1 || true
        docker rm -f "cqltb-px-$$-fo-$driver" >/dev/null 2>&1 || true
      done
      kill "$epid" "$dpid" $ppid 2>/dev/null || true; wait "$epid" "$dpid" $ppid 2>/dev/null || true
      [[ -n "$ppid" ]] && { scrape_stats "$dir/stats-$mode-rep$rep-1.json" || true; }
      printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$rep" "$mode" "$host:$port" "$victim_ip:$NODE_CQL_PORT" "$started" "$t_kill" "$t_start" "$t_ready" "$t_end" >>"$dir/rounds.tsv"
      wait_node_healthy "$victim" || { say "$victim is not healthy again"; return 1; }
      sleep 10   # let gossip settle before the next kill
    done
  done
  proxy_alive
  python3 "$report" failover --run "$RUN"
}

scenario_tls() {
  local dir="$RUN/tls" since driver proto fault d roles="$RW_ROLE,$RO_ROLE"
  mkdir -p "$dir"; since="$(date +%s)"
  ensure_probe_table
  python3 "$report" init --run "$RUN" "tls_fault_ip=$TLS_FAULT_IP" \
    "client_spiffe@json={\"$CLIENT_CERT\":\"$(spiffe_id "$TLS_DIR/clients/$CLIENT_CERT.crt")\",\"$CLIENT_CERT_2\":\"$(spiffe_id "$TLS_DIR/clients/$CLIENT_CERT_2.crt")\"}" \
    "node_spiffe@json=[\"$(spiffe_id "$TLS_DIR/nodes/cassandra1.crt")\",\"$(spiffe_id "$TLS_DIR/nodes/cassandra2.crt")\",\"$(spiffe_id "$TLS_DIR/nodes/cassandra3.crt")\"]"

  # 1. Every driver's full workload, direct (mutual TLS to the nodes) and through the contact
  #    address, under a packet capture. In "both", also a login with a second certificate.
  start_capture "$dir/capture.pcap"
  for driver in $DRIVERS; do
    proto="$(top_proto "$driver")"
    run_case "$dir" "$driver" full direct  "${NODE_IPS[0]}" "$NODE_CQL_PORT" "$roles" "$proto" --scenario full
    run_case "$dir" "$driver" full proxied "$PROXY_IP" "$CONTACT_PORT"      "$roles" "$proto" --scenario full
    if [[ "$TLS_MODE" == both ]]; then
      CASE_CERT="$CLIENT_CERT_2" run_case "$dir" "$driver" second-identity proxied "$PROXY_IP" "$CONTACT_PORT" "$RW_ROLE" "$proto" --scenario handshake
    fi
  done
  stop_capture
  sleep 3   # access log lines are written when a connection closes and flushed every 500 ms
  cp "$RUN/access.log" "$dir/access.log"
  scrape_stats "$dir/stats-0.json"

  # 2. What Envoy must refuse from clients ("both" only; in "upstream" its listeners are plaintext
  #    by design). Each is one login attempt per driver.
  if [[ "$TLS_MODE" == both ]]; then
    for driver in $DRIVERS; do
      proto="$(top_proto "$driver")"
      CASE_CERT=none     run_case "$dir" "$driver" client-no-cert        refused "$PROXY_IP" "$CONTACT_PORT" "$RW_ROLE" "$proto" --scenario handshake
      CASE_CERT=intruder run_case "$dir" "$driver" client-untrusted-cert refused "$PROXY_IP" "$CONTACT_PORT" "$RW_ROLE" "$proto" --scenario handshake
      CASE_TLS=off       run_case "$dir" "$driver" client-plaintext      refused "$PROXY_IP" "$CONTACT_PORT" "$RW_ROLE" "$proto" --scenario handshake
      # The other direction: a client that does not trust the CA of Envoy's certificate.
      CASE_CA=other-ca   run_case "$dir" "$driver" client-distrusts-proxy refused "$PROXY_IP" "$CONTACT_PORT" "$RW_ROLE" "$proto" --scenario handshake
    done
    sleep 3
    cp "$RUN/access.log" "$dir/access-refusals.log"
    scrape_stats "$dir/stats-1.json"
  fi

  # 3. What Cassandra must refuse from Envoy, and what Envoy must refuse from a node: a second
  #    Envoy whose upstream side is broken in one way at a time.
  for fault in no-client-cert untrusted-client-cert wrong-node-san; do
    d="$dir/fault-$fault"
    start_fault_proxy "$fault" "$d"
    for driver in $DRIVERS; do
      run_case "$dir" "$driver" "envoy-$fault" refused "$TLS_FAULT_IP" "$CONTACT_PORT" "$RW_ROLE" "$(top_proto "$driver")" --scenario handshake
    done
    sleep 2
    curl -sf -m 10 "http://$TLS_FAULT_IP:$ADMIN_PORT/stats?format=json" -o "$d/stats.json" || true
    stop_fault_proxy "$d"
  done
  # What the nodes logged about the handshakes they refused.
  for d in 1 2 3; do
    docker logs --since "$since" "${NODE_CONTAINERS[d-1]}" 2>&1 | grep -E -i 'ssl|tls|certificate|handshake' | grep -v FileAuditLogger | cut -c1-400 | tail -n 200 >"$dir/node$d-tls.log" || true
  done
  collect_audit "$since" "$dir"
  proxy_alive
  python3 "$report" tls --run "$RUN"
}

scenario_rotation() {
  local dir="$RUN/rotation" sds="$RUN/sds" admin="http://$PROXY_IP:$ADMIN_PORT" driver i
  local pki="$RUN/rotation/pki" rec="$RUN/rotation/steps.jsonl" base="$RUN/rotation/.stats-base.json"
  local pub="$root/testbed/tls/publish-sds-secret.sh" both=0
  [[ "$TLS_MODE" == both ]] && both=1
  mkdir -p "$dir" "$pki"; : >"$rec"
  ensure_probe_table
  local counters='^sds\.|ssl_context_update_by_sds|context_secrets_not_ready'

  # Second generations (same identity and SANs, new key and serial), a server certificate nobody
  # trusts, and a client certificate from a second CA that is only trusted once it is in the bundle.
  "$root/testbed/tls/gen-certs.sh" --issue envoy-client "$pki/client-gen2"
  "$root/testbed/tls/gen-certs.sh" --issue envoy-server "$pki/server-gen2"
  "$root/testbed/tls/gen-certs.sh" --issue envoy-server "$pki/server-untrusted" other-ca
  "$root/testbed/tls/gen-certs.sh" --issue client-orders "$pki/orders-ca2" ca2
  serial() { openssl x509 -in "$1" -noout -serial | cut -d= -f2; }
  local c1 c2 cu s1 s2 su ca1 ca2
  c1="$(serial "$TLS_DIR/envoy/client.crt")"; c2="$(serial "$pki/client-gen2.crt")"; cu="$(serial "$TLS_DIR/envoy/untrusted-client.crt")"
  s1="$(serial "$TLS_DIR/envoy/server.crt")"; s2="$(serial "$pki/server-gen2.crt")"; su="$(serial "$pki/server-untrusted.crt")"
  ca1="$(serial "$TLS_DIR/ca.crt")"; ca2="$(serial "$TLS_DIR/ca2.crt")"
  python3 "$report" init --run "$RUN" "rotation_hold_secs=$ROTATION_HOLD_SECS" \
    "rotation_serials@json={\"client_gen1\":\"$c1\",\"client_gen2\":\"$c2\",\"client_untrusted\":\"$cu\",\"server_gen1\":\"$s1\",\"server_gen2\":\"$s2\",\"server_untrusted\":\"$su\",\"ca\":\"$ca1\",\"ca2\":\"$ca2\"}"

  # How the probes of this host reach the proxy: like any client of the mode.
  local ctls=() ca2tls=()
  if (( both )); then
    ctls=(--tls-ca "$TLS_DIR/ca.crt" --tls-cert "$TLS_DIR/clients/$CLIENT_CERT.crt" --tls-key "$TLS_DIR/clients/$CLIENT_CERT.key")
    ca2tls=(--tls-ca "$TLS_DIR/ca.crt" --tls-cert "$pki/orders-ca2.crt" --tls-key "$pki/orders-ca2.key")
  fi
  rp() { python3 "$lib/rotprobe.py" "$@" --record "$rec"; }
  mark() { printf '%s\t%s\n' "$1" "$(now_ms)" >>"$dir/marks.tsv"; }
  # cql <step> <what> <ok|fail> [more rotprobe options]: a new connection through the contact address
  cql() { local st="$1" what="$2" exp="$3"; shift 3
          rp cql --step "$st" --what "$what" --host "$PROXY_IP" --port "$CONTACT_PORT" "${ctls[@]}" --expect "$exp" "$@"; }
  # presented <step> <what> <serial>: the client certificate a new upstream connection presents
  presented() { rp upstream --step "$1" --what "$2" --host "$PROXY_IP" --port "$PROBE_PORT" "${ctls[@]}" --expect-serial "$3"; }
  loaded() { local st="$1" what="$2"; shift 2; rp certs --step "$st" --what "$what" --admin "$admin" "$@"; }
  counters_before() { rp stats --step - --admin "$admin" --name "$counters" --save "$base"; }
  counted() { local st="$1" what="$2"; shift 2; local e=() x; for x in "$@"; do e+=(--expect "$x"); done
              rp stats --step "$st" --what "$what" --admin "$admin" --name "$counters" --baseline "$base" "${e[@]}"; }
  printf 'mark\tms\n' >"$dir/marks.tsv"

  # The test TLS server behind the probe listener. It requires a client certificate of the test
  # CA and answers with a page that contains the certificate it was shown.
  docker image inspect "$OPENSSL_IMAGE" >/dev/null 2>&1 || docker build -q -t cqltb-workload-python "$root/workloads/python" >/dev/null
  docker run -d --name "$probe_name" --label "$label" --network "$NETWORK" --ip "$PROBE_IP" --security-opt label=disable \
    -v "$TLS_DIR:/tls:ro" --entrypoint openssl "$OPENSSL_IMAGE" s_server -accept "$NODE_CQL_PORT" -www -quiet \
    -cert /tls/nodes/cassandra1.crt -key /tls/nodes/cassandra1.key -CAfile /tls/ca.crt -Verify 1 >/dev/null
  wait_tcp "$PROBE_IP" "$NODE_CQL_PORT" 15 || { say "the test TLS server does not listen on $PROBE_IP:$NODE_CQL_PORT"; return 1; }

  # The steady load: every driver's read loop through the contact address, for the whole scenario.
  for driver in $DRIVERS; do
    DOCKER_OPTS=(-d)
    workload_container "$driver" "cqltb-px-$$-rot-$driver" "$PROXY_IP" "$CONTACT_PORT" --proto "$(top_proto "$driver")" \
      --scenario failover --duration 3600 >/dev/null
  done
  say "rotation: $DRIVERS reading through $PROXY_IP:$CONTACT_PORT; warming up ${ROTATION_WARM_SECS}s"
  sleep "$ROTATION_WARM_SECS"

  loaded baseline "Envoy has the first generation loaded" --want-chain "$c1" --want-ca "$ca1" $( (( both )) && echo --want-chain "$s1")
  presented baseline "the client certificate a new upstream connection presents" "$c1"
  cql baseline "a new connection through the contact address works" ok $( (( both )) && echo --want-server-serial "$s1")
  mark first_swap

  # 1. Envoy's client certificate, second generation.
  counters_before
  "$pub" "$sds" envoy_client cert "$pki/client-gen2.crt" "$pki/client-gen2.key"
  loaded rotate-client "Envoy loads the new client certificate without a restart" --want-chain "$c2" --not-chain "$c1" --wait 10
  counted rotate-client "SDS counters" 'sds\.envoy_client\.update_success=1' 'sds\.envoy_client\.update_rejected=0' \
    'cassandra_contact\.client_ssl_socket_factory\.ssl_context_update_by_sds=>0'
  presented rotate-client "a new upstream connection presents the new certificate" "$c2"
  cql rotate-client "Cassandra accepts a new connection made with it" ok
  mark client_rotated
  sleep 2

  # 2. Envoy's server certificate, second generation.
  if (( both )); then
    counters_before
    "$pub" "$sds" envoy_server cert "$pki/server-gen2.crt" "$pki/server-gen2.key"
    loaded rotate-server "Envoy loads the new server certificate without a restart" --want-chain "$s2" --not-chain "$s1" --wait 10
    counted rotate-server "SDS counters" 'sds\.envoy_server\.update_success=1' 'server_ssl_socket_factory\.ssl_context_update_by_sds=>0'
    cql rotate-server "a new client handshake sees the new certificate, and the connection works" ok --want-server-serial "$s2"
    sleep 2
  fi

  # 3. A client certificate the nodes do not trust: new connections fail, old ones carry on
  #    (the workloads' logs), and a good certificate repairs it.
  mark untrusted_client_begin
  "$pub" "$sds" envoy_client cert "$TLS_DIR/envoy/untrusted-client.crt" "$TLS_DIR/envoy/untrusted-client.key"
  loaded untrusted-client "Envoy loads it (it cannot know what the nodes trust)" --want-chain "$cu" --not-chain "$c2" --wait 10
  cql untrusted-client "a new connection fails: Cassandra refuses Envoy's certificate" fail
  sleep "$ROTATION_HOLD_SECS"
  cql untrusted-client "still failing after ${ROTATION_HOLD_SECS}s" fail
  "$pub" "$sds" envoy_client cert "$pki/client-gen2.crt" "$pki/client-gen2.key"
  loaded untrusted-client "the good certificate is loaded again" --want-chain "$c2" --not-chain "$cu" --wait 10
  cql untrusted-client "new connections work again" ok --retry 10
  presented untrusted-client "and present the good certificate" "$c2"
  mark untrusted_client_end

  # 4. A server certificate the clients do not trust.
  if (( both )); then
    mark untrusted_server_begin
    "$pub" "$sds" envoy_server cert "$pki/server-untrusted.crt" "$pki/server-untrusted.key"
    loaded untrusted-server "Envoy loads it" --want-chain "$su" --not-chain "$s2" --wait 10
    cql untrusted-server "a new client refuses Envoy's certificate" fail
    sleep "$ROTATION_HOLD_SECS"
    "$pub" "$sds" envoy_server cert "$pki/server-gen2.crt" "$pki/server-gen2.key"
    loaded untrusted-server "the good certificate is loaded again" --want-chain "$s2" --not-chain "$su" --wait 10
    cql untrusted-server "new clients connect again" ok --want-server-serial "$s2" --retry 10
    mark untrusted_server_end
  fi

  # 5. Secret files Envoy cannot use: each is renamed into place like a good one.
  counters_before
  printf 'resources: [this is: not, valid yaml\n' >"$sds/.broken"; mv -f "$sds/.broken" "$sds/envoy_client.yaml"; sleep 1.5
  counted malformed-yaml "a file that is not YAML is counted as a failed update" 'sds\.envoy_client\.update_failure=1' 'sds\.envoy_client\.update_success=0'
  loaded malformed-yaml "the previous certificate stays loaded" --want-chain "$c2"
  cql malformed-yaml "new connections still work" ok
  presented malformed-yaml "and present the previous certificate" "$c2"
  counters_before
  : >"$sds/.broken"; mv -f "$sds/.broken" "$sds/envoy_client.yaml"; sleep 1.5
  counted empty-file "an empty file is counted as a failed update" 'sds\.envoy_client\.update_failure=1' 'sds\.envoy_client\.update_success=0'
  loaded empty-file "the previous certificate stays loaded" --want-chain "$c2"
  cql empty-file "new connections still work" ok
  counters_before
  "$pub" "$sds" envoy_client cert "$TLS_DIR/envoy/client.crt" "$pki/client-gen2.key"; sleep 1.5   # gen1 certificate, gen2 key
  counted key-mismatch "a certificate with another certificate's key is rejected" 'sds\.envoy_client\.update_rejected=1' 'sds\.envoy_client\.update_success=0'
  loaded key-mismatch "the previous certificate stays loaded" --want-chain "$c2" --not-chain "$c1"
  cql key-mismatch "new connections still work" ok
  counters_before
  "$pub" "$sds" envoy_client cert "$pki/client-gen2.crt" "$pki/client-gen2.key"; sleep 1
  counted key-mismatch "a good file afterwards is accepted" 'sds\.envoy_client\.update_success=1'
  # Not a rename: the file is rewritten in place, as a careless hook would do it.
  counters_before
  "$pub" "$dir/.scratch" envoy_client cert "$TLS_DIR/envoy/client.crt" "$TLS_DIR/envoy/client.key"
  cat "$dir/.scratch/envoy_client.yaml" >"$sds/envoy_client.yaml"; sleep 2
  counted rewrite-in-place "a file rewritten in place (no rename) is not noticed" 'sds\.envoy_client\.update_attempt=0'
  loaded rewrite-in-place "the certificate in the file (first generation) is not loaded" --want-chain "$c2" --not-chain "$c1"
  "$pub" "$sds" envoy_client cert "$pki/client-gen2.crt" "$pki/client-gen2.key"; sleep 1

  # 6. CA bundles. Upstream: a second CA next to the first changes nothing for the nodes; a
  #    bundle without the nodes' CA makes new connections fail until the CA is back.
  counters_before
  "$pub" "$sds" upstream_ca ca "$TLS_DIR/ca.crt" "$TLS_DIR/ca2.crt"
  loaded ca-upstream "Envoy loads a bundle with a second CA" --want-ca "$ca1" --want-ca "$ca2" --wait 10
  counted ca-upstream "SDS counters" 'sds\.upstream_ca\.update_success=1'
  cql ca-upstream "new connections work with the larger bundle" ok
  mark upstream_ca_dropped_begin
  "$pub" "$sds" upstream_ca ca "$TLS_DIR/ca2.crt"; sleep 1
  cql ca-upstream "with a bundle that lacks the nodes' CA, new connections fail" fail
  sleep "$ROTATION_HOLD_SECS"
  "$pub" "$sds" upstream_ca ca "$TLS_DIR/ca.crt"
  # With CONTACT_LB=source_ip the contact cluster has a health check, which also needs the CA:
  # the nodes count as unhealthy until the next check has passed with the bundle that is back.
  cql ca-upstream "and work again when it is back (after the next health check, where there is one)" ok --retry 10
  mark upstream_ca_dropped_end
  if (( both )); then
    # Downstream: a client whose certificate is from the second CA is refused until that CA is
    # in the bundle, and again once it is taken out.
    rp cql --step ca-downstream --what "a client of the second CA is refused before the bundle has it" \
      --host "$PROXY_IP" --port "$CONTACT_PORT" "${ca2tls[@]}" --expect fail
    counters_before
    "$pub" "$sds" downstream_ca ca "$TLS_DIR/ca.crt" "$TLS_DIR/ca2.crt"; sleep 1
    counted ca-downstream "SDS counters" 'sds\.downstream_ca\.update_success=1'
    rp cql --step ca-downstream --what "the same client connects once the second CA is in the bundle" \
      --host "$PROXY_IP" --port "$CONTACT_PORT" "${ca2tls[@]}" --expect ok
    cql ca-downstream "clients of the first CA still connect" ok
    "$pub" "$sds" downstream_ca ca "$TLS_DIR/ca.crt"; sleep 1
    rp cql --step ca-downstream --what "and it is refused again when the CA is taken out" \
      --host "$PROXY_IP" --port "$CONTACT_PORT" "${ca2tls[@]}" --expect fail
  fi
  mark end_swaps
  sleep 3

  for driver in $DRIVERS; do
    docker logs "cqltb-px-$$-rot-$driver" >"$dir/steady-$driver.log" 2>&1 || true
    docker rm -f "cqltb-px-$$-rot-$driver" >/dev/null 2>&1 || true
  done
  mark steady_stopped
  docker rm -f "$probe_name" >/dev/null 2>&1 || true
  sleep 3   # access log lines are written when a connection closes and flushed every 500 ms
  cp "$RUN/access.log" "$dir/access.log"
  curl -sf -m 10 "$admin/certs" -o "$dir/certs-end.json" || true

  # 7. An Envoy that is started before its secrets are there (a second one, at TLS_FAULT_IP).
  local late="$dir/late" out fadmin="http://$TLS_FAULT_IP:$ADMIN_PORT" names="upstream_ca envoy_client"
  (( both )) && names+=" downstream_ca envoy_server"
  mkdir -p "$late/sds"
  SDS_HOST_DIR="$late/sds"
  if out="$(start_fault_proxy none "$late" 2>&1)"; then
    rp note --step start-without-files --what "Envoy started although no secret file exists" --pass false --detail "it runs"
    stop_fault_proxy "$late"
  else
    rp note --step start-without-files --what "with no secret files at all, Envoy refuses the config and does not start" --pass true \
      --detail "$(grep -h -m1 -o 'paths must refer to an existing path[^`]*' "$late/envoy-validate.log" "$late/envoy.log" 2>/dev/null | head -1 | cut -c1-200)"
    docker rm -f "$fault_name" >/dev/null 2>&1 || true
  fi
  for i in $names; do : >"$late/sds/$i.yaml"; done   # the files exist, with nothing in them
  LAUNCH_SKIP_VALIDATE=1 start_fault_proxy none "$late" ||
    { rp note --step start-with-empty-files --what "Envoy starts with empty secret files" --pass false --detail "it did not become ready"; }
  if [[ "$(curl -s -m 2 "$fadmin/ready")" == LIVE* ]]; then
    rp note --step start-with-empty-files --what "with empty secret files Envoy starts and reports LIVE" --pass true --detail "listeners are up"
    rp cql --step start-with-empty-files --what "but refuses connections while it has no secrets" \
      --host "$TLS_FAULT_IP" --port "$CONTACT_PORT" "${ctls[@]}" --expect fail
    rp stats --step start-with-empty-files --what "counted as secrets not ready" --admin "$fadmin" --name 'context_secrets_not_ready|^sds\..*update_failure' \
      --expect 'context_secrets_not_ready=>0'
    SDS_HOST_DIR="$late/sds"; publish_secrets "$late/sds"
    rp cql --step start-with-empty-files --what "once the files are published it serves, without a restart" \
      --host "$TLS_FAULT_IP" --port "$CONTACT_PORT" "${ctls[@]}" --expect ok --retry 10
  fi
  stop_fault_proxy "$late"
  SDS_HOST_DIR="$RUN/sds"

  proxy_alive
  python3 "$report" rotation --run "$RUN"
}

scenario_requestlog() {
  local dir="$RUN/requestlog" since i driver proto
  mkdir -p "$dir"; since="$(date +%s)"
  ensure_probe_table
  local ptls=()
  needs_tls "$PROXY_IP" && ptls=(--tls-ca "$TLS_DIR/ca.crt" --tls-cert "$TLS_DIR/clients/$CLIENT_CERT.crt" --tls-key "$TLS_DIR/clients/$CLIENT_CERT.key")
  python3 "$report" init --run "$RUN" \
    "requestlog_options=errors_only=$REQUEST_LOG_ERRORS_ONLY min_duration=$REQUEST_LOG_MIN_DURATION sample=$REQUEST_LOG_SAMPLE" \
    "host_ip=$(docker network inspect "$NETWORK" -f '{{(index .IPAM.Config 0).Gateway}}')" \
    "client_spiffe@json={\"$CLIENT_CERT\":\"$( [[ "$TLS_MODE" == both ]] && spiffe_id "$TLS_DIR/clients/$CLIENT_CERT.crt")\"}"
  # 1. The scripted conversation on every listener: every frame it sends is known.
  printf 'name\ttarget\tstart_ms\tend_ms\ttag\n' >"$dir/probes.tsv"
  local name host port t0
  for i in 0 1 2 3; do
    if (( i == 0 )); then name=contact; host="$PROXY_IP"; port="$CONTACT_PORT"; else name="node$i"; host="$(node_ep_host "$i")"; port="$(node_ep_port "$i")"; fi
    t0="$(now_ms)"
    python3 "$lib/cqlprobe.py" --host "$host" --port "$port" --tag "r$$-$name" "${ptls[@]}" >"$dir/probe-$name.json" || true
    printf '%s\t%s\t%s\t%s\t%s\n' "$name" "$host:$port" "$t0" "$(now_ms)" "r$$-$name" >>"$dir/probes.tsv"
    sleep 0.3
  done
  # 2. Driver workloads through the contact address.
  for driver in $DRIVERS; do
    proto="$(top_proto "$driver")"
    run_case "$dir" "$driver" full     proxied "$PROXY_IP" "$CONTACT_PORT" "$RW_ROLE,$RO_ROLE" "$proto" --scenario full
    run_case "$dir" "$driver" badcreds proxied "$PROXY_IP" "$CONTACT_PORT" "$RW_ROLE" "$proto" --scenario badcreds
  done
  sleep 3   # both logs are flushed every 500 ms; connection lines are written at close
  cp "$RUN/access.log.requests" "$dir/requests.log"
  cp "$RUN/access.log" "$dir/access.log"
  proxy_alive
  python3 "$report" requestlog --run "$RUN"
}

scenario_discovery() {
  local dir="$RUN/discovery" eds="$RUN/eds" admin="http://$PROXY_IP:$ADMIN_PORT" n="$DISCOVERY_NODE" driver
  [[ "$n" =~ ^[123]$ ]] || { say "DISCOVERY_NODE must be 1, 2 or 3"; return 1; }
  local addr="${NODE_IPS[n-1]}" adv_host adv_port other=$(( n % 3 + 1 )) rec="$RUN/discovery/steps.jsonl" base="$RUN/discovery/.stats-base.json"
  adv_host="$(node_ep_host "$n")"; adv_port="$(node_ep_port "$n")"
  mkdir -p "$dir"; : >"$rec"
  ensure_probe_table
  local filter=0; [[ "$CQL_FILTER" == on && "$TOPOLOGY_MODE" == mirrored ]] && filter=1
  python3 "$report" init --run "$RUN" "discovery_node=$n" "discovery_node_address=$addr" "discovery_node_endpoint=$adv_host:$adv_port" \
    "discovery_hold_secs=$DISCOVERY_HOLD_SECS"
  local ctls=()
  needs_tls "$PROXY_IP" && ctls=(--tls-ca "$TLS_DIR/ca.crt" --tls-cert "$TLS_DIR/clients/$CLIENT_CERT.crt" --tls-key "$TLS_DIR/clients/$CLIENT_CERT.key")
  local counters='^cql\..*\.(update_rejected|node_added|node_removed|node_down|node_up|topology_events_synthesized|hosts_without_metadata|hosts_invalid|cx_unknown_local_address)$|^cluster\.cassandra\.(membership_total|membership_healthy|update_success|update_rejected)$'
  rp() { python3 "$lib/rotprobe.py" "$@" --record "$rec"; }
  mark() { printf '%s\t%s\n' "$1" "$(now_ms)" >>"$dir/marks.tsv"; }
  hosts() { local st="$1" what="$2"; shift 2; rp hosts --step "$st" --what "$what" --admin "$admin" --cluster cassandra --wait 15 "$@"; }
  counters_before() { rp stats --step - --admin "$admin" --name "$counters" --save "$base"; }
  counted() { local st="$1" what="$2"; shift 2; local e=() x; for x in "$@"; do e+=(--expect "$x"); done
              rp stats --step "$st" --what "$what" --admin "$admin" --name "$counters" --baseline "$base" "${e[@]}"; }
  # cql <step> <what> <host> <ok|fail>: a new connection to one of the proxy's addresses
  cql() { rp cql --step "$1" --what "$2" --host "$3" --port "$CONTACT_PORT" "${ctls[@]}" --expect "$4" --retry 5; }
  printf 'mark\tms\n' >"$dir/marks.tsv"

  # Events as a registered client gets them: through the proxy (its own, and Cassandra's that it
  # forwards), and from a node directly (nothing happens to Cassandra here, so nothing is expected).
  local epid ppid etls=()
  needs_tls "${NODE_IPS[other-1]}" && etls=(--tls-ca "$TLS_DIR/ca.crt" --tls-cert "$TLS_DIR/clients/admin.crt" --tls-key "$TLS_DIR/clients/admin.key")
  python3 "$lib/cqlevents.py" --host "${NODE_IPS[other-1]}" --port "$NODE_CQL_PORT" --user "$RW_ROLE" --pass "$RW_PASS" "${etls[@]}" \
    >"$dir/events-cassandra.log" 2>&1 &
  epid=$!
  python3 "$lib/cqlevents.py" --host "$(node_ep_host "$other")" --port "$(node_ep_port "$other")" --user "$RW_ROLE" --pass "$RW_PASS" "${ctls[@]}" \
    >"$dir/events-proxy.log" 2>&1 &
  ppid=$!
  for driver in $DRIVERS; do
    DOCKER_OPTS=(-d)
    local dlog=(); [[ "$driver" == gocql ]] && dlog=(--driver-log info)
    workload_container "$driver" "cqltb-px-$$-disc-$driver" "$PROXY_IP" "$CONTACT_PORT" --proto "$(top_proto "$driver")" \
      --scenario failover --duration 3600 "${dlog[@]}" >/dev/null
  done
  say "discovery: $DRIVERS reading through $PROXY_IP:$CONTACT_PORT; warming up ${FAILOVER_WARM_SECS}s"
  sleep "$FAILOVER_WARM_SECS"
  hosts baseline "Envoy has every node, healthy" --healthy "${NODE_IPS[0]}" --healthy "${NODE_IPS[1]}" --healthy "${NODE_IPS[2]}"
  cql baseline "a new connection to the contact address works" "$PROXY_IP" ok
  (( filter )) && cql baseline "and one to node $n's address" "$adv_host" ok

  # 1. Node n leaves the endpoints file.
  counters_before; mark remove
  publish_endpoints "$eds" --eds-omit "$n"
  hosts remove "the node leaves Envoy's cluster when the file is replaced" --absent "$addr"
  counted remove "counters" 'cluster\.cassandra\.update_success=>0' 'cluster\.cassandra\.membership_total=-1' \
    $( (( filter )) && echo 'node_removed=>0' )
  cql remove "the contact address still serves" "$PROXY_IP" ok
  (( filter )) && rp cql --step remove --what "a connection to the removed node's address is refused" \
    --host "$adv_host" --port "$adv_port" "${ctls[@]}" --expect fail
  sleep "$DISCOVERY_HOLD_SECS"

  # 2. It comes back.
  counters_before; mark add
  publish_endpoints "$eds"
  hosts add "the node is back in the cluster and healthy" --healthy "$addr"
  counted add "counters" 'cluster\.cassandra\.membership_total=1' $( (( filter )) && echo 'node_added=>0' )
  (( filter )) && cql add "its address serves again" "$adv_host" ok
  sleep "$DISCOVERY_HOLD_SECS"

  # 3. Discovery says it is unhealthy, although it answers.
  counters_before; mark unhealthy
  publish_endpoints "$eds" --eds-unhealthy "$n"
  hosts unhealthy "the node is unhealthy by discovery" --unhealthy "$addr"
  counted unhealthy "counters" 'cluster\.cassandra\.membership_healthy=-1' 'cluster\.cassandra\.membership_total=0' \
    $( (( filter )) && echo 'node_down=>0' )
  cql unhealthy "the contact address still serves" "$PROXY_IP" ok
  (( filter )) && rp cql --step unhealthy --what "a connection to the unhealthy node's address is refused" \
    --host "$adv_host" --port "$adv_port" "${ctls[@]}" --expect fail
  sleep "$DISCOVERY_HOLD_SECS"

  # 4. And healthy again.
  counters_before; mark healthy
  publish_endpoints "$eds"
  hosts healthy "the node is healthy again" --healthy "$addr"
  counted healthy "counters" 'cluster\.cassandra\.membership_healthy=1' $( (( filter )) && echo 'node_up=>0' )
  sleep "$DISCOVERY_HOLD_SECS"

  # 5. A set of endpoints that makes no usable node map: two nodes with one host id. Envoy itself
  #    takes it (it is a valid ClusterLoadAssignment); cql_proxy must keep the last good map.
  counters_before; mark invalid
  publish_endpoints "$eds" --eds-duplicate-host-id
  sleep 2
  if (( filter )); then
    counted invalid "cql_proxy rejects the set and keeps the last good map" 'update_rejected=>0' 'node_removed=0' 'node_added=0'
    cql invalid "node 1's address still serves" "$(node_ep_host 1)" ok
    cql invalid "node 2's address still serves" "$(node_ep_host 2)" ok
  else
    rp note --step invalid --what "two endpoints with one host id: only cql_proxy can reject that; not checked without the filter" --pass true \
      --detail "Envoy alone accepts the set"
  fi
  cql invalid "the contact address still serves" "$PROXY_IP" ok
  publish_endpoints "$eds"; mark restored
  sleep 3
  hosts restored "every node is there and healthy at the end" --healthy "${NODE_IPS[0]}" --healthy "${NODE_IPS[1]}" --healthy "${NODE_IPS[2]}"
  mark end

  for driver in $DRIVERS; do
    docker logs "cqltb-px-$$-disc-$driver" >"$dir/steady-$driver.log" 2>&1 || true
    docker rm -f "cqltb-px-$$-disc-$driver" >/dev/null 2>&1 || true
  done
  kill "$epid" "$ppid" 2>/dev/null || true; wait "$epid" "$ppid" 2>/dev/null || true
  sleep 3
  cp "$RUN/access.log" "$dir/access.log"
  scrape_stats "$dir/stats-end.json" || true
  proxy_alive
  python3 "$report" discovery --run "$RUN"
}

# ---- main -----------------------------------------------------------------------------------------

(( $# )) || usage
scenarios=()
for s in "$@"; do
  case "$s" in
    all) scenarios+=(passthrough audit stats mirrored bench failover)
         [[ "$TLS_MODE" != off ]] && scenarios+=(tls)
         [[ "$TLS_MODE" != off && "$TLS_SECRETS" == sds ]] && scenarios+=(rotation) ;;
    passthrough|audit|stats|mirrored|bench|failover|tls|rotation|requestlog|discovery) scenarios+=("$s") ;;
    -h|--help|help) usage ;;
    *) say "unknown scenario '$s'"; usage ;;
  esac
done

preflight
RUN="$RESULTS_ROOT/$(date -u +%Y%m%dT%H%M%SZ)-$PROXY_KIND"
mkdir -p "$RUN" || die "cannot create $RUN"
RUN="$(cd "$RUN" && pwd)"
# Run output is not for git (bench/results/ is where kept summaries go).
[[ -e "$RESULTS_ROOT/.gitignore" ]] || printf '*\n' >"$RESULTS_ROOT/.gitignore"
trap cleanup EXIT
trap 'exit 130' INT TERM

expect_all_proxied=0; [[ "$TOPOLOGY_MODE" != passthrough ]] && expect_all_proxied=1
python3 "$report" init --run "$RUN" \
  "proxy_kind=$PROXY_KIND" "proxy_ip=$PROXY_IP" "contact_port=$CONTACT_PORT" "admin_port=$ADMIN_PORT" \
  "proxy_layout=$PROXY_LAYOUT" "contact_endpoint=$PROXY_IP:$CONTACT_PORT" "tls_mode=$TLS_MODE" "testbed_tls=$TESTBED_TLS" "upstream_connect=$UPSTREAM_CONNECT" "tls_secrets=$TLS_SECRETS" "contact_lb=$CONTACT_LB" \
  "discovery=$DISCOVERY" "health_check=$HEALTH_CHECK" "close_on_unhealthy=$CLOSE_ON_UNHEALTHY" "node_events=$NODE_EVENTS" \
  "reset_on_dead=$RESET_ON_DEAD" "request_log=$REQUEST_LOG" "stats_config=$STATS_CONFIG" \
  "event_address_mode=$EVENT_ADDRESS_MODE" "internode_address_mode=$INTERNODE_ADDRESS_MODE" \
  "node_endpoints@json=[\"$(node_ep 1)\",\"$(node_ep 2)\",\"$(node_ep 3)\"]" \
  "nodes@json=[\"${NODE_IPS[0]}\",\"${NODE_IPS[1]}\",\"${NODE_IPS[2]}\"]" \
  "driver_ips@json={\"gocql\":\"${DRIVER_IP[gocql]}\",\"python\":\"${DRIVER_IP[python]}\",\"java\":\"${DRIVER_IP[java]}\",\"node\":\"${DRIVER_IP[node]}\"}" \
  "drivers=$DRIVERS" "cql_filter=$CQL_FILTER" "topology_mode=$TOPOLOGY_MODE" "expect_all_proxied=$expect_all_proxied" \
  "envoy_bin=$ENVOY_BIN" "envoy_image=$ENVOY_IMAGE" "envoy_concurrency=$ENVOY_CONCURRENCY" \
  "cassandra_image=$CASSANDRA_IMAGE" "rw_role=$RW_ROLE" "ro_role=$RO_ROLE" \
  "scenarios@json=[$(printf '"%s",' "${scenarios[@]}" | sed 's/,$//')]" \
  "started=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  "host=$(uname -srm), $(nproc) cpus, $(free -g | awk '/Mem:/{print $2}')G RAM, page size $(getconf PAGESIZE)" ||
  die "cannot write $RUN/run.json"
say "results in $RUN"

if [[ "$PROXY_KIND" == socat && "$TLS_MODE" != off ]]; then
  # Nothing to start: say so for every scenario and leave a normal summary.
  for s in "${scenarios[@]}"; do
    python3 "$report" skip --run "$RUN" --scenario "$s" \
      --reason "the socat stand-in neither originates nor terminates TLS (TLS_MODE=$TLS_MODE); needs PROXY_KIND=envoy"
  done
  python3 "$report" init --run "$RUN" "finished=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  python3 "$report" summary --run "$RUN"
  exit $?
fi

build_workloads || exit 2
start_proxy || exit 2

for s in "${scenarios[@]}"; do
  say "---- $s"
  skip=""
  case "$s" in
    stats)
      [[ "$PROXY_KIND" == envoy ]] || skip="the $PROXY_KIND stand-in has no cql_proxy counters; needs PROXY_KIND=envoy"
      [[ "$PROXY_KIND" == envoy && "$CQL_FILTER" != on ]] && skip="CQL_FILTER=off: no cql_proxy filter in the listeners" ;;
    mirrored)
      [[ "$PROXY_KIND" == envoy ]] || skip="the $PROXY_KIND stand-in has no access log and rewrites nothing; needs PROXY_KIND=envoy" ;;
    requestlog)
      if [[ "$PROXY_KIND" != envoy || "$CQL_FILTER" != on ]]; then skip="the per-request log is cql_proxy's: needs PROXY_KIND=envoy and CQL_FILTER=on"
      elif [[ "$REQUEST_LOG" != json ]]; then skip="REQUEST_LOG=off: set REQUEST_LOG=json"; fi ;;
    discovery)
      if [[ "$PROXY_KIND" != envoy ]]; then skip="needs PROXY_KIND=envoy"
      elif [[ "$DISCOVERY" != eds ]]; then skip="DISCOVERY=static: the nodes are fixed in the config; set DISCOVERY=eds"; fi ;;
    rotation)
      if [[ "$TLS_MODE" == off ]]; then skip="TLS_MODE=off: no certificates to rotate (set TLS_MODE=upstream or both, on the TLS test bed)"
      elif [[ "$TLS_SECRETS" != sds ]]; then skip="TLS_SECRETS=static: Envoy reads certificate files once, at startup; rotation needs TLS_SECRETS=sds"; fi ;;
    tls)
      [[ "$TLS_MODE" != off ]] || skip="TLS_MODE=off: nothing to check (set TLS_MODE=upstream or both, on the TLS test bed)" ;;
  esac
  if [[ -n "$skip" ]]; then
    python3 "$report" skip --run "$RUN" --scenario "$s" --reason "$skip"
    continue
  fi
  # Not "( ... ) || ...": bash ignores set -e inside a command that is tested.
  ( set -e; "scenario_$s" )
  rc=$?
  (( rc == 0 )) || say "scenario $s failed (exit $rc)"
done

stop_proxy
python3 "$report" init --run "$RUN" "finished=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
python3 "$report" summary --run "$RUN"
