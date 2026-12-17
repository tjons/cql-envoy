#!/usr/bin/env bash
# Run test scenarios through a proxy in front of the test bed, and compare with
# a direct connection.
#
#   scripts/proxied.sh <scenario>...        one proxy start for all of them
#   scripts/proxied.sh all                  passthrough audit stats mirrored bench failover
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
#                drivers still learn the real addresses
#   bench        cassandra-stress direct and proxied, interleaved, against the
#                PLAN 6.1 budget, with the proxy's CPU time
#   failover     one node killed under load, direct and proxied: time for each
#                driver to stop using it, mark it down, mark it up and use it again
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
#     ENVOY_CONCURRENCY  worker threads (default: Envoy's, one per CPU)
#     ENVOY_ARGS    extra command-line arguments, e.g. "-l debug"
#   PROXY_KIND=socat
#     Plain TCP forwarders (alpine/socat) on the same address and ports, the
#     contact endpoint going to node 1. For dry runs of this harness where the
#     Envoy binary cannot run; stats and mirrored are skipped.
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
#   TOPOLOGY_MODE=mirrored with the address layout needs TOPOLOGY_TEMPLATE, a
#   file with the "topology" (and "topology_node") sections for the proto of
#   the day; the block in envoy.yaml.tmpl is the port-per-node one.
#
# Other settings (environment)
#   CONTACT_PORT=9042  NODE_PORT_BASE=19001 (port layout only)  ADMIN_PORT=9901
#   NETNS_IMAGE                    image with `ip` for the helper container (default: the Cassandra image)
#   DRIVERS="gocql python java node"
#   RESULTS_ROOT=bench/runs        each run gets <UTC time>-<proxy kind>/ below it
#   PASSTHROUGH_CASES=<regex>      only matching cases, e.g. 'v5|badcreds'
#   CASE_TIMEOUT=300               seconds before a workload run is killed
#   BENCH_OPS=200000 BENCH_THREADS=32 BENCH_REPS=3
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
  local used ip wanted=("$PROXY_IP")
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
      if [[ "$ENVOY_BIN" != image ]]; then
        [[ -f "$ENVOY_BIN" && -x "$ENVOY_BIN" ]] || die "ENVOY_BIN=$ENVOY_BIN is not an executable file.
  On the build VM, after the contrib build:  envoy-build run 'cp -L bazel-bin/contrib/exe/envoy-static /build/envoy-contrib'
  Where the binary cannot run (the arm64 laptop), dry-run the harness with PROXY_KIND=socat."
      fi
      docker image inspect "$ENVOY_IMAGE" >/dev/null 2>&1 || die "image ENVOY_IMAGE=$ENVOY_IMAGE is not present (docker pull it, or set ENVOY_IMAGE)" ;;
    socat)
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
  docker run --rm --label "$label" --network "$NETWORK" --ip "$CQLSH_IP" "$CASSANDRA_IMAGE" \
    cqlsh "$1" "$2" -u "$3" -p "$4" --connect-timeout 20 --request-timeout 30 -e "$5" 2>&1 |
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
workload_container() {
  local driver="$1" name="$2" host="$3" port="$4"; shift 4
  local common=(--name "$name" --label "$label" --network "$NETWORK" --ip "${DRIVER_IP[$driver]}" "${DOCKER_OPTS[@]}")
  if [[ "$driver" == gocql ]]; then
    # Go's flag package takes --flag as well as -flag; gocql takes host:port as a contact point.
    docker run "${common[@]}" --security-opt label=disable -v "$RUN/bin:/w:ro" --entrypoint /w/gocql-workload \
      "$CASSANDRA_IMAGE" --hosts "$host:$port" "$@"
  else
    docker run "${common[@]}" "cqltb-workload-$driver" --hosts "$host" --port "$port" "$@"
  fi
}

# run_case <dir> <driver> <case> <mode> <host> <port> <roles> <proto> <workload args...>
# One workload run to completion; appends a line to <dir>/cases.tsv.
run_case() {
  local dir="$1" driver="$2" case="$3" mode="$4" host="$5" port="$6" roles="$7" proto="$8"; shift 8
  local log="$driver-$case.$mode.log" name="cqltb-px-$$-$driver" start rc=0
  [[ -f "$dir/cases.tsv" ]] || printf 'driver\tcase\tmode\ttarget\troles\tproto\tstart_ms\tend_ms\trc\tlog\n' >"$dir/cases.tsv"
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
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$driver" "$case" "$mode" "$host:$port" "$roles" "$proto" \
    "$start" "$(now_ms)" "$rc" "$log" >>"$dir/cases.tsv"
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
    local gen=(--nodes "$nodes" --node-listen "$listen" --admin-port "$ADMIN_PORT"
               --access-log /run-dir/access.log --cql-filter "$CQL_FILTER" --topology-mode "$TOPOLOGY_MODE")
    if [[ "$PROXY_LAYOUT" == address ]]; then
      gen+=(--contact-listen "$PROXY_IP:$CONTACT_PORT" --freebind)
    else
      gen+=(--contact-listen "0.0.0.0:$CONTACT_PORT")
    fi
    if [[ "$TOPOLOGY_MODE" != passthrough ]]; then
      local ids; ids="$(node_host_ids)" || return 1
      gen+=(--advertise "$advertise" --host-ids "$ids")
      [[ -n "$TOPOLOGY_TEMPLATE" ]] && gen+=(--topology-template "$TOPOLOGY_TEMPLATE")
    fi
    python3 "$lib/gen-envoy-config.py" "${gen[@]}" >"$RUN/envoy.yaml" || { say "generating the Envoy config failed"; return 1; }
    : >"$RUN/access.log"
    local bin=envoy mount=()
    if [[ "$ENVOY_BIN" != image ]]; then
      bin=/envoy-under-test
      mount=(-v "$(readlink -f "$ENVOY_BIN"):$bin:ro")
    fi
    # As the invoking user, so the log files in the run directory are ours. label=disable: the
    # bind mounts must stay readable under SELinux without relabelling the host's files.
    local run=(--label "$label" --network "$NETWORK" --user "$(id -u):$(id -g)" --security-opt label=disable
               -v "$RUN:/run-dir" "${mount[@]}" --entrypoint "$bin" "$ENVOY_IMAGE")
    if ! version="$(docker run --rm "${run[@]}" --version 2>&1)"; then
      say "the Envoy binary does not run in $ENVOY_IMAGE:"; echo "$version" | head -5 >&2
      say "wrong architecture, or the image's libc is older than the build container's: try another ENVOY_IMAGE"
      return 1
    fi
    version="$(echo "$version" | grep -m1 version | sed 's/^ *//')"
    if ! docker run --rm "${run[@]}" --mode validate -c /run-dir/envoy.yaml >"$RUN/envoy-validate.log" 2>&1; then
      say "Envoy rejects the generated config ($RUN/envoy.yaml):"
      grep -E 'critical|error' "$RUN/envoy-validate.log" | cut -c1-600 | head -5 >&2
      grep -q "could not find @type.*cql_proxy" "$RUN/envoy-validate.log" &&
        say "this binary has no cql_proxy filter: use the contrib build with the overlay, or CQL_FILTER=off"
      return 1
    fi
    local args=(-c /run-dir/envoy.yaml --log-path /run-dir/envoy.log --disable-hot-restart --file-flush-interval-msec 500)
    [[ -n "$ENVOY_CONCURRENCY" ]] && args+=(--concurrency "$ENVOY_CONCURRENCY")
    # shellcheck disable=SC2206
    [[ -n "$ENVOY_ARGS" ]] && args+=($ENVOY_ARGS)
    docker run -d --name "$proxy_name" --ip "$PROXY_IP" "${run[@]}" "${args[@]}" >/dev/null ||
      { say "could not start the Envoy container"; return 1; }
    proxy_started=1
    add_proxy_addresses || return 1
    # Ready when the admin endpoint says so (listeners are bound before it answers LIVE).
    local ok=0
    for (( i = 0; i < 100; i++ )); do
      [[ "$(curl -s -m 2 "http://$PROXY_IP:$ADMIN_PORT/ready" 2>/dev/null)" == LIVE* ]] && { ok=1; break; }
      [[ "$(docker inspect -f '{{.State.Running}}' "$proxy_name" 2>/dev/null)" == true ]] || break
      sleep 0.2
    done
    if (( ! ok )); then
      say "Envoy did not become ready at http://$PROXY_IP:$ADMIN_PORT/ready; last log lines:"
      { tail -n 15 "$RUN/envoy.log" 2>/dev/null; docker logs --tail 15 "$proxy_name" 2>&1; } | cut -c1-400 >&2
      return 1
    fi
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

proxy_cpu_usec() {  # CPU time the proxy container has used, from its cgroup (v2, then v1)
  docker exec "$proxy_name" sh -c '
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
  python3 "$lib/cqlprobe.py" --host "$PROXY_IP" --port "$CONTACT_PORT" --tag "s$$-contact" >"$dir/probe-contact.json" || true
  for i in 1 2 3; do
    python3 "$lib/cqlprobe.py" --host "$(node_ep_host "$i")" --port "$(node_ep_port "$i")" --tag "s$$-node$i" >"$dir/probe-node$i.json" || true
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
  # The same workload as scripts/bench.sh, plus the HDR log (the summary rounds to 0.1 ms, half
  # of the p50 budget). HOME: cassandra-stress writes there and the image's is not ours.
  docker run --rm --name "cqltb-px-$$-stress" --label "$label" --network "$NETWORK" --ip "$STRESS_IP" \
    --user "$(id -u):$(id -g)" --security-opt label=disable -v "$RUN/bench:/out" \
    -e MAX_HEAP_SIZE=512M -e HEAP_NEWSIZE=128M -e HOME=/tmp "$CASSANDRA_IMAGE" \
    /opt/cassandra/tools/bin/cassandra-stress "$op" n="$BENCH_OPS" cl=LOCAL_QUORUM \
      -rate threads="$BENCH_THREADS" "${node[@]}" -port native="$port" \
      -mode native cql3 user=cassandra password=cassandra \
      -schema "replication(strategy=NetworkTopologyStrategy,dc1=3)" \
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
  local flip=0
  for (( rep = 1; rep <= BENCH_REPS; rep++ )); do
    for op in write read; do
      # Interleave, and swap the order every time, so drift (compaction, caches, a neighbour)
      # does not always land on the same side: write D P, read P D, write D P, ... With an odd
      # number of operations per repetition the order of each operation also alternates by rep.
      if (( flip )); then order="proxied direct"; else order="direct proxied"; fi
      flip=$(( 1 - flip ))
      for path in $order; do
        if [[ "$path" == direct ]]; then host="$dhost"; port="$dport"; else host="$phost"; port="$pport"; fi
        log="$op-$path-rep$rep.log"; hdr="$op-$path-rep$rep.hdr"; rc=0
        cpu0="$(proxy_cpu_usec)"; start="$(now_ms)"
        stress "$dir/$log" "$hdr" "$op" "$host" "$port" "$whitelist" || rc=$?
        cpu1="$(proxy_cpu_usec)"
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$rep" "$op" "$path" "$host:$port" "$log" "$hdr" \
          "$cpu0" "$cpu1" "$(( $(now_ms) - start ))" "$rc" >>"$dir/runs.tsv"
        printf '  rep %s %-5s %-8s exit %s  %s\n' "$rep" "$op" "$path" "$rc" \
          "$(grep -E '^(Op rate|Latency median|Latency 99th)' "$dir/$log" | sed 's/ *\[.*//; s/  */ /g' | paste -sd';')" >&2
      done
    done
  done
  proxy_alive
  # In the style of bench/results/, never over an existing file (the baseline stays).
  local base="$root/bench/results/$(date +%Y-%m-%d)-proxied-$PROXY_KIND"
  if [[ "$PROXY_KIND" == envoy && "$CQL_FILTER" == off ]]; then base+="-nofilter"; fi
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
        workload_container "$driver" "cqltb-px-$$-fo-$driver" "$host" "$port" --proto "$(top_proto "$driver")" \
          --scenario failover --duration 3600 >/dev/null
        started+="${started:+,}$driver"
      done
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
      printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$rep" "$mode" "$host:$port" "$victim_ip:$NODE_CQL_PORT" "$started" "$t_kill" "$t_start" "$t_ready" "$t_end" >>"$dir/rounds.tsv"
      wait_node_healthy "$victim" || { say "$victim is not healthy again"; return 1; }
      sleep 10   # let gossip settle before the next kill
    done
  done
  proxy_alive
  python3 "$report" failover --run "$RUN"
}

# ---- main -----------------------------------------------------------------------------------------

(( $# )) || usage
scenarios=()
for s in "$@"; do
  case "$s" in
    all) scenarios+=(passthrough audit stats mirrored bench failover) ;;
    passthrough|audit|stats|mirrored|bench|failover) scenarios+=("$s") ;;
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
  "proxy_layout=$PROXY_LAYOUT" "contact_endpoint=$PROXY_IP:$CONTACT_PORT" \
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
