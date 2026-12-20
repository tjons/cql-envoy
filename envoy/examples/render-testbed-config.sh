#!/usr/bin/env bash
# Renders an Envoy configuration for the local test bed (testbed/docker-compose.yml) in mirrored
# mode and prints it.
#
#   envoy/examples/render-testbed-config.sh [--contact-address ADDRESS]
#       [--node-addresses A,B,C] [--port PORT] [--status FILE]
#       [--discovery static|eds] [--eds-path PATH] [--endpoints] > envoy.yaml
#
# Mirrored mode needs the host_id of every node, and a rebuilt test bed has new ones. They are
# read from `nodetool status` on cassandra1 (or from FILE, a saved copy of that output).
#
#   --contact-address ADDRESS  the address clients configure as their contact point.
#                              Default 172.30.42.50.
#   --node-addresses A,B,C     the address each node is advertised at, in the order of the
#                              nodes' own addresses. Default 172.30.42.51,172.30.42.52,172.30.42.53.
#   --port PORT                the port of the contact address and of every node address.
#                              Default 9042.
#   --discovery static|eds     static (the default): the nodes are listed in the filter's
#                              configuration, with a listener and a cluster for each.
#                              eds: the nodes are the endpoints of one cluster, read from a
#                              file that can be replaced while Envoy runs; one listener serves
#                              every address.
#   --eds-path PATH            with --discovery eds: where Envoy finds the endpoints file.
#                              Default /etc/envoy/eds/cassandra.yaml.
#   --endpoints                with --discovery eds: print the endpoints file instead of the
#                              Envoy configuration.
#
# The Envoy process has to own the contact address and every node address. The defaults are
# those of scripts/proxied.sh (PROXY_IP, PROXY_NODE_IPS), which runs Envoy in a container on the
# test bed network and gives it these addresses. The listeners set freebind, so Envoy starts
# before the addresses are there.
set -euo pipefail

CONTACT_ADDRESS=172.30.42.50
NODE_ADDRESSES=172.30.42.51,172.30.42.52,172.30.42.53
PORT=9042
STATUS_FILE=
NATIVE_PORT=9042
DISCOVERY=static
EDS_PATH=/etc/envoy/eds/cassandra.yaml
ENDPOINTS=

while [[ $# -gt 0 ]]; do
  case "$1" in
    --contact-address) CONTACT_ADDRESS="${2:?}"; shift 2 ;;
    --node-addresses) NODE_ADDRESSES="${2:?}"; shift 2 ;;
    --port) PORT="${2:?}"; shift 2 ;;
    --status) STATUS_FILE="${2:?}"; shift 2 ;;
    --discovery) DISCOVERY="${2:?}"; shift 2 ;;
    --eds-path) EDS_PATH="${2:?}"; shift 2 ;;
    --endpoints) ENDPOINTS=1; shift ;;
    *) sed -n '2,31p' "$0" >&2; exit 2 ;;
  esac
done
IFS=, read -r -a advertised <<<"${NODE_ADDRESSES}"
[[ "${DISCOVERY}" == static || "${DISCOVERY}" == eds ]] || {
  echo "--discovery must be static or eds" >&2
  exit 2
}

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
if [[ -n "${STATUS_FILE}" ]]; then
  status="$(cat "${STATUS_FILE}")"
else
  status="$(docker compose -f "${REPO}/testbed/docker-compose.yml" exec -T cassandra1 nodetool status)"
fi

# Lines of `nodetool status` look like
#   UN  172.30.42.11  104.5 KiB  16  100.0%  cbdb6f16-e759-4b1d-8cac-5c0513964d9a  rack1
# Keep "address host_id" of every node, sorted by address.
nodes="$(awk '
  $1 ~ /^[UD][NLJM]$/ {
    for (i = 3; i <= NF; i++) {
      if ($i ~ /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/) {
        print $2, $i
      }
    }
  }' <<<"${status}" | sort -t. -k1,1n -k2,2n -k3,3n -k4,4n)"
[[ -n "${nodes}" ]] || { echo "no nodes found in the nodetool status output" >&2; exit 1; }

addresses=()
host_ids=()
while read -r address host_id; do
  addresses+=("${address}")
  host_ids+=("${host_id}")
done <<<"${nodes}"
[[ ${#advertised[@]} -eq ${#addresses[@]} ]] || {
  echo "the test bed has ${#addresses[@]} nodes, --node-addresses lists ${#advertised[@]}" >&2
  exit 1
}

# ---- pieces both layouts share ----------------------------------------------------------------

# The filter's own settings, in every cql_proxy configuration.
filter_settings() {
  cat <<YAML
          # The default is 256 MiB, the limit of the protocol. Keep it in line with
          # native_transport_max_frame_size of the cluster.
          max_frame_size: 16777216
          # A client that is sent to a node that is down gets a TCP reset, as from a dead node
          # it connected to directly, not an orderly close in the middle of its handshake.
          # Drivers tell the two apart (gocql gives up on the host at once after a reset and
          # retries for three seconds after an orderly close).
          reset_until_upstream_responds: true
          # One line per CQL request on Envoy's standard output; remove it to switch per-request
          # logging off. The %CQL_...% commands are the filter's, the others are Envoy's and
          # describe the connection.
          access_log:
          - name: envoy.access_loggers.stdout
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog
              log_format:
                text_format_source:
                  inline_string: "[%CQL_START_TIME%] %CQL_OPCODE% stream=%CQL_STREAM% v%CQL_PROTOCOL_VERSION% role=%CQL_ROLE% keyspace=%CQL_KEYSPACE% consistency=%CQL_CONSISTENCY% outcome=%CQL_OUTCOME% result=%CQL_RESULT_KIND% error=%CQL_ERROR_NAME% bytes=%CQL_REQUEST_BYTES%/%CQL_RESPONSE_BYTES% us=%CQL_DURATION%/%CQL_UPSTREAM_DURATION% client=%DOWNSTREAM_REMOTE_ADDRESS% upstream=%UPSTREAM_HOST% driver=%CQL_DRIVER_NAME%/%CQL_DRIVER_VERSION%\\n"
          # Uncomment to log only what failed or took 100 ms or more, or one request in ten.
          # access_log_options:
          #   errors_only: true
          #   min_duration: 0.1s
          #   sample_one_in: 10
YAML
}

# Health checking, for a cluster. The filter turns a node that fails it into a DOWN event for
# registered clients (Cassandra's own comes some twenty seconds after a node dies), and with
# no panic mode a client is never sent to a node that is known to be down.
health() {
  cat <<YAML
    # A TCP connect every 250 ms. Two failures in a row take a node out (0.25 to 0.5 s after it
    # stops answering, plus the filter's node_events delay of 0.1 s), one success brings it back.
    # A node that only fails a check now and then is the business of these thresholds.
    health_checks:
    - timeout: 0.25s
      interval: 0.25s
      no_traffic_interval: 0.25s
      unhealthy_threshold: 2
      healthy_threshold: 1
      tcp_health_check: {}
    # Connections to a node that fails its health check are closed, also those that would
    # otherwise hang on a node that died without closing them.
    close_connections_on_host_health_failure: true
    common_lb_config:
      # Never fall back to "all hosts" when most are down: a connection for a node that is
      # down is refused at once instead.
      healthy_panic_threshold: { value: 0 }
      # A health change is acted on when it happens, not up to a second later.
      update_merge_window: 0s
YAML
}

endpoint_address() { # <address>
  cat <<YAML
            address:
              socket_address:
                address: $1
                port_value: ${NATIVE_PORT}
YAML
}

# Everything above static_resources. <what the listeners are>
preamble() {
  cat <<YAML
# Envoy in front of the local test bed (testbed/docker-compose.yml) in mirrored mode
# (PLAN.md section 4.4): every Cassandra node is advertised at an address of its own, all on one
# port, next to a contact address. Rendered by envoy/examples/render-testbed-config.sh; the host
# ids are those of one particular build of the test bed, so render it again for yours.
#
#   ${CONTACT_ADDRESS}:${PORT}   the contact address
YAML
  local i
  for i in "${!addresses[@]}"; do
    echo "#   ${advertised[$i]}:${PORT}   node $((i + 1)) (${addresses[$i]}, host_id ${host_ids[$i]})"
  done
  cat <<YAML
#
# The Envoy process has to own all of these addresses. scripts/proxied.sh arranges that (they
# are its PROXY_IP and PROXY_NODE_IPS).
#
YAML
  cat
  cat <<YAML
#
# The contact address. Every driver takes the contact address for the address of whichever node
# its control connection reached, and opens that node's pool there too. So all connections of
# one client to the contact address have to reach one node: the node is chosen by a hash of the
# client's address (hash_policy on tcp_proxy, lb_policy MAGLEV on the cluster). A node that
# fails its health check leaves the hash table; its clients move to another node and back when
# it returns. Listing the node addresses as contact points avoids the matter altogether.
#
# Stats: curl -s ${CONTACT_ADDRESS}:9901/stats | grep '^cql'
# Per-request access log: Envoy's standard output (access_log under each cql_proxy).
admin:
  address:
    socket_address:
      address: 0.0.0.0
      port_value: 9901

stats_config:
  stats_tags:
  # cql.<stat_prefix>.<name> becomes <name> with the tag cql_stat_prefix, so that Prometheus
  # sees envoy_cql_request_total{cql_stat_prefix="contact"} and not one metric family per
  # listener. A stat_prefix must not contain a dot.
  - tag_name: cql_stat_prefix
    regex: '^cql\\.((.*?)\\.)'
  # The latency histograms are in microseconds; Envoy's default buckets are made for
  # milliseconds and would stop at 3.6 s. These run from 50 us to 30 s.
  histogram_bucket_settings:
  - match:
      safe_regex:
        regex: '^cql\\..*_time\$'
    buckets: [50, 100, 250, 500, 1000, 2500, 5000, 10000, 25000, 50000, 100000, 250000, 500000,
              1000000, 2500000, 5000000, 10000000, 30000000]

static_resources:
  listeners:
YAML
}

# ---- nodes from service discovery: one listener, one cluster ---------------------------------

endpoints_file() {
  cat <<YAML
# The Cassandra nodes of the test bed as endpoints of the cluster "cassandra", for
# envoy/examples/envoy-eds.yaml. Envoy reads this file when it starts and again whenever the
# file is replaced. Replace it by renaming a new file over it (mv), never by writing into it:
# Envoy must not see half a file. A node that is added here becomes visible to clients, one
# that is removed disappears from what they are shown; registered clients are told at once.
#
# The filter reads from each endpoint's metadata who the node is (host_id) and where clients
# are told to reach it (advertised_address; advertised_port if it is not the contact port). The
# endpoint's own address is the node's native address. The metadata is under envoy.lb, where
# the load balancer reads it too: the cluster's subset selector on host_id is what sends a
# connection for a node's address to that node. An endpoint without this metadata is not
# visible to clients.
#
# health_status: UNHEALTHY on an endpoint takes the node out as a failed health check does.
version_info: "1"
resources:
- "@type": type.googleapis.com/envoy.config.endpoint.v3.ClusterLoadAssignment
  cluster_name: cassandra
  endpoints:
  - lb_endpoints:
YAML
  local i
  for i in "${!addresses[@]}"; do
    cat <<YAML
    - endpoint:
        address:
          socket_address:
            address: ${addresses[$i]}
            port_value: ${NATIVE_PORT}
      metadata:
        filter_metadata:
          envoy.lb:
            host_id: ${host_ids[$i]}
            advertised_address: "${advertised[$i]}"
YAML
  done
}

eds_config() {
  preamble <<YAML
# The nodes are not listed here: they are the endpoints of the cluster "cassandra", which Envoy
# reads from ${EDS_PATH} (rendered with --discovery eds --endpoints) and
# follows when that file is replaced. A management server speaking EDS over gRPC, or a STATIC or
# STRICT_DNS cluster with the same endpoint metadata, works the same way: the filter only looks
# at the cluster's hosts as Envoy knows them.
#
# One listener serves every address. cql_proxy sees which address a client connected to: for a
# node's address it asks the load balancer for that node (envoy.lb metadata, matched by the
# cluster's subset selector), for the contact address any node will do, and a connection to an
# address that is nobody's is reset. A node that discovery adds needs no change here, only its
# address on the Envoy host. cql_proxy rewrites system.local, system.peers, system.peers_v2 and
# the topology events so that a driver finds each node at its address here.
YAML
  cat <<YAML
  - name: cql
    address:
      socket_address:
        address: 0.0.0.0
        port_value: ${PORT}
    filter_chains:
    - filters:
      - name: envoy.filters.network.cql_proxy
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.cql_proxy.v3alpha.CqlProxy
          stat_prefix: cassandra
YAML
  filter_settings
  cat <<YAML
          topology:
            mode: MIRRORED
            contact_address: "${CONTACT_ADDRESS}"
            contact_port: ${PORT}
            cluster: cassandra
            endpoint_metadata:
              metadata_namespace: envoy.lb
            route_by_local_address: true
            # Every node needs an address of its own for gocql and the Node.js driver; a set
            # of endpoints that breaks this is not applied.
            require_address_per_node: true
      - name: envoy.filters.network.tcp_proxy
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy
          stat_prefix: cassandra
          cluster: cassandra
          # For connections to the contact address: one node per client address.
          hash_policy:
          - source_ip: {}

  clusters:
  - name: cassandra
    type: EDS
    connect_timeout: 1s
    lb_policy: MAGLEV
    eds_cluster_config:
      eds_config:
        resource_api_version: V3
        path_config_source:
          path: ${EDS_PATH}
          watched_directory:
            path: $(dirname "${EDS_PATH}")
    # A connection that asks for a node (envoy.lb host_id, set by cql_proxy) gets that node or
    # nothing; one that asks for none is balanced over all of them.
    lb_subset_config:
      fallback_policy: ANY_ENDPOINT
      subset_selectors:
      - keys: [host_id]
        fallback_policy: NO_FALLBACK
YAML
  health
}

# ---- nodes listed in the configuration: a listener and a cluster for each -------------------

# The topology has to be the same text in every cql_proxy configuration: filter chains with an
# equal topology share what they learn about the cluster.
topology() {
  cat <<YAML
          topology:
            mode: MIRRORED
            contact_address: "${CONTACT_ADDRESS}"
            contact_port: ${PORT}
            # The cluster with every node: its health checks tell the filter which nodes are
            # down, and the filter tells registered clients.
            cluster: cassandra_contact
            static_nodes:
              nodes:
YAML
  local i
  for i in "${!addresses[@]}"; do
    cat <<YAML
              - host_id: ${host_ids[$i]}
                address: "${advertised[$i]}"
                port: ${PORT}
                native_address: "${addresses[$i]}"
                native_port: ${NATIVE_PORT}
YAML
  done
}

listener() { # <name> <address> <stat prefix> <cluster> [contact]
  cat <<YAML
  - name: $1
    address:
      socket_address:
        address: $2
        port_value: ${PORT}
    # The address may be given to the Envoy process after it has started.
    freebind: true
    filter_chains:
    - filters:
      - name: envoy.filters.network.cql_proxy
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.cql_proxy.v3alpha.CqlProxy
          stat_prefix: $3
YAML
  filter_settings
  topology
  cat <<YAML
      - name: envoy.filters.network.tcp_proxy
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy
          stat_prefix: $1
          cluster: $4
YAML
  if [[ -n "${5:-}" ]]; then
    cat <<YAML
          # One node per client address.
          hash_policy:
          - source_ip: {}
YAML
  fi
}

static_config() {
  preamble <<YAML
# Every listener runs cql_proxy in front of tcp_proxy, so each client connection is bound to one
# connection to one node and authenticates there as itself. cql_proxy rewrites system.local,
# system.peers, system.peers_v2 and the topology events so that a driver finds each node at its
# address here. A node's listener routes to that node only; the filter knows the node of a
# connection from the upstream host tcp_proxy picked (native_address below), and from the
# listener address the client used.
YAML
  listener cql_contact "${CONTACT_ADDRESS}" contact cassandra_contact contact
  local i address
  for i in "${!addresses[@]}"; do
    listener "cql_node$((i + 1))" "${advertised[$i]}" "node$((i + 1))" "cassandra_node$((i + 1))"
  done

  cat <<YAML

  clusters:
  - name: cassandra_contact
    type: STATIC
    connect_timeout: 1s
    lb_policy: MAGLEV
    load_assignment:
      cluster_name: cassandra_contact
      endpoints:
      - lb_endpoints:
YAML
  for address in "${addresses[@]}"; do
    echo "        - endpoint:"
    endpoint_address "${address}"
  done
  health
  for i in "${!addresses[@]}"; do
    cat <<YAML
  - name: cassandra_node$((i + 1))
    type: STATIC
    connect_timeout: 1s
    load_assignment:
      cluster_name: cassandra_node$((i + 1))
      endpoints:
      - lb_endpoints:
        - endpoint:
YAML
    endpoint_address "${addresses[$i]}"
    health
  done
}

if [[ "${DISCOVERY}" == eds ]]; then
  if [[ -n "${ENDPOINTS}" ]]; then
    endpoints_file
  else
    eds_config
  fi
else
  static_config
fi
