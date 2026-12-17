#!/usr/bin/env bash
# Renders an Envoy configuration for the local test bed (testbed/docker-compose.yml) in mirrored
# mode and prints it.
#
#   envoy/examples/render-testbed-config.sh [--contact-address ADDRESS]
#       [--node-addresses A,B,C] [--port PORT] [--status FILE] > envoy.yaml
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

while [[ $# -gt 0 ]]; do
  case "$1" in
    --contact-address) CONTACT_ADDRESS="${2:?}"; shift 2 ;;
    --node-addresses) NODE_ADDRESSES="${2:?}"; shift 2 ;;
    --port) PORT="${2:?}"; shift 2 ;;
    --status) STATUS_FILE="${2:?}"; shift 2 ;;
    *) sed -n '2,22p' "$0" >&2; exit 2 ;;
  esac
done
IFS=, read -r -a advertised <<<"${NODE_ADDRESSES}"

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

# The topology has to be the same text in every cql_proxy configuration: filter chains with an
# equal topology share what they learn about the cluster.
topology() {
  cat <<YAML
          topology:
            mode: MIRRORED
            contact_address: "${CONTACT_ADDRESS}"
            contact_port: ${PORT}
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

listener() { # <name> <address> <stat prefix> <cluster>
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
          # The default is 256 MiB, the limit of the protocol. Keep it in line with
          # native_transport_max_frame_size of the cluster.
          max_frame_size: 16777216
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
  topology
  cat <<YAML
      - name: envoy.filters.network.tcp_proxy
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy
          stat_prefix: $1
          cluster: $4
YAML
}

endpoint() { # <address>
  cat <<YAML
        - endpoint:
            address:
              socket_address:
                address: $1
                port_value: ${NATIVE_PORT}
YAML
}

cat <<YAML
# Envoy in front of the local test bed (testbed/docker-compose.yml) in mirrored mode
# (PLAN.md section 4.4): every Cassandra node is advertised at an address of its own, all on one
# port, next to a contact address. Rendered by envoy/examples/render-testbed-config.sh; the host
# ids are those of one particular build of the test bed, so render it again for yours.
#
#   ${CONTACT_ADDRESS}:${PORT}   the contact address, balanced over all nodes
YAML
for i in "${!addresses[@]}"; do
  echo "#   ${advertised[$i]}:${PORT}   node $((i + 1)) (${addresses[$i]}, host_id ${host_ids[$i]})"
done
cat <<YAML
#
# The Envoy process has to own all of these addresses. scripts/proxied.sh arranges that (they
# are its PROXY_IP and PROXY_NODE_IPS).
#
# Every listener runs cql_proxy in front of tcp_proxy, so each client connection is bound to one
# connection to one node and authenticates there as itself. cql_proxy rewrites system.local,
# system.peers, system.peers_v2 and the topology events so that a driver finds each node at its
# address here. A node's listener routes to that node only; the filter knows the node of a
# connection from the upstream host tcp_proxy picked (native_address below), and from the
# listener address the client used.
#
# Open problem (PLAN.md section 4.4): a driver keeps the contact address as the endpoint of
# whichever node its control connection reached, so with a balanced contact address that node's
# pool may land on other nodes. Listing the node addresses as contact points avoids it.
#
# Stats: curl -s ${CONTACT_ADDRESS}:9901/stats | grep '^cql\\.'
# Per-request access log: Envoy's standard output (access_log under each cql_proxy).
admin:
  address:
    socket_address:
      address: 0.0.0.0
      port_value: 9901

static_resources:
  listeners:
YAML
listener cql_contact "${CONTACT_ADDRESS}" contact cassandra_contact
for i in "${!addresses[@]}"; do
  listener "cql_node$((i + 1))" "${advertised[$i]}" "node$((i + 1))" "cassandra_node$((i + 1))"
done

cat <<YAML

  clusters:
  - name: cassandra_contact
    type: STATIC
    connect_timeout: 5s
    lb_policy: ROUND_ROBIN
    load_assignment:
      cluster_name: cassandra_contact
      endpoints:
      - lb_endpoints:
YAML
for address in "${addresses[@]}"; do
  endpoint "${address}"
done
for i in "${!addresses[@]}"; do
  cat <<YAML
  - name: cassandra_node$((i + 1))
    type: STATIC
    connect_timeout: 5s
    load_assignment:
      cluster_name: cassandra_node$((i + 1))
      endpoints:
      - lb_endpoints:
YAML
  endpoint "${addresses[$i]}"
done
