#!/bin/bash
# Patch the stock cassandra.yaml before handing off to the image's entrypoint:
#   - PasswordAuthenticator + CassandraAuthorizer (roles and grants enforced)
#   - audit logging on, using FileAuditLogger, so events land in system.log / stdout
#     and can be checked with `docker logs` (see scripts/audit.sh)
set -euo pipefail

conf=/etc/cassandra/cassandra.yaml

sed -i -E \
  -e 's/^authenticator:.*/authenticator: PasswordAuthenticator/' \
  -e 's/^authorizer:.*/authorizer: CassandraAuthorizer/' \
  "$conf"

sed -i -E '/^audit_logging_options:/,/^[a-z]/{
  s/^  enabled: false/  enabled: true/
  s/class_name: BinAuditLogger/class_name: FileAuditLogger/
}' "$conf"

# Optional: a CQL port other than 9042 for this node (docker-compose.ports.yml).
# The node then advertises it as native_port in other nodes' system.peers_v2,
# which is what shows whether a driver honours that column.
if [[ -n "${CQLTB_NATIVE_PORT:-}" ]]; then
  sed -i -E "s/^native_transport_port:.*/native_transport_port: ${CQLTB_NATIVE_PORT}/" "$conf"
fi

exec docker-entrypoint.sh "$@"
