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

# Optional: TLS on the CQL port (docker-compose.tls.yml; certificates from
# testbed/tls/gen-certs.sh, mounted at /tls). CQLTB_TLS=required means TLS only;
# "optional" also accepts plaintext on the same port. Clients must present a
# certificate of the test CA unless CQLTB_TLS_CLIENT_AUTH=false (5.0 knows only
# true and false: "require_client_auth: optional" is refused at startup).
# Internode traffic stays as it is.
if [[ -n "${CQLTB_TLS:-}" ]]; then
  store="/tls/nodes/$(hostname).p12"
  [[ -r "$store" && -r /tls/truststore.p12 ]] ||
    { echo "entrypoint: $store or /tls/truststore.p12 is missing: run testbed/tls/gen-certs.sh on the host first" >&2; exit 1; }
  case "$CQLTB_TLS" in required) optional=false ;; optional) optional=true ;;
    *) echo "entrypoint: CQLTB_TLS must be required or optional" >&2; exit 1 ;; esac
  sed -i -E '/^client_encryption_options:/,/^[a-z]/{
    s|^  enabled: false|  enabled: true|
    s|^  # optional: true|  optional: '"$optional"'|
    s|^  keystore: conf/.keystore|  keystore: '"$store"'|
    s|^  #keystore_password: cassandra|  keystore_password: cqltb-test|
    s|^  require_client_auth: false|  require_client_auth: '"${CQLTB_TLS_CLIENT_AUTH:-true}"'|
    s|^  # truststore: conf/.truststore|  truststore: /tls/truststore.p12|
    s|^  # truststore_password: cassandra|  truststore_password: cqltb-test|
    s|^  # store_type: JKS|  store_type: PKCS12|
  }' "$conf"
  grep -q "^  keystore: $store" "$conf" && grep -q '^  store_type: PKCS12' "$conf" ||
    { echo "entrypoint: could not patch client_encryption_options in $conf (another Cassandra version?)" >&2; exit 1; }
fi

# Optional: another authenticator (TLS variant only). "mtls-fallback" is
# MutualTlsWithPasswordFallbackAuthenticator with the SPIFFE validator: a
# connection that presents a client certificate is authenticated by the
# certificate's URI SAN (identity -> role, see ADD IDENTITY), one without by
# password. "mtls" is MutualTlsAuthenticator, certificate only.
case "${CQLTB_AUTHENTICATOR:-password}" in
  password) ;;
  mtls|mtls-fallback)
    class=MutualTlsAuthenticator
    [[ "$CQLTB_AUTHENTICATOR" == mtls-fallback ]] && class=MutualTlsWithPasswordFallbackAuthenticator
    sed -i -E "s/^authenticator:.*/authenticator:\n  class_name: org.apache.cassandra.auth.$class\n  parameters:\n    validator_class_name: org.apache.cassandra.auth.SpiffeCertificateValidator/" "$conf" ;;
  *) echo "entrypoint: CQLTB_AUTHENTICATOR must be password, mtls or mtls-fallback" >&2; exit 1 ;;
esac

exec docker-entrypoint.sh "$@"
