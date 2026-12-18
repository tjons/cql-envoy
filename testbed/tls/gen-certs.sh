#!/usr/bin/env bash
# Test PKI for the TLS variant of the test bed (docker-compose.tls.yml) and for
# scripts/proxied.sh TLS_MODE=upstream|both. Offline; everything is written to
# testbed/tls/certs/, which is not in git: the keys are test-only (like the test
# passwords in init.cql) but there is no reason to keep them.
#
#   testbed/tls/gen-certs.sh            generate what is missing (a no-op when complete)
#   testbed/tls/gen-certs.sh --force    throw everything away and start again
#   testbed/tls/gen-certs.sh --check    exit 0 if complete, 1 if not; writes nothing
#   testbed/tls/gen-certs.sh --issue <identity> <out> [<ca>]
#                                       another generation of a certificate, for rotation
#                                       tests: a new key and serial, the same subject and
#                                       SANs, written to <out>.crt and <out>.key (certs/ is
#                                       not changed). <identity>: envoy-client, envoy-server
#                                       (the SANs of the current envoy/server.crt) or
#                                       client-orders. <ca>: ca (default), other-ca, or ca2:
#                                       a further CA of the same trust domain that nothing
#                                       trusts until its certificate (certs/ca2.crt, made on
#                                       first use) is added to a CA bundle.
#
# --force gives a new CA: a running TLS test bed keeps the old one until its
# containers are recreated (docker compose ... up -d --force-recreate ...).
#
# Needs openssl (1.1.1 or later) on the host. keytool is used for the Java
# truststores: the host's if there is one, otherwise the one in the Cassandra
# image (CASSANDRA_IMAGE, default cassandra:5.0) through docker.
#
# Trust domain cqltb.test. Every certificate is plain X.509 (EC P-256) with a
# SPIFFE ID as URI SAN; no SPIRE. Files (PEM .crt/.key, PKCS#8 keys):
#
#   ca.crt, ca.key                 the test root CA
#   truststore.p12                 the CA as a Java truststore (PKCS12)
#   nodes/cassandra<N>.{crt,key,p12}
#                                  server certificate of node N. SANs: DNS cassandra<N>,
#                                  DNS cqltb-cassandra<N>-1[.cqltb] (what Docker's reverse DNS
#                                  answers for the address), IP 172.30.42.1<N>,
#                                  URI spiffe://cqltb.test/ns/cassandra/sa/node<N>
#   envoy/client.{crt,key}         what Envoy presents to Cassandra
#                                  (spiffe://cqltb.test/ns/proxy/sa/envoy)
#   envoy/server.{crt,key}         what Envoy presents to clients. SANs: every address a
#                                  driver may dial (PROXY_SANS), DNS cql-proxy.cqltb.test
#   clients/orders.*, billing.*    workload client certificates
#                                  (spiffe://cqltb.test/ns/apps/sa/orders, .../billing)
#   clients/admin.*                for cqlsh, the init job and cassandra-stress
#                                  (spiffe://cqltb.test/ns/ops/sa/admin)
#   cqlshrc                        [ssl] section for cqlsh in a container with certs/ at /tls
#   other-ca.crt, other-ca.key     a second CA that nothing trusts, for the negative cases:
#   clients/intruder.*             a client certificate from it
#                                  (spiffe://other.test/ns/apps/sa/intruder)
#   envoy/untrusted-client.*       an Envoy client certificate from it
#   other-truststore.p12           the second CA as a truststore (a client that does not
#                                  trust the real nodes or the proxy)
#
# Every .p12 has the password in STORE_PASS below. Keys are world-readable
# because the containers that read them run as other users (cassandra, root).
#
# Environment
#   PROXY_SANS   IP addresses in Envoy's server certificate, space-separated. Default: the
#                harness's contact and per-node addresses 172.30.42.50-53, and
#                172.30.42.60, where the tls scenario starts its deliberately broken proxy.
#                The certificate must cover every address a driver dials: the contact
#                address and, in mirrored mode, each node's advertised address.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
out="$here/certs"
STORE_PASS=cqltb-test
TRUST_DOMAIN=cqltb.test
DAYS=3650
PROXY_SANS="${PROXY_SANS:-172.30.42.50 172.30.42.51 172.30.42.52 172.30.42.53 172.30.42.60}"
CASSANDRA_IMAGE="${CASSANDRA_IMAGE:-cassandra:5.0}"
NODES=(cassandra1:172.30.42.11 cassandra2:172.30.42.12 cassandra3:172.30.42.13)

say() { echo "gen-certs: $*" >&2; }

expected_files() {
  local n name
  echo ca.crt ca.key truststore.p12 other-ca.crt other-ca.key other-truststore.p12 cqlshrc
  for n in "${NODES[@]}"; do name="${n%%:*}"; echo "nodes/$name.crt nodes/$name.key nodes/$name.p12"; done
  echo envoy/client.crt envoy/client.key envoy/server.crt envoy/server.key
  echo envoy/untrusted-client.crt envoy/untrusted-client.key
  for name in orders billing admin intruder; do echo "clients/$name.crt clients/$name.key clients/$name.p12"; done
}

complete() {
  local f
  for f in $(expected_files); do [[ -s "$out/$f" ]] || return 1; done
  # The proxy's server certificate has to cover the addresses asked for now.
  for f in $PROXY_SANS; do
    openssl x509 -in "$out/envoy/server.crt" -noout -checkip "$f" 2>/dev/null | grep -q 'does match' || return 1
  done
}

# issue <identity> <output path without extension> [<ca base name>]
issue() {
  local id="${1:?identity}" base="${2:?output path}" ca="${3:-ca}" cn eku san tmp
  command -v openssl >/dev/null || { say "openssl is not installed"; exit 2; }
  [[ -s "$out/ca.key" ]] || { say "no CA in $out yet: run gen-certs.sh without arguments first"; exit 1; }
  case "$ca" in
    ca|other-ca) ;;
    ca2)
      if [[ ! -s "$out/ca2.key" ]]; then
        openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$out/ca2.key" 2>/dev/null
        openssl req -x509 -new -key "$out/ca2.key" -sha256 -days "$DAYS" -subj "/O=cqltb/CN=cqltb test CA, second generation" \
          -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$out/ca2.crt"
        chmod a+r "$out/ca2.key" "$out/ca2.crt"
      fi ;;
    *) say "--issue: the CA is ca, other-ca or ca2"; exit 2 ;;
  esac
  case "$id" in
    envoy-client)  cn=cql-proxy; eku=clientAuth; san="URI:spiffe://$TRUST_DOMAIN/ns/proxy/sa/envoy" ;;
    client-orders) cn=orders;    eku=clientAuth; san="URI:spiffe://$TRUST_DOMAIN/ns/apps/sa/orders" ;;
    envoy-server)  cn=cql-proxy; eku=serverAuth
      # Exactly what the current certificate covers, so every address a driver dials still matches.
      san="$(openssl x509 -in "$out/envoy/server.crt" -noout -ext subjectAltName | sed -n 2p | sed 's/^ *//; s/IP Address:/IP:/g; s/, */,/g')"
      [[ -n "$san" ]] || { say "cannot read the SANs of $out/envoy/server.crt"; exit 1; } ;;
    *) say "--issue: the identity is envoy-client, envoy-server or client-orders"; exit 2 ;;
  esac
  tmp="$(mktemp -d)"
  mkdir -p "$(dirname "$base")"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$base.key" 2>/dev/null
  openssl req -new -key "$base.key" -subj "/O=cqltb/CN=$cn" -out "$tmp/req.csr"
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\nsubjectAltName=%s\n' \
    "$eku" "$san" >"$tmp/ext.cnf"
  # A random serial per certificate: that is what tells the generations apart.
  openssl x509 -req -in "$tmp/req.csr" -CA "$out/$ca.crt" -CAkey "$out/$ca.key" -set_serial "0x$(openssl rand -hex 16)" \
    -days "$DAYS" -sha256 -extfile "$tmp/ext.cnf" -out "$base.crt" 2>/dev/null
  rm -rf "$tmp"
  chmod a+r "$base.crt" "$base.key"
}

case "${1:-}" in
  --check) complete; exit $? ;;
  --issue) shift; issue "$@"; exit 0 ;;
  --force) rm -rf "$out" ;;
  "") ;;
  *) sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
esac

command -v openssl >/dev/null || { say "openssl is not installed"; exit 2; }
if complete; then exit 0; fi
if [[ -s "$out/ca.key" ]]; then
  say "$out is incomplete or does not cover PROXY_SANS; generating the missing leaf certificates with the existing CA"
fi
mkdir -p "$out/nodes" "$out/envoy" "$out/clients"
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT

new_ca() {  # new_ca <base name> <common name>
  [[ -s "$out/$1.key" && -s "$out/$1.crt" ]] && return 0
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$out/$1.key" 2>/dev/null
  openssl req -x509 -new -key "$out/$1.key" -sha256 -days "$DAYS" -subj "/O=cqltb/CN=$2" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$out/$1.crt"
  # Every leaf of the old CA is now worthless.
  [[ "$1" == ca ]] && rm -f "$out"/nodes/* "$out"/envoy/client.* "$out"/envoy/server.* \
    "$out"/clients/{orders,billing,admin}.* "$out/truststore.p12"
  [[ "$1" == other-ca ]] && rm -f "$out"/clients/intruder.* "$out"/envoy/untrusted-client.* "$out/other-truststore.p12"
  return 0
}

# leaf <ca base name> <path without extension> <common name> <serverAuth|clientAuth|both> <subjectAltName>
leaf() {
  local ca="$1" base="$out/$2" cn="$3" eku="$4" san="$5"
  [[ -s "$base.crt" && -s "$base.key" ]] && return 0
  [[ "$eku" == both ]] && eku="serverAuth,clientAuth"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$base.key" 2>/dev/null
  openssl req -new -key "$base.key" -subj "/O=cqltb/CN=$cn" -out "$work/req.csr"
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\nsubjectAltName=%s\n' \
    "$eku" "$san" >"$work/ext.cnf"
  openssl x509 -req -in "$work/req.csr" -CA "$out/$ca.crt" -CAkey "$out/$ca.key" -CAcreateserial \
    -days "$DAYS" -sha256 -extfile "$work/ext.cnf" -out "$base.crt" 2>/dev/null
  rm -f "$out/$ca.srl" "$base.p12"
}

# The certificate and key as a Java keystore (PKCS12), with the issuing CA in the chain.
keystore() {  # keystore <ca base name> <path without extension>
  [[ -s "$out/$2.p12" ]] && return 0
  openssl pkcs12 -export -inkey "$out/$2.key" -in "$out/$2.crt" -certfile "$out/$1.crt" \
    -name "$(basename "$2")" -passout "pass:$STORE_PASS" -out "$out/$2.p12"
}

# A CA certificate as a Java truststore. openssl only writes the attribute that makes Java
# treat a PKCS12 certificate entry as trusted from 3.2 on (-jdktrust), so this is keytool's job.
truststore() {  # truststore <ca base name> <file name>
  [[ -s "$out/$2" ]] && return 0
  if command -v keytool >/dev/null; then
    keytool -importcert -noprompt -alias "$1" -file "$out/$1.crt" -keystore "$out/$2" \
      -storetype PKCS12 -storepass "$STORE_PASS" >/dev/null 2>&1
  else
    command -v docker >/dev/null || { say "neither keytool nor docker is available for the Java truststores"; exit 2; }
    docker run --rm --user "$(id -u):$(id -g)" --security-opt label=disable -v "$out:/o" \
      --entrypoint bash "$CASSANDRA_IMAGE" -c "keytool -importcert -noprompt -alias '$1' -file '/o/$1.crt' \
        -keystore '/o/$2' -storetype PKCS12 -storepass '$STORE_PASS'" >/dev/null 2>&1
  fi
  [[ -s "$out/$2" ]] || { say "could not write $out/$2 with keytool"; exit 1; }
}

new_ca ca "cqltb test CA"
new_ca other-ca "cqltb untrusted CA"
truststore ca truststore.p12
truststore other-ca other-truststore.p12

i=0
for n in "${NODES[@]}"; do
  i=$(( i + 1 )); name="${n%%:*}"; ip="${n##*:}"
  leaf ca "nodes/$name" "$name" both \
    "DNS:$name,DNS:cqltb-$name-1,DNS:cqltb-$name-1.cqltb,IP:$ip,URI:spiffe://$TRUST_DOMAIN/ns/cassandra/sa/node$i"
  keystore ca "nodes/$name"
done

leaf ca envoy/client cql-proxy clientAuth "URI:spiffe://$TRUST_DOMAIN/ns/proxy/sa/envoy"
# Re-issued whenever the addresses change.
for ip in $PROXY_SANS; do
  openssl x509 -in "$out/envoy/server.crt" -noout -checkip "$ip" 2>/dev/null | grep -q 'does match' || rm -f "$out"/envoy/server.*
done
san="DNS:cql-proxy.$TRUST_DOMAIN,URI:spiffe://$TRUST_DOMAIN/ns/proxy/sa/envoy"
for ip in $PROXY_SANS; do san+=",IP:$ip"; done
leaf ca envoy/server cql-proxy serverAuth "$san"
leaf other-ca envoy/untrusted-client cql-proxy clientAuth "URI:spiffe://other.test/ns/proxy/sa/envoy"

leaf ca clients/orders orders clientAuth "URI:spiffe://$TRUST_DOMAIN/ns/apps/sa/orders"
leaf ca clients/billing billing clientAuth "URI:spiffe://$TRUST_DOMAIN/ns/apps/sa/billing"
leaf ca clients/admin admin clientAuth "URI:spiffe://$TRUST_DOMAIN/ns/ops/sa/admin"
leaf other-ca clients/intruder intruder clientAuth "URI:spiffe://other.test/ns/apps/sa/intruder"
for name in orders billing admin; do keystore ca "clients/$name"; done
keystore other-ca clients/intruder

# cqlsh --ssl --cqlshrc /tls/cqlshrc, in a container that has this directory at /tls.
# "validate" checks the chain; cqlsh does not check the host name.
cat >"$out/cqlshrc" <<'EOF'
[ssl]
certfile = /tls/ca.crt
validate = true
usercert = /tls/clients/admin.crt
userkey = /tls/clients/admin.key
EOF

chmod -R a+rX "$out"
complete || { say "something is still missing in $out"; exit 1; }
say "wrote $out (trust domain $TRUST_DOMAIN; Envoy server certificate covers: $PROXY_SANS)"
