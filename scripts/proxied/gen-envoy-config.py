#!/usr/bin/env python3
"""Expand envoy.yaml.tmpl into the Envoy config scripts/proxied.sh runs.

  gen-envoy-config.py --nodes 172.30.42.11:9042,172.30.42.12:9042,172.30.42.13:9042 \\
      --contact-listen 172.30.42.50:9042 \\
      --node-listen 172.30.42.51:9042,172.30.42.52:9042,172.30.42.53:9042 --freebind \\
      --admin-port 9901 --access-log /run/access.log > envoy.yaml

Listeners: the contact endpoint, balanced over every node, and one endpoint per
node (entry i of --node-listen reaches node i of --nodes). The endpoints may
differ by address (address-per-node, the default of mirrored mode) or by port
(0.0.0.0:19001,0.0.0.0:19002,...). --cql-filter off leaves cql_proxy out,
giving a plain tcp_proxy config that a stock Envoy accepts (baseline for the
cost of the filter itself, and for dry runs of the harness).

--topology-mode mirrored adds the topology block, with --host-ids (one per
node, same order) and --advertise (the address:port clients use for the contact
endpoint and for each node, when listeners bind 0.0.0.0). The block in the
template is the port-per-node one of today's proto; --topology-template FILE
replaces the "topology" and "topology_node" sections.

--tls-mode upstream adds mutual TLS to every cluster (Envoy's client
certificate; each node's certificate is checked against the CA and that node's
SAN, per endpoint). --tls-mode both also makes every listener require a client
certificate. Files are read from --tls-dir as Envoy sees it, in the layout of
testbed/tls/gen-certs.sh. --node-sans says what identifies each node in its
certificate (default: an IP SAN equal to its address). --tls-fault breaks the
upstream side on purpose, for the negative cases of the tls scenario.

--tls-secrets sds takes every certificate and CA bundle from file-based SDS
instead: <--sds-dir>/<secret>.yaml, one file per secret (envoy_client,
envoy_server, upstream_ca, downstream_ca), which Envoy watches. The checks on
the peer's SAN stay in the config (combined_validation_context). --probe adds
one more listener and cluster with the same transport sockets, for a test
server that shows which client certificate Envoy presents.

Standard library only.
"""
import argparse
import os
import re
import sys


def load_sections(path):
    sections, name = {}, None
    with open(path) as f:
        for line in f:
            m = re.match(r"#% (\w+)\s*$", line)
            if m:
                name = m.group(1)
                sections[name] = []
            elif name:
                sections[name].append(line.rstrip("\n"))
    return sections


def expand(lines, values):
    """Substitute ${name}; a line holding only ${{name}} is replaced by that
    block (a list of lines) indented to the placeholder, or dropped if empty."""
    out = []
    for line in lines:
        m = re.match(r"^(\s*)\$\{\{(\w+)\}\}\s*$", line)
        if m:
            out.extend(m.group(1) + sub if sub else sub for sub in values[m.group(2)])
            continue

        def repl(mm):
            key = mm.group(1)
            if key not in values:
                sys.exit(f"gen-envoy-config: template placeholder ${{{key}}} has no value")
            return str(values[key])
        out.append(re.sub(r"\$\{(\w+)\}", repl, line))
    return out


def hostport(text):
    host, _, port = text.rpartition(":")
    if not host or not port.isdigit():
        raise argparse.ArgumentTypeError(f"want address:port, got {text!r}")
    return host, int(port)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--template", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "envoy.yaml.tmpl"))
    ap.add_argument("--nodes", required=True, help="comma-separated address:port of the Cassandra nodes")
    ap.add_argument("--contact-listen", type=hostport, default=("0.0.0.0", 9042), help="address:port of the contact listener")
    ap.add_argument("--node-listen", required=True, help="comma-separated address:port of the listener of each node")
    ap.add_argument("--freebind", action="store_true", help="listeners may bind addresses that do not exist yet")
    ap.add_argument("--admin-address", default="0.0.0.0")
    ap.add_argument("--admin-port", type=int, default=9901)
    ap.add_argument("--access-log", required=True, help="path of the tcp_proxy access log, as Envoy sees it")
    ap.add_argument("--cql-filter", choices=["on", "off"], default="on")
    ap.add_argument("--max-frame-size", type=int, default=16777216)
    ap.add_argument("--contact-lb", choices=["round_robin", "source_ip"], default="round_robin",
                    help="how the contact listener picks a node: per connection in turn, or by a consistent hash "
                         "of the client's address, so that all connections of one client reach one node")
    ap.add_argument("--contact-lb-policy", help="lb_policy of the contact cluster (default: ROUND_ROBIN, or MAGLEV "
                                                "with --contact-lb source_ip; RING_HASH also honours the hash)")
    ap.add_argument("--contact-health-interval", default="2s",
                    help="--contact-lb source_ip: interval of the TCP health check that takes a dead node out of "
                         "the hash; 0 for no health check")
    ap.add_argument("--topology-mode", choices=["passthrough", "mirrored", "collapsed"], default="passthrough")
    ap.add_argument("--topology-template", help="file with replacement 'topology' and 'topology_node' sections")
    ap.add_argument("--advertise", help="contact and per-node address:port as clients see them "
                                        "(comma-separated, contact first); default: the listen endpoints")
    ap.add_argument("--host-ids", help="comma-separated Cassandra host_id per node (mirrored mode)")
    ap.add_argument("--tls-mode", choices=["off", "upstream", "both"], default="off")
    ap.add_argument("--tls-dir", default="/tls", help="directory of testbed/tls/gen-certs.sh, as Envoy sees it")
    ap.add_argument("--trust-domain", default="cqltb.test", help="SPIFFE trust domain clients must belong to (both)")
    ap.add_argument("--node-sans", help="comma-separated <IP|DNS|URI>:<value> expected in each node's certificate, "
                                        "in the order of --nodes; default IP:<the node's address>")
    ap.add_argument("--upstream-connect", choices=["auto", "immediate", "tls-handshake"], default="auto",
                    help="when tcp_proxy connects to the node: at accept (Envoy's default), or after the client's "
                         "TLS handshake; auto: tls-handshake with --tls-mode both, immediate otherwise")
    ap.add_argument("--tls-secrets", choices=["static", "sds"], default="static",
                    help="static: files under --tls-dir named in the config; sds: file-based SDS under --sds-dir")
    ap.add_argument("--sds-dir", default="/sds", help="directory of the SDS secret files, as Envoy sees it")
    ap.add_argument("--node-id", default="cql-proxy", help="node id (sds: Envoy does not start without one)")
    ap.add_argument("--node-cluster", default="cql-proxy")
    ap.add_argument("--probe", help="<listen address:port>,<upstream address:port>,<IP|DNS|URI>:<SAN of the upstream>: "
                                    "a listener 'probe' and a cluster with the same TLS settings as the node clusters")
    ap.add_argument("--tls-fault", choices=["none", "no-client-cert", "untrusted-client-cert", "wrong-node-san"],
                    default="none", help="no-client-cert: Envoy presents no certificate to the nodes; "
                    "untrusted-client-cert: one from a CA the nodes do not trust; wrong-node-san: every "
                    "endpoint is another node's address, so the certificate it presents has the wrong SAN")
    a = ap.parse_args()

    nodes = [hostport(n) for n in a.nodes.split(",")]
    node_listen = [hostport(n) for n in a.node_listen.split(",")]
    if len(node_listen) != len(nodes):
        sys.exit(f"gen-envoy-config: {len(nodes)} nodes but {len(node_listen)} node listeners")
    binds = [a.contact_listen] + node_listen
    if len(set(binds)) != len(binds):
        # PLAN 4.4: the contact endpoint must not equal any node's.
        sys.exit(f"gen-envoy-config: the contact and node listeners must all differ: {binds}")
    if a.admin_port in {p for h, p in binds if h in ("0.0.0.0", a.admin_address) or a.admin_address == "0.0.0.0"}:
        sys.exit(f"gen-envoy-config: the admin port {a.admin_port} is also a CQL listener port")
    advertise = [hostport(x) for x in a.advertise.split(",")] if a.advertise else binds
    if len(advertise) != len(binds):
        sys.exit(f"gen-envoy-config: --advertise needs {len(binds)} entries, contact first")
    host_ids = a.host_ids.split(",") if a.host_ids else []
    san_types = {"IP": "IP_ADDRESS", "DNS": "DNS", "URI": "URI"}
    node_sans = [tuple(x.split(":", 1)) for x in a.node_sans.split(",")] if a.node_sans else [("IP", h) for h, _ in nodes]
    if len(node_sans) != len(nodes) or any(len(x) != 2 or x[0] not in san_types for x in node_sans):
        sys.exit(f"gen-envoy-config: --node-sans needs {len(nodes)} entries of the form IP:..., DNS:... or URI:...")
    if a.tls_fault != "none" and a.tls_mode == "off":
        sys.exit("gen-envoy-config: --tls-fault needs --tls-mode upstream or both")
    # Where node i's connections really go. wrong-node-san: to the next node, which presents
    # its own certificate while Envoy expects node i's.
    dial = nodes[1:] + nodes[:1] if a.tls_fault == "wrong-node-san" else nodes

    t = load_sections(a.template)
    if a.topology_template:
        extra = load_sections(a.topology_template)
        if "topology" not in extra:
            sys.exit(f"gen-envoy-config: {a.topology_template} has no '#% topology' section")
        t.update({k: v for k, v in extra.items() if k in ("topology", "topology_node")})
    if a.topology_mode != "passthrough":
        if a.cql_filter == "off":
            sys.exit("gen-envoy-config: --topology-mode needs --cql-filter on")
        if any(h == "0.0.0.0" for h, _ in advertise):
            sys.exit("gen-envoy-config: --topology-mode needs --advertise when listeners bind 0.0.0.0")
        if a.topology_mode == "mirrored" and len(host_ids) != len(nodes):
            sys.exit(f"gen-envoy-config: mirrored mode needs one --host-ids entry per node ({len(nodes)})")
        if len({h for h, _ in advertise}) > 1 and not a.topology_template:
            sys.exit("gen-envoy-config: nodes are advertised at different addresses, which the topology block of "
                     "envoy.yaml.tmpl (port-per-node, cql_proxy.proto as of 2026-12-17) cannot say; write the "
                     "block for the current proto and pass it with --topology-template")
    common = dict(access_log=a.access_log, max_frame_size=a.max_frame_size, freebind="true" if a.freebind else "false",
                  tls_dir=a.tls_dir.rstrip("/"), trust_domain=a.trust_domain)
    sds = a.tls_secrets == "sds"
    if sds and a.tls_mode == "off":
        sys.exit("gen-envoy-config: --tls-secrets sds needs --tls-mode upstream or both")
    common["sds_dir"] = a.sds_dir.rstrip("/")

    def certificate(static_name, secret):
        if sds:
            return expand(t["certificate_sds"], dict(common, secret=secret))
        return expand(t["certificate_static"], dict(common, cert=static_name))

    def validation(secret, san_type, san_match, san_value):
        return expand(t["validation_sds" if sds else "validation_static"],
                      dict(common, secret=secret, san_type=san_type, san_match=san_match, san_value=san_value))

    downstream_tls = expand(t["downstream_tls"], dict(
        common, server_certificate=certificate("server", "envoy_server"),
        validation=validation("downstream_ca", "URI", "prefix", f"spiffe://{a.trust_domain}/"))) if a.tls_mode == "both" else []
    if a.upstream_connect == "tls-handshake" and a.tls_mode != "both":
        sys.exit("gen-envoy-config: --upstream-connect tls-handshake needs --tls-mode both (listeners without TLS have no handshake)")
    late = a.upstream_connect == "tls-handshake" or (a.upstream_connect == "auto" and a.tls_mode == "both")
    upstream_connect = expand(t["upstream_connect"], common) if late else []
    client_certificate = {"none": certificate("client", "envoy_client"),
                          "wrong-node-san": certificate("client", "envoy_client"),
                          "untrusted-client-cert": certificate("untrusted-client", "envoy_client_untrusted"),
                          "no-client-cert": []}[a.tls_fault]
    # Every upstream endpoint: its label (the metadata value that selects its socket), where to
    # connect, and the SAN its certificate must have.
    members = [dict(label=f"node{i + 1}", addr=dial[i], san=node_sans[i]) for i in range(len(nodes))]
    probe = None
    if a.probe:
        if a.tls_mode == "off":
            sys.exit("gen-envoy-config: --probe needs --tls-mode upstream or both")
        parts = a.probe.split(",")
        san = tuple(parts[2].split(":", 1)) if len(parts) == 3 else ()
        if len(san) != 2 or san[0] not in san_types:
            sys.exit("gen-envoy-config: --probe wants <listen address:port>,<upstream address:port>,<IP|DNS|URI>:<SAN>")
        probe = dict(listen=hostport(parts[0]), member=dict(label="probe", addr=hostport(parts[1]), san=san))

    def topology():
        if a.topology_mode == "passthrough":
            return []
        node_lines = []
        for i, (node, adv) in enumerate(zip(nodes, advertise[1:])):
            node_lines += expand(t.get("topology_node", []), dict(
                host_id=host_ids[i] if i < len(host_ids) else "", address=adv[0], port=adv[1],
                native_address=node[0], native_port=node[1], index=i + 1))
        return expand(t["topology"], dict(topology_mode=a.topology_mode.upper(), contact_address=advertise[0][0],
                                          contact_port=advertise[0][1], topology_nodes=node_lines))

    sticky = a.contact_lb == "source_ip"
    contact_policy = a.contact_lb_policy or ("MAGLEV" if sticky else "ROUND_ROBIN")
    if sticky and contact_policy not in ("MAGLEV", "RING_HASH"):
        sys.exit("gen-envoy-config: --contact-lb source_ip needs a consistent-hash --contact-lb-policy (MAGLEV or RING_HASH)")

    def listener(name, bind, cql=True):
        cql = expand(t["cql_filter"], dict(common, name=name, topology=topology())) if a.cql_filter == "on" and cql else []
        hash_policy = expand(t["hash_policy"], common) if sticky and name == "contact" else []
        return expand(t["listener"], dict(common, name=name, listen_address=bind[0], port=bind[1], cql_filter=cql,
                                          downstream_tls=downstream_tls, upstream_connect=upstream_connect,
                                          hash_policy=hash_policy))

    def cluster(name, some, policy):
        eps, matches = [], []
        for m in some:
            meta = expand(t["endpoint_metadata"], dict(node=m["label"])) if a.tls_mode != "off" else []
            eps += expand(t["endpoint"], dict(address=m["addr"][0], port=m["addr"][1], endpoint_metadata=meta))
            matches += expand(t["upstream_tls_match"], dict(
                common, node=m["label"], client_certificate=client_certificate,
                validation=validation("upstream_ca", san_types[m["san"][0]], "exact", m["san"][1])))
        tls = expand(t["upstream_tls"], dict(
            common, upstream_tls_matches=matches,
            validation=validation("upstream_ca", "DNS", "exact", "no-certificate-is-configured-for-this-endpoint.invalid"),
        )) if a.tls_mode != "off" else []
        health = (expand(t["contact_health"], dict(health_interval=a.contact_health_interval))
                  if sticky and name == "contact" and a.contact_health_interval not in ("0", "0s") else [])
        return expand(t["cluster"], dict(name=name, lb_policy=policy, endpoints=eps, upstream_tls=tls,
                                         contact_health=health))

    listeners = listener("contact", a.contact_listen)
    clusters = cluster("contact", members, contact_policy)
    for i, (node, bind) in enumerate(zip(nodes, node_listen), 1):
        listeners += [""] + listener(f"node{i}", bind)
        clusters += [""] + cluster(f"node{i}", [members[i - 1]], "ROUND_ROBIN")
    if probe:
        listeners += [""] + listener("probe", probe["listen"], cql=False)
        clusters += [""] + cluster("probe", [probe["member"]], "ROUND_ROBIN")

    def show(hp):
        return f"{hp[0]}:{hp[1]}"
    summary = (f"contact {show(a.contact_listen)} -> {len(nodes)} nodes ({'by client address' if sticky else 'round robin'}); node listeners "
               f"{', '.join(show(b) for b in node_listen)}; cql_proxy {a.cql_filter}; topology {a.topology_mode}; tls {a.tls_mode}"
               + ("; upstream connection after the client's TLS handshake" if late else "")
               + (f" (FAULT: {a.tls_fault})" if a.tls_fault != "none" else ""))
    if sds:
        summary += f"; secrets from file-based SDS in {common['sds_dir']}"
    node = expand(t["node"], dict(node_id=a.node_id, node_cluster=a.node_cluster)) if sds else []
    print("\n".join(expand(t["main"], dict(summary=summary, node=node, admin_address=a.admin_address, admin_port=a.admin_port,
                                           listeners=listeners, clusters=clusters))))


if __name__ == "__main__":
    main()
