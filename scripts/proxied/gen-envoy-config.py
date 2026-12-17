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
    ap.add_argument("--contact-lb-policy", default="ROUND_ROBIN")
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
    downstream_tls = expand(t["downstream_tls"], common) if a.tls_mode == "both" else []
    if a.upstream_connect == "tls-handshake" and a.tls_mode != "both":
        sys.exit("gen-envoy-config: --upstream-connect tls-handshake needs --tls-mode both (listeners without TLS have no handshake)")
    late = a.upstream_connect == "tls-handshake" or (a.upstream_connect == "auto" and a.tls_mode == "both")
    upstream_connect = expand(t["upstream_connect"], common) if late else []
    client_cert = {"none": "client", "wrong-node-san": "client", "untrusted-client-cert": "untrusted-client",
                   "no-client-cert": None}[a.tls_fault]
    client_certificate = expand(t["client_certificate"], dict(common, client_cert=client_cert)) if client_cert else []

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

    def listener(name, bind):
        cql = expand(t["cql_filter"], dict(common, name=name, topology=topology())) if a.cql_filter == "on" else []
        return expand(t["listener"], dict(common, name=name, listen_address=bind[0], port=bind[1], cql_filter=cql,
                                          downstream_tls=downstream_tls, upstream_connect=upstream_connect))

    def cluster(name, members, policy):
        """members: indexes into nodes."""
        eps, matches = [], []
        for i in members:
            meta = expand(t["endpoint_metadata"], dict(node=f"node{i + 1}")) if a.tls_mode != "off" else []
            eps += expand(t["endpoint"], dict(address=dial[i][0], port=dial[i][1], endpoint_metadata=meta))
            matches += expand(t["upstream_tls_match"], dict(
                common, node=f"node{i + 1}", san_type=san_types[node_sans[i][0]], san_value=node_sans[i][1],
                client_certificate=client_certificate))
        tls = expand(t["upstream_tls"], dict(common, upstream_tls_matches=matches)) if a.tls_mode != "off" else []
        return expand(t["cluster"], dict(name=name, lb_policy=policy, endpoints=eps, upstream_tls=tls))

    listeners = listener("contact", a.contact_listen)
    clusters = cluster("contact", range(len(nodes)), a.contact_lb_policy)
    for i, (node, bind) in enumerate(zip(nodes, node_listen), 1):
        listeners += [""] + listener(f"node{i}", bind)
        clusters += [""] + cluster(f"node{i}", [i - 1], "ROUND_ROBIN")

    def show(hp):
        return f"{hp[0]}:{hp[1]}"
    summary = (f"contact {show(a.contact_listen)} -> {len(nodes)} nodes; node listeners "
               f"{', '.join(show(b) for b in node_listen)}; cql_proxy {a.cql_filter}; topology {a.topology_mode}; tls {a.tls_mode}"
               + ("; upstream connection after the client's TLS handshake" if late else "")
               + (f" (FAULT: {a.tls_fault})" if a.tls_fault != "none" else ""))
    print("\n".join(expand(t["main"], dict(summary=summary, admin_address=a.admin_address, admin_port=a.admin_port,
                                           listeners=listeners, clusters=clusters))))


if __name__ == "__main__":
    main()
