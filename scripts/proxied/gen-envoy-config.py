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
    common = dict(access_log=a.access_log, max_frame_size=a.max_frame_size, freebind="true" if a.freebind else "false")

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
        return expand(t["listener"], dict(common, name=name, listen_address=bind[0], port=bind[1], cql_filter=cql))

    def cluster(name, members, policy):
        eps = []
        for addr, port in members:
            eps += expand(t["endpoint"], dict(address=addr, port=port))
        return expand(t["cluster"], dict(name=name, lb_policy=policy, endpoints=eps))

    listeners = listener("contact", a.contact_listen)
    clusters = cluster("contact", nodes, a.contact_lb_policy)
    for i, (node, bind) in enumerate(zip(nodes, node_listen), 1):
        listeners += [""] + listener(f"node{i}", bind)
        clusters += [""] + cluster(f"node{i}", [node], "ROUND_ROBIN")

    def show(hp):
        return f"{hp[0]}:{hp[1]}"
    summary = (f"contact {show(a.contact_listen)} -> {len(nodes)} nodes; node listeners "
               f"{', '.join(show(b) for b in node_listen)}; cql_proxy {a.cql_filter}; topology {a.topology_mode}")
    print("\n".join(expand(t["main"], dict(summary=summary, admin_address=a.admin_address, admin_port=a.admin_port,
                                           listeners=listeners, clusters=clusters))))


if __name__ == "__main__":
    main()
