"""Network diagram: a renderer-independent layout of the VPCs the scan found, plus the SVG renderer.

`build(res)` returns one `Diagram` per (account, region) that has a VPC. A diagram is a flat list of
shapes in absolute pixel coordinates, in draw order (back to front): `Box`, `Line` and `Text`. Every
renderer (SVG here, PNG and draw.io elsewhere) draws exactly those shapes and never lays anything out
itself, so they cannot disagree. Colours come from `PALETTE` / `LINE_STYLE` / `TEXT_STYLE`, keyed by `kind`.

Text contract for a Box (all text is ASCII and already shortened to fit, `CHAR_W` px per character):
  - `label` is drawn at x + 8 (x + 22 if the box has a `dot`; centred on x + w/2 if align == "center");
    with a `sublabel` the label baseline is y + 15 and the sublabel baseline y + 29 (smaller, muted);
    without one, a centred box or one no taller than 30 px centres its label vertically (baseline y + h/2 + 4),
    a taller left-aligned one puts it at y + 15.
  - `dot` (hex) is a status circle (r 4) at (x + 12, y + h / 2).
  - `style == "dashed"` means a dashed outline; `bold` means a bold label.
A Line is a polyline of orthogonal segments; its `label` (if any) is drawn at `label_at`.
A Text is drawn with its baseline at y; `anchor` is start / middle / end.

Public / private comes from the route tables, not from "auto-assign public IP": a subnet is Public when
its default route (0.0.0.0/0 or ::/0) goes to an internet gateway, Private (NAT) through a NAT gateway,
Private (TGW) through a transit or virtual private gateway, and Isolated with no default route. A subnet
with no explicit route table association uses its VPC's main table.
"""
from __future__ import annotations

import html
from dataclasses import dataclass, field

CHAR_W = 7            # px per character at 12 px type: every renderer sizes text with this
MAX_VPCS = 30         # per region; the rest are named in a note
MAX_HEIGHT = 12000    # logical px per diagram: a taller region is split into parts (a browser chokes on a 90,000 px SVG)
MAX_ITEMS = 8         # resources listed per subnet, then "+N more"
MAX_SUBNETS_PER_AZ = 12
MAX_TGWS = 6
MAX_PEERINGS = 20
PEER_LABEL_PX = 30 * CHAR_W     # a real pcx- ID is 21 characters; longer text from a data file is cut

# kind -> (fill, outline, text)
PALETTE = {
    "internet": ("#e8eef7", "#4a6fa5", "#16191f"),
    "onprem": ("#eceff1", "#6b7785", "#16191f"),
    "vpc": ("#faf7ff", "#8c4fff", "#16191f"),
    "az": ("#f3f8fc", "#147eba", "#16191f"),
    "subnet_public": ("#e9f7ec", "#2e8b3d", "#16191f"),
    "subnet_private_nat": ("#e3f1fa", "#147eba", "#16191f"),
    "subnet_private_tgw": ("#efe9fa", "#6b4fbb", "#16191f"),
    "subnet_isolated": ("#f0f1f3", "#7d8998", "#16191f"),
    "igw": ("#2e8b3d", "#1f6a2c", "#ffffff"),
    "vgw": ("#c7511f", "#9b3d17", "#ffffff"),
    "tgw": ("#8c4fff", "#6a35cc", "#ffffff"),
    "dx": ("#d86613", "#a84e0d", "#ffffff"),
    "vpn": ("#c7511f", "#9b3d17", "#ffffff"),
    "nat": ("#fff1e0", "#ed7100", "#16191f"),
    "lb": ("#ede8fb", "#8c4fff", "#16191f"),
    "rds": ("#e4ecfb", "#3b48cc", "#16191f"),
    "instance": ("#ffffff", "#9aa5b1", "#16191f"),
    "endpoint": ("#fde8f2", "#e7157b", "#16191f"),
    "service": ("#e6f5f2", "#1a9c8a", "#16191f"),
    "peering": ("#fde8f2", "#e7157b", "#16191f"),
    "more": ("#ffffff", "#c8ced6", "#5f6b7a"),
}
LINE_STYLE = {          # kind -> (colour, dashed)
    "igw_link": ("#2e8b3d", False),
    "tgw_link": ("#8c4fff", False),
    "vpn_link": ("#c7511f", True),
    "dx_link": ("#d86613", False),
    "peering": ("#e7157b", True),
}
TEXT_STYLE = {          # kind -> (colour, px size, bold)
    "title": ("#16191f", 16, True),
    "muted": ("#5f6b7a", 12, False),
    "note": ("#5f6b7a", 11, False),
    "legend": ("#16191f", 11, False),
    "linelabel": ("#16191f", 11, False),
    "sublabel": ("#5f6b7a", 11, False),
}
STATE_DOT = {"good": "#2e9e44", "off": "#9aa5b1", "warn": "#e8a317", "bad": "#d13212"}
LEGEND_TEXT = {
    "subnet_public": "Public subnet (route to internet gateway)", "subnet_private_nat": "Private subnet (via NAT)",
    "subnet_private_tgw": "Private subnet (via transit / virtual private gateway)",
    "subnet_isolated": "Isolated subnet (no default route)", "igw": "Internet gateway", "vgw": "Virtual private gateway",
    "tgw": "Transit gateway", "dx": "Direct Connect", "nat": "NAT gateway", "lb": "Load balancer",
    "rds": "RDS database", "instance": "EC2 instance", "endpoint": "VPC, Client VPN and Resolver endpoints",
    "service": "Other AWS service in a subnet",
    "igw_link": "Internet", "tgw_link": "Transit gateway attachment", "vpn_link": "Site-to-Site VPN",
    "dx_link": "Direct Connect", "peering": "VPC peering",
}


@dataclass
class Box:
    x: float
    y: float
    w: float
    h: float
    kind: str
    label: str = ""
    sublabel: str = ""
    style: str = ""        # "" or "dashed"
    dot: str = ""          # status colour (hex) or ""
    align: str = "left"    # "left" | "center"
    bold: bool = False
    tip: str = ""          # full text for a hover tooltip / draw.io tooltip
    icon: str = ""         # draw.io AWS service icon for this box (overrides the kind's icon), e.g. "mq"


@dataclass
class Line:
    points: list
    kind: str
    label: str = ""
    label_at: tuple = None


@dataclass
class Text:
    x: float
    y: float
    text: str
    kind: str = "note"
    anchor: str = "start"


@dataclass
class Diagram:
    title: str
    account: str
    region: str
    width: int = 0
    height: int = 0
    shapes: list = field(default_factory=list)
    notes: list = field(default_factory=list)   # plain-text caveats (also drawn at the bottom)
    # everything the size caps left out of the picture: (VPC, AZ, Subnet, Resource, Type, State, Detail) strings
    hidden: list = field(default_factory=list)
    # layout bookkeeping for `build` (not read by any renderer): (VpcId, vertical space it takes) in drawn order
    _vpc_h: list = field(default_factory=list, repr=False)


HIDDEN_COLUMNS = ("VPC", "AZ", "Subnet", "Resource", "Type", "State", "Detail")
KIND_WORD = {"instance": "EC2 instance", "lb": "Load balancer", "rds": "RDS database", "nat": "NAT gateway",
             "endpoint": "Endpoint", "service": "Service"}


def _more_tip(names) -> str:
    """Hover text for a '+N more' box: the first 40 hidden names, then a count."""
    names = [clean(n) for n in names]
    return ", ".join(names[:40]) + (f" and {len(names) - 40} more" if len(names) > 40 else "")


# ---- text ---------------------------------------------------------------------------------------

def clean(s) -> str:
    """ASCII only, no control characters (valid XML everywhere); '{{' broken so page templating can't hit it."""
    out = "".join(c if 32 <= ord(c) < 127 else "?" for c in str(s if s is not None else ""))
    return out.replace("{{", "{ {")


def fit(s, px: float) -> str:
    s = clean(s)
    n = max(4, int(px // CHAR_W))
    return s if len(s) <= n else s[:n - 3] + "..."


def _name(row, id_key) -> str:
    n, i = clean(row.get("Name") or ""), clean(row.get(id_key) or "")
    return f"{n} ({i})" if n and i else (n or i)


# ---- subnet classification ---------------------------------------------------------------------

_DEFAULT_ROUTE = {"0.0.0.0/0", "::/0"}
_TARGETS = (   # route target prefix -> (kind, label)
    ("igw-", "subnet_public", "Public"),
    ("nat-", "subnet_private_nat", "Private (NAT)"),
    ("eigw-", "subnet_private_nat", "Private (egress-only IGW)"),
    ("i-", "subnet_private_nat", "Private (appliance)"),
    ("eni-", "subnet_private_nat", "Private (appliance)"),
    ("tgw-", "subnet_private_tgw", "Private (TGW)"),
    ("vgw-", "subnet_private_tgw", "Private (VGW)"),
    ("pcx-", "subnet_private_tgw", "Private (peering)"),
)


def _default_target(table) -> str:
    found = {}
    for dest, target, state in table.get("_routes") or []:
        if dest in _DEFAULT_ROUTE and state != "blackhole" and target:
            found.setdefault(dest, target)
    return found.get("0.0.0.0/0") or found.get("::/0") or ""


def classify_subnets(subnets, route_tables) -> dict:
    """subnet id -> (kind, label, default-route target). Route-table based; see the module docstring."""
    main, explicit = {}, {}
    for t in route_tables:
        if t.get("Main"):
            main[t.get("VpcId")] = t
        for s in t.get("_subnets") or []:
            explicit[s] = t
    out = {}
    for s in subnets:
        table = explicit.get(s["SubnetId"]) or main.get(s.get("VpcId")) or {}
        target = _default_target(table)
        kind, label = "subnet_isolated", "Isolated"
        for prefix, k, lab in _TARGETS:
            if target.startswith(prefix):
                kind, label = k, lab
                break
        else:
            if target:
                kind, label = "subnet_private_nat", "Private (via " + clean(target.split("-")[0]) + ")"
        out[s["SubnetId"]] = (kind, label, target)
    return out


# ---- layout -------------------------------------------------------------------------------------

_SUBNET_ORDER = {"subnet_public": 0, "subnet_private_nat": 1, "subnet_private_tgw": 2, "subnet_isolated": 3}
_USED = ("vpcs", "subnets", "route_tables", "internet_gateways", "vpc_peering", "ec2_instances", "load_balancers",
         "rds_instances", "nat_gateways", "vpc_endpoints", "transit_gateways", "vpn_connections", "direct_connect", "client_vpn_endpoints", "resolver_endpoints",
         "mq_brokers", "msk_clusters", "emr_clusters", "sagemaker_notebooks", "workspaces", "appstream", "ds", "fsx",
         "network_firewalls", "transfer_servers", "redshift_clusters")

MARGIN, LANE_W, NODE_H, NODE_GAP = 20, 150, 44, 20
LEFT_PAD, AZ_W, ITEM_H, PORT = 70, 268, 20, 34
HEAD = 46


def _group(rows):
    out = {}
    for r in rows:
        out.setdefault((r.get("Account", ""), r.get("Region", "")), []).append(r)
    return out


def build(res) -> list:
    """One Diagram per (account, region) that has a VPC. No VPC data (collectors not run): no diagram."""
    g = {k: _group(res.rows.get(k) or []) for k in _USED}
    scopes = sorted(s for s, rows in g["vpcs"].items() if any(r.get("VpcId") for r in rows))
    out = []
    for a, r in scopes:
        d = {k: g[k].get((a, r), []) for k in _USED}
        full = _scope(a, r, d)
        if full.height <= MAX_HEIGHT or len(full._vpc_h) < 2:
            out.append(full)
            continue
        # too tall for a browser: pack the VPCs, in drawn order, into parts that each fit (+16 px for the split note)
        budget = MAX_HEIGHT - (full.height - sum(h for _v, h in full._vpc_h)) - 16
        groups, cur, used = [], [], 0
        for vid_, h in full._vpc_h:
            if cur and used + h > budget:
                groups.append(cur)
                cur, used = [], 0
            cur.append(vid_)
            used += h
        groups.append(cur)
        if len(groups) == 1:
            out.append(full)
            continue
        for i, grp in enumerate(groups, 1):
            out.append(_scope(a, r, d, keep=set(grp), part=(i, len(groups))))
    return out


def diagrams_for(res) -> list:
    """`build(res)`, built once per scan (the workbook, the HTML and the .drawio file all use it)."""
    if "_netdiagrams" not in res.extras:
        res.extras["_netdiagrams"] = build(res)
    return res.extras["_netdiagrams"]


_OK_STATES = ("inservice", "waiting", "online", "ready", "running", "active")   # service-specific 'healthy' words


def _dot(state, good=("running", "available", "active", "operational")) -> str:
    s = (state or "").lower()
    if s in good:
        return STATE_DOT["good"]
    if s in ("stopped", "inactive"):
        return STATE_DOT["off"]
    if s in ("failed", "deleting", "deleted"):
        return STATE_DOT["bad"]
    return STATE_DOT["warn"]


def _hidden_row(vpc, az, subnet, it):
    """(sort key, row) for one item the caps left out; `it` is an entry of `items`."""
    order, low, label, kind, state, tip, _icon = it
    vname, sname = _name(vpc, "VpcId"), _name(subnet, "SubnetId")
    return ((vname, az, sname, order, low),
            (vname, clean(az), sname, clean(label), KIND_WORD.get(kind, "Resource"), clean(state), clean(tip)))


def _scope(account, region, d, keep=None, part=None) -> Diagram:
    """One diagram; `keep` (VpcIds) and `part` ((i, n)) draw just one slice of a region that is too tall."""
    vpcs_all = sorted((v for v in d["vpcs"] if v.get("VpcId")),
                      key=lambda v: ((v.get("Name") or "").lower(), v["VpcId"]))
    subs_by_vpc = {}
    for s in d["subnets"]:
        subs_by_vpc.setdefault(s.get("VpcId"), []).append(s)
    notes = []
    vpcs = vpcs_all
    if len(vpcs) > MAX_VPCS:   # keep the busiest VPCs (most subnets), still in name order
        busiest = sorted(vpcs, key=lambda v: (-len(subs_by_vpc.get(v["VpcId"], [])), v["VpcId"]))[:MAX_VPCS]
        vpcs = [v for v in vpcs if v in busiest]
        if part is None or part[0] == 1:
            notes.append(f"{len(vpcs_all) - MAX_VPCS} more VPC(s) not drawn (limit {MAX_VPCS} per region); "
                         f"see the VPCs sheet.")
    drawn_order = list(vpcs)
    vid_all = {v["VpcId"] for v in vpcs}      # every VPC drawn in this region, in whichever part
    total_drawn = len(vpcs)
    if keep is not None:
        vpcs = [v for v in vpcs if v["VpcId"] in keep]
        first_no = next(n for n, v in enumerate(drawn_order, 1) if v["VpcId"] in keep)
    vid = {v["VpcId"] for v in vpcs}
    subnets = [s for s in d["subnets"] if s.get("VpcId") in vid and s.get("SubnetId")]
    cls = classify_subnets(subnets, d["route_tables"])
    sub_az = {s["SubnetId"]: s.get("AvailabilityZone") or "" for s in subnets}

    # what sits in each subnet: NAT gateways, load balancers, databases, instances (in that order)
    items = {}

    def put(subnet, order, label, kind, state="", tip="", icon=""):
        if subnet in cls:
            items.setdefault(subnet, []).append((order, label.lower(), label, kind, state or "", tip or "", icon))

    for n in d["nat_gateways"]:
        put(n.get("SubnetId"), 0, "NAT " + _name(n, "NatGatewayId"), "nat", n.get("State"), n.get("PublicIp") or "")
    abbr = {"application": "ALB", "network": "NLB", "gateway": "GWLB", "classic": "CLB"}
    for lb in d["load_balancers"]:
        for sid in lb.get("_subnets") or []:
            put(sid, 1, f"{abbr.get(lb.get('Type'), 'LB')} {lb.get('Name') or ''}", "lb", lb.get("State") or "active",
                f"{lb.get('Scheme') or ''} {lb.get('DNSName') or ''}".strip())
    for r in d["rds_instances"]:
        cand = [s for s in r.get("_subnets") or [] if s in cls]
        pick = next((s for s in cand if sub_az.get(s) and sub_az[s] == r.get("_az")), cand[0] if cand else "")
        put(pick, 2, f"RDS {r.get('DBInstanceIdentifier')} ({r.get('Engine')})", "rds", r.get("Status"))
    for c in d["client_vpn_endpoints"]:           # one small box in each subnet the endpoint is associated with
        for sid in c.get("_subnets") or []:
            put(sid, 1, f"Client VPN {_name(c, 'ClientVpnEndpointId')}", "endpoint", c.get("Status"),
                f"{c.get('ClientCidr') or ''} {c.get('Authentication') or ''}".strip(), "client_vpn")
    for r in d["resolver_endpoints"]:
        for sid in r.get("_subnets") or []:
            put(sid, 1, f"Resolver {str(r.get('Direction') or '').lower()} {_name(r, 'ResolverEndpointId')}", "endpoint",
                r.get("Status"), f"{r.get('Direction') or ''} endpoint", "route_53")
    # other services that live in subnets (order 2 = beside RDS); a multi-subnet service goes in each of its subnets
    # (row key, order, label prefix, id field, state field, draw.io AWS icon)
    for key, order, prefix, id_key, state_key, icon in (
            ("mq_brokers", 2, "MQ", "BrokerName", "State", "mq"),
            ("msk_clusters", 2, "MSK", "ClusterName", "State", "managed_streaming_for_kafka"),
            ("emr_clusters", 2, "EMR", "Name", "State", "emr"),
            ("sagemaker_notebooks", 2, "SageMaker", "NotebookName", "State", "sagemaker"),
            ("appstream", 2, "AppStream", "Name", "State", "desktop_and_app_streaming"),
            ("ds", 2, "Directory", "DirectoryId", "Stage", "directory_service"),
            ("fsx", 2, "FSx", "FileSystemId", "Lifecycle", "fsx"),
            ("network_firewalls", 1, "Network Firewall", "FirewallName", "Status", "network_firewall"),
            ("transfer_servers", 2, "Transfer", "ServerId", "State", "transfer_family"),
            ("redshift_clusters", 2, "Redshift", "ClusterIdentifier", "State", "redshift")):
        for r in d[key]:
            nm = _name(r, id_key) if key in ("fsx", "transfer_servers", "ds") and r.get("Name") else (r.get(id_key) or "")
            subs = list(r.get("_subnets") or [])
            if key in ("mq_brokers", "emr_clusters", "sagemaker_notebooks", "redshift_clusters"):
                subs = subs[:1]      # one instance (or standby pair) is drawn once, in its first subnet
            st = str(r.get(state_key) or "")
            st = "available" if st.lower() in _OK_STATES else st
            for sid in subs:
                put(sid, order, f"{prefix} {nm}".strip(), "service", st, key.replace("_", " "), icon)
    ws = {}   # WorkSpaces: hundreds per subnet are possible, so one box per subnet with a count
    for w in d["workspaces"]:
        for sid in w.get("_subnets") or []:
            ws.setdefault(sid, []).append(w)
    for sid, lst in sorted(ws.items()):
        calm = all((w.get("State") or "") in ("AVAILABLE", "STOPPED", "STOPPING") for w in lst)
        names = [str(w.get("UserName") or w.get("WorkspaceId") or "") for w in lst[:5]]
        put(sid, 2, f"WorkSpaces x{len(lst)}", "service", "available" if calm else "warn",
            ", ".join(names) + (f" and {len(lst) - 5} more" if len(lst) > 5 else ""), "workspaces")
    ninst = 0
    for i in d["ec2_instances"]:
        if (i.get("State") or "") in ("terminated", "shutting-down"):
            continue
        ninst += 1
        put(i.get("SubnetId"), 3, _name(i, "InstanceId"), "instance", i.get("State"),
            f"{i.get('InstanceType') or ''} {i.get('PrivateIp') or ''}".strip())

    # ---- VPC boxes, stacked; one column per AZ inside
    vtab = {}
    for t in d["internet_gateways"]:
        for v in (t.get("VpcId") or "").split(", "):
            if v in vid:
                vtab.setdefault(v, {}).setdefault("igw", t["InternetGatewayId"])
    vgws = {}
    for t in d["route_tables"]:
        if t.get("VpcId") in vid:
            vgws.setdefault(t["VpcId"], set()).update(t.get("_vgws") or [])
    tgws = sorted(d["transit_gateways"], key=lambda t: t["TransitGatewayId"])[:MAX_TGWS]
    if len(d["transit_gateways"]) > MAX_TGWS:
        notes.append(f"{len(d['transit_gateways']) - MAX_TGWS} more transit gateway(s) not drawn.")
    tgw_vpcs = {}   # tgw id -> set of attached VPC ids
    for t in tgws:
        for att in (t.get("AttachedResources") or "").split(", "):
            if att.startswith("vpc:") and att[4:] in vid:
                tgw_vpcs.setdefault(t["TransitGatewayId"], set()).add(att[4:])
    ep = {}
    for e in d["vpc_endpoints"]:
        ep.setdefault(e.get("VpcId"), []).append((e.get("ServiceName") or "").rsplit(".", 1)[-1])

    # peering: both ends drawn here -> a line; otherwise a note on the VPC that is here
    peer_lines, peer_notes = [], {}
    seen = set()
    for p in sorted(d["vpc_peering"], key=lambda p: p["VpcPeeringConnectionId"]):
        if p.get("Status") != "active" or p["VpcPeeringConnectionId"] in seen:
            continue
        seen.add(p["VpcPeeringConnectionId"])
        ends = [(p.get(f"{s}Vpc"), p.get(f"{s}Account") or account, p.get(f"{s}Region") or region)
                for s in ("Requester", "Accepter")]
        local = [e for e in ends if e[0] in vid and e[1] == account and e[2] == region]
        if len(local) == 2 and local[0][0] != local[1][0]:
            peer_lines.append((p["VpcPeeringConnectionId"], local[0][0], local[1][0]))
        else:
            for me, other in ((ends[0], ends[1]), (ends[1], ends[0])):
                if me in local:
                    where = f"{other[1]}, {other[2]}" + (
                        ", another part of this region"
                        if other[0] in vid_all and other[1] == account and other[2] == region else "")
                    peer_notes.setdefault(me[0], []).append(
                        f"Peered: {p['VpcPeeringConnectionId']} -> {other[0]} ({where})")
    if len(peer_lines) > MAX_PEERINGS:
        notes.append(f"{len(peer_lines) - MAX_PEERINGS} more peering line(s) not drawn.")
        peer_lines = peer_lines[:MAX_PEERINGS]

    # ---- lane of outside nodes (left)
    vpn_by_gw = {}
    for v in d["vpn_connections"]:
        vpn_by_gw.setdefault(v.get("Gateway") or "", []).append(v)
    dx_conn = [r for r in d["direct_connect"] if r.get("Kind") == "Connection"]
    dx_vif = [r for r in d["direct_connect"] if r.get("Kind") != "Connection"]
    has_igw = bool(vtab)
    has_vpn = bool(d["vpn_connections"])
    lane = []   # (key, kind, label, sublabel)
    if has_igw:
        lane.append(("internet", "internet", "Internet", ""))
    if has_vpn or dx_conn or dx_vif:
        lane.append(("onprem", "onprem", "On-premises", f"{len(d['vpn_connections'])} VPN, "
                                                         f"{len(dx_conn)} DX"))
    if dx_conn or dx_vif:
        lane.append(("dx", "dx", "Direct Connect", f"{len(dx_conn)} conn, {len(dx_vif)} VIF"))
        notes.append("Direct Connect is shown next to on-premises only: its gateway associations are not read.")
    for t in tgws:
        lane.append((t["TransitGatewayId"], "tgw", _name(t, "TransitGatewayId"), "Transit gateway"))
    lane_pos = {k: (MARGIN, 56 + n * (NODE_H + NODE_GAP)) for n, (k, *_r) in enumerate(lane)}

    # which lane nodes send lines to a VPC (they each get a trunk column)
    sources = set()
    if has_igw:
        sources.add("internet")
    sources.update(t for t, vs in tgw_vpcs.items() if vs)
    if any(vpn_by_gw.get(g) for gs in vgws.values() for g in gs) or any(
            g.startswith("tgw-") for g in vpn_by_gw):
        sources.add("onprem")
    trunk_order = [k for k, *_r in lane if k in sources]
    trunk_x = {k: MARGIN + LANE_W + 14 * (n + 1) for n, k in enumerate(trunk_order)}
    x0 = (MARGIN + LANE_W + 14 * (len(trunk_order) + 1) + 150) if lane else MARGIN + 50

    # per-VPC geometry
    plan = []
    azmax = 1
    for v in vpcs:
        by_az = {}
        for s in sorted(subs_by_vpc.get(v["VpcId"], []),
                        key=lambda s: (_SUBNET_ORDER[cls[s["SubnetId"]][0]], s.get("CidrBlock") or "", s["SubnetId"])):
            by_az.setdefault(s.get("AvailabilityZone") or "(no zone)", []).append(s)
        azmax = max(azmax, len(by_az))
        plan.append((v, by_az))
    vpc_w = max(560, LEFT_PAD + azmax * (AZ_W + 8) + 10)

    shapes = []
    hidden = []      # (sort key..., row) for everything left out by the caps
    y = 56
    port_y = {}      # (vpc id, key) -> y on the left edge; key = "igw" | "vgw:<id>" | "tgw:<id>"
    right_y = {}     # vpc id -> next free y on the right edge
    vbox = {}
    vpc_h = []
    gateways = []
    for v, by_az in plan:
        vidv = v["VpcId"]
        notes_here = peer_notes.get(vidv, [])
        shown_notes = notes_here[:3]
        for t in notes_here[3:]:
            hidden.append(((_name(v, "VpcId"), "", "", 9, t.lower()),
                           (_name(v, "VpcId"), "", "", clean(t), "VPC peering", "", "")))
        head = HEAD + 14 * (len(shown_notes) + (len(notes_here) > 3))
        # AZ columns
        az_h = 0
        col_layout = []
        for azn, subs in sorted(by_az.items()):
            col, cy = [], 24
            for s in subs[:MAX_SUBNETS_PER_AZ]:
                its = sorted(items.get(s["SubnetId"], []))
                shown = its[:MAX_ITEMS]
                h = 38 + len(shown) * (ITEM_H + 3) + (ITEM_H + 3 if len(its) > MAX_ITEMS else 0) + 4
                col.append((s, shown, len(its) - len(shown), cy, h, its[MAX_ITEMS:]))
                for it in its[MAX_ITEMS:]:
                    hidden.append(_hidden_row(v, azn, s, it))
                cy += h + 8
            if len(subs) > MAX_SUBNETS_PER_AZ:
                over = subs[MAX_SUBNETS_PER_AZ:]
                names_over = []
                for s in over:
                    its = sorted(items.get(s["SubnetId"], []))
                    names_over.append(_name(s, "SubnetId") + (f" {s['CidrBlock']}" if s.get("CidrBlock") else ""))
                    for it in its:
                        hidden.append(_hidden_row(v, azn, s, it))
                    if not its:
                        hidden.append(((_name(v, "VpcId"), azn, _name(s, "SubnetId"), -1, ""),
                                       (_name(v, "VpcId"), azn, _name(s, "SubnetId"),
                                        clean(f"{_name(s, 'SubnetId')} {s.get('CidrBlock') or ''}".strip()),
                                        "Subnet", "", clean(cls[s["SubnetId"]][1]))))
                col.append((None, [], len(over), cy, ITEM_H + 4, names_over))
                cy += ITEM_H + 12
            az_h = max(az_h, cy)
            col_layout.append((azn, col))
        eps = sorted(set(ep.get(vidv, [])))
        ep_h = 42 if ep.get(vidv) else 0
        ports = (["igw"] if "igw" in vtab.get(vidv, {}) else []) + \
                [f"vgw:{g}" for g in sorted(vgws.get(vidv, ()))] + \
                [f"tgw:{t}" for t in sorted(tgw_vpcs) if vidv in tgw_vpcs[t]]
        vh = max(head + az_h + ep_h + 10, 36 + len(ports) * PORT + 10, 70)
        vbox[vidv] = (x0, y, vpc_w, vh)
        flags = ", ".join(x for x in ((v.get("CidrBlocks") or ""), "default VPC" if v.get("IsDefault") else "",
                                      "flow logs on" if v.get("FlowLogsEnabled") else "flow logs off") if x)
        shapes.append(Box(x0, y, vpc_w, vh, "vpc", fit(v.get("Name") or vidv, vpc_w - 16),
                          fit(f"{vidv}  {flags}", vpc_w - 16), bold=True, tip=clean(f"{vidv} {flags}")))
        for n, t in enumerate(shown_notes):
            shapes.append(Text(x0 + LEFT_PAD, y + 42 + 14 * n, fit(t, vpc_w - LEFT_PAD - 8), "note"))
        if len(notes_here) > 3:
            shapes.append(Text(x0 + LEFT_PAD, y + 42 + 42, f"+{len(notes_here) - 3} more peering(s) (listed below)",
                               "note"))
        for n, key in enumerate(ports):
            port_y[(vidv, key)] = y + 36 + n * PORT + 14
            kind, label, sub = (("igw", vtab[vidv]["igw"], "Internet gateway") if key == "igw" else
                                ("vgw", key[4:], "Virtual private gateway") if key.startswith("vgw:") else
                                ("tgw", key[4:], "TGW attachment"))
            if kind != "tgw":
                gateways.append(Box(x0 - 50, port_y[(vidv, key)] - 14, 100, 28, kind, fit(label, 90), "", align="center",
                                    tip=clean(f"{sub} {label}")))
        for n, (azn, col) in enumerate(col_layout):
            ax = x0 + LEFT_PAD + n * (AZ_W + 8)
            shapes.append(Box(ax, y + head, AZ_W, az_h, "az", fit(azn, AZ_W - 16), style="dashed", bold=True))
            for s, shown, more, cy, h, rest in col:
                if s is None:
                    shapes.append(Box(ax + 8, y + head + cy, AZ_W - 16, ITEM_H + 4, "more",
                                      fit(f"+{more} more subnets (listed below)", AZ_W - 16 - 16), tip=_more_tip(rest)))
                    continue
                kind, label, target = cls[s["SubnetId"]]
                sx, sy, sw = ax + 8, y + head + cy, AZ_W - 16
                shapes.append(Box(sx, sy, sw, h, kind, fit(_name(s, "SubnetId"), sw - 16),
                                  fit(f"{s.get('CidrBlock') or ''}  {label}", sw - 16), bold=True,
                                  tip=clean(f"{s['SubnetId']} {s.get('CidrBlock') or ''} {label} default route: "
                                            f"{target or 'none'}")))
                for m, (_o, _k, lab, ik, st, tip, icon) in enumerate(shown):
                    shapes.append(Box(sx + 6, sy + 36 + m * (ITEM_H + 3), sw - 12, ITEM_H, ik, fit(lab, sw - 12 - 22),
                                      dot=_dot(st), tip=clean(f"{lab} {st} {tip}"), icon=icon))
                if more:
                    shapes.append(Box(sx + 6, sy + 36 + len(shown) * (ITEM_H + 3), sw - 12, ITEM_H, "more",
                                      fit(f"+{more} more (listed below)", sw - 12 - 16),
                                      tip=_more_tip(it[2] for it in rest)))
        if ep.get(vidv):
            names = ", ".join(eps)
            shapes.append(Box(x0 + LEFT_PAD, y + vh - ep_h - 4, vpc_w - LEFT_PAD - 10, ep_h - 4, "endpoint",
                              f"{len(ep[vidv])} VPC endpoint(s)", fit(names, vpc_w - LEFT_PAD - 26), tip=clean(names)))
        right_y[vidv] = y + 36
        y += vh + 24
        vpc_h.append((vidv, vh + 24))
    shapes.extend(gateways)

    # ---- outside nodes and their lines
    for k, kind, label, sub in lane:
        px, py = lane_pos[k]
        shapes.append(Box(px, py, LANE_W, NODE_H, kind, fit(label, LANE_W - 16), fit(sub, LANE_W - 16),
                          align="center" if not sub else "left", tip=clean(f"{label} {sub}")))
    lines = []

    def lane_line(key, vpc_id, port, kind, label=""):
        px, py = lane_pos[key]
        sy, ey = py + NODE_H / 2, port_y[(vpc_id, port)]
        tx = trunk_x[key]
        ex = x0 - 50 if port in ("igw",) or port.startswith("vgw:") else x0
        lines.append(Line([(px + LANE_W, sy), (tx, sy), (tx, ey), (ex, ey)], kind, clean(label),
                          (tx + 6, ey - 4) if label else None))

    for vidv in (v["VpcId"] for v, _a in plan):
        if "igw" in vtab.get(vidv, {}):
            lane_line("internet", vidv, "igw", "igw_link")
        for g in sorted(vgws.get(vidv, ())):
            vs = vpn_by_gw.get(g, [])
            if vs:
                up = sum(int(x.get("TunnelsUp") or 0) for x in vs)
                tot = sum(int(x.get("Tunnels") or 0) for x in vs)
                lane_line("onprem", vidv, f"vgw:{g}", "vpn_link", f"{len(vs)} VPN, {up}/{tot} tunnels up")
        for t in sorted(tgw_vpcs):
            if vidv in tgw_vpcs[t]:
                lane_line(t, vidv, f"tgw:{t}", "tgw_link")
    if "onprem" in lane_pos:
        for t in tgws:   # VPN straight into a transit gateway
            vs = vpn_by_gw.get(t["TransitGatewayId"], [])
            if vs:
                (ax, ay), (bx, by) = lane_pos["onprem"], lane_pos[t["TransitGatewayId"]]
                up = sum(int(x.get("TunnelsUp") or 0) for x in vs)
                tot = sum(int(x.get("Tunnels") or 0) for x in vs)
                lines.append(Line([(ax + LANE_W, ay + NODE_H / 2), (ax + LANE_W + 8, ay + NODE_H / 2),
                                   (ax + LANE_W + 8, by + NODE_H / 2), (bx + LANE_W, by + NODE_H / 2)], "vpn_link",
                                  clean(f"{len(vs)} VPN, {up}/{tot} up"), None))
    if "dx" in lane_pos and "onprem" in lane_pos:
        (ax, ay), (_bx, by) = lane_pos["onprem"], lane_pos["dx"]
        lines.append(Line([(ax + LANE_W / 2, ay + NODE_H), (ax + LANE_W / 2, by)], "dx_link"))
    right = x0 + vpc_w
    for n, (pid, a, b) in enumerate(peer_lines):
        (_ax, ay, _aw, _ah), (_bx, by, _bw, _bh) = vbox[a], vbox[b]
        ya, yb = right_y[a], right_y[b]
        right_y[a] += 16
        right_y[b] += 16
        tx = right + 16 * (n + 1)
        lines.append(Line([(right, ya), (tx, ya), (tx, yb), (right, yb)], "peering", fit(pid, PEER_LABEL_PX),
                          (tx + 5, (ya + yb) / 2)))
    shapes.extend(lines)

    # ---- title, canvas size, notes, legend
    # room for the last trunk plus its full pcx- label (labels are drawn right of the trunk)
    label_w = max((len(fit(pid, PEER_LABEL_PX)) * CHAR_W for pid, _a, _b in peer_lines), default=0)
    width = int(max(right + 16 * (len(peer_lines) + 1) + max(120, label_w + 20), MARGIN + 700))
    height = int(max(y, 56 + len(lane) * (NODE_H + NODE_GAP)))
    title = f"{account} {region}"
    counts = f"{len(vpcs_all)} VPC(s), {len(d['subnets'])} subnet(s), {ninst} instance(s)"
    if part:
        i, n = part
        title = f"{title} (part {i} of {n})"
        sub_line = (f"Part {i} of {n}: VPCs {first_no}-{first_no + len(vpcs) - 1} of {total_drawn} drawn; "
                    f"{counts} in the region")
        notes.append(f"This region is split into {n} diagrams so each stays a readable size.")
    else:
        sub_line = counts
    head_shapes = [Text(MARGIN, 28, title, "title"), Text(MARGIN, 44, sub_line, "muted")]
    hidden.sort(key=lambda h: h[0])
    out_hidden = [h[1] for h in hidden]
    if out_hidden:
        notes.append(f"{len(out_hidden)} item(s) did not fit on the diagram; they are listed under it.")
    foot, fy = [], height + 4
    for n_ in notes:
        foot.append(Text(MARGIN, fy + 10, clean(n_), "note"))
        fy += 16
    fy += 6
    used = {s.kind for s in shapes if isinstance(s, (Box, Line))}
    lx = MARGIN
    for kind in LEGEND_TEXT:
        if kind not in used:
            continue
        text = LEGEND_TEXT[kind]
        need = 30 + int(len(text) * 6.2) + 16
        if lx + need > width:
            lx, fy = MARGIN, fy + 20
        if kind in LINE_STYLE:
            foot.append(Line([(lx, fy + 6), (lx + 20, fy + 6)], kind))
        else:
            foot.append(Box(lx, fy, 20, 12, kind))
        foot.append(Text(lx + 26, fy + 10, text, "legend"))
        lx += need
    height = int(fy + 28)
    return Diagram(title, account, region, width, height, head_shapes + shapes + foot, notes, out_hidden, vpc_h)


# ---- SVG ----------------------------------------------------------------------------------------

def _x(s) -> str:
    return html.escape(clean(s), quote=True)


def _num(v) -> str:
    return f"{v:.1f}".rstrip("0").rstrip(".")


def to_svg(d: Diagram) -> str:
    """Self-contained inline SVG (no scripts, no external references). All text is escaped."""
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{d.width}" height="{d.height}" '
           f'viewBox="0 0 {d.width} {d.height}" role="img" aria-label="Network diagram {_x(d.title)}" '
           f'font-family="Segoe UI, system-ui, Arial, sans-serif" font-size="12">',
           f'<rect width="{d.width}" height="{d.height}" fill="#ffffff"/>']
    for s in d.shapes:
        if isinstance(s, Box):
            fill, stroke, ink = PALETTE.get(s.kind, PALETTE["instance"])
            dash = ' stroke-dasharray="5 3"' if s.style == "dashed" else ""
            tip = f"<title>{_x(s.tip or s.label)}</title>" if (s.tip or s.label) else ""
            out.append(f'<g>{tip}<rect x="{_num(s.x)}" y="{_num(s.y)}" width="{_num(s.w)}" height="{_num(s.h)}" '
                       f'rx="5" fill="{fill}" stroke="{stroke}" stroke-width="1.2"{dash}/>')
            if s.dot:
                out.append(f'<circle cx="{_num(s.x + 12)}" cy="{_num(s.y + s.h / 2)}" r="4" fill="{s.dot}"/>')
            weight = ' font-weight="600"' if s.bold else ""
            if s.label:
                if s.align == "center":
                    lx, anchor = s.x + s.w / 2, ' text-anchor="middle"'
                else:
                    lx, anchor = s.x + (22 if s.dot else 8), ""
                ly = s.y + (15 if (s.sublabel or (s.h > 30 and s.align != "center")) else s.h / 2 + 4)
                out.append(f'<text x="{_num(lx)}" y="{_num(ly)}" fill="{ink}"{weight}{anchor}>{_x(s.label)}</text>')
            if s.sublabel:
                sc = TEXT_STYLE["sublabel"][0] if ink == "#16191f" else ink
                out.append(f'<text x="{_num(s.x + 8)}" y="{_num(s.y + 29)}" font-size="11" fill="{sc}">'
                           f'{_x(s.sublabel)}</text>')
            out.append("</g>")
        elif isinstance(s, Line):
            colour, dashed = LINE_STYLE.get(s.kind, ("#5f6b7a", False))
            pts = " ".join(f"{_num(x)},{_num(y)}" for x, y in s.points)
            out.append(f'<polyline points="{pts}" fill="none" stroke="{colour}" stroke-width="1.8"'
                       f'{" stroke-dasharray=" + chr(34) + "6 4" + chr(34) if dashed else ""}/>')
            if s.label and s.label_at:
                out.append(f'<text x="{_num(s.label_at[0])}" y="{_num(s.label_at[1])}" font-size="11" '
                           f'fill="{colour}">{_x(s.label)}</text>')
        elif isinstance(s, Text):
            colour, size, bold = TEXT_STYLE.get(s.kind, TEXT_STYLE["note"])
            anchor = {"middle": ' text-anchor="middle"', "end": ' text-anchor="end"'}.get(s.anchor, "")
            out.append(f'<text x="{_num(s.x)}" y="{_num(s.y)}" font-size="{size}" fill="{colour}"'
                       f'{" font-weight=" + chr(34) + "700" + chr(34) if bold else ""}{anchor}>{_x(s.text)}</text>')
    out.append("</svg>")
    return "".join(out)
