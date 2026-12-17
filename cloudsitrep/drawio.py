"""draw.io (diagrams.net) file for the network diagrams: one page per account and region, uncompressed XML.

Same shapes and geometry as the SVG and PNG. VPCs, availability zones, subnets and resources use draw.io's own AWS
icon library (`mxgraph.aws4.*`), referenced by style name only: draw.io draws the icon, nothing is embedded here.
Every name in AWS4_NAMES was checked against draw.io's Sidebar-AWS4.js (the shapes its AWS palette inserts).
"""
from __future__ import annotations

from html import escape

from .netdiagram import CHAR_W, LINE_STYLE, PALETTE, TEXT_STYLE, Box, Diagram, Line, Text, clean


def quoteattr(value: str) -> str:
    """A double-quoted XML attribute value (we only write XML, never parse it; newlines kept as &#10;)."""
    return '"' + escape(value, quote=True).replace("\n", "&#10;").replace("\r", "&#13;").replace("\t", "&#9;") + '"'


# The only AWS shape names used below (verified in draw.io's Sidebar-AWS4.js: 'group' with grIcon=..., and
# 'resourceIcon' with resIcon=..., are the palette's own container and service-tile styles; 'endpoints' is a stencil).
AWS4_NAMES = frozenset({
    "group", "resourceIcon",
    "group_vpc2", "group_security_group", "group_availability_zone",
    "ec2", "internet_gateway", "nat_gateway", "vpn_gateway", "transit_gateway", "direct_connect",
    "elastic_load_balancing", "rds", "peering", "internet_alt2", "corporate_data_center", "endpoints",
    # service tiles for the boxes inside subnets (resIcon names, checked in Sidebar-AWS4.js on 2026-12-17;
    # AppStream has no tile of its own, so its category icon is used)
    "mq", "managed_streaming_for_kafka", "emr", "sagemaker", "desktop_and_app_streaming", "directory_service",
    "fsx", "network_firewall", "transfer_family", "redshift", "workspaces", "client_vpn", "route_53",
})

_A = "mxgraph.aws4."
_GROUP = f"shape={_A}group;grIcon={_A}%s;verticalAlign=top;align=left;spacingLeft=30;" \
         "fontSize=12;html=0;whiteSpace=wrap;container=0;"
# kind -> style of a container (group icon at its top-left corner, label clear of it)
GROUP_STYLE = {
    "vpc": (_GROUP % "group_vpc2") + "strokeColor=#8C4FFF;fillColor=none;fontColor=#16191F;",
    "az": (_GROUP % "group_availability_zone") + "strokeColor=#147EBA;fillColor=none;dashed=1;"
                                                 "fontColor=#147EBA;",
    "subnet_public": (_GROUP % "group_security_group") + "grStroke=0;strokeColor=#7AA116;fillColor=#F2F6E8;fontColor=#16191F;",
    "subnet_private_nat": (_GROUP % "group_security_group") + "grStroke=0;strokeColor=#00A4A6;fillColor=#E6F6F7;fontColor=#16191F;",
    "subnet_private_tgw": (_GROUP % "group_security_group") + "grStroke=0;strokeColor=#00A4A6;fillColor=#E6F6F7;fontColor=#16191F;",
    "subnet_isolated": (_GROUP % "group_security_group") + "grStroke=0;strokeColor=#7D8998;fillColor=#F0F1F3;fontColor=#16191F;",
}
# kind -> (icon name, tile colour, is a stencil rather than a resourceIcon tile)
ICONS = {
    "internet": ("internet_alt2", "#232F3E", False), "onprem": ("corporate_data_center", "#7D8998", False),
    "igw": ("internet_gateway", "#8C4FFF", False), "vgw": ("vpn_gateway", "#8C4FFF", False),
    "vpn": ("vpn_gateway", "#8C4FFF", False), "tgw": ("transit_gateway", "#8C4FFF", False),
    "dx": ("direct_connect", "#8C4FFF", False), "nat": ("nat_gateway", "#8C4FFF", False),
    "lb": ("elastic_load_balancing", "#8C4FFF", False), "rds": ("rds", "#C925D1", False),
    "instance": ("ec2", "#ED7100", False), "endpoint": ("endpoints", "#8C4FFF", True),
    "service": ("endpoints", "#1A9C8A", True),
}
ICON_PAD = 4          # px around an icon inside its row


def _style(**kv) -> str:
    return "".join(f"{k}={v};" for k, v in kv.items())


def _icon_style(kind: str, icon: str = "") -> str:
    name, colour, stencil = ICONS[kind]
    if icon in AWS4_NAMES:          # a specific service tile in the kind's colour
        name, stencil = icon, False
    if stencil:
        return (f"sketch=0;outlineConnect=0;fillColor={colour};strokeColor=none;dashed=0;html=0;aspect=fixed;"
                f"pointerEvents=1;shape={_A}{name};")
    return (f"sketch=0;outlineConnect=0;fontColor=#232F3E;fillColor={colour};strokeColor=#ffffff;dashed=0;html=0;"
            f"aspect=fixed;shape={_A}resourceIcon;resIcon={_A}{name};")


class _Page:
    def __init__(self, start: int):
        self.n = start
        self.cells = []

    def add(self, attrs: dict, geometry: str) -> None:
        self.n += 1
        a = " ".join(f"{k}={quoteattr(str(v))}" for k, v in {"id": f"c{self.n}", **attrs, "parent": "1"}.items())
        self.cells.append(f"<mxCell {a}>{geometry}</mxCell>")

    def vertex(self, x, y, w, h, style: str, value: str = "", tip: str = "") -> None:
        attrs = {"value": value, "style": style, "vertex": "1"}
        if tip:
            attrs["tooltip"] = tip
        self.add(attrs, f'<mxGeometry x="{x:g}" y="{y:g}" width="{w:g}" height="{h:g}" as="geometry"/>')


def _text_cell(p: _Page, x, base, text, px, colour, bold, anchor) -> None:
    w = max(10, len(text) * CHAR_W * px / 12 + 6)
    left = {"middle": x - w / 2, "end": x - w}.get(anchor, x)
    align = {"middle": "center", "end": "right"}.get(anchor, "left")
    style = (f"text;html=0;whiteSpace=nowrap;strokeColor=none;fillColor=none;align={align};verticalAlign=top;"
             f"spacing=0;fontSize={px};fontColor={colour};{'fontStyle=1;' if bold else ''}")
    p.vertex(round(left, 1), round(base - px * 0.85, 1), round(w, 1), px + 4, style, text)


def _box(p: _Page, b: Box) -> None:
    value = "\n".join(t for t in (b.label, b.sublabel) if t)
    swatch = not b.label and b.w == 20 and b.h == 12          # a legend swatch: too small for an icon or group
    if b.kind in GROUP_STYLE and not swatch:
        p.vertex(b.x, b.y, b.w, b.h, GROUP_STYLE[b.kind] + ("fontStyle=1;" if b.bold else ""), value, b.tip)
        return
    fill, stroke, ink = PALETTE.get(b.kind, PALETTE["instance"])
    base = (f"rounded=1;whiteSpace=wrap;html=0;fillColor={fill};strokeColor={stroke};fontColor={ink};fontSize=12;"
            f"{'dashed=1;' if b.style == 'dashed' else ''}{'fontStyle=1;' if b.bold else ''}")
    if b.kind not in ICONS or swatch:
        align = "align=center;verticalAlign=middle;" if b.align == "center" else "align=left;verticalAlign=top;spacingLeft=8;"
        if not b.sublabel and (b.h <= 30 or b.align == "center"):
            align = align.replace("verticalAlign=top", "verticalAlign=middle")
        p.vertex(b.x, b.y, b.w, b.h, base + align, value, b.tip)
        return
    # a service icon on the left of the row (after the state dot, if any); the text sits to its right
    size = min(30, b.h - 2 * ICON_PAD + 2) if b.h > 30 else b.h - 4
    ix = b.x + (20 if b.dot else ICON_PAD)
    pad = ix - b.x + size + 6
    small = b.align == "center" and b.h <= 30                 # gateway tabs on the VPC edge: 10 px type
    if small:
        size, ix, pad = 20, b.x + ICON_PAD, ICON_PAD + 20 + 4
        base = base.replace("fontSize=12", "fontSize=10")
    if value:
        value = "\n".join(_cut(t, b.w - pad - 6, 10 if small else 12) for t in (b.label, b.sublabel) if t)
    valign = "verticalAlign=middle;" if not b.sublabel and b.h <= 44 else "verticalAlign=top;"
    p.vertex(b.x, b.y, b.w, b.h, base + f"align=left;{valign}spacingLeft={pad:g};", value, b.tip)
    p.vertex(ix, b.y + (b.h - size) / 2, size, size, _icon_style(b.kind, b.icon))
    if b.dot:
        p.vertex(b.x + 8, b.y + b.h / 2 - 4, 8, 8, f"ellipse;whiteSpace=wrap;html=0;fillColor={b.dot};strokeColor=none;")


def _cut(s: str, px: float, font: int = 12) -> str:
    n = max(4, int(px // (CHAR_W * font / 12)))
    return s if len(s) <= n else s[:n - 3] + "..."


def _line(p: _Page, ln: Line) -> None:
    colour, dashed = LINE_STYLE.get(ln.kind, ("#5f6b7a", False))
    style = f"edgeStyle=none;html=0;endArrow=none;endFill=0;strokeWidth=2;strokeColor={colour};{'dashed=1;' if dashed else ''}"
    (sx, sy), (tx, ty) = ln.points[0], ln.points[-1]
    mid = "".join(f'<mxPoint x="{x:g}" y="{y:g}"/>' for x, y in ln.points[1:-1])
    via = f'<Array as="points">{mid}</Array>' if mid else ""
    geo = (f'<mxGeometry relative="1" as="geometry"><mxPoint x="{sx:g}" y="{sy:g}" as="sourcePoint"/>'
           f'<mxPoint x="{tx:g}" y="{ty:g}" as="targetPoint"/>{via}</mxGeometry>')
    p.add({"value": "", "style": style, "edge": "1"}, geo)
    if ln.label and ln.label_at:
        _text_cell(p, ln.label_at[0], ln.label_at[1], ln.label, 11, colour, False, "start")


def to_drawio(diagrams: list, marking: str = "", title: str = "") -> str:
    """An uncompressed draw.io file (one page per diagram). Opens in draw.io / diagrams.net, desktop app included."""
    from .xlsxutil import MARKING_PURPLE, MARKING_RED
    mark = "#" + (MARKING_PURPLE if marking == "CUI" else MARKING_RED)
    name = f" name={quoteattr(clean(title))}" if title else ""
    out = [f'<mxfile host="app.diagrams.net" type="device"{name}>']
    n = 0
    for k, d in enumerate(diagrams, 1):
        p = _Page(n)
        if marking:
            for y in (-28, d.height + 6):
                p.vertex(0, y, d.width, 22, "text;html=0;whiteSpace=nowrap;strokeColor=none;fillColor=none;align=center;"
                                            f"verticalAlign=middle;fontSize=14;fontStyle=1;fontColor={mark};", clean(marking))
        for s in d.shapes:
            if isinstance(s, Box):
                _box(p, s)
            elif isinstance(s, Line):
                _line(p, s)
            elif isinstance(s, Text):
                colour, size, bold = TEXT_STYLE.get(s.kind, TEXT_STYLE["note"])
                _text_cell(p, s.x, s.y, s.text, size, colour, bold, s.anchor)
        n = p.n
        out.append(f'<diagram id="d{k}" name={quoteattr(clean(f"{d.account} {d.region}"))}>'
                   f'<mxGraphModel dx="1200" dy="800" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" '
                   f'fold="1" page="0" pageScale="1" pageWidth="{d.width}" pageHeight="{d.height}" math="0" shadow="0" '
                   f'background="#ffffff"><root><mxCell id="0"/><mxCell id="1" parent="0"/>{"".join(p.cells)}'
                   f"</root></mxGraphModel></diagram>")
    out.append("</mxfile>")
    return "".join(out)
