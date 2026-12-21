"""Network diagram: a region too tall for a browser is split into parts; the HTML draws each diagram once."""
from datetime import datetime, timezone

from cloudsitrep import netdiagram
from cloudsitrep.drawio import to_drawio
from cloudsitrep.htmlreport import network_html
from cloudsitrep.netdiagram import MAX_HEIGHT, Line, Text, build
from cloudsitrep.runner import ScanResult

REGION = "us-east-1"
BASE = {"Account": "123456789012", "Region": REGION}


def _result(n_vpcs=8, n_subnets=12, n_inst=9, peerings=()):
    vpcs, subs, rts, inst = [], [], [], []
    for v in range(n_vpcs):
        vid = f"vpc-{v:02d}"
        vpcs.append({**BASE, "VpcId": vid, "Name": f"net-{v:02d}"})
        rts.append({**BASE, "RouteTableId": f"rtb-{v:02d}", "VpcId": vid, "Routes": "", "_subnets": []})
        for s in range(n_subnets):
            sid = f"subnet-{v:02d}{s:02d}"
            subs.append({**BASE, "SubnetId": sid, "VpcId": vid, "CidrBlock": f"10.{v}.{s}.0/24",
                         "AvailabilityZone": f"{REGION}a"})
            for i in range(n_inst):
                inst.append({**BASE, "InstanceId": f"i-{v:02d}{s:02d}{i}", "Name": f"web-{i}", "SubnetId": sid,
                             "State": "running", "InstanceType": "t3.micro", "PrivateIp": "10.0.0.1"})
    rows = {"vpcs": vpcs, "subnets": subs, "route_tables": rts, "ec2_instances": inst,
            "vpc_peering": [{**BASE, "VpcPeeringConnectionId": pid, "Status": "active", "RequesterVpc": a,
                             "AccepterVpc": b, "RequesterAccount": "123456789012", "AccepterAccount": "123456789012",
                             "RequesterRegion": REGION, "AccepterRegion": REGION} for pid, a, b in peerings]}
    return ScanResult(account="123456789012", partition="aws", arn="", regions=[REGION],
                      started=datetime.now(timezone.utc), rows=rows)


def _vpc_ids(d):
    return {b.sublabel.split()[0] for b in d.shapes if getattr(b, "kind", "") == "vpc"}


def test_tall_region_is_split_into_parts():
    ds = build(_result())
    assert len(ds) > 1
    n = len(ds)
    seen = []
    for i, d in enumerate(ds, 1):
        assert d.height <= MAX_HEIGHT
        assert d.title == f"123456789012 {REGION} (part {i} of {n})"
        assert any(f"split into {n} diagrams" in x for x in d.notes)
        seen += sorted(_vpc_ids(d))
    assert sorted(seen) == [f"vpc-{v:02d}" for v in range(8)]       # each VPC in exactly one part
    assert any(isinstance(s, Text) and s.text.startswith(f"Part 1 of {n}: VPCs 1-") for s in ds[0].shapes)


def test_hidden_rows_are_the_same_as_unsplit(monkeypatch):
    split = build(_result())
    monkeypatch.setattr(netdiagram, "MAX_HEIGHT", 10 ** 9)
    (whole,) = build(_result())
    assert whole.height > MAX_HEIGHT and "part" not in whole.title
    assert whole.hidden and sorted(r for d in split for r in d.hidden) == sorted(whole.hidden)


def test_small_region_stays_one_diagram():
    (d,) = build(_result(n_vpcs=2, n_subnets=2, n_inst=1))
    assert d.title == f"123456789012 {REGION}" and not any("split" in n for n in d.notes)


def test_a_lone_tall_vpc_gets_its_own_part(monkeypatch):
    monkeypatch.setattr(netdiagram, "MAX_HEIGHT", 100)
    ds = build(_result(n_vpcs=3, n_subnets=2, n_inst=1))
    assert [len(_vpc_ids(d)) for d in ds] == [1, 1, 1]


def test_peering_across_parts_is_a_note_within_a_part_is_a_line(monkeypatch):
    first_two = ("pcx-near", "vpc-00", "vpc-01")
    res = _result(peerings=[first_two, ("pcx-far", "vpc-00", "vpc-07")])
    ds = build(res)
    assert len(ds) > 1
    lines = [s for d in ds for s in d.shapes if isinstance(s, Line) and s.kind == "peering" and s.label]
    assert [ln.label for ln in lines] == ["pcx-near"]
    texts = [s.text for s in ds[0].shapes if isinstance(s, Text)]
    assert any("pcx-far -> vpc-07" in t and "another part" in t for t in texts)


def test_html_draws_the_svg_once_inside_a_template():
    html, n = network_html(_result())
    assert n > 1
    assert html.count("<svg") == n
    tpl_start, tpl_end = html.index('<template id="network-tpl">'), html.index("</template>")
    assert all(tpl_start < i < tpl_end for i in (m for m in _positions(html, "<svg")))
    assert "#sheet=Network%20Diagram" in html[:tpl_start]
    assert "(part 1 of" in html


def _positions(text, needle):
    i = text.find(needle)
    while i >= 0:
        yield i
        i = text.find(needle, i + 1)


def test_drawio_page_names_are_unique():
    ds = build(_result())
    xml = to_drawio(ds)
    names = [x.split('"')[0] for x in xml.split('<diagram id="')[1:] for x in [x.split('name="')[1]]]
    assert len(names) == len(ds) > 1 and len(set(names)) == len(names)
