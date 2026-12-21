"""Network diagram: what the per-subnet and per-AZ caps leave out is recorded and listed under the picture."""
from datetime import datetime, timezone

from openpyxl import Workbook
from openpyxl.styles import Font

from cloudsitrep.htmlreport import network_html
from cloudsitrep.netdiagram import MAX_ITEMS, MAX_SUBNETS_PER_AZ, Box, build
from cloudsitrep.netsheet import write_network_sheet
from cloudsitrep.runner import ScanResult

REGION = "us-east-1"
BASE = {"Account": "123456789012", "Region": REGION}


def _result(subnets, instances):
    rows = {
        "vpcs": [{**BASE, "VpcId": "vpc-1", "Name": "main"}],
        "subnets": subnets,
        "route_tables": [{**BASE, "RouteTableId": "rtb-1", "VpcId": "vpc-1", "Routes": "", "_subnets": []}],
        "ec2_instances": instances,
    }
    return ScanResult(account="123456789012", partition="aws", arn="", regions=[REGION],
                      started=datetime.now(timezone.utc), rows=rows)


def _sub(n):
    return {**BASE, "SubnetId": f"subnet-{n:02d}", "VpcId": "vpc-1", "CidrBlock": f"10.0.{n:03d}.0/24",
            "AvailabilityZone": f"{REGION}a"}


def _inst(n, subnet, name=None):
    return {**BASE, "InstanceId": f"i-{n:04d}", "Name": name or f"web-{n:02d}", "SubnetId": subnet,
            "State": "running", "InstanceType": "t3.micro", "PrivateIp": f"10.0.1.{n}"}


def test_items_past_the_cap_are_listed():
    (d,) = build(_result([_sub(1)], [_inst(n, "subnet-01") for n in range(MAX_ITEMS + 4)]))
    assert len(d.hidden) == 4
    assert [r[3] for r in d.hidden] == [f"web-{n:02d} (i-{n:04d})" for n in range(MAX_ITEMS, MAX_ITEMS + 4)]
    vpc, az, subnet, res, typ, state, detail = d.hidden[0]
    assert vpc == "main (vpc-1)" and az == f"{REGION}a" and subnet == "subnet-01"
    assert typ == "EC2 instance" and state == "running" and "t3.micro" in detail
    more = next(b for b in d.shapes if isinstance(b, Box) and b.kind == "more")
    assert "listed below" in more.label and "web-08" in more.tip
    assert any("4 item(s)" in n and "listed under it" in n for n in d.notes)


def test_subnets_past_the_cap_are_listed():
    n_sub = MAX_SUBNETS_PER_AZ + 2
    subs = [_sub(n) for n in range(1, n_sub + 1)]
    inst = [_inst(1, f"subnet-{MAX_SUBNETS_PER_AZ + 1:02d}")]      # first extra subnet has an instance
    (d,) = build(_result(subs, inst))                               # the last extra subnet is empty
    kinds = {(r[2], r[4]) for r in d.hidden}
    assert (f"subnet-{MAX_SUBNETS_PER_AZ + 1:02d}", "EC2 instance") in kinds
    assert (f"subnet-{n_sub:02d}", "Subnet") in kinds
    empty = next(r for r in d.hidden if r[4] == "Subnet")
    assert "10.0." in empty[3]
    more = next(b for b in d.shapes if isinstance(b, Box) and b.kind == "more")
    assert "+2 more subnets (listed below)" in more.label and f"subnet-{n_sub:02d}" in more.tip


def test_nothing_hidden_under_the_limits():
    (d,) = build(_result([_sub(1)], [_inst(n, "subnet-01") for n in range(MAX_ITEMS)]))
    assert d.hidden == [] and not any("not drawn" in n for n in d.notes)


def test_sheet_and_html_list_hidden_rows():
    res = _result([_sub(1)], [_inst(n, "subnet-01", "<b>x</b>" if n == MAX_ITEMS else None)
                              for n in range(MAX_ITEMS + 2)])
    diagrams = build(res)
    wb = Workbook()
    ws = wb.active
    write_network_sheet(ws, res, diagrams, "", Font)
    cells = {c.value for r in ws.iter_rows() for c in r if c.value}
    assert "Not drawn on the diagram (2)" in cells
    assert {"VPC", "AZ", "Subnet", "Resource", "Type", "State", "Detail"} <= cells
    assert "web-09 (i-0009)" in cells
    html, n = network_html(res)
    assert n == 1 and "Not drawn on the diagram (2)" in html and "<table" in html and "web-09 (i-0009)" in html
    assert "<b>x</b>" not in html and "&lt;b&gt;x&lt;/b&gt;" in html
