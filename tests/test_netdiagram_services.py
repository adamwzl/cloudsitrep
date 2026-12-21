"""Network diagram: services drawn as small boxes inside their subnets (MQ, MSK, EMR, WorkSpaces, FSx and so on)."""
from datetime import datetime, timezone

from cloudsitrep.drawio import to_drawio
from cloudsitrep.netdiagram import MAX_ITEMS, Box, build, to_svg
from cloudsitrep.rasterdiagram import to_png
from cloudsitrep.runner import ScanResult

REGION = "us-east-1"
BASE = {"Account": "111111111111", "Region": REGION}


def _result(extra=None):
    rows = {
        "vpcs": [{**BASE, "VpcId": "vpc-1", "Name": "main"}],
        "subnets": [{**BASE, "SubnetId": f"subnet-{n}", "VpcId": "vpc-1", "CidrBlock": f"10.0.{n}.0/24",
                     "AvailabilityZone": f"{REGION}{'ab'[n - 1]}"} for n in (1, 2)],
        "route_tables": [{**BASE, "RouteTableId": "rtb-1", "VpcId": "vpc-1", "Routes": "", "_subnets": []}],
    }
    rows.update(extra or {})
    return ScanResult(account="111111111111", partition="aws", arn="", regions=[REGION],
                      started=datetime.now(timezone.utc), rows=rows)


def _services():
    s12 = ["subnet-1", "subnet-2"]
    return {
        "mq_brokers": [{**BASE, "BrokerName": "orders", "State": "RUNNING", "_subnets": s12}],
        "msk_clusters": [{**BASE, "ClusterName": "events", "State": "ACTIVE", "_subnets": s12}],
        "emr_clusters": [{**BASE, "Name": "etl", "ClusterId": "j-1", "State": "WAITING", "_subnets": ["subnet-2"]}],
        "sagemaker_notebooks": [{**BASE, "NotebookName": "nb1", "State": "InService", "_subnets": ["subnet-1"]}],
        "workspaces": [{**BASE, "WorkspaceId": f"ws-{n}", "UserName": f"user{n}", "State": "AVAILABLE",
                        "_subnets": ["subnet-1"]} for n in range(12)],
        "appstream": [{**BASE, "Name": "fleetA", "State": "RUNNING", "_subnets": ["subnet-2"]}],
        "ds": [{**BASE, "DirectoryId": "d-1", "Name": "corp", "Stage": "Active", "_subnets": s12}],
        "fsx": [{**BASE, "FileSystemId": "fs-1", "Name": "", "Lifecycle": "AVAILABLE", "_subnets": s12}],
        "network_firewalls": [{**BASE, "FirewallName": "edge", "Status": "READY", "_subnets": s12}],
        "transfer_servers": [{**BASE, "ServerId": "s-1", "Name": "", "State": "ONLINE", "_subnets": ["subnet-1"]}],
    }


def _labels(d):
    return [b.label for b in d.shapes if isinstance(b, Box) and b.kind == "service"]


def test_services_are_drawn_and_workspaces_aggregate():
    (d,) = build(_result(_services()))
    labels = _labels(d)
    for want in ("MQ orders", "MSK events", "EMR etl", "SageMaker nb1", "WorkSpaces x12", "AppStream fleetA",
                 "Directory corp (d-1)", "FSx fs-1", "Network Firewall edge", "Transfer s-1"):
        assert want in labels, want
    assert labels.count("MSK events") == 2 and labels.count("Network Firewall edge") == 2   # one per subnet
    assert labels.count("MQ orders") == 1 and labels.count("WorkSpaces x12") == 1           # first subnet / aggregated
    ws = next(b for b in d.shapes if isinstance(b, Box) and b.label == "WorkSpaces x12")
    assert "user0" in ws.tip and "7 more" in ws.tip
    assert any(b.kind == "service" and b.dot for b in d.shapes if isinstance(b, Box) and b.label.startswith("MSK"))


def test_services_go_through_the_per_subnet_cap():
    extra = {"mq_brokers": [{**BASE, "BrokerName": f"b{n:02d}", "State": "RUNNING", "_subnets": ["subnet-1"]}
                            for n in range(MAX_ITEMS + 4)]}
    (d,) = build(_result(extra))
    assert sum(b.label.startswith("MQ ") and b.dot != "" for b in d.shapes if isinstance(b, Box)) == MAX_ITEMS
    assert any(isinstance(b, Box) and b.label == "+4 more (listed below)" for b in d.shapes)


def test_renderers_handle_services():
    res = _result(_services())
    (d,) = build(res)
    svg = to_svg(d)
    assert "WorkSpaces x12" in svg and "Other AWS service in a subnet" in svg and "sitrep" not in svg.lower()
    xml = to_drawio([d])
    assert "MSK events" in xml and "Transfer s-1" in xml and "WorkSpaces x12" in xml
    assert to_png(d)[:8] == b"\x89PNG\r\n\x1a\n"


def test_scan_without_service_collectors_still_builds():
    (d,) = build(_result())
    assert _labels(d) == []
    assert "Other AWS service" not in to_svg(d)
    assert to_drawio([d]) and to_png(d)


def test_html_network_diagram_sheet_shows_the_svg(tmp_path):
    """The workbook's Network Diagram sheet is a picture; the HTML report shows the inline SVG there instead."""
    import json
    from cloudsitrep.htmlreport import write_html
    from cloudsitrep.netsheet import SHEET
    page = write_html(_result(), tmp_path / "r.html", "T", ([], []), sheets=[]).read_text(encoding="utf-8")
    doc = json.loads(page.split('<script id="report-data" type="application/json">', 1)[1].split("</script>", 1)[0])
    assert doc["meta"]["network"] == 1 and doc["meta"]["network_sheet"] == SHEET
    assert 'id="network"' in page and "<svg" in page.split('id="network"', 1)[1]
    assert "s.name === D.meta.network_sheet" in page          # the sheet view clones the diagram section
