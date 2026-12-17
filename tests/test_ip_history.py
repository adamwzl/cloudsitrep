"""IP history: CurrentIps / LastKnownIps on EC2 Instances and the IP Address History sheet (for scanners that
report only an IP address)."""
import datetime as dt

from openpyxl import load_workbook

from cloudsitrep.collectors.compute import instance_ips
from cloudsitrep.history import IP_HISTORY_DAYS, apply_history, ip_history_rows, save
from cloudsitrep.registry import COLLECTORS, load_all
from cloudsitrep.runner import ScanResult

ACCT, REGION = "123456789012", "us-east-1"


def _instance(**kw):
    base = {
        "InstanceId": "i-aaa", "PrivateIpAddress": "10.0.0.5", "PublicIpAddress": "3.3.3.3",
        "NetworkInterfaces": [
            {"Attachment": {"DeviceIndex": 1},
             "PrivateIpAddresses": [{"PrivateIpAddress": "10.0.1.9", "Primary": True}]},
            {"Attachment": {"DeviceIndex": 0},
             "PrivateIpAddresses": [
                 {"PrivateIpAddress": "10.0.0.77", "Primary": False,
                  "Association": {"PublicIp": "52.1.1.1", "IpOwnerId": ACCT}},
                 {"PrivateIpAddress": "10.0.0.5", "Primary": True,
                  "Association": {"PublicIp": "3.3.3.3", "IpOwnerId": "amazon"}}],
             "Ipv6Addresses": [{"Ipv6Address": "2600:1f18::1"}]}],
    }
    base.update(kw)
    return base


def test_instance_ips_types_order_and_dedupe():
    ips = instance_ips(_instance())
    assert [(x["ip"], x["type"]) for x in ips] == [
        ("10.0.0.5", "Private"), ("10.0.0.77", "Private"), ("10.0.1.9", "Private"),
        ("3.3.3.3", "Public"), ("52.1.1.1", "Elastic IP"), ("2600:1f18::1", "IPv6")]
    assert len({x["ip"] for x in ips}) == len(ips)


def test_instance_ips_falls_back_to_instance_level_addresses():
    ips = instance_ips({"InstanceId": "i-x", "PrivateIpAddress": "10.1.1.1", "PublicIpAddress": "4.4.4.4"})
    assert ips == [{"ip": "10.1.1.1", "type": "Private"}, {"ip": "4.4.4.4", "type": "Public"}]
    assert instance_ips({"InstanceId": "i-y"}) == []


def test_collector_row_has_current_and_last_known_columns_in_place(monkeypatch):
    import boto3
    from moto import mock_aws
    from cloudsitrep.registry import select
    from cloudsitrep.runner import run_scan
    from cloudsitrep.session import AwsContext
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_SESSION_TOKEN": "testing",
                 "AWS_DEFAULT_REGION": REGION, "CLOUDSITREP_PROBE": "off"}.items():
        monkeypatch.setenv(k, v)
    load_all()
    with mock_aws():
        ec2 = boto3.client("ec2", region_name=REGION)
        ami = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
        ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1)
        res = run_scan(AwsContext(), select(["ec2_instances"]), [REGION], quiet=True)
    row = res.rows["ec2_instances"][0]
    keys = list(row)
    assert keys[keys.index("Ipv6") + 1:keys.index("Ipv6") + 3] == ["CurrentIps", "LastKnownIps"]
    assert row["LastKnownIps"] == "" and row["_ips"][0]["type"] == "Private"
    assert row["CurrentIps"].split(", ")[0] == row["PrivateIp"]


def _res(day, instances, errors=None, history_collector=True):
    """A scan on 2026-12-01 + day. instances: [(id, name, public ip)]"""
    load_all()
    started = dt.datetime(2026, 12, 1, 12, tzinfo=dt.timezone.utc) + dt.timedelta(days=day)
    rows = []
    for iid, name, public in instances:
        i = {"InstanceId": iid, "PrivateIpAddress": f"10.0.0.{len(rows) + 1}", "PublicIpAddress": public,
             "NetworkInterfaces": []}
        ips = instance_ips(i)
        rows.append({"Account": ACCT, "Region": REGION, "InstanceId": iid, "Name": name, "State": "running",
                     "VpcId": "vpc-1", "CurrentIps": ", ".join(x["ip"] for x in ips), "LastKnownIps": "",
                     "_ips": ips})
    return ScanResult(ACCT, "aws", f"arn:aws:iam::{ACCT}:user/x", [REGION], started=started, finished=started,
                      rows={"ec2_instances": rows}, collectors=[COLLECTORS["ec2_instances"]],
                      errors=errors or [])


def _by(rows, ip, instance=None):
    return [r for r in rows if r["IpAddress"] == ip and (instance is None or r["InstanceId"] == instance)]


def test_changed_public_ip_is_kept_as_last_known(tmp_path):
    first = _res(0, [("i-a", "web", "3.3.3.3")])
    apply_history(first, tmp_path)
    save(first, [], [], {})
    second = _res(5, [("i-a", "web", "4.4.4.4")])
    apply_history(second, tmp_path)
    row = second.rows["ec2_instances"][0]
    assert "3.3.3.3 (Public, last seen 2026-12-01)" in row["LastKnownIps"]
    assert "4.4.4.4" in row["CurrentIps"] and "3.3.3.3" not in row["CurrentIps"]
    rows = ip_history_rows(second)
    old, new = _by(rows, "3.3.3.3")[0], _by(rows, "4.4.4.4")[0]
    assert old["Status"] == "Not current" and old["FirstSeen"] == old["LastSeen"] == "2026-12-01"
    assert new["Status"] == "Current" and new["FirstSeen"] == "2026-12-06"
    assert _by(rows, "10.0.0.1")[0]["FirstSeen"] == "2026-12-01"      # unchanged IP keeps its first date
    assert _by(rows, "10.0.0.1")[0]["Status"] == "Current"


def test_gone_instance_and_reused_ip_are_separate_rows(tmp_path):
    first = _res(0, [("i-a", "old", "3.3.3.3")])
    apply_history(first, tmp_path)
    save(first, [], [], {})
    second = _res(3, [("i-b", "new", "9.9.9.9")])          # i-a is gone; i-b now has 10.0.0.1
    apply_history(second, tmp_path)
    rows = ip_history_rows(second)
    a, b = _by(rows, "10.0.0.1", "i-a")[0], _by(rows, "10.0.0.1", "i-b")[0]
    assert a["Status"] == "Instance gone" and a["State"] == "terminated or no longer listed"
    assert b["Status"] == "Current" and b["State"] == "running"
    assert len(_by(rows, "10.0.0.1")) == 2
    assert [r["InstanceId"] for r in _by(rows, "10.0.0.1")] == ["i-b", "i-a"]       # newest first


def test_unread_region_is_not_re_checked_rather_than_gone(tmp_path):
    first = _res(0, [("i-a", "web", "3.3.3.3")])
    apply_history(first, tmp_path)
    save(first, [], [], {})
    err = [{"Account": ACCT, "Collector": "ec2_instances", "Region": REGION, "Severity": "error",
            "Code": "ThrottlingException", "Message": "Rate exceeded"}]
    second = _res(2, [], errors=err)
    apply_history(second, tmp_path)
    assert {r["Status"] for r in ip_history_rows(second)} == {"Not re-checked"}
    save(second, [], [], {})
    third = _res(4, [("i-a", "web", "3.3.3.3")])           # read again: everything is current, dates kept
    apply_history(third, tmp_path)
    rows = ip_history_rows(third)
    assert {r["Status"] for r in rows} == {"Current"} and {r["FirstSeen"] for r in rows} == {"2026-12-01"}


def test_entries_older_than_a_year_are_dropped(tmp_path):
    first = _res(0, [("i-a", "web", "3.3.3.3")])
    apply_history(first, tmp_path)
    save(first, [], [], {})
    keep = _res(IP_HISTORY_DAYS, [("i-b", "n", "9.9.9.9")])         # exactly a year: kept
    apply_history(keep, tmp_path)
    assert _by(ip_history_rows(keep), "3.3.3.3", "i-a")
    save(keep, [], [], {})
    drop = _res(IP_HISTORY_DAYS + 1, [("i-b", "n", "9.9.9.9")])
    apply_history(drop, tmp_path)
    assert not [r for r in ip_history_rows(drop) if r["InstanceId"] == "i-a"]
    assert _by(ip_history_rows(drop), "9.9.9.9", "i-b")


def test_status_is_not_persisted_and_old_snapshots_start_empty(tmp_path):
    import json
    res = _res(0, [("i-a", "web", None)])
    apply_history(res, tmp_path)
    path = save(res, [], [], {})
    snap = json.loads(path.read_text(encoding="utf-8"))
    assert snap["version"] == 1 and snap["ip_history"] and all("status" not in e for e in snap["ip_history"])
    del snap["ip_history"]                                    # a snapshot from before this feature
    path.write_text(json.dumps(snap), encoding="utf-8")
    nxt = _res(1, [("i-a", "web", None)])
    apply_history(nxt, tmp_path)
    assert {r["Status"] for r in ip_history_rows(nxt)} == {"Current"}
    assert nxt.rows["ec2_instances"][0]["LastKnownIps"] == ""


def test_without_history_the_sheet_comes_from_current_rows():
    res = _res(0, [("i-a", "web", "3.3.3.3")])                # apply_history never called (--no-history)
    rows = ip_history_rows(res)
    assert [r["IpAddress"] for r in rows] == ["3.3.3.3", "10.0.0.1"]      # numeric order, not text order
    assert {r["Status"] for r in rows} == {"Current"} and {r["FirstSeen"] for r in rows} == {"2026-12-01"}
    assert res.rows["ec2_instances"][0]["LastKnownIps"] == ""


def test_region_not_in_this_scan_is_not_re_checked_rather_than_gone(tmp_path):
    first = _res(0, [("i-a", "web", "3.3.3.3")])
    apply_history(first, tmp_path)
    save(first, [], [], {})
    second = _res(1, [])
    second.regions = ["eu-west-1"]                            # a narrower scan: us-east-1 wasn't looked at
    apply_history(second, tmp_path)
    assert {r["Status"] for r in ip_history_rows(second)} == {"Not re-checked"}


def test_workbook_sheet_and_export_view(tmp_path):
    from cloudsitrep.export import DERIVED, build_views, resolve_views
    from cloudsitrep.history import IP_COLUMNS
    from cloudsitrep.output import write_all
    first = _res(0, [("i-a", "web", "3.3.3.3")])
    apply_history(first, tmp_path / "h")
    write_all(first, tmp_path / "a", ["xlsx"], "T")
    second = _res(2, [("i-a", "web", "4.4.4.4")])
    apply_history(second, tmp_path / "h")
    paths = write_all(second, tmp_path / "b", ["xlsx", "html"], "T")
    wb = load_workbook(next(p for p in paths if p.suffix == ".xlsx"))
    assert "IP Address History" in wb.sheetnames
    ws = wb["IP Address History"]
    grid = [[c.value for c in r] for r in ws.iter_rows()]
    hdr_i = next(i for i, r in enumerate(grid) if "IpAddress" in r)
    assert grid[hdr_i][:len(IP_COLUMNS)] == IP_COLUMNS
    data = [dict(zip(grid[hdr_i], r)) for r in grid[hdr_i + 1:] if r[0]]
    assert {(d["IpAddress"], d["Status"]) for d in data} >= {("3.3.3.3", "Not current"), ("4.4.4.4", "Current")}
    fills = {d["IpAddress"]: ws.cell(row=hdr_i + 2 + i, column=3).fill.fgColor.rgb for i, d in enumerate(data)}
    assert fills["4.4.4.4"].endswith("C6EFCE") and fills["3.3.3.3"].endswith("FFE699")
    brief = wb["Briefing"]
    look = [r for r in brief.iter_rows() if r[1].value == "IP lookup ->"]
    assert len(look) == 1 and look[0][0].value == "Which instance had an IP address?"
    assert "IP Address History" in look[0][1].hyperlink.location
    ec2 = wb["EC2 Instances"]
    h = [c.value for c in next(r for r in ec2.iter_rows() if "InstanceId" in [c.value for c in r])]
    assert h.index("CurrentIps") == h.index("Ipv6") + 1 if "Ipv6" in h else "CurrentIps" in h
    text = " ".join(str(c.value) for w in wb.worksheets for r in w.iter_rows() for c in r if c.value).lower()
    assert "cloudsitrep" not in text and "sitrep" not in text.replace("situation report", "")
    # export
    assert "ip_history" in DERIVED and "ip_history" in build_views(second)
    assert resolve_views(["ip_history"]) == ["ip_history"] and resolve_views(["IP Address History"]) == ["ip_history"]
    assert all(not k.startswith("_") for k in build_views(second)["ec2_instances"][0])


def test_briefing_has_no_ip_lookup_line_without_instances(tmp_path):
    from cloudsitrep.output import write_all
    res = _res(0, [])
    res.rows.pop("ec2_instances", None)
    paths = write_all(res, tmp_path / "a", ["xlsx"], "T")
    wb = load_workbook(next(p for p in paths if p.suffix == ".xlsx"))
    assert "IP Address History" not in wb.sheetnames
    assert not any(c.value == "IP lookup ->" for r in wb["Briefing"].iter_rows() for c in r)
