"""Disk Space: grouping the CloudWatch agent's metrics into disks, the GetMetricData batching, the rows, and the
Operations Check (Critical rows only)."""
import datetime as dt

from cloudsitrep.collectors import diskspace as d
from cloudsitrep.morechecks import _disk_space_check

NOW = dt.datetime(2026, 12, 17, 15, 0, tzinfo=dt.timezone.utc)
GIB = 1024 ** 3


def _dims(iid, **kw):
    return [{"Name": "InstanceId", "Value": iid}] + [{"Name": k, "Value": v} for k, v in kw.items()]


def _m(name, dims):
    return {"Namespace": "CWAgent", "MetricName": name, "Dimensions": dims}


def _linux(iid, path="/", fstype="xfs", names=d.LINUX):
    dims = _dims(iid, path=path, device="nvme0n1p1", fstype=fstype)
    return [_m(n, dims) for n in names]


def _win(iid, drive="C:", names=d.WINDOWS):
    dims = _dims(iid, instance=drive, objectname="LogicalDisk")
    return [_m(n, dims) for n in names]


def _run(metrics, values, running):
    """values: {metric name: value} for every query that has data; returns the rows."""
    disks = d.group_disks(metrics, running)
    queries, index = d.build_queries(disks)
    latest = {qid: (values[name], NOW) for qid, (key, name) in index.items() if name in values}
    inst = {i: {"Name": f"n-{i}", "Platform": "Linux/UNIX", "InstanceType": "t3.small"} for i in running}
    return d.rows_for(disks, latest, index, inst, "CWAgent")


def test_linux_critical():
    rows = _run(_linux("i-1"), {"disk_used_percent": 92.44, "disk_free": 3.1 * GIB, "disk_total": 40 * GIB}, ["i-1"])
    r = rows[0]
    assert (r["Status"], r["Disk"], r["Device"], r["FileSystem"]) == ("Critical", "/", "nvme0n1p1", "xfs")
    assert (r["UsedPct"], r["FreePct"], r["FreeGiB"], r["TotalGiB"]) == (92.4, 7.6, 3.1, 40.0)
    assert r["LastReported"] == NOW
    assert r["Why"] == "92.4% used, 3.1 GiB free (90% or more is critical)."


def test_warning_and_ok():
    w = _run(_linux("i-1"), {"disk_used_percent": 85, "disk_free": GIB, "disk_total": 10 * GIB}, ["i-1"])[0]
    assert w["Status"] == "Warning" and "80% or more is a warning" in w["Why"]
    ok = _run(_linux("i-1"), {"disk_used_percent": 40, "disk_free": 6 * GIB, "disk_total": 10 * GIB}, ["i-1"])[0]
    assert (ok["Status"], ok["Why"]) == ("OK", "40.0% used, 6.0 GiB free.")


def test_windows_drive_computes_total():
    r = _run(_win("i-w"), {"LogicalDisk % Free Space": 25.0, "LogicalDisk Free Megabytes": 51200}, ["i-w"])[0]
    assert (r["Disk"], r["Device"], r["FileSystem"]) == ("C:", "", "")
    assert (r["UsedPct"], r["FreePct"], r["FreeGiB"], r["TotalGiB"], r["Status"]) == (75.0, 25.0, 50.0, 200.0, "OK")
    r = _run(_win("i-w"), {"LogicalDisk % Free Space": 5.0}, ["i-w"])[0]
    assert (r["Status"], r["FreeGiB"], r["TotalGiB"]) == ("Critical", "", "")


def test_skipped_disks():
    metrics = _linux("i-1", "/dev/shm", "tmpfs") + _win("i-1", "_Total") + _linux("i-1", "/data")
    disks = d.group_disks(metrics, ["i-1"])
    assert [v["dims"]["path"] for v in disks.values()] == ["/data"]


def test_only_running_ec2_instances():
    metrics = _linux("i-1") + _linux("i-stopped") + [_m("disk_used_percent", [{"Name": "host", "Value": "x"}])]
    disks = d.group_disks(metrics, ["i-1"])
    assert {v["iid"] for v in disks.values()} == {"i-1"}


def test_instance_without_metrics_and_no_recent_data():
    rows = _run(_linux("i-1"), {}, ["i-1", "i-2"])
    by = {r["InstanceId"]: r for r in rows}
    assert by["i-1"]["Status"] == "No recent data" and by["i-1"]["UsedPct"] == ""
    assert by["i-2"]["Status"] == "No agent data" and by["i-2"]["Disk"] == ""
    assert "namespace CWAgent" in by["i-2"]["Why"] and "not installed" in by["i-2"]["Why"]
    assert [r["Status"] for r in rows] == ["No recent data", "No agent data"]


def test_sort_order():
    metrics = _linux("i-1", "/a") + _linux("i-1", "/b") + _linux("i-2", "/c")
    disks = d.group_disks(metrics, ["i-1", "i-2"])
    queries, index = d.build_queries(disks)
    pct = {"/a": 50, "/b": 95, "/c": 85}
    latest = {}
    for qid, (key, name) in index.items():
        if name == "disk_used_percent":
            latest[qid] = (pct[disks[key]["dims"]["path"]], NOW)
    rows = d.rows_for(disks, latest, index, {"i-1": {}, "i-2": {}, "i-3": {}}, "CWAgent")
    assert [(r["InstanceId"], r["Disk"], r["Status"]) for r in rows] == [
        ("i-1", "/b", "Critical"), ("i-2", "/c", "Warning"), ("i-1", "/a", "OK"), ("i-3", "", "No agent data")]


class _CW:
    def __init__(self, metrics, fail_second=False):
        self.metrics, self.calls, self.fail_second = metrics, [], fail_second

    def can_paginate(self, op):
        return False

    def list_metrics(self, **kw):
        assert kw["Namespace"] == self.namespace and kw["RecentlyActive"] == "PT3H"
        return {"Metrics": [m for m in self.metrics if m["MetricName"] == kw["MetricName"]]}

    def get_metric_data(self, **kw):
        self.calls.append(kw)
        assert kw["ScanBy"] == "TimestampDescending" and len(kw["MetricDataQueries"]) <= 500
        return {"MetricDataResults": [{"Id": q["Id"], "Values": [91.0, 10.0], "Timestamps": [NOW, NOW]}
                                      for q in kw["MetricDataQueries"]]}


class _EC2:
    def can_paginate(self, op):
        return False

    def describe_volumes(self, **kw):
        return {"Volumes": [{"VolumeId": "vol-1", "Size": 40}]}

    def describe_instances(self, **kw):
        assert kw["Filters"] == [{"Name": "instance-state-name", "Values": ["running"]}]
        return {"Reservations": [{"Instances": [
            {"InstanceId": "i-1", "InstanceType": "t3.small", "PlatformDetails": "Linux/UNIX",
             "Tags": [{"Key": "Name", "Value": "web"}]}, {"InstanceId": "i-2", "Platform": "windows"}]}]}


class _Ctx:
    region = "us-east-1"

    def __init__(self, cw):
        self.cw = cw
        self.errors = []

    def client(self, service, region=None):
        return self.cw if service == "cloudwatch" else _EC2()

    def try_call(self, what, func, *a, default=None, **kw):
        return func(*a, **kw)


def test_collector_end_to_end_and_batches(monkeypatch):
    monkeypatch.delenv("CLOUDSITREP_CWAGENT_NAMESPACE", raising=False)
    cw = _CW(_linux("i-1", "/") + _win("i-2"))
    cw.namespace = "CWAgent"
    rows = d.disk_space(_Ctx(cw))
    assert [(r["InstanceId"], r["Name"], r["Status"], r["UsedPct"]) for r in rows] == [
        ("i-1", "web", "Critical", 91.0), ("i-2", "", "OK", 9.0)]
    assert len(cw.calls) == 1 and len(cw.calls[0]["MetricDataQueries"]) == 5


def test_more_than_500_queries_are_split(monkeypatch):
    monkeypatch.delenv("CLOUDSITREP_CWAGENT_NAMESPACE", raising=False)
    metrics = _linux("i-1", "/")
    for n in range(200):
        metrics += _linux("i-1", f"/m{n}")
    cw = _CW(metrics)
    cw.namespace = "CWAgent"
    rows = d.disk_space(_Ctx(cw))
    assert [len(c["MetricDataQueries"]) for c in cw.calls] == [500, 103]       # 201 disks x 3 metrics
    assert len(rows) == 202 and rows[-1]["Status"] == "No agent data"           # i-2 has none


def test_namespace_from_env(monkeypatch):
    monkeypatch.setenv("CLOUDSITREP_CWAGENT_NAMESPACE", "MyAgent")
    cw = _CW([])
    cw.namespace = "MyAgent"
    rows = d.disk_space(_Ctx(cw))
    assert all("namespace MyAgent" in r["Why"] for r in rows) and len(rows) == 2


def test_ops_check_only_critical():
    rows = _run(_linux("i-1", "/a") + _linux("i-1", "/b") + _linux("i-1", "/c"), {}, ["i-1"])
    for r, (s, u) in zip(rows, [("Critical", 95.0), ("Warning", 85.0), ("OK", 10.0)]):
        r.update(Status=s, UsedPct=u, Region="us-east-1", Why=f"{u}% used.")
    found, made = [], []

    class CR:
        checked = 0

    def check(name, cat, src):
        made.append((name, cat, src))
        return CR

    def add(cr, sev, rtype, rid, name, region, detail, action, acct=None):
        found.append((sev, rtype, rid, region, detail, acct))

    _disk_space_check(check, add, {"disk_space": rows}, lambda r: "123456789012")
    assert made == [("EC2 disk 90% or more full", "Housekeeping", ("disk_space",))]
    assert CR.checked == 3 and len(found) == 1
    assert found[0][:4] == ("Medium", "EC2 Instance", "i-1", "us-east-1") and found[0][5] == "123456789012"


def test_list_metrics_denied_means_not_checked(monkeypatch):
    """An older policy without cloudwatch:ListMetrics must not claim the agent is missing."""
    monkeypatch.delenv("CLOUDSITREP_CWAGENT_NAMESPACE", raising=False)

    class _Denied(_Ctx):
        def try_call(self, what, func, *a, default=None, **kw):
            return default if what.startswith("cloudwatch:ListMetrics") else func(*a, **kw)

    cw = _CW([])
    cw.namespace = "CWAgent"
    rows = d.disk_space(_Denied(cw))
    assert [r["Status"] for r in rows] == ["Not checked", "Not checked"]
    assert "ListMetrics" in rows[0]["Why"] and "agent" not in rows[0]["Why"]


# ---- the EC2 Instances sheet's disk columns (joined in merge_results) and the drill-down scan


def _ec2(iid, state="running", acct="123456789012"):
    return {"Account": acct, "Region": "us-east-1", "InstanceId": iid, "Name": iid, "State": state,
            "AvailabilityZone": "us-east-1a", "VpcId": "vpc-1"}


def _disk(iid, status, used="", free="", disk="/", acct="123456789012"):
    return {"Account": acct, "Region": "us-east-1", "InstanceId": iid, "Status": status, "Disk": disk,
            "UsedPct": used, "FreeGiB": free}


def _res(ec2, disks):
    from cloudsitrep.runner import ScanResult
    r = ScanResult(account="123456789012", partition="aws", arn="", regions=["us-east-1"], started=NOW)
    r.rows["ec2_instances"] = ec2
    if disks is not None:
        r.rows["disk_space"] = disks
    return r


def test_ec2_rows_get_disk_columns_before_the_zone():
    res = _res([_ec2("i-1"), _ec2("i-2"), _ec2("i-3"), _ec2("i-4", "stopped")],
               [_disk("i-1", "OK", 40.0, 6.0, "/data"), _disk("i-1", "Critical", 92.4, 3.1, "/"),
                _disk("i-2", "No agent data", disk="")])
    d.join_ec2(res)
    r1, r2, r3, r4 = res.rows["ec2_instances"]
    keys = list(r1)
    assert keys[keys.index("State") + 1:keys.index("AvailabilityZone")] == list(d.EC2_COLUMNS)
    assert (r1["DiskStatus"], r1["DiskUsedMaxPct"], r1["Disks"]) == (
        "Critical", 92.4, "/ 92.4% used (3.1 GiB free); /data 40.0% used (6.0 GiB free)")
    assert (r2["DiskStatus"], r2["DiskUsedMaxPct"], r2["Disks"]) == ("No agent data", "", "")
    assert r3["DiskStatus"] == "Not checked"            # running, but no Disk Space row (Region not read)
    assert (r4["DiskStatus"], r4["Disks"]) == ("", "")  # stopped
    d.join_ec2(res)                                     # again (combine re-merges): same result, no duplicates
    assert list(res.rows["ec2_instances"][0]) == keys and res.rows["ec2_instances"][0]["DiskStatus"] == "Critical"


def test_ec2_rows_untouched_without_disk_space_and_accounts_kept_apart():
    res = _res([_ec2("i-1")], None)
    d.join_ec2(res)
    assert "DiskStatus" not in res.rows["ec2_instances"][0]
    res = _res([_ec2("i-1", acct="210987654321")], [_disk("i-1", "Critical", 95.0)])
    d.join_ec2(res)
    assert res.rows["ec2_instances"][0]["DiskStatus"] == "Not checked"   # the disk is another account's i-1


def test_merge_results_joins_and_drill_down_scans_disk_space():
    from cloudsitrep import export as ex
    from cloudsitrep.runner import merge_results
    merged = merge_results([_res([_ec2("i-1")], [_disk("i-1", "Warning", 85.0)])])
    assert merged.rows["ec2_instances"][0]["DiskStatus"] == "Warning"
    assert ex.scan_services(["ec2_instances"]) == ["ec2_instances", "disk_space"]
    assert ex.scan_services(["os_summary"]) == ["ec2_instances"]


# ---- Free / Total GiB estimated from the EBS volume size when the agent sends only the percentage


def _inst(root="/dev/xvda", vols=(("/dev/xvda", "vol-r", 40),)):
    return {"Name": "n", "Platform": "Linux/UNIX", "RootDevice": root, "Volumes": list(vols)}


def _est(metrics, values, inst):
    disks = d.group_disks(metrics, ["i-1"])
    queries, index = d.build_queries(disks)
    latest = {qid: (values[(key[1], name)] if (key[1], name) in values else values[name], NOW)
              for qid, (key, name) in index.items() if name in values or (key[1], name) in values}
    return d.rows_for(disks, latest, index, {"i-1": inst}, "CWAgent")


def test_root_disk_estimated_from_root_volume_and_marked():
    r = _est(_linux("i-1", "/", names=("disk_used_percent",)), {"disk_used_percent": 75.0}, _inst())[0]
    assert (r["TotalGiB"], r["FreeGiB"]) == (40.0, 10.0)
    assert r["GiBSource"] == "Estimate (EBS volume vol-r size, 40 GiB)"
    assert r["Why"] == "75.0% used, ~10.0 GiB free (estimate)."


def test_windows_c_and_one_data_volume_estimated():
    vols = (("/dev/sda1", "vol-c", 100), ("xvdf", "vol-d", 500))
    m = _win("i-1", "C:", names=("LogicalDisk % Free Space",)) + _win("i-1", "D:", names=("LogicalDisk % Free Space",))
    dims_c = tuple(sorted((x["Name"], x["Value"]) for x in m[0]["Dimensions"]))
    dims_d = tuple(sorted((x["Name"], x["Value"]) for x in m[1]["Dimensions"]))
    rows = _est(m, {(dims_c, "LogicalDisk % Free Space"): 50.0, (dims_d, "LogicalDisk % Free Space"): 10.0},
                _inst("/dev/sda1", vols))
    by = {r["Disk"]: r for r in rows}
    assert (by["C:"]["TotalGiB"], by["C:"]["FreeGiB"]) == (100.0, 50.0) and "vol-c" in by["C:"]["GiBSource"]
    assert (by["D:"]["TotalGiB"], by["D:"]["FreeGiB"]) == (500.0, 50.0) and "vol-d" in by["D:"]["GiBSource"]


def test_no_estimate_when_the_match_is_not_certain():
    vols = (("/dev/xvda", "vol-r", 40), ("/dev/sdf", "vol-a", 100), ("/dev/sdg", "vol-b", 200))
    m = _linux("i-1", "/data1", names=("disk_used_percent",)) + _linux("i-1", "/data2", names=("disk_used_percent",))
    rows = _est(m, {"disk_used_percent": 50.0}, _inst("/dev/xvda", vols))
    assert all((r["FreeGiB"], r["TotalGiB"], r["GiBSource"]) == ("", "", "") for r in rows)


def test_measured_values_win_over_the_estimate():
    r = _est(_linux("i-1", "/"), {"disk_used_percent": 50.0, "disk_free": 15 * GIB, "disk_total": 30 * GIB},
             _inst())[0]
    assert (r["TotalGiB"], r["FreeGiB"], r["GiBSource"]) == (30.0, 15.0, d.MEASURED)
    assert "estimate" not in r["Why"]


def test_ec2_disks_column_marks_estimates():
    cols = d._ec2_disk_cols([{"Status": "OK", "Disk": "/", "UsedPct": 75.0, "FreeGiB": 10.0,
                              "GiBSource": "Estimate (EBS volume vol-r size, 40 GiB)"}], True)
    assert cols["Disks"] == "/ 75.0% used (~10.0 GiB free (estimate))"


# ---- the Briefing, Summary and HTML report show the disk figures


def _brief_res():
    import datetime as dt
    from cloudsitrep.registry import select
    from cloudsitrep.runner import ScanResult
    acct, region = "123456789012", "us-east-1"

    def inst(iid):
        return {"Account": acct, "Region": region, "InstanceId": iid, "Name": iid, "State": "running",
                "InstanceType": "t3.small"}

    def disk(iid, status, used, path="/"):
        return {"Account": acct, "Region": region, "InstanceId": iid, "Status": status, "Name": iid,
                "Platform": "Linux/UNIX", "Disk": path, "Device": "", "FileSystem": "xfs", "UsedPct": used,
                "FreePct": "" if used == "" else round(100 - used, 1), "FreeGiB": "", "TotalGiB": "",
                "GiBSource": "", "LastReported": "", "Why": f"{used}% used."}
    started = dt.datetime(2026, 12, 18, tzinfo=dt.timezone.utc)
    rows = {"ec2_instances": [inst("i-1"), inst("i-2"), inst("i-3")],
            "disk_space": [disk("i-1", "Critical", 95.0), disk("i-1", "Warning", 85.0, "/data"),
                           disk("i-2", "OK", 40.0), disk("i-3", "No agent data", "", "")]}
    return ScanResult(acct, "aws", f"arn:aws:iam::{acct}:user/jdoe", [region], started=started, finished=started,
                      rows=rows, collectors=select(["ec2_instances", "disk_space"]))


def test_disk_figures_and_status_rules():
    from cloudsitrep.opschecks import run_ops_checks
    from cloudsitrep.statusrules import ACT, WATCH, figure_status, overall_status, rule_lines
    from cloudsitrep.summarysheets import sitrep_summary
    res = _brief_res()
    s = sitrep_summary(res, run_ops_checks(res))
    assert (s["disks_critical"], s["disks_warning"], s["disk_instances_critical"]) == (1, 1, 1)
    assert (s["disk_instances_measured"], s["disk_instances_unread"]) == (2, 1)
    assert figure_status("disks_critical", s) == ACT and figure_status("disks_warning", s) == WATCH
    assert overall_status(s) == "Needs action"
    assert figure_status("disks_critical", {"disks_critical": 0}) == "OK"
    rules = " ".join(t for _, t in rule_lines())
    assert "Any EC2 disk 90% or more full" in rules and "Any EC2 disk 80% or more full." in rules


def test_disk_panel_on_briefing_summary_and_html(tmp_path):
    from openpyxl import load_workbook
    from cloudsitrep.output import write_all
    paths = write_all(_brief_res(), tmp_path / "out", ["xlsx", "html"], "T")
    wb = load_workbook(next(p for p in paths if str(p).endswith(".xlsx")))
    brief = {r[0]: r for r in wb["Briefing"].iter_rows(values_only=True) if r and r[0]}
    assert brief["Disk space"][0] == "Disk space"
    assert brief["EC2 disks 90% or more full"][1] == 1 and brief["EC2 disks 90% or more full"][4] == "Act"
    assert brief["EC2 disks 80% to 90% full"][1] == 1 and brief["EC2 disks 80% to 90% full"][4] == "Watch"
    assert "1 have no disk data" in brief["EC2 disks 90% or more full"][5]
    text = "\n".join(str(c.value) for r in wb["Briefing"].iter_rows() for c in r if c.value)
    assert "1 EC2 disk(s) on 1 instance(s) are 90% or more full" in text
    summary = {r[0]: r for r in wb["Summary"].iter_rows(values_only=True) if r and r[0]}
    assert summary["Disk space"][1].startswith("1 disk(s) 90% or more full on 1 instance(s); 1 disk(s) 80%")
    html = next(p for p in paths if str(p).endswith(".html")).read_text(encoding="utf-8")
    assert "EC2 disks 90%+ full" in html and "1 EC2 disk(s) 90% or more full" in html
