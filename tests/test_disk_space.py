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
