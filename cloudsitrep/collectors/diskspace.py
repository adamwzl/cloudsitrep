"""Disk space on running EC2 instances, read from the metrics the CloudWatch agent sends.

EC2 does not publish disk space itself; the CloudWatch agent on the instance does, into the "CWAgent" namespace
(change it with the CLOUDSITREP_CWAGENT_NAMESPACE environment variable). Linux: disk_used_percent, disk_free and
disk_total. Windows: "LogicalDisk % Free Space" and "LogicalDisk Free Megabytes". The agent must be installed and
set to send disk metrics; an instance with none is listed as "No agent data".

One row per disk: Warning at 80% used, Critical at 90% used. Only metrics with data in the last 3 hours are read
(CloudWatch ListMetrics RecentlyActive=PT3H), and only for running EC2 instances. tmpfs-style file systems and the
Windows "_Total" line are skipped.

Free GiB and Total GiB come from the agent when it sends them (Linux disk_free / disk_total, Windows Free
Megabytes). When it doesn't (SSM Quick Setup's basic configuration sends only the percentage), they are ESTIMATED
from the EBS volume size: Total = the volume size, Free = size x free %. The GiBSource column says which. A disk is
matched to a volume only when that is certain: the root disk ("/" or "C:") to the instance's root volume, and
otherwise only when the instance has exactly one other EBS volume and one other disk. The file system is a little
smaller than the volume, so an estimate reads slightly high.

Read-only; works in GovCloud. Cost: GetMetricData bills $0.01 per 1,000 metrics requested; a Linux disk is three
metrics and a Windows disk two, so a scan of 100 instances with two disks each costs a fraction of a cent. ListMetrics
is free. One call carries up to 500 metrics.
"""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

from ..registry import collector
from ..util import paginate, tag_dict

NAMESPACE = os.environ.get("CLOUDSITREP_CWAGENT_NAMESPACE") or "CWAgent"
WARN_PCT = 80                 # used percent: Warning at or above this
CRIT_PCT = 90                 # Critical at or above this
SKIP_FSTYPES = ("tmpfs", "devtmpfs", "squashfs", "overlay", "ramfs", "proc", "sysfs", "nsfs")
LINUX = ("disk_used_percent", "disk_free", "disk_total")
WINDOWS = ("LogicalDisk % Free Space", "LogicalDisk Free Megabytes")
BATCH = 500                   # GetMetricData: at most 500 queries per call
LOOKBACK_HOURS = 3            # same window as ListMetrics RecentlyActive=PT3H
GIB = 1024 ** 3
ORDER = {"Critical": 0, "Warning": 1, "OK": 2, "No recent data": 3, "No agent data": 4, "Not checked": 5}


def namespace() -> str:
    return os.environ.get("CLOUDSITREP_CWAGENT_NAMESPACE") or NAMESPACE


def group_disks(metrics: list[dict], running_ids) -> dict:
    """{(instance id, sorted dimension tuple): {"iid", "dims", "metrics": {metric name: dimension list}}}.

    Keeps only metrics of the given running instance ids. A disk publishes all its metrics with the same
    dimensions, so the full sorted dimension set identifies it. Skips tmpfs-style file systems and "_Total".
    """
    running = set(running_ids)
    disks: dict = {}
    for m in metrics:
        dims = m.get("Dimensions") or []
        d = {x["Name"]: x.get("Value", "") for x in dims}
        iid = d.get("InstanceId")
        name = m.get("MetricName")
        if iid not in running or name not in LINUX + WINDOWS:
            continue
        if d.get("fstype") in SKIP_FSTYPES or d.get("instance") == "_Total":
            continue
        key = (iid, tuple(sorted((x["Name"], x.get("Value", "")) for x in dims)))
        disks.setdefault(key, {"iid": iid, "dims": d, "metrics": {}})["metrics"][name] = [
            {"Name": x["Name"], "Value": x.get("Value", "")} for x in dims]
    return disks


def build_queries(disks: dict) -> tuple[list[dict], dict]:
    """(GetMetricData queries, {query id: (disk key, metric name)}). Ids are q0, q1 ..."""
    queries, index = [], {}
    for key in sorted(disks, key=str):
        for name, dims in disks[key]["metrics"].items():
            qid = f"q{len(queries)}"
            index[qid] = (key, name)
            queries.append({"Id": qid, "ReturnData": True, "MetricStat": {
                "Metric": {"Namespace": namespace(), "MetricName": name, "Dimensions": dims},
                "Period": 300, "Stat": "Average"}})
    return queries, index


def fetch_latest(cw, queries: list[dict], start: datetime, end: datetime, incomplete: list | None = None) -> dict:
    """{query id: (latest value, its timestamp)} for one GetMetricData call (paginated, merged by id). Queries whose
    last status is not Complete are added to `incomplete`."""
    seen: dict = {}
    status: dict = {}
    for res in paginate(cw, "get_metric_data", "MetricDataResults", MetricDataQueries=queries,
                        StartTime=start, EndTime=end, ScanBy="TimestampDescending"):
        status[res["Id"]] = res.get("StatusCode") or "Complete"
        vals, stamps = res.get("Values") or [], res.get("Timestamps") or []
        if vals and stamps and res["Id"] not in seen:
            seen[res["Id"]] = (vals[0], stamps[0])
    if incomplete is not None:
        incomplete += [(qid, state) for qid, state in status.items() if state != "Complete"]
    return seen


def _r(v, n):
    return round(float(v), n) if isinstance(v, (int, float)) else ""


def _disk_row(disk: dict, got: dict, inst: dict, ns: str) -> dict:
    """The report row for one disk; `got` is {metric name: (value, timestamp)}."""
    d, iid = disk["dims"], disk["iid"]
    linux = any(n in LINUX for n in disk["metrics"])
    row = {"Status": "No recent data", "InstanceId": iid, "Name": inst.get("Name", ""), "Platform": inst.get("Platform", ""),
           "Disk": d.get("path", "") if linux else d.get("instance", ""), "Device": d.get("device", "") if linux else "",
           "FileSystem": d.get("fstype", "") if linux else "", "UsedPct": "", "FreePct": "", "FreeGiB": "",
           "TotalGiB": "", "GiBSource": "", "LastReported": "", "Why": ""}
    if not got:
        row["Why"] = f"No disk data in the last {LOOKBACK_HOURS} hours (namespace {ns}); the agent may have stopped."
        return row
    val = {n: v[0] for n, v in got.items()}
    used = free_pct = free_gib = total_gib = None
    if linux:
        used = val.get("disk_used_percent")
        free_gib = val["disk_free"] / GIB if "disk_free" in val else None
        total_gib = val["disk_total"] / GIB if "disk_total" in val else None
        if used is None and free_gib is not None and total_gib:
            used = 100 - free_gib / total_gib * 100
        if used is not None:
            free_pct = 100 - used
    else:
        free_pct = val.get("LogicalDisk % Free Space")
        if free_pct is not None:
            used = 100 - free_pct
        if "LogicalDisk Free Megabytes" in val:
            free_gib = val["LogicalDisk Free Megabytes"] / 1024
            if free_pct and free_pct > 0:
                total_gib = free_gib / (free_pct / 100)
    row.update(UsedPct=_r(used, 1), FreePct=_r(free_pct, 1), FreeGiB=_r(free_gib, 2), TotalGiB=_r(total_gib, 2),
               LastReported=max(v[1] for v in got.values()))
    if row["FreeGiB"] != "" or row["TotalGiB"] != "":
        row["GiBSource"] = MEASURED
    if used is None:
        row["Why"] = f"No usable disk figure in the last {LOOKBACK_HOURS} hours (namespace {ns})."
        return row
    row["Status"] = "Critical" if used >= CRIT_PCT else "Warning" if used >= WARN_PCT else "OK"
    row["Why"] = _why(row)
    return row


def _free_text(row: dict) -> str:
    """'3.1 GiB free', or '~3.1 GiB free (estimate)' when it came from the EBS volume size; '' when unknown."""
    if row.get("FreeGiB") in ("", None):
        return ""
    if str(row.get("GiBSource", "")).startswith("Estimate"):
        return f"~{row['FreeGiB']} GiB free (estimate)"
    return f"{row['FreeGiB']} GiB free"


def _why(row: dict) -> str:
    free = _free_text(row)
    tail = {"Critical": f" ({CRIT_PCT}% or more is critical).", "Warning": f" ({WARN_PCT}% or more is a warning)."}
    return f"{row['UsedPct']}% used{', ' + free if free else ''}{tail.get(row['Status'], '.')}"


MEASURED = "Measured (CloudWatch agent)"
ROOT_DISKS = ("/", "C:")


def estimate_from_ebs(rows: list[dict], inst: dict) -> None:
    """Fill FreeGiB / TotalGiB from the EBS volume size on one instance's disk rows that lack them, marking
    GiBSource as an estimate. `inst["Volumes"]` is [(device name, volume id, size GiB)] and `inst["RootDevice"]`
    the root device name. Only certain matches: the root disk to the root volume, and one remaining disk to one
    remaining volume."""
    vols = [v for v in inst.get("Volumes") or [] if isinstance(v[2], (int, float)) and v[2] > 0]
    if not vols:
        return
    root = next((v for v in vols if v[0] == inst.get("RootDevice")), None)
    match: dict = {}
    disks = [r for r in rows if isinstance(r.get("FreePct"), (int, float))]
    root_rows = [r for r in disks if str(r.get("Disk")).upper() in ROOT_DISKS]
    if root and len(root_rows) == 1:
        match[id(root_rows[0])] = root
    other_vols = [v for v in vols if v is not root]
    other_rows = [r for r in disks if r not in root_rows]
    if len(other_vols) == 1 and len(other_rows) == 1:
        match[id(other_rows[0])] = other_vols[0]
    for r in disks:
        vol = match.get(id(r))
        if vol is None or (r["FreeGiB"] != "" and r["TotalGiB"] != ""):
            continue
        if r["TotalGiB"] == "":
            r["TotalGiB"] = _r(vol[2], 2)
        if r["FreeGiB"] == "":
            r["FreeGiB"] = _r(r["TotalGiB"] * r["FreePct"] / 100, 2)
        r["GiBSource"] = f"Estimate (EBS volume {vol[1]} size, {vol[2]} GiB)"
        r["Why"] = _why(r)


def rows_for(disks: dict, latest: dict, index: dict, instances: dict, ns: str | None = None,
             unread: bool = False) -> list[dict]:
    """All rows, sorted. `latest` is {query id: (value, timestamp)}, `index` is build_queries()'s second value,
    `instances` is {instance id: {"Name", "Platform", "InstanceType"}} for every running instance. `unread`: a
    ListMetrics call failed, so an instance with no metrics found is "Not checked", not "No agent data"."""
    ns = ns or namespace()
    by_disk: dict = {}
    for qid, (key, name) in index.items():
        if qid in latest:
            by_disk.setdefault(key, {})[name] = latest[qid]
    rows = [_disk_row(disk, by_disk.get(key, {}), instances.get(disk["iid"], {}), ns) for key, disk in disks.items()]
    per_inst: dict = {}
    for r in rows:
        per_inst.setdefault(r["InstanceId"], []).append(r)
    for iid, inst_rows in per_inst.items():
        estimate_from_ebs(inst_rows, instances.get(iid, {}))
    with_disks = {disk["iid"] for disk in disks.values()}
    for iid, inst in instances.items():
        if iid not in with_disks:
            rows.append({"Status": "Not checked" if unread else "No agent data", "InstanceId": iid, "Name": inst.get("Name", ""),
                         "Platform": inst.get("Platform", ""), "Disk": "", "Device": "", "FileSystem": "",
                         "UsedPct": "", "FreePct": "", "FreeGiB": "", "TotalGiB": "", "GiBSource": "",
                         "LastReported": "",
                         "Why": ("CloudWatch metrics could not be listed (cloudwatch:ListMetrics; see Scan Errors), "
                                 "so disk space was not checked." if unread else
                                 "No disk metrics in CloudWatch for this instance: the CloudWatch agent is not "
                                 f"installed, or not set to send disk metrics (namespace {ns}).")})
    rows.sort(key=lambda r: (ORDER[r["Status"]], -(r["UsedPct"] if r["UsedPct"] != "" else -1), r["InstanceId"], r["Disk"]))
    return rows


@collector("disk_space", "Disk Space", "core", "cloudwatch",
           actions=["ec2:DescribeInstances", "ec2:DescribeVolumes", "cloudwatch:ListMetrics",
                    "cloudwatch:GetMetricData"])
def disk_space(ctx):
    """Used and free space per disk on running instances, from the CloudWatch agent's metrics."""
    ec2, cw = ctx.client("ec2"), ctx.client("cloudwatch")
    instances: dict = {}
    for res in paginate(ec2, "describe_instances", "Reservations",
                        Filters=[{"Name": "instance-state-name", "Values": ["running"]}]):
        for i in res.get("Instances", []):
            instances[i["InstanceId"]] = {"Name": tag_dict(i.get("Tags")).get("Name", ""),
                                          "Platform": i.get("PlatformDetails") or i.get("Platform") or "",
                                          "InstanceType": i.get("InstanceType", ""),
                                          "RootDevice": i.get("RootDeviceName", ""),
                                          "Volumes": [(b.get("DeviceName", ""), b["Ebs"].get("VolumeId", ""), None)
                                                      for b in i.get("BlockDeviceMappings", []) if b.get("Ebs")]}
    if not instances:
        return []
    ns = namespace()
    found: list[dict] = []
    unread = False
    for name in LINUX + WINDOWS:
        got = ctx.try_call(f"cloudwatch:ListMetrics ({name})", lambda n=name: list(paginate(
            cw, "list_metrics", "Metrics", Namespace=ns, MetricName=n, RecentlyActive="PT3H",
            Dimensions=[{"Name": "InstanceId"}])))
        if got is None:
            unread = True           # denied or failed: noted as a partial error
        found.extend(got or [])
    disks = group_disks(found, instances)
    if disks:                       # volume sizes, for the Free / Total GiB estimate when the agent doesn't send them
        sizes = ctx.try_call("ec2:DescribeVolumes (disk space estimate)", lambda: {
            v["VolumeId"]: v.get("Size") for v in paginate(ec2, "describe_volumes", "Volumes")}) or {}
        for inst in instances.values():
            inst["Volumes"] = [(dev, vid, sizes.get(vid)) for dev, vid, _ in inst["Volumes"]]
    queries, index = build_queries(disks)
    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=LOOKBACK_HOURS)
    latest: dict = {}
    for k in range(0, len(queries), BATCH):
        bad: list = []
        got = ctx.try_call("cloudwatch:GetMetricData (disk space)", fetch_latest, cw, queries[k:k + BATCH], start, end,
                           bad)
        if got:
            latest.update(got)        # a failed batch is noted as a partial error; its disks show "No recent data"
        if bad:
            ctx.note("MetricDataIncomplete", f"cloudwatch:GetMetricData (disk space): {len(bad)} metric(s) not "
                     f"returned in full ({', '.join(sorted({s for _, s in bad}))})")
    return rows_for(disks, latest, index, instances, ns, unread)


# ---- the EC2 Instances sheet: each instance's disks in three columns, joined from the Disk Space rows
EC2_COLUMNS = ("DiskStatus", "DiskUsedMaxPct", "Disks")


def _ec2_disk_cols(disks: list[dict], running: bool) -> dict:
    """DiskStatus (the worst of the instance's disks), DiskUsedMaxPct (the fullest disk) and Disks (each disk,
    fullest first) for one instance. A stopped instance gets blanks; a running one with no Disk Space row was
    not checked (that Region or account was not read)."""
    if not disks:
        return {"DiskStatus": "Not checked" if running else "", "DiskUsedMaxPct": "", "Disks": ""}
    status = min((d.get("Status") for d in disks), key=lambda s: ORDER.get(s, len(ORDER)))
    used = [d for d in disks if isinstance(d.get("UsedPct"), (int, float))]
    used.sort(key=lambda d: -d["UsedPct"])
    parts = [f"{d.get('Disk') or '?'} {d['UsedPct']}% used" + (f" ({_free_text(d)})" if _free_text(d) else "")
             for d in used]
    return {"DiskStatus": status, "DiskUsedMaxPct": used[0]["UsedPct"] if used else "", "Disks": "; ".join(parts)}


def join_ec2(res) -> None:
    """Add the EC2_COLUMNS to every EC2 Instances row, just before AvailabilityZone, when the scan read Disk Space
    (or a combined scan carries it). Safe to run again: the columns are rebuilt each time."""
    ec2 = res.rows.get("ec2_instances")
    if not ec2 or "disk_space" not in res.rows:
        return
    def where(row):                  # the same ID can exist in two accounts or two Regions
        return str(row.get("Account", "")), row.get("Region") or "", row.get("InstanceId")
    by_inst: dict = {}
    for d in res.rows["disk_space"]:
        by_inst.setdefault(where(d), []).append(d)
    from ..cost_mode import keys_left_out
    no_cost = set(keys_left_out(res, "disk_space"))     # combined with a no-cost scan of another account
    for r in ec2:
        cols = _ec2_disk_cols(by_inst.get(where(r), []),
                              r.get("State") == "running")
        if str(r.get("Account", res.account)) in no_cost and r.get("State") == "running":
            cols["DiskStatus"] = "Not checked"
        items = [(k, v) for k, v in r.items() if k not in EC2_COLUMNS]
        at = next((n for n, (k, _) in enumerate(items) if k == "AvailabilityZone"), len(items))
        r.clear()
        r.update(items[:at])
        r.update(cols)
        r.update(items[at:])
