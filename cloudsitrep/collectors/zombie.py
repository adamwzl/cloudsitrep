"""Zombie EC2 instances: running a long time with no sign of use.

Same idea as AWS Compute Optimizer's idle rule, with a 30-day lookback, but worked out here from CloudWatch so it
also runs in GovCloud (where Compute Optimizer's idle recommendations are not offered). An instance is a zombie
when it is running, was launched at least ZOMBIE_DAYS ago, and on every one of the last ZOMBIE_DAYS full UTC days
its daily peak CPU stayed under ZOMBIE_CPU_PCT percent and its network traffic (in + out) under ZOMBIE_NET_MB_DAY MB.
At least ZOMBIE_MIN_DAYS of those days need data; with fewer the instance is "Not enough data", not a finding.
LaunchTime restarts when an instance is stopped and started, so a recently restarted instance is never judged.

An instance tagged ZombieIgnore=true (case-insensitive) is listed as "Exempt (tag)" and is not a finding.
Disk (EBS) operations are shown for context only: they exist for Nitro instances alone and never change the verdict.

Cost: GetMetricData bills $0.01 per 1,000 metrics requested; five metrics per instance, so about $0.05 per
1,000 instances per region. One call carries 100 instances (500 queries, 15,000 datapoints). Instances in use are
not listed (the sheet stays small); only Zombie, Not enough data and Exempt rows are returned.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from ..registry import collector
from ..util import paginate, tag_dict

ZOMBIE_DAYS = 30          # lookback, and the minimum time since launch
ZOMBIE_CPU_PCT = 5        # daily peak CPU must stay below this on every day with data
ZOMBIE_NET_MB_DAY = 5     # daily network in + out must stay below this many MB on every day with data
ZOMBIE_MIN_DAYS = 25      # days with data needed to judge at all
IGNORE_TAG = "ZombieIgnore"
BATCH = 100               # instances per GetMetricData call: 5 queries each = the 500-query limit
MB = 1024 * 1024
HOURS_PER_MONTH = 730
OWNER_TAGS = ("Owner", "owner", "CreatedBy", "createdby")

# query-id prefix -> (metric, statistic); ids are c0, i0, o0, r0, w0 ... (an id must start with a lowercase letter)
_QUERIES = {"c": ("CPUUtilization", "Maximum"), "i": ("NetworkIn", "Sum"), "o": ("NetworkOut", "Sum"),
            "r": ("EBSReadOps", "Sum"), "w": ("EBSWriteOps", "Sum")}


def aged_running(instances: list[dict], now: datetime) -> int:
    """How many EC2 Instances rows are running and were launched ZOMBIE_DAYS or more ago: what the check judges."""
    from ..morechecks import _when
    cutoff = now - timedelta(days=ZOMBIE_DAYS)
    return sum(1 for i in instances if i.get("State") == "running" and (_when(i.get("LaunchTime")) or now) <= cutoff)


def window(now: datetime | None = None) -> tuple[datetime, datetime]:
    """(start, end): the last ZOMBIE_DAYS full UTC days, aligned to 00:00 UTC so daily buckets are whole days."""
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    end = now.replace(hour=0, minute=0, second=0, microsecond=0)
    return end - timedelta(days=ZOMBIE_DAYS), end


def _queries(batch: list[str]) -> list[dict]:
    out = []
    for n, iid in enumerate(batch):
        for prefix, (metric, stat) in _QUERIES.items():
            out.append({"Id": f"{prefix}{n}", "ReturnData": True, "MetricStat": {
                "Metric": {"Namespace": "AWS/EC2", "MetricName": metric,
                           "Dimensions": [{"Name": "InstanceId", "Value": iid}]},
                "Period": 86400, "Stat": stat}})
    return out


def fetch_batch(cw, batch: list[str], start: datetime, end: datetime) -> dict:
    """{instance id: {"c"/"i"/"o"/"r"/"w": {date: value}}} for up to BATCH instances, one GetMetricData call
    (paginated). One query's datapoints can arrive on several pages: they are merged per query id."""
    merged: dict[str, dict] = {}
    for res in paginate(cw, "get_metric_data", "MetricDataResults", MetricDataQueries=_queries(batch),
                        StartTime=start, EndTime=end):
        m = merged.setdefault(res["Id"], {})
        for ts, v in zip(res.get("Timestamps", []), res.get("Values", [])):
            m[ts.astimezone(timezone.utc).date()] = v
    out: dict[str, dict] = {}
    for n, iid in enumerate(batch):
        out[iid] = {p: merged.get(f"{p}{n}", {}) for p in _QUERIES}
    return out


def hourly_price(region: str, itype: str, platform: str) -> float | None:
    """On-demand hourly list price from the bundled tables (commercial Regions, GovCloud, previous-generation
    types), or None."""
    from ..cost import _OS, commercial_prices, govcloud_prices, instance_prices
    os_ = _OS.get(platform)
    if not os_:
        return None
    com = commercial_prices()
    row = (com["regions"].get(region) or {}).get(itype)
    if row and row[com["os"].index(os_[0])] is not None:
        return row[com["os"].index(os_[0])]
    for table in ((govcloud_prices()["regions"].get(region) or {}).get("instances", {}),
                  instance_prices()["regions"].get(region) or {}):
        p = (table.get(itype) or {}).get(os_[0])
        if p is not None:
            return p
    return None


def judge(inst: dict, series: dict | None, now: datetime | None = None, region: str = "") -> dict | None:
    """The report row for one running instance, or None when it needs none (too young, or in use).

    `inst` is a describe_instances Instances entry; `series` is fetch_batch()'s entry for it (None = not fetched).
    """
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    launch = inst.get("LaunchTime")
    if not launch:
        return None
    if launch.tzinfo is None:
        launch = launch.replace(tzinfo=timezone.utc)
    days_running = (now - launch).days
    if days_running < ZOMBIE_DAYS:
        return None
    tags = tag_dict(inst.get("Tags"))
    exempt = str(tags.get(IGNORE_TAG, "")).strip().lower() == "true"
    row = {"InstanceId": inst["InstanceId"], "Name": tags.get("Name", ""), "InstanceType": inst.get("InstanceType", ""),
           "LaunchTime": launch, "DaysRunning": days_running, "Verdict": "", "PeakCPUPct": "", "MaxNetMBPerDay": "",
           "DaysWithData": "", "DiskOps30d": "n/a", "Owner": next((tags[k] for k in OWNER_TAGS if tags.get(k)), ""),
           "EstMonthlyCost": "", "Why": ""}
    price = hourly_price(region, row["InstanceType"], inst.get("PlatformDetails") or "Linux/UNIX")
    if price is not None and not inst.get("InstanceLifecycle") and \
            (inst.get("Placement") or {}).get("Tenancy", "default") == "default":
        row["EstMonthlyCost"] = round(price * HOURS_PER_MONTH, 2)
    if exempt:
        row.update(Verdict="Exempt (tag)", Why=f"Tagged {IGNORE_TAG}=true; not checked.")
        return row
    if series is None:
        return None
    cpu = series.get("c", {})
    days = sorted(cpu)
    net = {d: series.get("i", {}).get(d, 0) + series.get("o", {}).get(d, 0) for d in days}
    row["DaysWithData"] = len(days)
    if days:
        row["PeakCPUPct"] = round(max(cpu.values()), 1)
        row["MaxNetMBPerDay"] = round(max(net.values()) / MB, 2)
    ops = [v for p in ("r", "w") for v in series.get(p, {}).values()]
    if ops:
        row["DiskOps30d"] = int(sum(ops))
    if len(days) < ZOMBIE_MIN_DAYS:
        row.update(Verdict="Not enough data",
                   Why=f"Only {len(days)} of the last {ZOMBIE_DAYS} days have metrics ({ZOMBIE_MIN_DAYS} needed); not judged.")
        return row
    if max(cpu.values()) >= ZOMBIE_CPU_PCT or max(net.values()) >= ZOMBIE_NET_MB_DAY * MB:
        return None
    row.update(Verdict="Zombie", Why=f"Peak CPU {row['PeakCPUPct']}% and at most {row['MaxNetMBPerDay']} MB/day of "
                                      f"network over {ZOMBIE_DAYS} days.")
    return row


@collector("zombie_instances", "Zombie Instances", "cost", "cloudwatch",
           actions=["ec2:DescribeInstances", "cloudwatch:GetMetricData"])
def zombie_instances(ctx):
    """Running instances up for 30+ days whose CPU and network never rose above idle levels (see the module doc)."""
    ec2, cw = ctx.client("ec2"), ctx.client("cloudwatch")
    now = datetime.now(timezone.utc)
    old = []
    for res in paginate(ec2, "describe_instances", "Reservations",
                        Filters=[{"Name": "instance-state-name", "Values": ["running"]}]):
        for i in res.get("Instances", []):
            launch = i.get("LaunchTime")
            if launch and (now - (launch if launch.tzinfo else launch.replace(tzinfo=timezone.utc))).days >= ZOMBIE_DAYS:
                old.append(i)
    start, end = window(now)
    series: dict[str, dict] = {}
    todo = [i["InstanceId"] for i in old if str(tag_dict(i.get("Tags")).get(IGNORE_TAG, "")).strip().lower() != "true"]
    for k in range(0, len(todo), BATCH):
        got = ctx.try_call("cloudwatch:GetMetricData (zombie check)", fetch_batch, cw, todo[k:k + BATCH], start, end)
        if got:
            series.update(got)        # a failed batch is noted as a partial error and its instances are not judged
    rows = [r for r in (judge(i, series.get(i["InstanceId"]), now, ctx.region) for i in old) if r]
    order = {"Zombie": 0, "Not enough data": 1, "Exempt (tag)": 2}
    rows.sort(key=lambda r: (order[r["Verdict"]], -(r["EstMonthlyCost"] or 0), r["InstanceId"]))
    return rows
