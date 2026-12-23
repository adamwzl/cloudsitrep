"""Zombie EC2 instances: running with little or no use, at two levels.

Red - idle every day for 30 days (Compute Optimizer's idle idea with a 30-day lookback): the instance has run at
least RED_DAYS days, and on every one of the last RED_DAYS full UTC days that has data its daily PEAK CPU stayed
under RED_CPU_PCT percent and its network (in + out) under RED_NET_MB_DAY MB. At least RED_MIN_DAYS of those days
need data. The peak, not the average, so a short nightly job shows the server is used. Stop it.

Yellow - AWS Trusted Advisor's "Low utilization Amazon EC2 instances" rule (check Qch7DwouX1): on at least
ZOMBIE_LOW_DAYS of the last ZOMBIE_DAYS full UTC days (in any order) its daily AVERAGE CPU was ZOMBIE_CPU_PCT percent
or less AND its network was ZOMBIE_NET_MB_DAY MB or less. Downsize it, schedule it, or ask the owner.

Every Red instance also meets Yellow (a Red day is a low day, and 25 of 30 days with data leaves 9 or more of the
last 14), so each instance gets one level: the worst it meets. Worked out from CloudWatch, so it runs in GovCloud
and without a Business or Enterprise Support plan. An instance needs ZOMBIE_LOW_DAYS days since launch to be judged;
one running RED_DAYS days or more with fewer than RED_MIN_DAYS days of metrics, and not Yellow, is "Not enough data"
(not a finding). LaunchTime restarts when an instance is stopped and started.

An instance tagged ZombieIgnore=true (case-insensitive) is listed as "Exempt (tag)" and is not a finding.
A day counts as idle or low only when CPU, NetworkIn and NetworkOut all have a value; a metric CloudWatch did not
return in full is noted as a partial error. Activity that is known still rules out Red when another metric is missing:
a peak CPU of RED_CPU_PCT or more, or RED_NET_MB_DAY MB or more of network in, out or both, on any day.

Disk (EBS) operations are shown for context only: they exist for Nitro instances alone and never change the verdict.

Cost: GetMetricData bills $0.01 per 1,000 metrics requested; six metrics per instance, so about $0.06 per
1,000 instances per region. One call carries 83 instances (498 queries, 30 datapoints each). Instances in use are
not listed (the sheet stays small); only Zombie, Not enough data and Exempt rows are returned.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from ..registry import collector
from ..util import paginate, tag_dict

# Yellow: AWS Trusted Advisor's low-utilization thresholds
ZOMBIE_DAYS = 14          # evaluation period: the previous 14 full UTC days
ZOMBIE_CPU_PCT = 10       # a low day: daily average CPU at or under this ...
ZOMBIE_NET_MB_DAY = 5     # ... and network in + out at or under this many MB that day
ZOMBIE_LOW_DAYS = 4       # low days needed (in any order, not consecutive); also the minimum days since launch
# Red: idle every day for 30 days
RED_DAYS = 30             # lookback, and the minimum time since launch
RED_CPU_PCT = 5           # daily PEAK CPU below this on every day with data ...
RED_NET_MB_DAY = 5        # ... and network in + out below this many MB
RED_MIN_DAYS = 25         # days with data needed for Red
IGNORE_TAG = "ZombieIgnore"
BATCH = 83                # instances per GetMetricData call: 6 queries each, under the 500-query limit
MB = 1024 * 1024
HOURS_PER_MONTH = 730
OWNER_TAGS = ("Owner", "owner", "CreatedBy", "createdby")
LEVELS = ("Red", "Yellow")

# query-id prefix -> (metric, statistic); ids are c0, m0, i0 ... (an id must start with a lowercase letter)
_QUERIES = {"c": ("CPUUtilization", "Average"), "m": ("CPUUtilization", "Maximum"),
            "i": ("NetworkIn", "Sum"), "o": ("NetworkOut", "Sum"),
            "r": ("EBSReadOps", "Sum"), "w": ("EBSWriteOps", "Sum")}


def aged_running(instances: list[dict], now: datetime, days: int = ZOMBIE_LOW_DAYS) -> int:
    """How many EC2 Instances rows are running and were launched `days` or more ago: what a level judges."""
    from ..morechecks import _when
    cutoff = now - timedelta(days=days)
    return sum(1 for i in instances if i.get("State") == "running" and (_when(i.get("LaunchTime")) or now) <= cutoff)


def window(now: datetime | None = None, days: int = RED_DAYS) -> tuple[datetime, datetime]:
    """(start, end): the last `days` full UTC days, aligned to 00:00 UTC so daily buckets are whole days."""
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    end = now.replace(hour=0, minute=0, second=0, microsecond=0)
    return end - timedelta(days=days), end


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
    """{instance id: {prefix: {date: value}}} for up to BATCH instances, one GetMetricData call (paginated).
    One query's datapoints can arrive on several pages: they are merged per query id. An instance with a
    query whose last status is not Complete also gets "bad": [(metric, status)]."""
    merged: dict[str, dict] = {}
    status: dict[str, str] = {}
    for res in paginate(cw, "get_metric_data", "MetricDataResults", MetricDataQueries=_queries(batch),
                        StartTime=start, EndTime=end):
        m = merged.setdefault(res["Id"], {})
        status[res["Id"]] = res.get("StatusCode") or "Complete"
        for ts, v in zip(res.get("Timestamps", []), res.get("Values", [])):
            m[ts.astimezone(timezone.utc).date()] = v
    out: dict[str, dict] = {}
    for n, iid in enumerate(batch):
        out[iid] = {p: merged.get(f"{p}{n}", {}) for p in _QUERIES}
        bad = [(_QUERIES[p][0], status[f"{p}{n}"]) for p in _QUERIES if status.get(f"{p}{n}", "Complete") != "Complete"]
        if bad:
            out[iid]["bad"] = bad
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

    `inst` is a describe_instances Instances entry; `series` is fetch_batch()'s entry for it over the last
    RED_DAYS days (None = not fetched).
    """
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    launch = inst.get("LaunchTime")
    if not launch:
        return None
    if launch.tzinfo is None:
        launch = launch.replace(tzinfo=timezone.utc)
    days_running = (now - launch).days
    if days_running < ZOMBIE_LOW_DAYS:
        return None
    from ..morechecks import replaced_by
    tags = tag_dict(inst.get("Tags"))
    exempt = str(tags.get(IGNORE_TAG, "")).strip().lower() == "true"
    row = {"Level": "", "Verdict": "", "InstanceId": inst["InstanceId"], "Name": tags.get("Name", ""),
           "InstanceType": inst.get("InstanceType", ""), "LaunchTime": launch, "DaysRunning": days_running,
           "LowDays14": "", "AvgCPUPct14d": "", "AvgNetMBPerDay14d": "",
           "IdleDays30": "", "DaysWithData30": "", "PeakCPUPct30d": "", "MaxNetMBPerDay30d": "", "DiskOps30d": "n/a",
           "Owner": next((tags[k] for k in OWNER_TAGS if tags.get(k)), ""), "EstMonthlyCost": "", "Why": "",
           "_replaced_by": replaced_by({"_tags": tags})}
    price = hourly_price(region, row["InstanceType"], inst.get("PlatformDetails") or "Linux/UNIX")
    if price is not None and not inst.get("InstanceLifecycle") and \
            (inst.get("Placement") or {}).get("Tenancy", "default") == "default":
        row["EstMonthlyCost"] = round(price * HOURS_PER_MONTH, 2)
    if exempt:
        row.update(Verdict="Exempt (tag)", Why=f"Tagged {IGNORE_TAG}=true; not checked.")
        return row
    if series is None:
        return None

    # a day with a metric missing is unmeasured, not zero, so it is never an idle day
    netin, netout = series.get("i", {}), series.get("o", {})
    both = set(netin) & set(netout)

    def net(d):
        return netin[d] + netout[d]

    # Yellow: the last 14 days, daily AVERAGE CPU
    _, end = window(now)
    recent = (end - timedelta(days=ZOMBIE_DAYS)).date()
    avg = {d: v for d, v in series.get("c", {}).items() if d >= recent and d in both}
    low = [d for d in avg if avg[d] <= ZOMBIE_CPU_PCT and net(d) <= ZOMBIE_NET_MB_DAY * MB]
    if avg:
        row["LowDays14"] = len(low)
        row["AvgCPUPct14d"] = round(sum(avg.values()) / len(avg), 1)            # Trusted Advisor's 14-day averages
        row["AvgNetMBPerDay14d"] = round(sum(net(d) for d in avg) / len(avg) / MB, 2)
    # Red: the last 30 days, daily PEAK CPU
    peak = {d: v for d, v in series.get("m", {}).items() if d in both}
    idle = [d for d in peak if peak[d] < RED_CPU_PCT and net(d) < RED_NET_MB_DAY * MB]
    row["DaysWithData30"] = len(peak)
    if peak:
        row["IdleDays30"] = len(idle)
        row["PeakCPUPct30d"] = round(max(peak.values()), 1)
        row["MaxNetMBPerDay30d"] = round(max(net(d) for d in peak) / MB, 2)
    # what is known is enough to show use, whatever else is missing that day (network is never negative)
    used = any(v >= RED_CPU_PCT for v in series.get("m", {}).values()) or any(
        netin.get(d, 0) + netout.get(d, 0) >= RED_NET_MB_DAY * MB for d in set(netin) | set(netout))
    ops = [v for p in ("r", "w") for v in series.get(p, {}).values()]
    if ops:
        row["DiskOps30d"] = int(sum(ops))

    if days_running >= RED_DAYS and len(peak) >= RED_MIN_DAYS and len(idle) == len(peak) and not used:
        row.update(Level="Red", Verdict="Zombie",
                   Why=f"Idle every day for {RED_DAYS} days: peak CPU {row['PeakCPUPct30d']}% (under {RED_CPU_PCT}%) "
                       f"and at most {row['MaxNetMBPerDay30d']} MB/day of network (under {RED_NET_MB_DAY} MB), "
                       f"{len(peak)} days with data.")
        return row
    if len(low) >= ZOMBIE_LOW_DAYS:
        row.update(Level="Yellow", Verdict="Zombie",
                   Why=f"Low use on {len(low)} of the last {ZOMBIE_DAYS} days (CPU {ZOMBIE_CPU_PCT}% or less and "
                       f"{ZOMBIE_NET_MB_DAY} MB or less of network that day; {ZOMBIE_LOW_DAYS} needed). "
                       f"{ZOMBIE_DAYS}-day average: CPU {row['AvgCPUPct14d']}%, {row['AvgNetMBPerDay14d']} MB/day "
                       "of network.")
        return row
    if days_running >= RED_DAYS and len(peak) < RED_MIN_DAYS:
        row.update(Verdict="Not enough data",
                   Why=f"Only {len(peak)} of the last {RED_DAYS} days have metrics ({RED_MIN_DAYS} needed); not judged.")
        return row
    return None


@collector("zombie_instances", "Zombie Instances", "cost", "cloudwatch",
           actions=["ec2:DescribeInstances", "cloudwatch:GetMetricData"])
def zombie_instances(ctx):
    """Running instances idle every day for 30 days (Red) or with low use on 4+ of the last 14 (Yellow)."""
    ec2, cw = ctx.client("ec2"), ctx.client("cloudwatch")
    now = datetime.now(timezone.utc)
    old = []
    for res in paginate(ec2, "describe_instances", "Reservations",
                        Filters=[{"Name": "instance-state-name", "Values": ["running"]}]):
        for i in res.get("Instances", []):
            launch = i.get("LaunchTime")
            if launch and (now - (launch if launch.tzinfo else launch.replace(tzinfo=timezone.utc))).days >= ZOMBIE_LOW_DAYS:
                old.append(i)
    start, end = window(now)
    series: dict[str, dict] = {}
    todo = [i["InstanceId"] for i in old if str(tag_dict(i.get("Tags")).get(IGNORE_TAG, "")).strip().lower() != "true"]
    for k in range(0, len(todo), BATCH):
        got = ctx.try_call("cloudwatch:GetMetricData (zombie check)", fetch_batch, cw, todo[k:k + BATCH], start, end)
        bad = [(i, metric, state) for i, s in (got or {}).items() for metric, state in s.get("bad", [])]
        if got:
            series.update(got)        # a failed batch is noted as a partial error and its instances are not judged
        if bad:
            ctx.note("MetricDataIncomplete", "cloudwatch:GetMetricData (zombie check): " + "; ".join(
                f"{i} {metric} {state}" for i, metric, state in bad[:5])
                + (f" and {len(bad) - 5} more" if len(bad) > 5 else "") + "; unmeasured days are not counted")
    rows = [r for r in (judge(i, series.get(i["InstanceId"]), now, ctx.region) for i in old) if r]
    order = {("Zombie", "Red"): 0, ("Zombie", "Yellow"): 1, ("Not enough data", ""): 2, ("Exempt (tag)", ""): 3}
    rows.sort(key=lambda r: (order[(r["Verdict"], r["Level"])], -(r["EstMonthlyCost"] or 0), r["InstanceId"]))
    return rows
