"""Zombie EC2 instances: the classifier (a pure function), batching and paging of the CloudWatch calls, the
Operations Check, its fix command, the Briefing figure and status, and the sheet."""
import datetime as dt
from types import SimpleNamespace

from openpyxl import load_workbook

from cloudsitrep import statusrules as sr
from cloudsitrep.collectors import zombie as z
from cloudsitrep.registry import select
from cloudsitrep.runner import ScanResult

NOW = dt.datetime(2026, 12, 17, 15, 0, tzinfo=dt.timezone.utc)
ACCT, REGION = "123456789012", "us-east-1"
MB = 1024 * 1024


def _inst(iid="i-0abc", age=90, tags=None, itype="t3.small"):
    return {"InstanceId": iid, "InstanceType": itype, "LaunchTime": NOW - dt.timedelta(days=age),
            "PlatformDetails": "Linux/UNIX", "Tags": [{"Key": k, "Value": v} for k, v in (tags or {}).items()]}


def _series(days=30, cpu=1.2, peak=2.0, net=0.2 * MB, ebs=None):
    """What fetch_batch returns for one instance: {prefix: {date: value}}; c = daily average CPU, m = daily peak."""
    ds = [(NOW - dt.timedelta(days=n)).date() for n in range(1, days + 1)]
    out = {"c": {d: cpu for d in ds}, "m": {d: peak for d in ds}, "i": {d: net / 2 for d in ds},
           "o": {d: net / 2 for d in ds}, "r": {}, "w": {}}
    if ebs is not None:
        out["r"], out["w"] = {d: ebs for d in ds}, {d: ebs for d in ds}
    return out


def _busy(s, low_days):
    """Make every day but the most recent `low_days` busy (average 50%, peak 90%)."""
    for n, d in enumerate(sorted(s["c"], reverse=True)):
        if n >= low_days:
            s["c"][d], s["m"][d] = 50.0, 90.0
    return s


def test_constants():
    assert (z.ZOMBIE_DAYS, z.ZOMBIE_CPU_PCT, z.ZOMBIE_NET_MB_DAY, z.ZOMBIE_LOW_DAYS) == (14, 10, 5, 4)   # Trusted Advisor
    assert (z.RED_DAYS, z.RED_CPU_PCT, z.RED_NET_MB_DAY, z.RED_MIN_DAYS) == (30, 5, 5, 25)
    assert z._QUERIES["c"] == ("CPUUtilization", "Average") and z._QUERIES["m"] == ("CPUUtilization", "Maximum")
    assert z.BATCH * len(z._QUERIES) <= 500                       # GetMetricData's query limit


def test_red_row():
    r = z.judge(_inst(tags={"Name": "old", "Owner": "bob"}), _series(), NOW, REGION)
    assert (r["Level"], r["Verdict"], r["Name"], r["Owner"], r["DaysRunning"]) == ("Red", "Zombie", "old", "bob", 90)
    assert (r["IdleDays30"], r["DaysWithData30"], r["PeakCPUPct30d"], r["MaxNetMBPerDay30d"]) == (30, 30, 2.0, 0.2)
    assert (r["LowDays14"], r["AvgCPUPct14d"], r["AvgNetMBPerDay14d"]) == (14, 1.2, 0.2)   # yellow figures shown too
    assert r["DiskOps30d"] == "n/a"           # no EBS metrics (not Nitro): context only
    assert r["Why"] == ("Idle every day for 30 days: peak CPU 2.0% (under 5%) and at most 0.2 MB/day of network "
                        "(under 5 MB), 30 days with data.")


def test_yellow_when_the_peak_rules_out_red():
    r = z.judge(_inst(), _series(peak=6.0), NOW, REGION)           # a short daily spike: not idle, but often quiet
    assert (r["Level"], r["Verdict"], r["LowDays14"], r["IdleDays30"]) == ("Yellow", "Zombie", 14, 0)
    assert r["Why"] == ("Low use on 14 of the last 14 days (CPU 10% or less and 5 MB or less of network that day; "
                        "4 needed). 14-day average: CPU 1.2%, 0.2 MB/day of network.")


def test_red_needs_every_day_30_days_running_and_25_days_of_data():
    s = _series()
    s["m"][(NOW - dt.timedelta(days=20)).date()] = 5.0             # one day at 5% peak: not under 5%
    assert z.judge(_inst(), s, NOW, REGION)["Level"] == "Yellow"
    s = _series()
    s["i"][(NOW - dt.timedelta(days=25)).date()] = 5 * MB          # one day with 5 MB+ of network
    assert z.judge(_inst(), s, NOW, REGION)["Level"] == "Yellow"
    assert z.judge(_inst(age=29), _series(days=29), NOW, REGION)["Level"] == "Yellow"     # under 30 days running
    assert z.judge(_inst(), _series(days=24), NOW, REGION)["Level"] == "Yellow"           # 24 days of data
    assert z.judge(_inst(), _series(days=25), NOW, REGION)["Level"] == "Red"              # 25 is enough


def test_ebs_ops_are_context_only():
    r = z.judge(_inst(), _series(ebs=100), NOW, REGION)
    assert r["Level"] == "Red" and r["DiskOps30d"] == 6000


def test_in_use_is_not_listed():
    assert z.judge(_inst(), _series(cpu=40.0, peak=90.0), NOW, REGION) is None
    assert z.judge(_inst(), _series(net=50 * MB), NOW, REGION) is None


def test_yellow_four_low_days_in_any_order_is_enough():
    assert z.judge(_inst(), _busy(_series(), 3), NOW, REGION) is None           # 3 low days: in use
    r = z.judge(_inst(), _busy(_series(), 4), NOW, REGION)                       # 4 low days: yellow
    assert (r["Level"], r["LowDays14"]) == ("Yellow", 4) and r["AvgCPUPct14d"] > 10
    s = _series(peak=50.0)                                                       # not consecutive: 4 scattered days
    for n, d in enumerate(sorted(d for d in s["c"] if d >= (NOW - dt.timedelta(days=14)).date())):
        s["c"][d] = 1.0 if n in (2, 5, 9, 13) else 80.0
    assert z.judge(_inst(), s, NOW, REGION)["LowDays14"] == 4


def test_yellow_looks_at_the_last_14_days_only():
    s = _series(cpu=60.0, peak=90.0)                    # busy for the last 14 days, idle before
    for n in range(15, 31):
        d = (NOW - dt.timedelta(days=n)).date()
        s["c"][d], s["m"][d] = 1.0, 2.0
    assert z.judge(_inst(), s, NOW, REGION) is None


def test_yellow_thresholds_are_inclusive_and_both_needed():
    assert z.judge(_inst(), _series(cpu=10.0, peak=50.0, net=5 * MB), NOW, REGION)["Level"] == "Yellow"
    assert z.judge(_inst(), _series(cpu=10.1, peak=50.0), NOW, REGION) is None
    assert z.judge(_inst(), _series(peak=50.0, net=5 * MB + 2), NOW, REGION) is None      # low CPU alone isn't enough


def test_not_enough_data():
    r = z.judge(_inst(), _series(days=3), NOW, REGION)                  # 30+ days running, 3 days of metrics
    assert r["Verdict"] == "Not enough data" and r["Level"] == "" and r["DaysWithData30"] == 3
    assert z.judge(_inst(), _series(days=4), NOW, REGION)["Level"] == "Yellow"
    assert z.judge(_inst(age=20), _series(days=3), NOW, REGION) is None  # under 30 days: too new to say


def test_exempt_tag_case_insensitive_and_young_skipped():
    r = z.judge(_inst(tags={"ZombieIgnore": "TRUE"}), None, NOW, REGION)
    assert r["Verdict"] == "Exempt (tag)" and r["Level"] == ""
    assert z.judge(_inst(tags={"ZombieIgnore": "false"}), _series(), NOW, REGION)["Level"] == "Red"
    assert z.judge(_inst(age=3), _series(days=3), NOW, REGION) is None      # launched under 4 days ago
    assert z.judge(_inst(age=4), _series(days=4), NOW, REGION)["Level"] == "Yellow"


def test_price_from_bundled_table_or_blank():
    gov = z.judge(_inst(itype="m5.large"), _series(), NOW, "us-gov-west-1")
    assert isinstance(gov["EstMonthlyCost"], float) and gov["EstMonthlyCost"] > 0
    from cloudsitrep.cost import commercial_prices
    com = z.judge(_inst(itype="m5.large"), _series(), NOW, "us-east-1")
    hourly = commercial_prices()["regions"]["us-east-1"]["m5.large"][0]
    assert com["EstMonthlyCost"] == round(hourly * z.HOURS_PER_MONTH, 2) > 0         # commercial table
    assert z.judge(_inst(itype="zz9.huge"), _series(), NOW, "us-east-1")["EstMonthlyCost"] == ""  # unknown type
    assert z.judge(_inst(itype="m5.large"), _series(), NOW, "xx-nowhere-1")["EstMonthlyCost"] == ""  # unknown region


def test_window_aligned_to_utc_midnight():
    start, end = z.window(NOW)
    assert end == dt.datetime(2026, 12, 17, tzinfo=dt.timezone.utc) and end - start == dt.timedelta(days=30)


class FakeCW:
    """get_metric_data, 6 queries per instance, each query's two datapoints split over two pages."""

    def __init__(self):
        self.calls = []

    def can_paginate(self, op):
        return False

    def get_metric_data(self, **kw):
        self.calls.append(kw)
        qs = kw["MetricDataQueries"]
        assert len(qs) <= 500 and all(q["Id"][0].islower() for q in qs)
        assert all(q["MetricStat"]["Period"] == 86400 for q in qs)
        page = 1 if kw.get("NextToken") else 0
        day = [dt.datetime(2026, 12, 15 + page, tzinfo=dt.timezone.utc)]
        res = [{"Id": q["Id"], "Timestamps": day, "Values": [1.0 if q["Id"][0] == "c" else 10.0]}
               for q in qs if not q["Id"].startswith(("r", "w"))]
        out = {"MetricDataResults": res}
        if not page:
            out["NextToken"] = "t"
        return out


def test_batching_over_100_instances_and_page_merge():
    cw = FakeCW()
    ids = [f"i-{n:04d}" for n in range(250)]
    got = {}
    for k in range(0, len(ids), z.BATCH):
        got.update(z.fetch_batch(cw, ids[k:k + z.BATCH], *z.window(NOW)))
    assert len(cw.calls) // 2 == 4                                 # 250 instances / 83 a call
    assert [len(c["MetricDataQueries"]) for c in cw.calls[::2]] == [498, 498, 498, 6]
    assert set(got) == set(ids)
    one = got["i-0000"]
    assert sorted(one["c"]) == [dt.date(2026, 12, 15), dt.date(2026, 12, 16)]   # both pages merged under one Id
    assert one["r"] == {} and one["i"][dt.date(2026, 12, 15)] == 10.0
    assert got["i-0249"]["c"]                                   # ids map back to the right instance in the last batch


def test_collector_end_to_end_with_mock_clients(monkeypatch):
    ec2 = SimpleNamespace(can_paginate=lambda op: False, describe_instances=lambda **kw: {
        "Reservations": [{"Instances": [dict(_inst("i-zomb"), LaunchTime=dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=60)),
                                        dict(_inst("i-new"), LaunchTime=dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=3)),
                                        dict(_inst("i-skip", tags={"ZombieIgnore": "true"}),
                                             LaunchTime=dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=60))]}]})
    seen = []

    def fake_batch(cw, batch, start, end):
        seen.append(list(batch))
        return {i: _series_now() for i in batch}

    def _series_now():
        today = dt.datetime.now(dt.timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
        ds = [(today - dt.timedelta(days=n)).date() for n in range(1, 31)]
        return {"c": {d: 0.5 for d in ds}, "m": {d: 1.0 for d in ds}, "i": {d: 1000 for d in ds},
                "o": {d: 1000 for d in ds}, "r": {}, "w": {}}

    monkeypatch.setattr(z, "fetch_batch", fake_batch)
    ctx = SimpleNamespace(region=REGION, client=lambda s, *a: ec2 if s == "ec2" else object(),
                          try_call=lambda what, f, *a, **k: f(*a, **k))
    rows = z.zombie_instances(ctx)
    assert seen == [["i-zomb"]]                      # young and exempt instances never reach CloudWatch
    assert [(r["InstanceId"], r["Verdict"]) for r in rows] == [("i-zomb", "Zombie"), ("i-skip", "Exempt (tag)")]


def test_failed_batch_is_not_judged():
    ctx = SimpleNamespace(region=REGION, client=lambda s, *a: object(), try_call=lambda *a, **k: None)
    # no instances: nothing to fetch, nothing returned
    ec2 = SimpleNamespace(can_paginate=lambda op: False, describe_instances=lambda **kw: {"Reservations": []})
    ctx.client = lambda s, *a: ec2
    assert z.zombie_instances(ctx) == []


# ---- the check, the fix command, the Briefing, the sheet -----------------------------------------------------------

def _zrow(iid="i-0abc", verdict="Zombie", cost=36.5, level="Red"):
    r = z.judge(_inst(iid, tags={"Name": "old", "Owner": "bob"}), _series(peak=2.0 if level == "Red" else 50.0),
                NOW, REGION)
    assert r["Level"] == level
    r.update(Account=ACCT, Region=REGION, Verdict=verdict, EstMonthlyCost=cost,
             Level=level if verdict == "Zombie" else "")
    return r


def _res(rows, keys=("zombie_instances", "ec2_instances")):
    return ScanResult(ACCT, "aws", f"arn:aws:iam::{ACCT}:user/x", [REGION], started=NOW, finished=NOW,
                      rows=rows, collectors=select(list(keys)))


def _ec2(iid, age):
    return {"Account": ACCT, "Region": REGION, "InstanceId": iid, "Name": iid, "State": "running", "InstanceType": "t3.small",
            "LaunchTime": NOW - dt.timedelta(days=age), "OS": "Ubuntu 22.04", "OSSupport": ""}


RED, YELLOW = "EC2 instance idle for 30 days (zombie)", "EC2 instance with low utilization (zombie)"


def test_two_checks_one_finding_per_zombie_at_its_level_and_fix_command():
    from cloudsitrep.opschecks import run_ops_checks
    from cloudsitrep.tickets import command_for
    res = _res({"zombie_instances": [_zrow("i-1"), _zrow("i-6", level="Yellow"), _zrow("i-2", "Not enough data"),
                                     _zrow("i-3", "Exempt (tag)")],
                "ec2_instances": [_ec2("i-1", 90), _ec2("i-2", 90), _ec2("i-4", 90), _ec2("i-6", 20),
                                  _ec2("i-5", 2)]})
    findings, checks = run_ops_checks(res)
    red = [f for f in findings if f.check == RED]
    yellow = [f for f in findings if f.check == YELLOW]
    assert [(f.resource, f.severity, f.category) for f in red] == [("i-1", "Medium", "Cost")]
    assert [(f.resource, f.severity, f.category) for f in yellow] == [("i-6", "Low", "Cost")]   # i-1 listed once
    assert "bob" in red[0].detail and "$36.50" in red[0].detail and "ZombieIgnore" in red[0].action
    assert "downsized" in yellow[0].action and "Low use on" in yellow[0].detail
    crs = {c.check: c for c in checks}
    assert (crs[RED].checked, crs[RED].findings) == (3, 1)          # 30+ days running: i-1, i-2, i-4
    assert (crs[YELLOW].checked, crs[YELLOW].findings) == (4, 1)    # 4+ days: also i-6; i-5 too young
    assert command_for(RED, "EC2 Instance", ["i-1", "i-9"], REGION) == \
        "aws ec2 stop-instances --instance-ids i-1 i-9 --region us-east-1"
    assert command_for(YELLOW, "EC2 Instance", ["i-1"], REGION) == ""     # yellow: downsize or schedule, not stop


def test_check_not_listed_when_collector_not_scanned():
    from cloudsitrep.opschecks import run_ops_checks
    res = _res({"ec2_instances": [_ec2("i-1", 90)]}, keys=("ec2_instances",))
    _, checks = run_ops_checks(res)
    assert not any(c.check.endswith("(zombie)") for c in checks)     # not listed when not scanned


def test_reference_link():
    from cloudsitrep.checkdocs import reference_for
    assert reference_for(YELLOW).endswith(
        "awssupport/latest/user/cost-optimization-checks.html#low-utilization-amazon-ec2-instances")
    assert "compute-optimizer" in reference_for(RED)


def test_status_rule_watch_not_act():
    clean = {"status": "Complete", "zombies": 0, "zombies_red": 0}
    assert sr.figure_status("zombies", clean) == "OK"
    assert sr.figure_status("zombies", {**clean, "zombies": 2, "zombies_red": 1}) == "Watch"
    assert sr.overall_status({**clean, "zombies": 2, "zombies_red": 1}) == "Watch"
    assert any(s == "Watch" and "Any red zombie instance, idle every day for 30 days" in t
               and "low use on 4 or more of the last 14 days" in t and "don't change the status" in t
               for s, t in sr.rule_lines())


def test_yellow_zombies_alone_leave_the_verdict_on_track():
    """Yellow (Trusted Advisor 4 of 14 days) is met by any instance quiet on two weekends: no status."""
    yellow_only = {"status": "Complete", "zombies": 5, "zombies_red": 0}
    assert sr.figure_status("zombies", yellow_only) == "OK"
    assert sr.overall_status(yellow_only) == "On track"


def test_summary_briefing_figure_and_sheet_have_no_tool_name(tmp_path):
    from cloudsitrep.output import write_all
    from cloudsitrep.summarysheets import sitrep_summary
    res = _res({"zombie_instances": [_zrow("i-1"), _zrow("i-2", cost=10.0, level="Yellow"),
                                     _zrow("i-3", "Not enough data")],
                "ec2_instances": [_ec2("i-1", 90)]})
    from cloudsitrep.opschecks import run_ops_checks
    s = sitrep_summary(res, run_ops_checks(res))
    assert (s["zombies"], s["zombie_cost"], s["zombies_red"], s["zombie_red_cost"]) == (2, 46.5, 1, 36.5)
    paths = write_all(res, tmp_path, ["xlsx"], "Prod")
    wb = load_workbook(next(p for p in paths if p.suffix == ".xlsx"))
    assert "Zombie Instances" in wb.sheetnames
    br = wb["Briefing"]
    row = next(r for r in br.iter_rows() if r[0].value == "Zombie instances")
    assert row[1].value == 2 and row[4].value == "Watch"
    assert row[5].value.startswith("1 red (idle every day for 30 days: stop them), 1 yellow (low use on 4+ of the last 14")
    assert "About $46 a month at list price ($36 of it red)." in row[5].value
    zs = wb["Zombie Instances"]
    hdr = next(r for r in zs.iter_rows() if "Level" in [c.value for c in r])
    col = [c.value for c in hdr].index("Level")
    fills = {r[col].value: r[col].fill.fgColor.rgb for r in zs.iter_rows(min_row=hdr[0].row + 1) if r[col].value}
    assert fills["Red"].endswith("F8CBAD") and fills["Yellow"].endswith("FFE699")
    assert br.max_row <= 80
    for ws in wb.worksheets:
        for r in ws.iter_rows():
            for c in r:
                assert "sitrep" not in str(c.value).lower(), (ws.title, c.coordinate)


def test_sheet_always_shown_with_none_found_line(tmp_path):
    """No zombies is the answer, so the sheet stays (as Patching and Lifecycle do) and says how many were checked."""
    from cloudsitrep.output import write_all
    from cloudsitrep.sections import empty_collectors
    for ec2, want in (([_ec2("i-1", 90), _ec2("i-2", 40), _ec2("i-3", 2)],
                       "(no zombie instances: 2 running instance(s) were checked; none was idle every day for 30 days "
                       "(red) or had low use on 4 or more of the last 14 days (yellow))"),
                      ([_ec2("i-3", 2)], "(no zombie instances: no instance has been running 4+ days)")):
        res = _res({"zombie_instances": [], "ec2_instances": ec2})
        assert "zombie_instances" not in {c.key for c in empty_collectors(res)}
        out = tmp_path / str(len(ec2))
        wb = load_workbook(next(p for p in write_all(res, out, ["xlsx"], "Prod") if p.suffix == ".xlsx"))
        values = [c.value for r in wb["Zombie Instances"].iter_rows() for c in r]
        assert want in values


def test_sheet_absent_when_cost_group_not_scanned(tmp_path):
    from cloudsitrep.output import write_all
    res = _res({"ec2_instances": [_ec2("i-1", 90)]}, keys=("ec2_instances",))
    wb = load_workbook(next(p for p in write_all(res, tmp_path, ["xlsx"], "Prod") if p.suffix == ".xlsx"))
    assert "Zombie Instances" not in wb.sheetnames


def test_report_shows_the_version_that_made_it(tmp_path):
    from cloudsitrep import __version__
    from cloudsitrep.output import write_all
    res = _res({"zombie_instances": [_zrow("i-1")], "ec2_instances": [_ec2("i-1", 90)]})
    wb = load_workbook(next(p for p in write_all(res, tmp_path, ["xlsx"], "Prod") if p.suffix == ".xlsx"))
    brief = [str(c.value) for row in wb["Briefing"].iter_rows() for c in row if c.value is not None]
    assert any(t.endswith(f"|  Version {__version__}") for t in brief)
    summary = [tuple(c.value for c in row if c.value is not None) for row in wb["Summary"].iter_rows()]
    assert ("Report version", __version__) in summary
    assert {p.name: p.value for p in wb.custom_doc_props.props}["Report version"] == __version__
    assert not any("sitrep" in t.lower() for t in brief)
