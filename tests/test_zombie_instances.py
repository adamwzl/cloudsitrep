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


def _series(days=30, cpu=1.2, net=0.2 * MB, ebs=None):
    """What fetch_batch returns for one instance: {prefix: {date: value}}."""
    ds = [(NOW - dt.timedelta(days=n)).date() for n in range(1, days + 1)]
    out = {"c": {d: cpu for d in ds}, "i": {d: net / 2 for d in ds}, "o": {d: net / 2 for d in ds}, "r": {}, "w": {}}
    if ebs is not None:
        out["r"], out["w"] = {d: ebs for d in ds}, {d: ebs for d in ds}
    return out


def test_constants_in_one_place():
    assert (z.ZOMBIE_DAYS, z.ZOMBIE_CPU_PCT, z.ZOMBIE_NET_MB_DAY, z.ZOMBIE_MIN_DAYS) == (30, 5, 5, 25)


def test_zombie_row():
    r = z.judge(_inst(tags={"Name": "old", "Owner": "bob"}), _series(), NOW, REGION)
    assert r["Verdict"] == "Zombie" and r["Name"] == "old" and r["Owner"] == "bob"
    assert (r["PeakCPUPct"], r["MaxNetMBPerDay"], r["DaysWithData"], r["DaysRunning"]) == (1.2, 0.2, 30, 90)
    assert r["DiskOps30d"] == "n/a"           # no EBS metrics (not Nitro): context only
    assert r["Why"] == "Peak CPU 1.2% and at most 0.2 MB/day of network over 30 days."


def test_ebs_ops_are_context_only():
    r = z.judge(_inst(), _series(ebs=100), NOW, REGION)
    assert r["Verdict"] == "Zombie" and r["DiskOps30d"] == 6000


def test_in_use_by_cpu_or_network_is_not_listed():
    s = _series()
    s["c"][(NOW - dt.timedelta(days=7)).date()] = 5.0      # not below 5%
    assert z.judge(_inst(), s, NOW, REGION) is None
    s = _series()
    s["i"][(NOW - dt.timedelta(days=3)).date()] = 6 * MB   # over 5 MB in a day
    assert z.judge(_inst(), s, NOW, REGION) is None


def test_not_enough_data():
    r = z.judge(_inst(), _series(days=24), NOW, REGION)
    assert r["Verdict"] == "Not enough data" and r["DaysWithData"] == 24
    assert z.judge(_inst(), _series(days=25), NOW, REGION)["Verdict"] == "Zombie"


def test_exempt_tag_case_insensitive_and_young_skipped():
    r = z.judge(_inst(tags={"ZombieIgnore": "TRUE"}), None, NOW, REGION)
    assert r["Verdict"] == "Exempt (tag)"
    assert z.judge(_inst(tags={"ZombieIgnore": "false"}), _series(), NOW, REGION)["Verdict"] == "Zombie"
    assert z.judge(_inst(age=29), _series(), NOW, REGION) is None          # launched under 30 days ago
    assert z.judge(_inst(age=30), _series(), NOW, REGION)["Verdict"] == "Zombie"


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
    """get_metric_data, 5 queries per instance, each query's two datapoints split over two pages."""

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
    assert len(cw.calls) == 6                                  # 3 batches x 2 pages
    assert [len(c["MetricDataQueries"]) for c in cw.calls[::2]] == [500, 500, 250]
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
        return {"c": {d: 0.5 for d in ds}, "i": {d: 1000 for d in ds}, "o": {d: 1000 for d in ds}, "r": {}, "w": {}}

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

def _zrow(iid="i-0abc", verdict="Zombie", cost=36.5):
    r = z.judge(_inst(iid, tags={"Name": "old", "Owner": "bob"}), _series(), NOW, REGION)
    r.update(Account=ACCT, Region=REGION, Verdict=verdict, EstMonthlyCost=cost)
    return r


def _res(rows, keys=("zombie_instances", "ec2_instances")):
    return ScanResult(ACCT, "aws", f"arn:aws:iam::{ACCT}:user/x", [REGION], started=NOW, finished=NOW,
                      rows=rows, collectors=select(list(keys)))


def _ec2(iid, age):
    return {"Account": ACCT, "Region": REGION, "InstanceId": iid, "Name": iid, "State": "running", "InstanceType": "t3.small",
            "LaunchTime": NOW - dt.timedelta(days=age), "OS": "Ubuntu 22.04", "OSSupport": ""}


def test_check_one_finding_per_zombie_and_fix_command():
    from cloudsitrep.opschecks import run_ops_checks
    from cloudsitrep.tickets import command_for
    res = _res({"zombie_instances": [_zrow("i-1"), _zrow("i-2", "Not enough data"), _zrow("i-3", "Exempt (tag)")],
                "ec2_instances": [_ec2("i-1", 90), _ec2("i-2", 90), _ec2("i-4", 90), _ec2("i-5", 5)]})
    findings, checks = run_ops_checks(res)
    name = "EC2 instance idle for 30+ days (zombie)"
    got = [f for f in findings if f.check == name]
    assert [(f.resource, f.severity, f.category) for f in got] == [("i-1", "Medium", "Cost")]
    assert "bob" in got[0].detail and "$36.50" in got[0].detail and "ZombieIgnore" in got[0].action
    cr = next(c for c in checks if c.check == name)
    assert (cr.checked, cr.findings, cr.not_checked) == (3, 1, "")        # i-5 is too young to be judged
    cmd = command_for(name, "EC2 Instance", ["i-1", "i-9"], REGION)
    assert cmd == "aws ec2 stop-instances --instance-ids i-1 i-9 --region us-east-1"
    assert "terminate" not in cmd


def test_check_not_listed_when_collector_not_scanned():
    from cloudsitrep.opschecks import run_ops_checks
    res = _res({"ec2_instances": [_ec2("i-1", 90)]}, keys=("ec2_instances",))
    _, checks = run_ops_checks(res)
    assert not any(c.check.startswith("EC2 instance idle") for c in checks)     # not listed when not scanned


def test_reference_link():
    from cloudsitrep.checkdocs import reference_for
    assert "compute-optimizer" in reference_for("EC2 instance idle for 30+ days (zombie)")


def test_status_rule_watch_not_act():
    clean = {"status": "Complete", "zombies": 0}
    assert sr.figure_status("zombies", clean) == "OK"
    assert sr.figure_status("zombies", {**clean, "zombies": 2}) == "Watch"
    assert sr.overall_status({**clean, "zombies": 2}) == "Watch"
    assert any(s == "Watch" and "idle for 30 days" in t for s, t in sr.rule_lines())


def test_summary_briefing_figure_and_sheet_have_no_tool_name(tmp_path):
    from cloudsitrep.output import write_all
    from cloudsitrep.summarysheets import sitrep_summary
    res = _res({"zombie_instances": [_zrow("i-1"), _zrow("i-2", cost=10.0), _zrow("i-3", "Not enough data")],
                "ec2_instances": [_ec2("i-1", 90)]})
    from cloudsitrep.opschecks import run_ops_checks
    s = sitrep_summary(res, run_ops_checks(res))
    assert (s["zombies"], s["zombie_cost"]) == (2, 46.5)                     # stored in the run history with the rest
    paths = write_all(res, tmp_path, ["xlsx"], "Prod")
    wb = load_workbook(next(p for p in paths if p.suffix == ".xlsx"))
    assert "Zombie Instances" in wb.sheetnames
    br = wb["Briefing"]
    row = next(r for r in br.iter_rows() if r[0].value == "Zombie instances")
    assert row[1].value == 2 and row[4].value == "Watch" and "a month at list price" in row[5].value
    assert br.max_row <= 80
    for ws in wb.worksheets:
        for r in ws.iter_rows():
            for c in r:
                assert "sitrep" not in str(c.value).lower(), (ws.title, c.coordinate)


def test_sheet_always_shown_with_none_found_line(tmp_path):
    """No zombies is the answer, so the sheet stays (as Patching and Lifecycle do) and says how many were checked."""
    from cloudsitrep.output import write_all
    from cloudsitrep.sections import empty_collectors
    for ec2, want in (([_ec2("i-1", 90), _ec2("i-2", 40), _ec2("i-3", 5)],
                       "(no zombie instances: 2 instance(s) running 30+ days were checked and all showed use)"),
                      ([_ec2("i-3", 5)], "(no zombie instances: no instance has been running 30+ days)")):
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
