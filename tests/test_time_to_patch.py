"""Time to patch: fixes recorded in the history snapshot, the statistics, and where they are shown."""
import datetime as dt
import json

from openpyxl import load_workbook

from cloudsitrep.history import FIXED_KEEP_DAYS, _percentile, apply_history, save, time_to_patch
from cloudsitrep.registry import select
from cloudsitrep.runner import ScanResult

ACCT, REGION = "123456789012", "us-east-1"


def _p(iid, title, state="Missing", sev="Critical", kb="KB1", region=REGION):
    return {"Account": ACCT, "Region": region, "InstanceId": iid, "InstanceName": iid, "State": state,
            "Title": title, "KBId": kb, "Classification": "SecurityUpdates", "Severity": sev, "CVEs": ""}


def _comp(iid, region=REGION):
    return {"Account": ACCT, "Region": region, "InstanceId": iid, "Name": iid, "State": "running"}


def _res(day, patches, instances=("i-1",), errors=None, regions=(REGION,)):
    started = dt.datetime(2026, 6, 1, 12, tzinfo=dt.timezone.utc) + dt.timedelta(days=day)
    rows = {"patch_details": patches, "patch_compliance": [_comp(i) for i in instances]}
    return ScanResult(ACCT, "aws", f"arn:aws:iam::{ACCT}:user/x", list(regions), started=started, finished=started,
                      rows=rows, collectors=select(["patch_details", "patch_compliance"]), errors=errors or [])


def _run(tmp, day, patches, **kw):
    res = _res(day, patches, **kw)
    apply_history(res, tmp)
    save(res, [], [], {})
    return res


def _fixed(res):
    return res.extras["history"]["patch_fixed"]


def test_first_run_has_no_fixes(tmp_path):
    res = _run(tmp_path, 0, [_p("i-1", "A")])
    assert _fixed(res) == [] and time_to_patch(res)["count"] == 0 and time_to_patch(res)["median"] is None


def test_fixed_when_instance_read_and_patch_gone_with_days_and_severity(tmp_path):
    _run(tmp_path, 0, [_p("i-1", "A", sev="Important"), _p("i-1", "B", sev="Low", kb="KB2")])
    res = _run(tmp_path, 12, [_p("i-1", "B", sev="Low", kb="KB2"), _p("i-1", "A", state="Installed", sev="Important")])
    (e,) = _fixed(res)
    assert e["days"] == 12 and e["severity"] == "Important" and e["first_seen"] == "2026-06-01"
    assert e["fixed"] == "2026-06-13" and e["key"].endswith("|A|KB1|us-east-1")
    t = time_to_patch(res)
    assert t["count"] == 1 and t["median"] == 12 and t["by_severity"]["Important/High"]["count"] == 1
    # a still-missing patch is not fixed; a fix is recorded once
    res = _run(tmp_path, 20, [_p("i-1", "B", sev="Low", kb="KB2")])
    assert len(_fixed(res)) == 1


def test_terminated_instance_is_not_a_fix(tmp_path):
    _run(tmp_path, 0, [_p("i-1", "A")], instances=("i-1", "i-2"))
    res = _run(tmp_path, 3, [], instances=("i-2",))
    assert _fixed(res) == []


def test_instance_ssm_lost_is_not_a_fix(tmp_path):
    """Still running (listed in patch_compliance) but no patch list read: its patches are unknown, not fixed."""
    _run(tmp_path, 0, [_p("i-1", "A")])
    res = _run(tmp_path, 3, [], instances=("i-1",))
    assert _fixed(res) == []


def test_unread_region_is_carried_not_fixed(tmp_path):
    _run(tmp_path, 0, [_p("i-1", "A")])
    err = [{"Account": ACCT, "Collector": "patch_details", "Region": REGION, "Severity": "error", "Code": "Throttling",
            "Message": ""}]
    res = _run(tmp_path, 3, [], errors=err)
    assert _fixed(res) == []
    assert any(k.endswith("|A|KB1|us-east-1") for k in res.extras["history"]["first_seen"])


def test_window_filter_and_stats_buckets():
    started = dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc)
    res = ScanResult(ACCT, "aws", "arn", [REGION], started=started, finished=started)

    def e(sev, days, fixed):
        return {"key": "k", "severity": sev, "first_seen": "x", "fixed": fixed, "days": days}
    res.extras["history"] = {"patch_fixed": [
        e("Critical", 2, "2026-05-30"), e("Critical", 10, "2026-05-01"), e("Important", 4, "2026-05-20"),
        e("High", 8, "2026-05-20"), e("Moderate", 6, "2026-04-10"), e("Medium", 20, "2026-03-01"),   # older than 90
        e("Low", 30, "2026-05-30"), e("", 1, "2026-06-01"), e("Weird", 3, "2026-06-01"),
        e("critical", 100, "2026-02-01")]}   # outside the window
    t = time_to_patch(res)
    assert t["count"] == 8
    bs = t["by_severity"]
    assert bs["Critical"] == {"count": 2, "median": 6, "p90": 10}
    assert bs["Important/High"] == {"count": 2, "median": 6, "p90": 8}
    assert bs["Medium/Moderate"]["count"] == 1 and bs["Medium/Moderate"]["median"] == 6
    assert bs["Low"]["count"] == 1 and bs["Unspecified"]["count"] == 2
    assert time_to_patch(res, window_days=7)["count"] == 4
    # overall days 1,2,3,4,6,8,10,30: median is the mean of the middle two, p90 is nearest rank (8th)
    assert time_to_patch(res)["median"] == 5 and time_to_patch(res)["p90"] == 30


def test_nearest_rank_percentile():
    assert _percentile([], 90) is None
    assert _percentile([5], 90) == 5
    assert _percentile(list(range(1, 11)), 90) == 9
    assert _percentile(list(range(1, 11)), 50) == 5
    assert _percentile(list(range(1, 12)), 90) == 10


def test_pruning_after_365_days_and_old_snapshot_without_keys(tmp_path):
    _run(tmp_path, 0, [_p("i-1", "A")])
    _run(tmp_path, 2, [_p("i-1", "A", state="Installed")])
    res = _run(tmp_path, FIXED_KEEP_DAYS + 3, [])
    assert _fixed(res) == []
    assert time_to_patch(res, window_days=1000)["count"] == 0
    # a snapshot from before this feature has neither key
    snap = next(tmp_path.glob("aws-*.json"))
    data = json.loads(snap.read_text())
    data.pop("patch_fixed", None)
    data.pop("patch_meta", None)
    snap.write_text(json.dumps(data))
    res = _run(tmp_path, FIXED_KEEP_DAYS + 4, [_p("i-1", "Z")])
    assert _fixed(res) == []
    res = _run(tmp_path, FIXED_KEEP_DAYS + 5, [_p("i-1", "Z", state="Installed")])
    (e,) = _fixed(res)
    assert e["key"].endswith("|Z|KB1|us-east-1") and e["days"] == 1


def test_severity_falls_back_to_classification(tmp_path):
    row = _p("i-1", "A", sev="")
    _run(tmp_path, 0, [row])
    res = _run(tmp_path, 4, [_p("i-1", "A", state="Installed", sev="")])
    assert _fixed(res)[0]["severity"] == "SecurityUpdates"
    assert time_to_patch(res)["by_severity"]["Unspecified"]["count"] == 1


def _report(tmp_path, res):
    from cloudsitrep.output import write_all
    return load_workbook(write_all(res, tmp_path / "out", ["xlsx"], "T")[0])


def _text(wb, sheet):
    return "\n".join(" | ".join(str(c.value) for c in r if c.value is not None)
                     for r in wb[sheet].iter_rows() if any(c.value is not None for c in r))


def _full(day, patches):
    res = _res(day, patches)
    for r in res.rows["patch_compliance"]:
        r.update({"PatchStatus": "Compliant"})
    return res


def test_dashboard_block_and_briefing_figure(tmp_path):
    hist = tmp_path / "h"
    first = _full(0, [_p("i-1", "A", sev="Critical")])
    apply_history(first, hist)
    wb = _report(tmp_path / "a", first)
    assert "No patches fixed between scans yet (needs history from earlier runs)." in _text(wb, "Patch Dashboard")
    brief = {r[0]: r for r in wb["Briefing"].iter_rows(values_only=True) if r and r[0]}
    row = brief["Median days to patch (last 90 days)"]
    assert row[1] == "n/a" and row[4] in (None, "")
    from cloudsitrep.output import write_all
    write_all(first, tmp_path / "a2", ["xlsx"], "T")
    second = _full(10, [_p("i-1", "A", state="Installed")])
    apply_history(second, hist)
    wb = _report(tmp_path / "b", second)
    dash = _text(wb, "Patch Dashboard")
    assert "Time to patch (last 90 days)" in dash and "Fixed | Median days | 90th percentile days" in dash
    assert "All patches | 1 | 10 | 10" in dash and "Critical | 1 | 10 | 10" in dash
    assert "Counted from the first scan that saw each patch missing; needs a few runs of history." in dash
    brief = {r[0]: r for r in wb["Briefing"].iter_rows(values_only=True) if r and r[0]}
    row = brief["Median days to patch (last 90 days)"]
    assert row[1] == "10 days (1 patch fixed)"
    assert row[4] in (None, "")                      # a context figure: no status
    assert row[5].startswith("How long missing patches stayed missing before a scan saw them fixed")


def test_summary_keys_and_no_status():
    from cloudsitrep.opschecks import run_ops_checks
    from cloudsitrep.statusrules import STATUS_KEYS, figure_status
    from cloudsitrep.summarysheets import sitrep_summary
    res = _full(0, [])
    s = sitrep_summary(res, run_ops_checks(res))
    assert s["ttp_median"] is None and s["ttp_count"] is None
    assert "ttp_median" not in STATUS_KEYS and figure_status("ttp_median", {"ttp_median": 99}) == ""
