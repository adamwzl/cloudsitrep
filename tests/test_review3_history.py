"""Third outside review: older combine input, statuses across narrower scans, per-Region instance identity,
"missing" versus non-compliant, window expiry per account, unconfirmed public buckets and history file shape."""
import datetime as dt
import json

import pytest

from cloudsitrep import history, schedule
from cloudsitrep.combine import combine_results
from cloudsitrep.datafiles import split_inventory
from cloudsitrep.fixfirst import fix_first_rows
from cloudsitrep.morechecks import mark_replaced
from cloudsitrep.opschecks import PUBLIC_CHECK, OpsFinding, run_ops_checks
from cloudsitrep.patching import dashboard, missing_patch_rows, status_rows
from cloudsitrep.registry import COLLECTORS, load_all, select
from cloudsitrep.runner import ScanResult, scan_status
from cloudsitrep.ssm import managed_rows, unmanaged_rows
from cloudsitrep.tickets import _Instances

load_all()
A, B = "123456789012", "210987654321"
EAST, WEST = "us-east-1", "us-west-2"
T0 = dt.datetime(2026, 12, 1, 12, tzinfo=dt.timezone.utc)


def _day(n):
    return T0 + dt.timedelta(days=n)


def _res(rows, account=A, regions=(EAST,), started=T0, states=None, errors=()):
    """A scan whose coverage says every collector in `rows` was read in `regions`, except as `states` says."""
    res = ScanResult(account, "aws", "", list(regions), started=started, finished=started, rows=rows,
                     errors=list(errors), collectors=select([k for k in rows if k in COLLECTORS]))
    read = {k: {r: (states or {}).get(k, "ok") for r in (["global"] if COLLECTORS[k].is_global else regions)}
            for k in rows if k in COLLECTORS}
    res.coverage = {account: {"started": started, "fips": False, "read": read}}
    return res


def _row(account=A, region=EAST, **kw):
    return {"Account": account, "Region": region, **kw}


def _inst(iid="i-1", account=A, region=EAST, **kw):
    return _row(account, region, **{"InstanceId": iid, "Name": iid, "State": "running", **kw})


def _state(iid="i-1", account=A, region=EAST, missing=1, status="Non-compliant", **kw):
    return _row(account, region, **{"InstanceId": iid, "PatchStatus": status, "MissingCount": missing,
                                    "FailedCount": 0, "CriticalMissing": 0, "SecurityMissing": 0, **kw})


def _patch(title="KB1", iid="i-1", account=A, region=EAST, **kw):
    return _row(account, region, **{"InstanceId": iid, "InstanceName": iid, "State": "Missing", "Title": title,
                                    "KBId": title, "Severity": "Critical", "Classification": "Security", **kw})


def _run(res, folder):
    """One report run with history: (changes, saved snapshot, findings)."""
    history.apply_history(res, folder)
    findings, checks = run_ops_checks(res)
    rows = status_rows(res) if "patch_compliance" in res.rows else []
    chg = history.changes(res, findings, rows, {}, checks)
    path = history.save(res, findings, rows, {})
    return chg, json.loads(path.read_text(encoding="utf-8")), findings


# ---- N-01: an older scan in a combine ------------------------------------------------------------

def _fleet(account, when, missing, ip="10.0.0.1", state="running"):
    """One server with an IP; `missing` patch titles outstanding."""
    rows = {"ec2_instances": [_inst(account=account, state=state, State=state,
                                    _ips=[{"ip": ip, "type": "private"}])],
            "patch_compliance": [_state(account=account, missing=len(missing),
                                        status="Non-compliant" if missing else "Compliant")],
            "patch_details": [_patch(t, account=account) for t in missing]
            or [_patch("done", account=account, State="Installed")]}
    return _res(rows, account=account, started=when)


def test_older_input_closes_nothing_and_is_not_saved_over_newer(tmp_path):
    # history: A at day 10 (one patch, KB-new), B at day 0 (one patch)
    first = combine_results([_fleet(A, _day(10), ["KB-new"]), _fleet(B, T0, ["KB-b"])])
    _, saved, _ = _run(first, tmp_path)
    assert saved["taken_by_account"] == {A: _day(10).isoformat(), B: T0.isoformat()}

    # A's input is from day 5: compliant then, stopped. B really fixed its patch on day 20.
    second = combine_results([_fleet(A, _day(5), [], state="stopped"), _fleet(B, _day(20), [])])
    chg, snap, _ = _run(second, tmp_path)

    assert second.extras["history"]["stale"] == [A]
    note = [e for e in second.errors if e["Code"] == "OlderThanHistory"]
    assert [(e["Account"], e["Severity"], e["Collector"]) for e in note] == [(A, "info", "history")]
    assert scan_status(second) == "Complete"
    assert not [f for f in chg["resolved"] + chg["new"] if (f["account"] if isinstance(f, dict) else f.account) == A]
    assert not [s for s in chg["status"] if s["Account"] == A]
    assert [f["account"] for f in chg["resolved"]] and all(f["account"] == B for f in chg["resolved"])
    assert [s["Account"] for s in chg["status"]] == [B]

    def of(account, items):
        return [x for x in items if x.split("|")[0] == account]
    assert of(A, snap["patch_first_seen"]) == of(A, saved["patch_first_seen"])
    assert not of(A, [e["key"] for e in snap["patch_fixed"]])
    assert [e["key"].split("|")[0] for e in snap["patch_fixed"]] == [B]
    for part in ("status", "patch_region", "patch_meta"):
        assert {k: v for k, v in snap[part].items() if k.startswith(A)} == \
               {k: v for k, v in saved[part].items() if k.startswith(A)}
    assert [f for f in snap["findings"] if f["account"] == A] == [f for f in saved["findings"] if f["account"] == A]
    ips = {e["account"]: e for e in snap["ip_history"]}
    assert ips[A]["last_seen"] == "2026-12-11" and ips[A]["state"] == "running"
    assert snap["taken_by_account"] == {A: _day(10).isoformat(), B: _day(20).isoformat()}

    # the same input again stays older; nothing is lost
    again = combine_results([_fleet(A, _day(5), [], state="stopped"), _fleet(B, _day(20), [])])
    _, snap2, _ = _run(again, tmp_path)
    assert [f for f in snap2["findings"] if f["account"] == A] == [f for f in saved["findings"] if f["account"] == A]


def test_same_scan_again_is_not_older_and_old_snapshots_use_taken(tmp_path):
    when = T0.replace(microsecond=987654)
    _run(_fleet(A, when, ["KB1"]), tmp_path)
    same = _fleet(A, when, ["KB1"])
    _run(same, tmp_path)
    assert same.extras["history"]["stale"] == []

    path = next(tmp_path.glob("aws-*.json"))
    old = json.loads(path.read_text(encoding="utf-8"))
    del old["taken_by_account"]
    path.write_text(json.dumps(old), encoding="utf-8")
    older = _fleet(A, _day(-3), [])
    chg, snap, _ = _run(older, tmp_path)
    assert older.extras["history"]["stale"] == [A] and not chg["resolved"]
    assert snap["patch_first_seen"] == old["patch_first_seen"]


def test_resumed_scan_counts_from_its_oldest_data(tmp_path):
    _run(_fleet(A, _day(5), ["KB1"]), tmp_path)
    resumed = _fleet(A, _day(9), [])
    resumed.coverage[A]["oldest"] = _day(2)
    chg, _, _ = _run(resumed, tmp_path)
    assert resumed.extras["history"]["stale"] == [A] and not chg["resolved"]


# ---- R-06: a narrower scan keeps what it did not read --------------------------------------------

def _two_regions(regions, status="Non-compliant", when=T0, west=True):
    ids = {EAST: "i-east", WEST: "i-west"}
    here = [r for r in regions if west or r != WEST]
    return _res({"ec2_instances": [_inst(ids[r], region=r) for r in here],
                 "patch_compliance": [_state(ids[r], region=r, status=status, missing=int(status != "Compliant"))
                                      for r in here]}, regions=regions, started=when)


def test_status_survives_a_scan_of_another_region(tmp_path):
    _run(_two_regions([EAST, WEST]), tmp_path)
    _, snap, _ = _run(_two_regions([EAST], when=_day(1)), tmp_path)
    assert snap["status"][f"{A}|i-west|{WEST}"] == "Non-compliant"
    chg, _, _ = _run(_two_regions([EAST, WEST], status="Compliant", when=_day(2)), tmp_path)
    assert sorted((s["InstanceId"], s["Was"], s["Now"]) for s in chg["status"]) == [
        ("i-east", "Non-compliant", "Compliant"), ("i-west", "Non-compliant", "Compliant")]
    # terminated in a Region that was read: dropped
    _, snap, _ = _run(_two_regions([EAST, WEST], when=_day(3), west=False), tmp_path)
    assert list(snap["status"]) == [f"{A}|i-east|{EAST}"]


def test_two_part_status_keys_are_read(tmp_path):
    _run(_two_regions([EAST, WEST]), tmp_path)
    path = next(tmp_path.glob("aws-*.json"))
    old = json.loads(path.read_text(encoding="utf-8"))
    old["status"] = {f"{A}|i-east": "Non-compliant", f"{A}|i-west": "Non-compliant", f"{A}|i-unknown": "Compliant"}
    old["findings"] = []
    path.write_text(json.dumps(old), encoding="utf-8")
    chg, snap, _ = _run(_two_regions([EAST], status="Compliant", when=_day(1)), tmp_path)
    assert [s["InstanceId"] for s in chg["status"]] == ["i-east"]
    # i-west's Region comes from its saved IP or patch evidence, or it is simply carried; so is the unplaced one
    assert {k.split("|")[1] for k in snap["status"]} == {"i-east", "i-west", "i-unknown"}


@pytest.mark.parametrize("evidence", [True, False])
def test_patch_date_without_region_needs_evidence_to_be_dropped(tmp_path, evidence):
    key = f"{A}|i-west|KB1|KB1"
    (tmp_path / f"aws-{A}.json").write_text(json.dumps({
        "version": 1, "taken": T0.isoformat(), "accounts": [A], "patch_first_seen": {key: "2026-11-01"},
        "findings": [{"key": f"{A}|c|i-west|{WEST}", "check": "c", "severity": "High", "account": A,
                      "resource": "i-west", "region": WEST}] if evidence else []}), encoding="utf-8")
    east = _res({"ec2_instances": [_inst("i-east")], "patch_details": [_patch(iid="i-east")]}, started=_day(1))
    _, snap, _ = _run(east, tmp_path)           # patch lists were read, but not where i-west is (or may be)
    assert snap["patch_first_seen"][key] == "2026-11-01"


# ---- R-07: the same ID in two Regions ------------------------------------------------------------

def _twins():
    sched = _row(Type="State Manager association", Name="east-only", Patching=True, Enabled=True,
                 Schedule="rate(1 day)", _runs=[{"targets": [[{"Key": "InstanceIds", "Values": ["i-1"]}]],
                                                  "operation": "Install", "readable": True}])
    return _res({
        "ec2_instances": [_inst(Name="east", IamInstanceProfile="p"), _inst(region=WEST, Name="west")],
        "patch_compliance": [_state(missing=0, status="Compliant", SSMAgent="Online"),
                             _state(region=WEST, SSMAgent="ConnectionLost")],
        "patch_details": [_patch(region=WEST, DaysMissing=40, KnownExploited="")],
        "patch_schedules": [sched],
        "ssm_managed_nodes": [_row(InstanceId="i-1", PingStatus="Online")],
        "software_inventory": [_row(region=WEST, InstanceId="i-1", Software="x", Version="1")],
    }, regions=[EAST, WEST])


def test_same_instance_id_in_two_regions_is_two_servers():
    res = _twins()
    st = {r["Region"]: (r["Name"], r["PatchStatus"]) for r in status_rows(res)}
    assert st == {EAST: ("east", "Compliant"), WEST: ("west", "Non-compliant")}
    assert [(r["Instances"], r["InstanceNames"]) for r in missing_patch_rows(res)] == [(1, "i-1")]
    assert [(r["Region"], r["Name"]) for r in fix_first_rows(res)] == [(WEST, "west")]
    cov = {r["Region"]: (r["Coverage"], r["PatchStatus"]) for r in schedule.coverage_rows(res)}
    assert cov == {EAST: ("Installs", "Compliant"), WEST: ("Not scheduled", "Non-compliant")}
    assert [(r["Region"], r["Name"]) for r in managed_rows(res)] == [(EAST, "east")]
    assert [(r["Region"], r["Name"]) for r in unmanaged_rows(res)] == [(WEST, "west")]
    soft = {r["Name"]: r["InstalledSoftware"] for r in split_inventory(res).rows["ec2_instances"]}
    assert soft["west"] == "1 packages" and soft["east"] != "1 packages"
    overdue = [f for f in run_ops_checks(res)[0] if f.check.startswith("Critical or security patch missing over")]
    assert [(f.region, f.name) for f in overdue] == [(WEST, "west")]

    inst = _Instances(res)

    def finding(region):
        return OpsFinding(A, "Patching", "High", "c", "EC2 Instance", "i-1", "", region, "", "")
    assert inst.row(finding(WEST))["Name"] == "west" and inst.row(finding(EAST))["Name"] == "east"
    assert inst.can_run_command(finding(EAST)) and not inst.can_run_command(finding(WEST))
    assert inst.has_profile(finding(EAST)) and not inst.has_profile(finding(WEST))
    f = finding(EAST)
    mark_replaced([f], [_inst(), _inst(region=WEST, tags={"aws:autoscaling:groupName": "web"},
                                       _tags={"aws:autoscaling:groupName": "web"})], A)
    assert f.replaced_by == ""


def test_patch_dates_are_kept_per_region_and_old_keys_are_read(tmp_path):
    def scan(regions, when):
        return _res({"ec2_instances": [_inst(region=r) for r in regions],
                     "patch_details": [_patch(region=r) for r in regions]}, regions=regions, started=when)
    _run(scan([EAST], T0), tmp_path)
    path = next(tmp_path.glob("aws-*.json"))
    old = json.loads(path.read_text(encoding="utf-8"))
    short = f"{A}|i-1|KB1|KB1"
    old["patch_first_seen"], old["patch_region"] = {short: "2026-11-01"}, {short: EAST}
    path.write_text(json.dumps(old), encoding="utf-8")
    _, snap, _ = _run(scan([EAST, WEST], _day(1)), tmp_path)
    assert snap["patch_first_seen"] == {f"{short}|{EAST}": "2026-11-01", f"{short}|{WEST}": "2026-12-02"}
    assert not snap["patch_fixed"]


# ---- R-08: non-compliant totals are not "missing" ------------------------------------------------

def _reboot_and_minor(details=True):
    """AWS counts the critical patch that waits for a reboot as critical non-compliant; what is missing is minor."""
    rows = {"ec2_instances": [_inst()],
            "patch_compliance": [_state(missing=1, CriticalMissing=1, InstalledPendingReboot=1)]}
    if details:
        rows["patch_details"] = [_patch("minor", Severity="Low", Classification="Bugfix"),
                                 _patch("done", State="Installed, pending reboot")]
    return _res(rows)


CRITICAL = "Missing critical or security patches"


def test_reboot_pending_critical_is_not_called_missing():
    res = _reboot_and_minor()
    got = {f.check for f in run_ops_checks(res)[0]}
    assert CRITICAL not in got and {"Patched but reboot pending", "Missing other patches"} <= got
    (row,) = fix_first_rows(res)
    assert row["CriticalSecurityMissing"] == "" and row["Score"] == 5 and "1 patches missing/failed" in row["Why"]
    assert dashboard(res)["critical"] == 0


def test_totals_alone_are_said_separately():
    res = _reboot_and_minor(details=False)
    (f,) = [f for f in run_ops_checks(res)[0] if f.check == CRITICAL]
    assert f.severity == "High" and "can't be told" in f.detail and "1 critical, 0 security non-compliant" in f.detail
    (row,) = fix_first_rows(res)
    assert row["CriticalSecurityMissing"] == "not known"
    assert "non-compliant; 1 missing" in row["Why"] and "patches missing" not in row["Why"]


def test_reboot_only_server_gets_no_critical_points():
    res = _res({"ec2_instances": [_inst()],
                "patch_compliance": [_state(missing=0, CriticalMissing=2, InstalledPendingReboot=2)]})
    assert CRITICAL not in {f.check for f in run_ops_checks(res)[0]}
    assert [r["Score"] for r in fix_first_rows(res)] == [0]


# ---- N-02: a window that ended between two scans -------------------------------------------------

def test_each_account_is_judged_at_its_own_scan_time():
    def one(account, when):
        window = _row(account, Type="Maintenance window", Name="once", Patching=True, Enabled=True,
                      Schedule="at(2026-12-05T00:00:00)",
                      _runs=[{"targets": [[{"Key": "InstanceIds", "Values": ["*"]}]], "operation": "Install",
                              "readable": True}])
        return _res({"ec2_instances": [_inst(account=account)], "patch_compliance": [_state(account=account)],
                     "patch_schedules": [window]}, account=account, started=when)
    res = combine_results([one(A, T0), one(B, _day(9))])
    cov = {r["Account"]: r["Coverage"] for r in schedule.coverage_rows(res)}
    assert cov == {A: "Installs", B: "Not scheduled"}
    assert {r["Coverage"] for r in schedule.coverage_rows(res, now=T0)} == {"Installs"}
    region = [f for f in run_ops_checks(res)[0] if f.check == "Region with managed instances but no patch schedule"]
    assert [f.account for f in region] == [B]


# ---- N-04, R-05c ---------------------------------------------------------------------------------

def test_unconfirmed_public_bucket_is_medium_and_says_so():
    bucket = _row(region="global", Bucket="b", BucketRegion=EAST, PolicyIsPublic=True, AclPublic=False,
                  _block_unread=True)
    (f,) = [f for f in run_ops_checks(_res({"s3_buckets": [bucket]}))[0] if f.check == PUBLIC_CHECK]
    assert f.severity == "Medium" and f.resource == "b"
    assert f.detail == ("Public by policy (not confirmed: the account-wide Block Public Access setting was not "
                        "read)")


@pytest.mark.parametrize("state, reason", [("na", "not offered by AWS in the Regions scanned"),
                                           ("skipped", "source data incomplete")])
def test_nothing_read_is_never_ok(state, reason):
    res = _res({"secrets": []}, states={"secrets": state})
    cr = next(c for c in run_ops_checks(res)[1] if c.check == "Secret not rotated")
    assert cr.not_checked.startswith(reason)


# ---- R-11 ----------------------------------------------------------------------------------------

@pytest.mark.parametrize("content", ['{"version": 1}', '{"version": 1, "taken": "2026-12-01T00:00:00+00:00"}',
                                     '{"version": 1, "findings": []}'])
def test_a_file_that_is_not_a_snapshot_is_set_aside(tmp_path, content):
    (tmp_path / f"aws-{A}.json").write_text(content, encoding="utf-8")
    res = _res({"ec2_instances": []})
    history.apply_history(res, tmp_path)
    assert [e["Code"] for e in res.errors] == ["HistoryDamaged"]
    assert list(tmp_path.glob("*.damaged-*.json"))


def test_the_oldest_releases_file_still_loads(tmp_path):
    (tmp_path / f"aws-{A}.json").write_text(json.dumps({
        "version": 1, "taken": T0.isoformat(), "accounts": [A], "summary": {}, "findings": [], "status": {},
        "patch_first_seen": {}}), encoding="utf-8")
    res = _res({"ec2_instances": []})
    history.apply_history(res, tmp_path)
    assert res.extras["history"]["previous"] and not res.errors
