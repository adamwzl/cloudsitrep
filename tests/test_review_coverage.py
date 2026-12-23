"""External review fixes: the coverage record (what was read, per account and Region) and scope handling."""
import gzip
import json
import os
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from cloudsitrep import cli, export as ex, history, menu, preflight, resume, scandata
from cloudsitrep import session as sess
from cloudsitrep.coverage import was_read
from cloudsitrep.opschecks import run_ops_checks
from cloudsitrep.registry import COLLECTORS, load_all, select
from cloudsitrep.runner import ScanResult, merge_results, run_scan, scan_status
from cloudsitrep.schedule import coverage_rows
from cloudsitrep.session import AwsContext
from cloudsitrep.ssm import unmanaged_rows

load_all()
A, B = "123456789012", "210987654321"
REGION = "us-east-1"
NOW = datetime(2026, 12, 20, 12, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def env(monkeypatch, tmp_path):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_SESSION_TOKEN": "testing",
                 "AWS_DEFAULT_REGION": REGION, "AWS_EC2_METADATA_DISABLED": "true", "CLOUDSITREP_PROBE": "off",
                 "CLOUDSITREP_OUTPUT_ROOT": str(tmp_path / "root"), "AWS_CONFIG_FILE": str(tmp_path / "no-config"),
                 "AWS_SHARED_CREDENTIALS_FILE": str(tmp_path / "no-credentials")}.items():
        monkeypatch.setenv(k, v)
    for k in ("AWS_PROFILE", "CLOUDSITREP_FIPS", "CLOUDSITREP_BOUNDARY", "CLOUDSITREP_MARKING",
              "CLOUDSITREP_SCANDATA", "CLOUDSITREP_AUDIT_LOG", "CLOUDSITREP_RESUME"):
        monkeypatch.delenv(k, raising=False)


def _res(rows=None, read=None, accounts=None, started=NOW, errors=None, regions=(REGION,), keys=None):
    """A ScanResult with a coverage record: read = {account: {collector: {Region: state}}}."""
    rows = rows or {}
    accounts = accounts or [A]
    if read is None:
        read = {a: {k: {r: "ok" for r in regions} for k in rows} for a in accounts}
    res = ScanResult(accounts[0] if len(accounts) == 1 else f"{len(accounts)} accounts", "aws", "", list(regions),
                     started=started, finished=started, rows=rows, errors=errors or [],
                     collectors=[COLLECTORS[k] for k in (keys or rows) if k in COLLECTORS],
                     accounts=accounts if len(accounts) > 1 else [])
    res.coverage = {a: {"started": started, "fips": False, "read": m} for a, m in read.items()}
    return res


def _patch(account=A, title="KB1", region=REGION):
    return {"Account": account, "Region": region, "InstanceId": "i-1", "Title": title, "KBId": title,
            "State": "Missing", "Severity": "Critical"}


def _run_history(res, folder, findings=(), status=()):
    history.apply_history(res, folder)
    out = history.changes(res, list(findings), list(status), {}, ())
    history.save(res, list(findings), list(status), {})
    return out


def _read_doc(res):
    return json.loads(gzip.decompress(scandata.serialize(res, "x")))


def _write_doc(tmp_path, doc):
    p = tmp_path / "d - Scan Data.json.gz"
    p.write_bytes(gzip.compress(json.dumps(doc).encode()))
    return p


class _Fail:
    """A client whose every call raises this error code."""

    def __init__(self, code):
        self.code = code

    def __getattr__(self, name):
        def call(*a, **k):
            raise ClientError({"Error": {"Code": self.code, "Message": "no"}}, name)
        return call


# ---- coverage record ------------------------------------------------------------------------------

@mock_aws
def test_run_scan_records_what_was_read():
    res = run_scan(AwsContext(), select(["vpcs", "s3_buckets"]), [REGION], quiet=True)
    read = res.coverage[res.account]["read"]
    assert read == {"vpcs": {REGION: "ok"}, "s3_buckets": {"global": "ok"}}
    merged = merge_results([res], [{"Account": B, "Collector": "account-access", "Region": "global",
                                    "Severity": "error", "Code": "AssumeRoleFailed", "Message": "no"}])
    assert merged.coverage[B]["read"] == {}
    assert was_read(merged, ("vpcs",), res.account, REGION) and not was_read(merged, ("vpcs",), B, REGION)


def test_scandata_round_trip_keeps_coverage_and_refuses_older_files(tmp_path, capsys):
    res = _res({"vpcs": []})
    back = scandata.load(scandata.write(scandata.serialize(res, "x"), tmp_path / "a - Scan Data.json.gz"))[0]
    assert back.coverage == res.coverage
    doc = _read_doc(res)
    doc["version"] = 1
    del doc["result"]["coverage"]
    old = _write_doc(tmp_path, doc)
    with pytest.raises(scandata.ScanDataError, match="older CloudSitrep version; run the scan again"):
        scandata.load(old)
    assert cli.main(["combine", str(old), str(tmp_path / "a - Scan Data.json.gz"), "-o", str(tmp_path / "o")]) == 2
    assert "older CloudSitrep version" in capsys.readouterr().err
    doc["version"] = scandata.VERSION                       # current version without the record
    with pytest.raises(scandata.ScanDataError, match="coverage"):
        scandata.load(_write_doc(tmp_path, doc))


# ---- F-01 .. F-05 ---------------------------------------------------------------------------------

def test_f01_organization_state_field_and_no_fallback_to_the_caller(monkeypatch, capsys):
    class Orgs:
        def get_paginator(self, _):
            return self

        def paginate(self):
            return [{"Accounts": [{"Id": A, "State": "ACTIVE"}, {"Id": B, "Status": "ACTIVE", "State": "SUSPENDED"},
                                  {"Id": "111111111111", "Status": "ACTIVE"}]}]

    class Aws:
        home_region = REGION

        def client(self, *a):
            return Orgs()

    assert cli.target_accounts(Aws(), None, True) == ["111111111111", A]
    monkeypatch.setattr(cli, "target_accounts", lambda *a: [])
    with mock_aws():
        assert cli.main(["scan", "--org", "-s", "vpcs", "-r", REGION, "-q"]) == 2
    assert "no active accounts" in capsys.readouterr().err


@mock_aws
def test_f02_boundary_keeps_s3_to_its_regions(monkeypatch):
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="inside-bucket")
    s3.create_bucket(Bucket="outside-bucket", CreateBucketConfiguration={"LocationConstraint": "eu-west-1"})
    aws = AwsContext()
    aws.scope = {REGION}
    res = run_scan(aws, select(["s3_buckets"]), [REGION], quiet=True)
    assert [r["Bucket"] for r in res.rows["s3_buckets"]] == ["inside-bucket"]
    assert [e["Code"] for e in res.errors] == ["BucketsOutsideBoundary"] and scan_status(res) == "Complete"
    assert was_read(res, ("s3_buckets",), res.account, REGION)
    assert not was_read(res, ("s3_buckets",), res.account, "eu-west-1")
    everything = run_scan(AwsContext(), select(["s3_buckets"]), [REGION], quiet=True)
    assert len(everything.rows["s3_buckets"]) == 2


def test_f03_findings_of_an_unreached_account_are_not_resolved(tmp_path):
    finding = {"key": f"{B}|Old|i-1|{REGION}", "check": "Old", "severity": "High", "resource": "i-1",
               "region": REGION, "account": B, "inputs": ["vpcs"]}

    class Check:
        check, sources, not_checked = "Old", ("vpcs",), ""

    first = _res({"vpcs": []}, accounts=[A, B])
    history.apply_history(first, tmp_path)
    first.extras["history"]["carried_findings"] = [finding]
    history.save(first, [], [], {})
    second = _res({"vpcs": []}, accounts=[A, B], read={A: {"vpcs": {REGION: "ok"}}, B: {}})
    history.apply_history(second, tmp_path)
    out = history.changes(second, [], [], {}, [Check()])
    assert not out["resolved"] and len(out["not_rechecked"]) == 1


def test_f04_no_record_means_unknown_not_unmanaged_or_unscheduled():
    ec2 = [{"Account": B, "Region": REGION, "InstanceId": "i-9", "State": "running", "Name": "x"}]
    res = _res({"ec2_instances": ec2, "ssm_managed_nodes": [], "patch_schedules": [], "patch_compliance": []},
               accounts=[A, B], read={A: {"ssm_managed_nodes": {REGION: "ok"}, "patch_schedules": {REGION: "ok"}},
                                      B: {}})
    assert [r["Status"] for r in unmanaged_rows(res)] == ["Unknown (SSM data unreadable)"]
    assert [r["Coverage"] for r in coverage_rows(res)] == ["Unknown (schedule data unreadable)"]
    from cloudsitrep.patching import status_rows
    assert [r["PatchStatus"] for r in status_rows(res)] == [history.UNKNOWN_STATUS]


def test_f05_accounts_list_must_match_the_account(tmp_path):
    doc = _read_doc(_res({"vpcs": []}))
    for account, accounts in ((A, [B]), ("2 accounts", [A]), ("2 accounts", [A, A])):
        doc["result"]["account"], doc["result"]["accounts"] = account, accounts
        with pytest.raises(scandata.ScanDataError, match="accounts"):
            scandata.load(_write_doc(tmp_path, doc))


# ---- F-12 .. F-20 ---------------------------------------------------------------------------------

def test_f12_backup_finding_is_resolved_only_when_its_inventory_was_read():
    ec2 = [{"Account": A, "Region": REGION, "InstanceId": "i-1", "State": "running", "Name": "x"}]
    res = _res({"ec2_instances": ec2, "backup_protected_resources": []})
    found = [f for f in run_ops_checks(res)[0] if f.check == "Resource not protected by AWS Backup"]
    assert found and found[0].inputs == ("backup_protected_resources", "ec2_instances")
    later = _res({"backup_protected_resources": []})
    later.extras["history"] = {"previous": {"findings": [{
        "key": history.finding_key(found[0]), "check": found[0].check, "account": A, "region": REGION,
        "severity": "Medium", "inputs": list(found[0].inputs)}]}}

    class Check:
        check, sources, not_checked = found[0].check, ("backup_protected_resources",), ""

    out = history.changes(later, [], [], {}, [Check()])
    assert not out["resolved"] and out["not_rechecked"]


@pytest.mark.parametrize("reason, fixed", [
    ("", True),
    ("source data incomplete in eu-west-1", True),       # another Region's gap: judged per finding
    ("not read: left out of the no-cost scan of account(s) 210987654321", True),       # another account's choice
    ("OS support table unreadable", False)])
def test_a_check_that_could_not_run_resolves_nothing(reason, fixed):
    class Check:
        check, sources, not_checked = "Old", ("vpcs",), reason

    res = _res({"vpcs": []})
    old = {"key": "k", "check": "Old", "account": A, "region": REGION}
    res.extras["history"] = {"previous": {"findings": [old], "status": {}, "taken": "2026-12-01T00:00:00+00:00"}}
    out = history.changes(res, [], [], {}, [Check()])
    assert bool(out["resolved"]) is fixed and bool(out["not_rechecked"]) is not fixed


def test_f13_every_task_unrecognized_client_is_failed(monkeypatch):
    with mock_aws():
        aws = AwsContext()
        monkeypatch.setattr(aws, "client", lambda *a, **k: _Fail("UnrecognizedClientException"))
        res = run_scan(aws, select(["vpcs", "ec2_instances"]), [REGION], quiet=True)
    assert {e["Severity"] for e in res.errors} == {"error"}
    assert scan_status(res) == "Failed"
    assert not was_read(res, ("vpcs",), res.account, REGION)


def test_f14_a_region_not_in_the_record_is_not_read():
    res = _res({"vpcs": []})
    assert history.unread(res, ("vpcs",), A, "us-west-2")
    assert history.unread(res, ("ec2_instances",), A, REGION)
    assert not history.unread(res, ("vpcs",), A, REGION)


def test_f17_boundary_values_are_validated(tmp_path):
    f = tmp_path / "b.txt"
    for bad in ("region:\n", "account:\n", "us-moon\n", "east\n"):
        f.write_text(bad, encoding="utf-8")
        with pytest.raises(ValueError):
            cli.read_boundary(f)
    f.write_text("us\nus-gov-west-1\nap-southeast-4\n", encoding="utf-8")
    assert cli.read_boundary(f)[0] == ["us", "us-gov-west-1", "ap-southeast-4"]


@mock_aws
def test_f18_region_discovery_problems_are_reported(monkeypatch):
    aws = AwsContext()
    with monkeypatch.context() as m:      # not monkeypatch.undo(): that drops the fake credentials too
        m.setattr(aws, "client", lambda *a, **k: _Fail("UnauthorizedOperation"))
        assert aws.enabled_regions()
    assert aws.region_problems[0]["Severity"] == "partial"
    res = run_scan(aws, select(["vpcs"]), [REGION], quiet=True)
    assert [e["Collector"] for e in res.errors] == ["regions"] and scan_status(res) == "Partial"


def test_f19_status():
    bad = {"Account": A, "Collector": "vpcs", "Region": REGION, "Severity": "error", "Code": "X", "Message": ""}
    res = _res({"vpcs": [], "ec2_instances": []}, errors=[bad],
               read={A: {"vpcs": {REGION: "failed"}, "ec2_instances": {REGION: "ok"}}})
    assert scan_status(res) == "Partial"                # one read with no rows is still a read
    res.coverage[A]["read"]["ec2_instances"][REGION] = "failed"
    assert scan_status(res) == "Failed"


def test_f20_export_says_what_was_not_collected_or_not_read(tmp_path):
    bad = {"Account": A, "Collector": "vpcs", "Region": REGION, "Severity": "error", "Code": "X", "Message": ""}
    res = _res({"vpcs": []}, errors=[bad], read={A: {"vpcs": {REGION: "failed"}}})
    snap = ex.from_result(res, {"vpcs": []})
    with pytest.raises(ex.ExportError, match="doesn't include"):
        ex.prepare(snap, ["ec2_instances"], [])
    parts = ex.prepare(snap, ["vpcs"], [])
    assert parts[0].unread
    from openpyxl import load_workbook
    ws = load_workbook(ex.write_xlsx(snap, parts, tmp_path / "e.xlsx"))["VPCs"]
    text = " ".join(str(c.value) for r in ws.iter_rows() for c in r if c.value)
    assert "Could not be read" in text and "Nothing of this type was found" not in text
    assert scan_status(ex._result_for(snap)) == "Failed"
    (tmp_path / "bad.json.gz").write_bytes(gzip.compress(json.dumps(
        {"format": "x", "views": {"vpcs": {"rows": "no"}}}).encode()))
    with pytest.raises(ex.ExportError):
        ex.load_snapshot(tmp_path / "bad.json.gz")


# ---- F-31 .. F-55 ---------------------------------------------------------------------------------

def test_f31_partition_lookup_uses_the_fips_answer(monkeypatch):
    seen = []

    class Fake:
        partition = "aws-us-gov"

        def __init__(self, **kw):
            seen.append(kw.get("fips"))

    monkeypatch.setattr(sess, "AwsContext", Fake)
    monkeypatch.setattr(menu, "_partitions", {}, raising=False)
    s = {"profile": "p-f31", "regions": ["us-gov-west-1"], "fips": False}
    menu._partition(s)
    s["fips"] = True
    menu._partition(s)
    assert seen == [False, True]


def test_f33_ages_use_each_accounts_scan_day_and_never_go_below_zero(tmp_path):
    res = _res({"patch_details": [_patch(A), _patch(B)]}, accounts=[A, B])
    res.coverage[B]["started"] = NOW - timedelta(days=10)
    res.rows["patch_details"][1]["FirstSeenMissing"] = (NOW + timedelta(days=3)).date().isoformat()
    history.apply_history(res, tmp_path)
    a, b = res.rows["patch_details"]
    assert a["DaysMissing"] == 0 and b["DaysMissing"] == 0
    assert a["FirstSeenMissing"] == "2026-12-20"
    del b["FirstSeenMissing"]
    history.apply_history(res, tmp_path)
    assert res.rows["patch_details"][1]["FirstSeenMissing"] == "2026-12-10"


def test_f41_history_survives_an_account_that_cannot_be_reached(tmp_path):
    early = _res({"patch_details": [_patch()]}, started=NOW - timedelta(days=30))
    _run_history(early, tmp_path)                                   # kept under account A alone
    denied = {"Account": B, "Collector": "account-access", "Region": "global", "Severity": "error",
              "Code": "AssumeRoleFailed", "Message": ""}
    res = _res({"patch_details": [_patch()]}, errors=[denied], read={A: {"patch_details": {REGION: "ok"}}, B: {}})
    res.accounts = [A]
    _run_history(res, tmp_path)
    assert res.rows["patch_details"][0]["DaysMissing"] == 30
    again = _res({"patch_details": [_patch()]}, accounts=[A, B], started=NOW + timedelta(days=1))
    history.apply_history(again, tmp_path)
    assert again.rows["patch_details"][0]["DaysMissing"] == 31


def test_narrowing_then_widening_the_regions_keeps_patch_ages(tmp_path):
    rows = [_patch(title="KB1"), _patch(title="KB2", region="us-west-2")]
    both = _res({"patch_details": rows}, regions=(REGION, "us-west-2"), started=NOW - timedelta(days=20))
    _run_history(both, tmp_path)
    narrow = _res({"patch_details": [_patch(title="KB1")]}, started=NOW - timedelta(days=10))
    _run_history(narrow, tmp_path)
    wide = _res({"patch_details": [_patch(title="KB1"), _patch(title="KB2", region="us-west-2")]},
                regions=(REGION, "us-west-2"))
    history.apply_history(wide, tmp_path)
    assert [r["DaysMissing"] for r in wide.rows["patch_details"]] == [20, 20]
    assert not wide.extras["history"]["patch_fixed"]


@pytest.mark.parametrize("field, value", [("severity", "bogus"), ("FirstSeenMissing", "soon"), ("fips", "yes")])
def test_f45_scan_data_values_are_checked(tmp_path, field, value):
    err = {"Account": A, "Collector": "vpcs", "Region": REGION, "Severity": "info", "Code": "X", "Message": ""}
    doc = _read_doc(_res({"patch_details": [_patch()]}, errors=[err]))
    if field == "severity":
        doc["result"]["errors"][0]["Severity"] = value
    elif field == "fips":
        doc["result"]["fips"] = value
    else:
        doc["result"]["rows"]["patch_details"][0][field] = value
    with pytest.raises(scandata.ScanDataError, match=field.split("Missing")[0]):
        scandata.load(_write_doc(tmp_path, doc))


def _checkpoint(tmp_path):
    return resume.Checkpoint(tmp_path, A, "aws", False, select(["vpcs"]), [REGION])


def test_f46_bad_resume_files_are_read_again(tmp_path):
    cp = _checkpoint(tmp_path)
    cp.save("vpcs", REGION, [{"Account": A, "Region": REGION}], [])
    assert cp.load()
    path = next(cp.dir.iterdir())
    for rows in ([{"Account": B}], [{"Account": A, "Region": "eu-west-1"}]):
        cp.save("vpcs", REGION, rows, [])
        cp.save("vpcs", "us-west-2", [], [])              # keeps the folder
        assert ("vpcs", REGION) not in cp.load()
    cp.save("vpcs", REGION, [], [])
    good = path.read_bytes()
    for raw in (good[:len(good) // 2], good[:10] + b"\xff" * 20):     # truncated, corrupt
        path.write_bytes(raw)
        assert ("vpcs", REGION) not in cp.load()
    later = datetime.now(timezone.utc) + timedelta(days=2)
    path.write_bytes(gzip.compress(json.dumps({"rows": [], "problems": [],
                                               "collected": later.isoformat()}).encode()))
    assert ("vpcs", REGION) not in cp.load()


def test_f47_a_late_worker_cannot_write_after_clear(tmp_path):
    cp = _checkpoint(tmp_path)
    cp.save("vpcs", REGION, [], [])
    cp.clear()
    cp.save("vpcs", REGION, [], [])
    assert not cp.dir.exists()


def test_f48_preflight_probes_the_port_and_counts_unbuildable_clients(monkeypatch, capsys):
    tried = []
    monkeypatch.setenv("CLOUDSITREP_PROBE", "on")
    for v in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setattr(sess._Probe, "_connect", staticmethod(lambda h, p: (tried.append((h, p)) or True, "")))
    monkeypatch.setenv("AWS_ENDPOINT_URL_EC2", "https://ec2.example.test:8443")
    with mock_aws():
        assert preflight.run_preflight(None, [], ["vpcs"], False) == 0
    assert ("ec2.example.test", 8443) in tried
    monkeypatch.delenv("AWS_ENDPOINT_URL_EC2")
    real = boto3.Session.client

    def client(self, service, *a, **k):
        if service == "ec2":
            raise ValueError("no endpoint")
        return real(self, service, *a, **k)

    monkeypatch.setattr(boto3.Session, "client", client)
    with mock_aws():
        assert preflight.run_preflight(None, [], ["vpcs"], False) == 3
    assert "can't be called" in capsys.readouterr().out
    keys = {c.key for c in preflight.scanned(select(["all"]), "aws-us-gov", True)}
    assert not keys & {"macie", "cost_by_service", "imagebuilder", "global_accelerators"}
    assert preflight.needed(select(["global_accelerators"]), [REGION], REGION, lambda s: set())[-1] \
        == ("globalaccelerator", "us-west-2")


def test_f49_repeat_command_carries_boundary_and_fips(monkeypatch, tmp_path):
    monkeypatch.setenv("CLOUDSITREP_FIPS", "auto")
    monkeypatch.setenv("CLOUDSITREP_BOUNDARY", "boundary.txt")
    line = menu.command_line({"services": ["core"], "regions": ["us"], "formats": ["xlsx"], "fips": True})
    assert "--fips" in line and "--boundary" in line and os.path.abspath("boundary.txt") in line
    assert "--fips" in ex.command_line(["vpcs"], [], ["xlsx"], True, fips=True)


def test_f55_damaged_history_is_set_aside_and_reported(tmp_path):
    path = tmp_path / f"aws-{A}.json"
    for n, text in enumerate(("{not json", json.dumps({"version": 99})), 1):
        path.write_text(text, encoding="utf-8")
        res = _res({"patch_details": [_patch()]})
        _run_history(res, tmp_path)
        assert [(e["Collector"], e["Severity"]) for e in res.errors] == [("history", "partial")]
        kept = list(tmp_path.glob("*.damaged-*.json"))
        assert len(kept) == n and text in [k.read_text(encoding="utf-8") for k in kept]


# ---- F-64 .. F-70 ---------------------------------------------------------------------------------

@mock_aws
def test_f64_assumed_accounts_get_a_shorter_limit(monkeypatch):
    seen = {}
    real = cli.run_scan
    monkeypatch.setattr(cli, "run_scan", lambda aws, *a, **k: seen.__setitem__(aws.account, k.get(
        "timeout_minutes")) or real(aws, *a, **k))

    def assume(self, account, role):
        other = AwsContext()
        other.account = account
        return other

    monkeypatch.setattr(sess.AwsContext, "assume", assume)
    assert cli.main(["scan", "--accounts", f"{A},{B}", "-s", "vpcs", "-r", REGION, "-q"]) in (0, 3)
    assert seen == {A: None, B: 55}


def test_f69_an_http_endpoint_is_refused(monkeypatch):
    monkeypatch.setenv("AWS_ENDPOINT_URL_STS", "http://127.0.0.1:1")
    with pytest.raises(sess.InsecureEndpoint, match="not https"):
        AwsContext()


@mock_aws
def test_f70_audit_record_for_export_scan_and_when_no_account_can_be_scanned(tmp_path, monkeypatch, capsys):
    log = tmp_path / "audit.jsonl"
    assert cli.main(["export", "-s", "vpcs", "--scan", "-r", REGION, "-o", str(tmp_path / "o"), "-q",
                     "--audit-log", str(log)]) in (0, 3)
    record = json.loads(log.read_text(encoding="utf-8").splitlines()[-1])
    assert record["outputs"]

    def assume(self, account, role):
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "AssumeRole")

    monkeypatch.setattr(sess.AwsContext, "assume", assume)
    capsys.readouterr()
    assert cli.main(["scan", "--accounts", B, "-s", "vpcs", "-r", REGION, "-q", "-o", str(tmp_path / "o"),
                     "--audit-log", str(log)]) == 4
    assert "could not assume" in capsys.readouterr().err
    record = json.loads(log.read_text(encoding="utf-8").splitlines()[-1])
    assert record["results"]["status"] == "Failed" and record["target"]["accounts"] == [B]


def test_f70_launcher_gives_export_an_audit_log():
    text = (Path(__file__).resolve().parent.parent / "launch.py").read_text(encoding="utf-8")
    assert 'cmd == "export"' in text and '"--audit-log", audit' in text
