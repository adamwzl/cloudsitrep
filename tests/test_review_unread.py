"""External review fixes: data that could not be read is never shown as OK, 0 or "none found"."""
import datetime as dt
import json

import boto3
import pytest
from botocore.client import BaseClient
from botocore.exceptions import ClientError
from moto import mock_aws
from openpyxl import load_workbook

from cloudsitrep import history, session as sess, tickets
from cloudsitrep.coverage import extent, was_read
from cloudsitrep.opschecks import check_rows, run_ops_checks
from cloudsitrep.permissions import missing_permissions, missing_summary, unconfirmed_denials
from cloudsitrep.registry import COLLECTORS, load_all, select
from cloudsitrep.runner import ScanResult, run_scan, scan_status
from cloudsitrep.session import AwsContext
from cloudsitrep.statusrules import figure_status, figure_text, overall_status
from cloudsitrep.summarysheets import sitrep_summary

load_all()
A = "123456789012"
REGION = "us-east-1"
NOW = dt.datetime(2026, 12, 20, 12, tzinfo=dt.timezone.utc)


@pytest.fixture(autouse=True)
def env(monkeypatch, tmp_path):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_SESSION_TOKEN": "testing",
                 "AWS_DEFAULT_REGION": REGION, "AWS_EC2_METADATA_DISABLED": "true", "CLOUDSITREP_PROBE": "off",
                 "CLOUDSITREP_OUTPUT_ROOT": str(tmp_path / "root"), "AWS_CONFIG_FILE": str(tmp_path / "no-config"),
                 "AWS_SHARED_CREDENTIALS_FILE": str(tmp_path / "no-credentials")}.items():
        monkeypatch.setenv(k, v)
    for k in ("AWS_PROFILE", "CLOUDSITREP_FIPS", "CLOUDSITREP_BOUNDARY", "CLOUDSITREP_KEV_FILE",
              "CLOUDSITREP_DUE_DAYS"):
        monkeypatch.delenv(k, raising=False)


def _res(rows, states=None, errors=(), keys=None, started=NOW):
    """A result whose coverage says every collector in `rows` was read, except as `states` says
    ({collector: "partial" | "failed" | None for no entry at all})."""
    res = ScanResult(A, "aws", "", [REGION], started=started, finished=started, rows=rows, errors=list(errors),
                     collectors=[COLLECTORS[k] for k in (keys or rows) if k in COLLECTORS])
    read = {k: {"global" if k in COLLECTORS and COLLECTORS[k].is_global else REGION: "ok"} for k in rows}
    for k, s in (states or {}).items():
        if s is None:
            read.pop(k, None)
        else:
            read[k] = {"global" if k in COLLECTORS and COLLECTORS[k].is_global else REGION: s}
    res.coverage = {A: {"started": started, "fips": False, "read": read}}
    return res


def _row(**kw):
    return {"Account": A, "Region": REGION, **kw}


def _inst(iid="i-1", **kw):
    return _row(InstanceId=iid, Name=iid, State="running", OS="Amazon Linux 2023", OSSupport="",
                InstanceType="t3.small", **kw)


def _checks(res):
    return {c.check: c for c in run_ops_checks(res)[1]}


def _found(res, check):
    return [f for f in run_ops_checks(res)[0] if f.check == check]


# ---- F-10, F-43, F-56: S3 -------------------------------------------------------------------------

def _deny(monkeypatch, operations, code="AccessDenied"):
    real = BaseClient._make_api_call

    def call(self, operation, params):
        if operation in operations:
            raise ClientError({"Error": {"Code": code, "Message": "Access Denied"}}, operation)
        return real(self, operation, params)
    monkeypatch.setattr(BaseClient, "_make_api_call", call)


def _buckets(n):
    s3 = boto3.client("s3", region_name=REGION)
    for i in range(n):
        s3.create_bucket(Bucket=f"bucket-{i:04d}")


@mock_aws
def test_bucket_detail_failures_are_one_note_per_action_and_name_it(monkeypatch):
    _buckets(5)
    _deny(monkeypatch, {"GetBucketLogging", "GetBucketEncryption"})
    res = run_scan(AwsContext(), select(["s3_buckets"]), [REGION], quiet=True)
    assert scan_status(res) == "Partial" and not was_read(res, ("s3_buckets",), res.account, REGION)
    assert len(res.errors) == 2 and all("5 bucket(s)" in e["Message"] for e in res.errors)
    assert [m["Action"] for m in missing_permissions(res)] == ["s3:GetBucketLogging", "s3:GetEncryptionConfiguration"]
    assert unconfirmed_denials(res) == []


@mock_aws
def test_bucket_network_failure_is_recorded(monkeypatch):
    from botocore.exceptions import EndpointConnectionError
    _buckets(2)
    real = BaseClient._make_api_call

    def call(self, operation, params):
        if operation == "GetBucketVersioning":
            raise EndpointConnectionError(endpoint_url="https://s3.example")
        return real(self, operation, params)
    monkeypatch.setattr(BaseClient, "_make_api_call", call)
    res = run_scan(AwsContext(), select(["s3_buckets"]), [REGION], quiet=True)
    assert [r["Versioning"] for r in res.rows["s3_buckets"]] == ["<EndpointConnectionError>"] * 2
    assert scan_status(res) == "Partial" and [e["Code"] for e in res.errors] == ["EndpointConnectionError"]


@mock_aws
def test_bucket_with_nothing_configured_is_a_normal_answer():
    _buckets(1)
    res = run_scan(AwsContext(), select(["s3_buckets"]), [REGION], quiet=True)
    assert res.errors == [] and res.rows["s3_buckets"][0]["PolicyIsPublic"] is False


@mock_aws
def test_task_timeout_in_a_bucket_is_not_swallowed(monkeypatch):
    _buckets(3)
    real = BaseClient._make_api_call

    def call(self, operation, params):
        if operation == "GetBucketVersioning":
            raise sess.TaskTimeout("stopped")
        return real(self, operation, params)
    monkeypatch.setattr(BaseClient, "_make_api_call", call)
    res = run_scan(AwsContext(), select(["s3_buckets"]), [REGION], quiet=True)
    assert res.rows["s3_buckets"] == [] and [e["Code"] for e in res.errors] == ["TaskTimeout"]


@mock_aws
def test_unreadable_bucket_settings_are_not_counted_as_fine(monkeypatch):
    _buckets(2)
    _deny(monkeypatch, {"GetBucketAcl", "GetBucketEncryption"})
    res = run_scan(AwsContext(), select(["s3_buckets"]), [REGION], quiet=True)
    checks = _checks(res)
    for name in ("Publicly reachable data or endpoint", "Unencrypted storage"):
        assert checks[name].checked == 0 and checks[name].not_checked


def test_every_bucket_is_listed_in_pages():
    from cloudsitrep.collectors.storage import _buckets as listed
    asked = []

    class Paged:
        def can_paginate(self, name):
            return name == "list_buckets"

        def get_paginator(self, name):
            def paginate(**kw):
                asked.append(kw)
                return iter([{"Buckets": [{"Name": "a"}]}, {"Buckets": [{"Name": "b"}]}, {}])
            return type("P", (), {"paginate": staticmethod(paginate)})()

    assert [b["Name"] for b in listed(Paged())] == ["a", "b"]
    assert asked == [{"PaginationConfig": {"PageSize": 1000}}]


def test_an_sdk_without_the_bucket_paginator_lists_in_one_call():
    from cloudsitrep.collectors.storage import _buckets as listed

    class Legacy:
        def can_paginate(self, name):
            return False

        def list_buckets(self):
            return {"Buckets": [{"Name": "a"}]}

    assert [b["Name"] for b in listed(Legacy())] == ["a"]


def _err(collector, msg="Access Denied", code="AccessDenied", severity="partial"):
    return {"Account": A, "Collector": collector, "Region": "global", "Severity": severity, "Code": code, "Message": msg}


def test_a_denial_without_an_action_is_not_many_missing_permissions():
    res = _res({"s3_buckets": []}, errors=[_err("s3_buckets", "s3 b: field not readable (<AccessDenied>)")])
    assert missing_permissions(res) == []
    assert [u["Sheet"] for u in unconfirmed_denials(res)] == ["S3 Buckets"]
    assert "without AWS naming the action (S3 Buckets)" in missing_summary(res) and "is missing" not in missing_summary(res)
    listing = _res({"s3_buckets": []}, errors=[_err(
        "s3_buckets", "An error occurred (AccessDenied) when calling the ListBuckets operation: Access Denied",
        severity="error")])
    assert [m["Action"] for m in missing_permissions(listing)] == ["s3:ListAllMyBuckets"]


# ---- F-11: conclusions from absence ---------------------------------------------------------------

SCHEDULE_CHECKS = ("Region with managed instances but no patch schedule", "Instance has no patching schedule")


@pytest.mark.parametrize("how", ["failed", None, "partial"])
def test_no_patch_schedule_needs_the_schedules_read(how):
    pc = _row(InstanceId="i-1", PatchStatus="Compliant", MissingCount=0)
    res = _res({"ec2_instances": [_inst()], "patch_compliance": [pc], "patch_schedules": []},
               {"patch_schedules": how})
    checks = _checks(res)
    for name in SCHEDULE_CHECKS:
        assert not _found(res, name), name
        assert checks[name].not_checked.startswith("source data incomplete") and checks[name].checked == 0
    clean = _res({"ec2_instances": [_inst()], "patch_compliance": [pc], "patch_schedules": []})
    for name in SCHEDULE_CHECKS:
        assert _found(clean, name) and not _checks(clean)[name].not_checked


def _waf_rows():
    return {"load_balancers": [_row(Name="web", Type="application", Scheme="internet-facing", _arn="arn:x")],
            "waf_web_acls": [], "api_gateways": []}


def test_waf_needs_the_web_acls_read():
    name = "Public-facing load balancer or API without a WAF web ACL"
    f, = _found(_res(_waf_rows()), name)
    assert f.inputs == ("load_balancers", "waf_web_acls")
    for how in ("failed", None):
        res = _res(_waf_rows(), {"waf_web_acls": how})
        assert not _found(res, name) and _checks(res)[name].not_checked


def test_security_group_unused_needs_interfaces_and_rules():
    name = "Security group not used"
    rows = {"security_group_rules": [_row(GroupId="sg-1", GroupName="g", Source="(no rules)")],
            "network_interfaces": []}
    assert _found(_res(dict(rows)), name)
    for key in rows:
        for how in ("failed", "partial", None):
            res = _res(dict(rows), {key: how})
            assert not _found(res, name), (key, how)
    res = _res(dict(rows), {"network_interfaces": None})
    assert _checks(res)[name].not_checked and "failed" not in _checks(res)[name].not_checked


def test_skipped_backup_list_protects_nothing():
    res = _res({"ec2_instances": [_inst()], "backup_protected_resources": []}, {"backup_protected_resources": None})
    res.coverage[A]["read"]["backup_protected_resources"] = {REGION: "failed"}     # asked for, not read
    assert not _found(res, "Resource not protected by AWS Backup")
    assert "not read" in _checks(res)["Resource not protected by AWS Backup"].not_checked


# ---- F-57: quota usage ----------------------------------------------------------------------------

def _quota_rows(used=0):
    return {"service_quotas": [_row(QuotaCode="L-0263D0A3", QuotaName="EIPs", Value=5.0, Usage=None, UsagePct=None,
                                    UsageSource="counted from elastic_ips", _counted="elastic_ips")],
            "elastic_ips": [_row(PublicIp=f"192.0.2.{i}", Associated="x") for i in range(used)]}


def test_quota_is_not_counted_from_an_unread_inventory():
    name = "Service quota nearly used"
    f, = _found(_res(_quota_rows(5)), name)
    assert f.inputs == ("service_quotas", "elastic_ips")
    for how in ("failed", "partial", None):
        res = _res(_quota_rows(0), {"elastic_ips": how})
        checks = _checks(res)
        q = res.rows["service_quotas"][0]
        assert q["Usage"] is None and q["UsagePct"] is None and "not checked" in q["UsageSource"]
        assert checks[name].checked == 0 and checks[name].not_checked


def test_unread_quota_inventory_does_not_resolve_the_warning(tmp_path):
    name = "Service quota nearly used"
    changes = []
    for n, res in enumerate((_res(_quota_rows(5)), _res(_quota_rows(0), {"elastic_ips": "failed"}))):
        history.apply_history(res, tmp_path)
        findings, checks = run_ops_checks(res)
        changes.append(history.changes(res, findings, [], {}, checks))
        history.save(res, findings, [], {})
    assert [f["check"] for f in changes[1]["not_rechecked"]] == [name] and not changes[1]["resolved"]


# ---- F-26: briefing figures -----------------------------------------------------------------------

def _patch_rows(**more):
    return {"ec2_instances": [_inst()], "patch_compliance": [_row(InstanceId="i-1", PatchStatus="Compliant",
                                                                  MissingCount=0, FailedCount=0,
                                                                  LastOperationEnd=NOW)],
            "patch_details": [], **more}


def _summary(res):
    return sitrep_summary(res, run_ops_checks(res))


def test_clean_scan_has_no_coverage_marks():
    now = _summary(_res(_patch_rows(patch_schedules=[], disk_space=[])))
    assert not [k for k in now if k.startswith("cov_")]
    assert figure_status("kev_instances", now) == "OK" and now["kev_instances"] == 0


@pytest.mark.parametrize("how", ["failed", None])
def test_unread_patch_details_is_not_zero_or_ok(how):
    rows = _patch_rows()
    if how is None:
        del rows["patch_details"]
    now = _summary(_res(rows, {"patch_details": how}))
    for key in ("kev_instances", "overdue_instances"):
        assert now[key] is None and now[f"cov_{key}"] == 0
        assert figure_status(key, now) == "" and figure_text(now, key, "n/a") == "not checked"
    assert now["compliance_pct"] == 100 and "cov_compliance_pct" not in now


def test_partial_figure_is_a_minimum_and_graded_only_when_it_breaches():
    now = _summary(_res(_patch_rows(), {"patch_compliance": "partial"}))
    assert now["critical"] == 0 and now["cov_critical"] == 1
    assert figure_text(now, "critical", 0) == "at least 0" and figure_status("critical", now) == ""
    assert figure_status("critical", {**now, "critical": 2}) == "Act"
    assert figure_status("compliance_pct", now) == "" and figure_status("compliance_pct",
                                                                        {**now, "compliance_pct": 90}) == "Watch"
    assert overall_status({"status": "Complete", "cov_disks_critical": 0, "disks_critical": None}) == "Not fully checked"
    assert overall_status({"status": "Complete"}) == "On track"


@pytest.mark.parametrize("key,figure", [("patch_schedules", "unscheduled_gap"), ("disk_space", "disks_critical"),
                                        ("zombie_instances", "zombies"), ("lambda_functions", "eos_past")])
def test_skipped_collector_shows_not_checked(key, figure):
    rows = _patch_rows(patch_schedules=[], disk_space=[], zombie_instances=[], lambda_functions=[])
    res = _res(rows, {key: "failed"})         # asked for and not read
    now = _summary(res)
    assert figure_status(figure, now) == ""
    assert now[f"cov_{figure}"] == (1 if figure == "eos_past" else 0)


def test_unreadable_kev_catalog_is_not_zero():
    res = _res(_patch_rows(), errors=[{"Account": A, "Collector": "kev", "Region": "global", "Severity": "error",
                                       "Code": "KevUnavailable", "Message": "no"}])
    now = _summary(res)
    assert now["kev_instances"] is None and now["cov_overdue_instances"] == 1


def test_blocked_region_is_not_a_partial_figure():
    res = _res(_patch_rows())
    for m in res.coverage[A]["read"].values():
        m["ap-east-1"] = "failed"
    assert extent(res, ("patch_details",)) == "some"
    res.errors.append({"Account": A, "Collector": "vpcs", "Region": "ap-east-1", "Severity": "policy", "Code": "x",
                       "Message": "x"})
    assert extent(res, ("patch_details",)) == "all"


def test_partial_figures_in_the_reports(tmp_path):
    from cloudsitrep.output import write_all
    res = _res(_patch_rows(), {"patch_details": "failed"})
    del res.rows["patch_details"]
    out = write_all(res, tmp_path / "o", ["xlsx", "html"], "T")
    wb = load_workbook(out[0])
    brief = {r[0]: r for r in wb["Briefing"].iter_rows(values_only=True) if r and r[0]}
    row = brief["Instances missing known-exploited fixes (CISA KEV)"]
    assert row[1] == "not checked" and not row[4] and "Not checked" in row[5]
    assert "Verdict: On track" not in brief
    dash = {r[0]: r[1] for r in wb["Patch Dashboard"].iter_rows(values_only=True) if r and r[0]}
    assert dash["Instances missing known-exploited fixes"] == "not checked"
    assert "not checked" in out[1].read_text(encoding="utf-8")


# ---- F-35: exposure -------------------------------------------------------------------------------

def test_unread_exposure_signals_make_the_score_a_minimum():
    from cloudsitrep.fixfirst import fix_first_rows, is_minimum
    rows = _patch_rows(security_group_rules=[], load_balancers=[])
    rows["patch_compliance"][0].update(MissingCount=1, PatchStatus="Non-compliant")
    clean, = fix_first_rows(_res(rows))
    assert clean["Exposure"] == "none found" and not is_minimum(clean)
    r, = fix_first_rows(_res(rows, {"load_balancers": "failed"}))
    assert r["Exposure"] == "not fully checked (load balancers not read)" and is_minimum(r)
    assert "score is a minimum" in r["Why"] and r["Score"] == clean["Score"]


# ---- F-24: one finding per identity ---------------------------------------------------------------

def _root(**settings):
    return {"iam_account_settings": [{"Account": A, "Region": "global", "Setting": f"Summary.{k}", "Value": v}
                                     for k, v in settings.items()]}


def test_two_conditions_on_one_resource_are_one_finding():
    res = _res(_root(AccountMFAEnabled=0, AccountAccessKeysPresent=1))
    findings, checks = run_ops_checks(res)
    f, = findings
    assert "no MFA" in f.detail and "access keys" in f.detail and "Enable MFA" in f.action
    assert {c.check: c.findings for c in checks}["Root account risk"] == 1


def test_merge_keeps_the_highest_severity():
    rows = {"security_group_rules": [
        _row(GroupId="sg-1", GroupName="g", Protocol="tcp", Ports=p, Source="0.0.0.0/0", OpenToWorld=True)
        for p in ("8080", "22")]}
    f, = _found(_res(rows), "Security group open to the internet")
    assert f.severity == "High" and "tcp/22" in f.detail and "tcp/8080" in f.detail


def _same_name():
    return {"rds_instances": [_row(DBInstanceIdentifier="db", DeletionProtection=False)],
            "rds_clusters": [_row(DBClusterIdentifier="db", DeletionProtection=False)]}


def test_old_history_without_types_still_matches(tmp_path):
    res = _res(_same_name())
    old = {"version": 1, "taken": "2026-11-01T00:00:00+00:00", "summary": {}, "findings": [
        {"key": f"{A}|Database without deletion protection|db|{REGION}", "severity": "Low", "check":
         "Database without deletion protection", "resource": "db", "account": A, "region": REGION,
         "first_seen": "2026-10-01"}]}
    (tmp_path / f"aws-{A}.json").write_text(json.dumps(old), encoding="utf-8")
    history.apply_history(res, tmp_path)
    findings, checks = run_ops_checks(res)
    changes = history.changes(res, findings, [], {}, checks)
    assert len(findings) == 2 and not changes["new"] and not changes["resolved"] and not changes["not_rechecked"]
    tickets.enrich_findings(res, findings)
    assert {f.first_seen for f in findings} == {"2026-10-01"} and len({f.finding_id for f in findings}) == 2
    history.save(res, findings, [], {})
    saved = json.loads((tmp_path / f"aws-{A}.json").read_text(encoding="utf-8"))["findings"]
    assert sorted(x["resource_type"] for x in saved) == ["RDS Cluster", "RDS Instance"]
    # next run: one of the two is fixed
    nxt = _res({**_same_name(), "rds_instances": []}, started=NOW + dt.timedelta(days=1))
    history.apply_history(nxt, tmp_path)
    findings, checks = run_ops_checks(nxt)
    changes = history.changes(nxt, findings, [], {}, checks)
    assert not changes["new"] and [f["resource_type"] for f in changes["resolved"]] == ["RDS Instance"]


# ---- F-36: earliest KEV due date ------------------------------------------------------------------

def test_kev_due_date_comes_from_every_cve(monkeypatch, tmp_path):
    cves = [f"CVE-2024-000{i}" for i in range(1, 8)]
    kev = tmp_path / "kev.csv"
    kev.write_text("cveID,dateAdded,dueDate,knownRansomwareCampaignUse,vendorProject,product\n" + "".join(
        f"{c},2024-01-01,{'2024-02-01' if c.endswith('7') else '2025-01-01'},Unknown,v,p\n" for c in cves),
        encoding="utf-8")
    monkeypatch.setenv("CLOUDSITREP_KEV_FILE", str(kev))
    from cloudsitrep import kev as kev_mod
    for attr in ("catalog", "_load"):
        getattr(getattr(kev_mod, attr, None), "cache_clear", lambda: None)()
    res = _res({"patch_details": [_row(InstanceId="i-1", State="Missing", Title="t",
                                       KnownExploited=", ".join(cves))],
                "inspector": [_row(ResourceType="EC2 Instance", ResourceId="i-1", CriticalHighCVEs=" ".join(cves))]})
    try:
        findings = [f for f in run_ops_checks(res)[0] if "KEV" in f.check]
        tickets.enrich_findings(res, findings)
        assert len(findings) == 2 and {f.due for f in findings} == {"2024-02-01"}
    finally:
        monkeypatch.delenv("CLOUDSITREP_KEV_FILE")
        for attr in ("catalog", "_load"):
            getattr(getattr(kev_mod, attr, None), "cache_clear", lambda: None)()


def _empty(states):
    """A result with no rows, each collector read as `states` says."""
    now = dt.datetime.now(dt.timezone.utc)
    res = ScanResult("123456789012", "aws", "", ["us-east-1"], started=now, rows={k: [] for k in states},
                     accounts=["123456789012"])
    res.coverage = {"123456789012": {"started": now, "fips": False,
                                     "read": {k: {"us-east-1": s} for k, s in states.items() if s}}}
    return res


def test_an_empty_sheet_says_none_only_when_its_data_was_read():
    from cloudsitrep.coverage import none_text
    keys = ("ec2_instances", "ssm_managed_nodes")
    assert none_text(_empty({"ec2_instances": "ok", "ssm_managed_nodes": "ok"}), keys, "all managed") == "all managed"
    assert none_text(_empty({"ec2_instances": "ok", "ssm_managed_nodes": "failed"}), keys, "all managed").startswith(
        "Nothing found in what was read, but not all")
    assert none_text(_empty({k: "failed" for k in keys}), keys, "all managed").startswith("Not checked")


def test_a_no_cost_scan_shows_disks_and_zombies_as_not_checked_and_is_never_on_track():
    res = _empty({"ec2_instances": "ok"})
    res.coverage["123456789012"]["no_cost"] = ["disk_space", "zombie_instances"]
    now = sitrep_summary(res, ([], []))
    for key in ("disks_critical", "zombies"):
        assert now[key] is None and figure_text(now, key, "n/a") == "not checked" and figure_status(key, now) == ""
    assert overall_status(now) == "Not fully checked"
