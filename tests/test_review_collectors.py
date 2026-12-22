"""Collector and check accuracy: one test per fix from the 2026-12-22 review. No AWS calls: stubs and fakes."""
from __future__ import annotations

from datetime import date, datetime, timezone

import boto3
import pytest
from botocore.exceptions import ClientError
from botocore.stub import ANY, Stubber

from cloudsitrep import kev
from cloudsitrep.fixfirst import fix_first_rows
from cloudsitrep.opschecks import run_ops_checks
from cloudsitrep.patching import dashboard, missing_patch_rows, status_rows
from cloudsitrep.registry import load_all, select
from cloudsitrep.runner import ScanResult
from cloudsitrep.schedule import coverage_rows, next_run
from cloudsitrep.session import RegionContext

load_all()
from cloudsitrep.collectors import compute, health, iam, operations, patchops, platform, software  # noqa: E402

ACCT, OTHER = "123456789012", "210987654321"
REGION = "us-east-1"
NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)


# ---- helpers ------------------------------------------------------------------------------------

class Aws:
    partition, account = "aws", ACCT

    def __init__(self, **clients):
        self.clients, self.cache = clients, {}

    def client(self, service, region, fips=None):
        return self.clients[service.replace("-", "_")]

    def service_regions(self, service):
        return []

    def cached(self, key, fetch):
        return fetch()


def context(**clients) -> RegionContext:
    return RegionContext(Aws(**clients), REGION)


class Fake:
    """A client without paginators: each keyword is an operation's response, or a callable(**params)."""

    def __init__(self, **ops):
        self.ops = ops

    def can_paginate(self, op):
        return False

    def __getattr__(self, op):
        if op not in self.ops:
            raise AttributeError(op)
        answer = self.ops[op]
        return lambda **kw: answer(**kw) if callable(answer) else answer


def denied(**_):
    raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "no"}}, "Op")


def stubbed(service):
    client = boto3.client(service, region_name=REGION, aws_access_key_id="testing", aws_secret_access_key="testing")
    return client, Stubber(client)


def scan(collectors=None, errors=(), **rows) -> ScanResult:
    return ScanResult(ACCT, "aws", f"arn:aws:iam::{ACCT}:user/x", [REGION], started=NOW, finished=NOW, rows=rows,
                      errors=list(errors), collectors=select(collectors or [k for k in rows]))


def row(**kw):
    return {"Account": ACCT, "Region": REGION, **kw}


def ec2(iid, **kw):
    return row(InstanceId=iid, Name=iid, State="running", **kw)


def patch_state(iid, **kw):
    base = dict(PatchStatus="Non-compliant", MissingCount=0, FailedCount=0, InstalledPendingReboot=0,
                InstalledRejected=0, CriticalMissing=0, SecurityMissing=0, OtherNonCompliant=0,
                LastOperationEnd=datetime.now(timezone.utc))
    return row(InstanceId=iid, **{**base, **kw})


def patch(iid, **kw):
    return row(InstanceId=iid, **{"State": "Missing", "Title": "p", "KBId": "p", "Classification": "Bugfix",
                                  "Severity": "Low", "CVEs": "", **kw})


def found(res):
    return {(f.check, f.resource): f for f in run_ops_checks(res)[0]}


def results(res):
    return {c.check: c for c in run_ops_checks(res)[1]}


KEV_CHECK = "Inspector: known-exploited CVE (CISA KEV) present"


# ---- 1: Inspector -------------------------------------------------------------------------------

def test_inspector_is_limited_to_the_account_and_keyed_by_type_and_id():
    insp, stub = stubbed("inspector2")
    mine = [{"comparison": "EQUALS", "value": ACCT}]
    on = {"status": "ENABLED", "errorCode": "ALREADY_ENABLED", "errorMessage": "-"}
    state = {"accountId": ACCT, "state": on, "resourceState": {"ec2": on, "ecr": on, "lambda": on}}
    stub.add_response("batch_get_account_status", {"accounts": [state], "failedAccounts": []}, {"accountIds": [ACCT]})
    stub.add_response("list_coverage", {"coveredResources": []},
                      {"filterCriteria": {"accountId": mine, "resourceType": [
                          {"comparison": "EQUALS", "value": "AWS_EC2_INSTANCE"}]}})
    for kind, resp in (("AWS_EC2_INSTANCE", []),
                       ("AWS_LAMBDA_FUNCTION", [{"lambdaFunctionAggregation": {
                           "resourceId": "arn", "functionName": "orders", "severityCounts": {"critical": 1}}}]),
                       ("REPOSITORY", [{"repositoryAggregation": {
                           "repository": "orders", "severityCounts": {"critical": 2}}}])):
        stub.add_response("list_finding_aggregations", {"aggregationType": kind, "responses": resp},
                          {"aggregationType": kind, "accountIds": mine})

    def finding(cve, kind, rid):
        return {"findingArn": "arn:aws:inspector2:us-east-1:123456789012:finding/x", "awsAccountId": ACCT,
                "type": "PACKAGE_VULNERABILITY", "description": "d", "severity": "CRITICAL", "status": "ACTIVE",
                "firstObservedAt": NOW, "lastObservedAt": NOW, "remediation": {},
                "resources": [{"type": kind, "id": rid}],
                "packageVulnerabilityDetails": {"vulnerabilityId": cve, "source": "NVD"}}

    stub.add_response("list_findings", {"findings": [
        finding("CVE-2026-0001", "AWS_LAMBDA_FUNCTION",
                f"arn:aws:lambda:{REGION}:{ACCT}:function:orders:$LATEST"),
        finding("CVE-2026-0002", "AWS_ECR_REPOSITORY", "orders")]},
        {"filterCriteria": {"awsAccountId": mine, "findingStatus": ANY, "findingType": ANY, "severity": ANY}})
    stub.add_response("batch_get_account_status", {"accounts": [state], "failedAccounts": []}, {"accountIds": [ACCT]})
    stub.add_response("list_findings", {"findings": []},
                      {"filterCriteria": {"awsAccountId": mine, "findingStatus": ANY, "findingType": ANY}})
    with stub:
        rows = patchops.inspector(context(inspector2=insp))
        patchops.inspector_reachability(context(inspector2=insp))
        stub.assert_no_pending_responses()
    assert {(r["ResourceType"], r["Critical"], r["CriticalHighCVEs"]) for r in rows} == {
        ("Lambda Function", 1, "CVE-2026-0001"), ("ECR Repository", 2, "CVE-2026-0002")}


# ---- 2: KEV catalog -----------------------------------------------------------------------------

@pytest.mark.parametrize("content", [b"cveID,dueDate\nCVE-2026-0001,\xff\xfe\n", b"cveID,dueDate\ngarbage,x\n", None])
def test_damaged_kev_catalog_is_reported_not_fatal(tmp_path, monkeypatch, content):
    path = tmp_path / "kev.csv"
    if content is not None:
        path.write_bytes(content)
    monkeypatch.setenv("CLOUDSITREP_KEV_FILE", str(path))
    kev.catalog.cache_clear()
    try:
        res = scan(inspector=[row(ResourceType="EC2 Instance", ResourceId="i-1", CriticalHighCVEs="CVE-2026-0001")])
        assert "KEV catalog unreadable" in results(res)[KEV_CHECK].not_checked
        assert results(res)[KEV_CHECK].checked == 0
        assert [e["Collector"] for e in res.errors] == ["kev"]
    finally:
        kev.catalog.cache_clear()


# ---- 3: non-compliant is not the same as missing ------------------------------------------------

def test_reboot_pending_and_rejected_are_not_called_missing():
    res = scan(ec2_instances=[ec2("i-reboot"), ec2("i-rejected")],
               patch_compliance=[patch_state("i-reboot", CriticalMissing=2, SecurityMissing=1, InstalledPendingReboot=2),
                                 patch_state("i-rejected", CriticalMissing=1, InstalledRejected=1)])
    st = {r["InstanceId"]: r["PatchStatus"] for r in status_rows(res)}
    assert st == {"i-reboot": "Reboot pending", "i-rejected": "Non-compliant"}
    got = found(res)
    assert not [k for k in got if k[0] == "Missing critical or security patches"]
    assert ("Non-compliant patches not counted as missing", "i-reboot") not in got
    assert got[("Non-compliant patches not counted as missing", "i-rejected")].severity == "High"
    why = " ".join(r["Why"] for r in fix_first_rows(res))
    assert "reboot pending" in why and "patches missing" not in why
    assert dashboard(res)["critical"] == 0


# ---- 4: what kind of node is it -----------------------------------------------------------------

def test_i_ids_are_ec2_dropped_when_gone_and_unknown_when_ec2_was_not_read():
    pc = [patch_state("i-here", PatchStatus="Compliant"), patch_state("i-gone", MissingCount=1),
          patch_state("mi-1", PatchStatus="Compliant")]
    res = scan(ec2_instances=[ec2("i-here")], patch_compliance=pc, patch_details=[patch("i-gone")])
    assert {r["InstanceId"]: r["State"] for r in status_rows(res)} == {"i-here": "running", "mi-1": "managed (non-EC2)"}
    assert missing_patch_rows(res) == []
    for res in (scan(patch_compliance=pc),
                scan(["ec2_instances", "patch_compliance"], patch_compliance=pc, errors=[
                    row(Collector="ec2_instances", Severity="error", Code="x", Message="x")])):
        st = {r["InstanceId"]: r["State"] for r in status_rows(res)}
        assert st["i-gone"] == "EC2 state unknown" and st["mi-1"] == "managed (non-EC2)"
        assert dashboard(res)["in_scope"] == 1                                  # only mi-1 counts
        assert [r["InstanceId"] for r in fix_first_rows(res)] == ["i-gone"]     # still ranked
        assert ("Missing other patches", "i-gone") in found(res)


# ---- 5: schedules -------------------------------------------------------------------------------

def test_day_and_month_names_parse():
    assert next_run("cron(0 2 ? * WED *)", NOW) == datetime(2026, 12, 23, 2, 0, tzinfo=timezone.utc)
    assert next_run("cron(0 2 1 JUL ? *)", NOW) == datetime(2027, 7, 1, 2, 0, tzinfo=timezone.utc)
    assert next_run("cron(0 2 L * ? *)", NOW) is None and next_run("cron(0 2 ? * TUE#3 *)", NOW) is None


@pytest.mark.parametrize("kind,expr", [("Maintenance window", "at(2025-01-01T00:00:00)"),
                                       ("State Manager association", "")])
def test_a_schedule_that_will_not_run_again_covers_nothing(kind, expr):
    sched = row(Type=kind, Name="s", Patching=True, Enabled=True, Schedule=expr, NextRun="",
                _runs=[{"targets": [[{"Key": "InstanceIds", "Values": ["i-1"]}]], "operation": "Install",
                        "reboot": "", "readable": True}])
    res = scan(ec2_instances=[ec2("i-1")], patch_compliance=[patch_state("i-1", MissingCount=1)],
               patch_schedules=[sched])
    (cov,) = coverage_rows(res)
    assert cov["Coverage"] == "Not scheduled" and cov["Gap"]
    assert ("Region with managed instances but no patch schedule", REGION) in found(res)


# ---- 6: partial batch failures ------------------------------------------------------------------

FAILED = {"accounts": [], "failedAccounts": [{"accountId": ACCT, "errorCode": "ACCESS_DENIED", "errorMessage": "no"}]}


def test_inspector_failed_account_is_unknown_not_off():
    for func in (patchops.inspector, patchops.inspector_reachability):
        ctx = context(inspector2=Fake(batch_get_account_status=FAILED))
        assert func(ctx) == [] and [(p["Code"], p["Severity"]) for p in ctx.problems] == [("ACCESS_DENIED", "partial")]


def monitoring(trail_status=None, inspector=FAILED):
    ctx = context(cloudtrail=Fake(describe_trails={"trailList": [{"Name": "t"}]},
                                  get_trail_status=trail_status or {"IsLogging": True}),
                  config=Fake(describe_configuration_recorder_status={"ConfigurationRecordersStatus": []}),
                  guardduty=Fake(list_detectors={"DetectorIds": []}),
                  inspector2=Fake(batch_get_account_status=inspector))
    return health.account_monitoring(ctx)[0], ctx


def test_monitoring_inspector_failure_is_unknown():
    got, ctx = monitoring()
    assert got["Inspector"] == "" and "ACCESS_DENIED" in [p["Code"] for p in ctx.problems]


def test_ecs_failures_are_noted():
    ecs = Fake(list_clusters={"clusterArns": ["a", "b"]}, describe_clusters={
        "clusters": [], "failures": [{"arn": "a", "reason": "MISSING"}, {"arn": "b", "reason": "OTHER"}]})
    ctx = context(ecs=ecs)
    operations.ecs_clusters(ctx)
    assert [(p["Code"], p["Severity"]) for p in ctx.problems] == [("MISSING", "info"), ("OTHER", "partial")]


def schedules(document, params, query_errors=None, targets=None):
    """patch_schedules with one State Manager association."""
    targets = targets or [{"Key": "InstanceIds", "Values": ["i-1"]}]
    ssm = Fake(describe_maintenance_windows={"WindowIdentities": []},
               list_associations={"Associations": [{"Name": document, "AssociationId": "a1", "Targets": targets,
                                                    "ScheduleExpression": "rate(7 days)"}]},
               describe_association={"AssociationDescription": {"Parameters": params}})
    rg, _ = stubbed("resource-groups")
    stub = Stubber(rg)
    if query_errors is not None:
        stub.add_response("list_group_resources", {"Resources": [], "QueryErrors": query_errors}, {"Group": "g"})
    ctx = context(ssm=ssm, resource_groups=rg)
    with stub:
        return software.patch_schedules(ctx), ctx


def test_resource_group_query_errors_mean_unknown():
    rows, ctx = schedules("AWS-RunPatchBaseline", {"Operation": ["Install"]},
                          [{"ErrorCode": "CLOUDFORMATION_STACK_INACTIVE", "Message": "gone"}],
                          [{"Key": "resource-groups:Name", "Values": ["g"]}])
    assert rows[0]["_runs"][0]["targets"] == [[{"Key": "resource-groups:Name", "Values": ["g"]}]]
    assert [p["Code"] for p in ctx.problems] == ["CLOUDFORMATION_STACK_INACTIVE"]


# ---- 7: support tables --------------------------------------------------------------------------

@pytest.mark.parametrize("env,rows,collector,check", [
    ("CLOUDSITREP_OS_SUPPORT_CSV", {"ec2_instances": [ec2("i-1")]}, "os_support",
     "Operating system past or near end of support"),
    ("CLOUDSITREP_LAMBDA_RUNTIMES_CSV", {"lambda_functions": [row(FunctionName="f", Runtime="python3.8")]},
     "lambda_runtimes", "Lambda runtime deprecated or ending soon")])
@pytest.mark.parametrize("content", [None, "a,b\n1,2\n"])
def test_unreadable_support_table_is_one_scan_error(tmp_path, monkeypatch, env, rows, collector, check, content):
    from cloudsitrep import lifecycle
    path = tmp_path / "t.csv"
    if content:
        path.write_text(content, encoding="utf-8")
    monkeypatch.setenv(env, str(path))
    lifecycle._csv.cache_clear()
    res = scan(**rows)
    assert results(res)[check].not_checked
    lifecycle.support_rows(res)
    assert [e["Collector"] for e in res.errors] == [collector]
    assert check in res.errors[0]["Message"]
    lifecycle._csv.cache_clear()


# ---- 8: patch documents -------------------------------------------------------------------------

def test_only_aws_patch_documents_count_and_free_text_is_not_kept():
    canary = {"Operation": ["Install"], "RebootOption": ["PRIVATE-CANARY"]}
    for name in ("FinancePatchPolicyInventory", "AWS-RunPatchBaselineCopy"):
        assert schedules(name, canary)[0] == []
    rows, _ = schedules("AWSQuickSetup-PatchPolicy-x", canary)
    assert rows[0]["RebootOption"] == "Other" and "CANARY" not in str(rows)
    rows, _ = schedules("AWS-RunPatchBaseline", {"Operation": ["PRIVATE-CANARY"]})
    assert rows[0]["Operation"] == "Other" and "CANARY" not in str(rows)
    rows, _ = schedules("AWS-InstallWindowsUpdates", {"Action": ["Install"], "AllowReboot": ["False"]})
    assert (rows[0]["Operation"], rows[0]["RebootOption"]) == ("Install", "NoReboot")


# ---- 9: overdue ---------------------------------------------------------------------------------

def test_overdue_points_use_the_oldest_urgent_patch():
    res = scan(ec2_instances=[ec2("i-1")], patch_compliance=[patch_state("i-1", MissingCount=2, CriticalMissing=1)],
               patch_details=[patch("i-1", DaysMissing=60), patch("i-1", Severity="Critical", DaysMissing=1)])
    (r,) = fix_first_rows(res)
    assert r["Score"] == 15 and "SLA" not in r["Why"]


# ---- 10: users missing from the credential report -----------------------------------------------

def test_users_missing_from_the_credential_report_are_not_checked(monkeypatch):
    made = datetime(2026, 12, 1, tzinfo=timezone.utc)
    users = [{"UserName": n, "Arn": f"arn:aws:iam::{ACCT}:user/{n}", "CreateDate": made} for n in ("ok", "new", "again")]
    monkeypatch.setattr(iam, "_auth_details", lambda ctx: {
        "UserDetailList": users, "GroupDetailList": [], "RoleDetailList": [], "Policies": []})
    monkeypatch.setattr(iam, "_credential_report", lambda ctx: {
        "ok": {"user_creation_time": "2026-12-01T00:00:00+00:00", "password_enabled": "true", "mfa_active": "true"},
        "again": {"user_creation_time": "2025-01-01T00:00:00+00:00", "password_enabled": "true",
                  "mfa_active": "false"}})
    ctx = context()
    rows = iam.iam_users(ctx)
    assert "new, again" in ctx.problems[0]["Message"]
    checks = results(scan(iam_users=[row(**r) for r in rows]))
    assert checks["IAM user with console access and no MFA"].checked == 1
    assert checks["Old or unused IAM credentials"].checked == 1
    assert checks["IAM user with console access and no MFA"].findings == 0


# ---- 11: one failure loses one item -------------------------------------------------------------

def test_one_failed_eks_describe_or_opensearch_batch_keeps_the_rest():
    def describe(name):
        return denied() if name == "bad" else {"cluster": {"version": "1.33"}}
    ctx = context(eks=Fake(list_clusters={"clusters": ["good", "bad"]}, describe_cluster=describe,
                           list_nodegroups={"nodegroups": []}))
    assert [r["ClusterName"] for r in platform.eks_clusters(ctx)] == ["good"] and ctx.problems

    def domains(DomainNames):
        return denied() if "d0" in DomainNames else {"DomainStatusList": [{"DomainName": n} for n in DomainNames]}
    ctx = context(opensearch=Fake(list_domain_names={"DomainNames": [{"DomainName": f"d{i}"} for i in range(6)]},
                                  describe_domains=domains))
    assert [r["DomainName"] for r in platform.opensearch_domains(ctx)] == ["d5"] and ctx.problems


def test_failed_patch_state_batch_and_name_lookup():
    ids = [f"i-{n:02}" for n in range(51)]

    def states(InstanceIds, **_):
        return denied() if "i-00" in InstanceIds else {"InstancePatchStates": []}
    ssm = Fake(describe_instance_information={"InstanceInformationList": [{"InstanceId": i} for i in ids]},
               describe_instance_patch_states=states, describe_instance_patches={"Patches": [{"State": "MISSING"}]},
               list_inventory_entries={"Entries": [{"Name": "x"}]})
    ctx = context(ssm=ssm, ec2=Fake(describe_instances=denied))
    rows = software.patch_compliance(ctx)
    assert rows[0]["PatchStatus"].startswith("Unknown") and rows[50]["PatchStatus"] == "Never scanned"
    st = {r["InstanceId"]: r["PatchStatus"] for r in status_rows(scan(patch_compliance=[row(**r) for r in rows]))}
    assert st["i-00"].startswith("Unknown")
    assert software.patch_details(ctx) and software.software_inventory(ctx) and ctx.problems


# ---- 12: days left ------------------------------------------------------------------------------

def test_os_support_uses_the_real_date():
    from cloudsitrep.lifecycle import SOON, SUPPORTED, support_rows
    res = scan(ec2_instances=[ec2("i-far", OSSupport="Support ends 2027-10-12"),
                              ec2("i-near", OSSupport="Support ends 2027-01-31")])
    got = {r["Resource"]: (r["Status"], r["DaysLeft"]) for r in support_rows(res, date(2026, 12, 22))}
    assert got == {"i-far": (SUPPORTED, 294), "i-near": (SOON, 40)}


# ---- 13: SQS ------------------------------------------------------------------------------------

def test_sqs_pages_unread_redrive_and_real_dead_letter_targets():
    sqs, stub = stubbed("sqs")
    base = f"https://sqs.{REGION}.amazonaws.com/{ACCT}/"
    arn = f"arn:aws:sqs:{REGION}:{ACCT}:"
    stub.add_response("list_queues", {"QueueUrls": [base + "orders", base + "parked"], "NextToken": "n"},
                      {"MaxResults": 1000})
    attrs = {"QueueUrl": ANY, "AttributeNames": ANY}
    stub.add_response("get_queue_attributes", {"Attributes": {
        "QueueArn": arn + "orders", "RedrivePolicy": '{"deadLetterTargetArn": "%sparked", "maxReceiveCount": 5}' % arn}},
        attrs)
    stub.add_response("get_queue_attributes", {"Attributes": {"QueueArn": arn + "parked"}}, attrs)
    stub.add_response("list_queues", {"QueueUrls": [base + "deadline-reminders", base + "x.fifo"]},
                      {"MaxResults": 1000, "NextToken": "n"})
    stub.add_response("get_queue_attributes", {"Attributes": {"QueueArn": arn + "deadline-reminders"}}, attrs)
    stub.add_client_error("get_queue_attributes", "AccessDenied")
    with stub:
        rows = operations.sqs_queues(context(sqs=sqs))
        stub.assert_no_pending_responses()
    assert rows[3]["DeadLetterQueue"] is None and rows[3]["Fifo"] is True
    res = scan(sqs_queues=[row(**r) for r in rows])
    check = "SQS queue without a dead-letter queue"
    assert [r for c, r in found(res) if c == check] == ["deadline-reminders"]
    assert results(res)[check].checked == 2


# ---- 14: open ports -----------------------------------------------------------------------------

def test_ranges_with_admin_ports_are_high_and_icmp_is_not_admin():
    def rule(gid, proto, ports):
        return row(GroupId=gid, Protocol=proto, Ports=ports, OpenToWorld=True, Source="0.0.0.0/0")
    res = scan(security_group_rules=[rule("sg-ssh", "tcp", "20-25"), rule("sg-rdp", "all", "3000-4000"),
                                     rule("sg-udp", "udp", "20-25"), rule("sg-ping", "icmp", "-1")])
    sev = {r: f.severity for (c, r), f in found(res).items() if c == "Security group open to the internet"}
    assert sev == {"sg-ssh": "High", "sg-rdp": "High", "sg-udp": "Medium", "sg-ping": "Medium"}
    res = scan(ec2_instances=[ec2("i-1", SecurityGroups="sg-ping")], security_group_rules=[rule("sg-ping", "icmp", "-1")],
               patch_compliance=[patch_state("i-1", MissingCount=1)])
    assert fix_first_rows(res)[0]["Score"] == 5 + 10       # missing + open (not admin)


# ---- 15: root volume ----------------------------------------------------------------------------

def test_root_volume_is_the_root_device_only():
    def disk(dev, vol):
        return {"DeviceName": dev, "Ebs": {"VolumeId": vol}}
    inst = {"InstanceId": "i-1", "RootDeviceName": "/dev/xvda", "State": {"Name": "running"},
            "BlockDeviceMappings": [disk("/dev/sdf", "vol-data"), disk("/dev/xvda", "vol-root")]}
    ctx = context(ec2=Fake(describe_instances={"Reservations": [{"Instances": [inst]}]},
                           describe_images={"Images": []}),
                  ssm=Fake(describe_instance_information={"InstanceInformationList": []}))
    (r,) = compute.ec2_instances(ctx)
    assert (r["RootVolumes"], r["OtherVolumes"]) == ("vol-root", "vol-data")


# ---- 16: two accounts, one instance ID ----------------------------------------------------------

def test_patch_status_is_joined_per_account():
    other = lambda r: {**r, "Account": OTHER}  # noqa: E731
    res = scan(ec2_instances=[ec2("i-1"), other(ec2("i-1", PublicIp="192.0.2.1"))],
               patch_compliance=[patch_state("i-1", PatchStatus="Compliant"),
                                 other(patch_state("i-1", MissingCount=1))],
               patch_details=[other(patch("i-1", KnownExploited="CVE-2026-0001", DaysMissing=90))])
    st = {r["Account"]: (r["PatchStatus"], r["KnownExploitedMissing"]) for r in status_rows(res)}
    assert st == {ACCT: ("Compliant", ""), OTHER: ("Non-compliant", 1)}
    (r,) = fix_first_rows(res)
    assert r["Account"] == OTHER and "public IP" in r["Exposure"]


# ---- 17: CloudTrail -----------------------------------------------------------------------------

def test_unread_trail_status_is_unknown_not_off():
    got, _ = monitoring(trail_status=denied)
    assert got["CloudTrailLogging"] is None
    res = scan(account_monitoring=[row(**got)])
    assert results(res)["CloudTrail not logging in region"].checked == 0
