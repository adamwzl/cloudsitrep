"""Safer fix commands, cost totals and ticket files (review items 1-24). No AWS calls; nothing is executed."""
import csv
import datetime as dt
import re
import shutil
import subprocess

import boto3
import pytest
from botocore.stub import Stubber

from cloudsitrep import fixrisk, tickets
from cloudsitrep.collectors import cost as ccost
from cloudsitrep.collectors import zombie as z
from cloudsitrep.cost import cost_summary, savings_rows, by_service_rows
from cloudsitrep.morechecks import replaced_by
from cloudsitrep.opschecks import OpsFinding, run_ops_checks
from cloudsitrep.registry import select
from cloudsitrep.runner import ScanResult

REGION, GOV = "us-east-1", "us-gov-west-1"       # generation moves are priced in GovCloud only
A, B = "123456789012", "210987654321"
NOW = dt.datetime.now(dt.timezone.utc)
ASG = {"aws:autoscaling:groupName": "web"}


def _res(rows=None, accounts=None, account=A, **kw):
    rows = rows or {}
    res = ScanResult(account, "aws", "arn", [REGION], started=NOW, finished=NOW, rows=rows,
                     collectors=select(list(rows)) if rows else [], **kw)
    res.accounts = accounts or []
    return res


def _inst(iid="i-0a1", tags=None, **kw):
    return {"Account": A, "Region": REGION, "InstanceId": iid, "Name": "n", "State": "running",
            "InstanceType": "m4.large", "Platform": "Linux/UNIX", "_tags": tags or {}, **kw}


def _finding(check, rtype="EC2 Instance", rid="i-0a1", sev="High", cat="Patching", **kw):
    return OpsFinding(A, cat, sev, check, rtype, rid, "n", REGION, "d", "a", **kw)


def _enrich(findings, res=None):
    tickets.enrich_findings(res or _res(), findings)
    return findings


def _live(cmd):
    """The lines a paste would run."""
    return [ln for ln in cmd.split("\n") if ln.strip() and not ln.lstrip().startswith("#")]


def _co(rid="i-0a1", **kw):
    return {"Account": A, "Region": REGION, "Finding": "OVER_PROVISIONED", "ResourceType": "EC2 Instance",
            "ResourceId": rid, "Current": "m5.xlarge", "Recommended": "m5.large", "MonthlySavings": 10.0, **kw}


def _fix_of(res, rid):
    return next(r for r in savings_rows(res) if r["ResourceId"] == rid)["Fix"]


ZOMBIE = "EC2 instance idle for 30 days (zombie)"
PATCH = "Missing critical or security patches"


# 1
def test_resize_is_one_gated_line():
    fix = _fix_of(_res({"compute_optimizer": [_co()]}), "i-0a1")
    (line,) = _live(fix)
    steps = line.split(" && ")
    assert [s.split()[2] for s in steps] == ["stop-instances", "wait", "modify-instance-attribute", "start-instances"]
    assert all("i-0a1" in s and f"--region {REGION}" in s for s in steps)
    assert "already stopped" in fix and "old type (m5.xlarge)" in fix


def test_generation_move_is_one_gated_line():
    res = _res({"ec2_instances": [_inst(_ena=False, Region=GOV)]})
    (line,) = _live(_fix_of(res, "i-0a1"))
    assert line.count(" && ") == 4 and "--ena-support" in line


# 2
def test_delete_and_terminate_are_commented_step_two():
    stopped = _inst("i-0b2", State="stopped", StoppedSince="2025-01-01", _delete_on_termination=["vol-2"])
    res = _res({"ec2_instances": [stopped], "ebs_volumes": [
        {"Account": A, "Region": REGION, "VolumeId": "vol-1", "SizeGiB": 10, "VolumeType": "gp3", "State": "available"},
        {"Account": A, "Region": REGION, "VolumeId": "vol-2", "SizeGiB": 10, "VolumeType": "gp3", "State": "in-use",
         "AttachedTo": "i-0b2"}]})
    for rid, first, second in (("vol-1", "create-snapshot", "delete-volume"),
                               ("i-0b2", "create-image", "terminate-instances")):
        fix = _fix_of(res, rid)
        (line,) = _live(fix)
        assert first in line
        assert "# step 2, only after" in fix and "checked it" in fix and f"# aws ec2 {second}" in fix


# 3
def test_load_balancer_without_targets_is_not_deleted_or_counted():
    res = _res({"load_balancers": [{"Account": A, "Region": REGION, "Name": "lb", "Type": "application",
                                    "TargetGroups": 0, "HealthyTargets": "0/0", "_arn": "arn:aws:lb"}]})
    (r,) = savings_rows(res)
    assert r["Fix"] == "" and r["MonthlySavings"] == 0 and not r["DeleteCandidate"]
    assert "check listeners and traffic" in r["Why"]
    assert cost_summary(res)["savings"] == 0


# 4
def test_no_stop_or_resize_for_auto_scaling_members():
    res = _res({"ec2_instances": [_inst(tags=ASG)]})
    f, = _enrich([_finding(ZOMBIE, cat="Cost")], res)
    assert f.fix == "" and "Auto Scaling group web" in f.action
    for res in (_res({"ec2_instances": [_inst(tags=ASG)], "compute_optimizer": [_co()]}),
                _res({"compute_optimizer": [_co(_replaced_by="asg:web")]}),        # cost-only scan
                _res({"ec2_instances": [_inst(tags=ASG, Region=GOV)]})):
        fix = _fix_of(res, "i-0a1")
        assert not _live(fix) and "Auto Scaling group web" in fix


def test_cost_only_scan_still_knows_the_group():
    start, end = z.window(NOW)
    inst = {"InstanceId": "i-0a1", "LaunchTime": NOW - dt.timedelta(days=90),
            "Tags": [{"Key": "aws:autoscaling:groupName", "Value": "web"}]}
    days = {(end - dt.timedelta(days=n)).date(): 1.0 for n in range(1, 31)}
    row = z.judge(inst, {p: dict(days) for p in "cmio"}, NOW, REGION)
    assert row["_replaced_by"] == "asg:web"
    f, = _enrich([_finding(ZOMBIE, cat="Cost")], _res({"zombie_instances": [{"Account": A, **row}]}))
    assert f.fix == ""


# 5
def test_instance_refresh_only_where_an_image_fixes_it_and_once_per_group():
    fs = [_finding(c, rid=i, replaced_by="asg:web") for c, i in (
        (PATCH, "i-1"), ("Missing other patches", "i-2"), ("Never scanned by Patch Manager", "i-1"),
        ("SSM agent out of date", "i-1"), ("Patched but reboot pending", "i-1"),
        ("Running instance not managed by Systems Manager", "i-1"))]
    fs.append(_finding("Auto Scaling launches from a stale or deprecated image", "Auto Scaling group", "web"))
    _enrich(fs)
    for f in fs[2:6]:
        assert "instance-refresh" not in f.fix
    rows = tickets.fix_command_rows(fs)
    refresh = [r for r in rows if "start-instance-refresh" in r["_raw"]]
    assert len(refresh) == 1 and PATCH in refresh[0]["Check"] and "Missing other patches" in refresh[0]["Check"]
    assert refresh[0]["Risk"] == "Review first"


def test_beanstalk_alternative_is_commented():
    cmd = tickets.replacement_command("eb:api", REGION)
    assert len(_live(cmd)) == 1 and "# aws elasticbeanstalk update-environment" in cmd


# 6
def test_imdsv2_leaves_the_endpoint_alone():
    cmd = tickets.command_for("Instance allows IMDSv1", "EC2 Instance", ["i-1"], REGION)
    assert "--http-endpoint" not in cmd
    assert "--http-endpoint" not in fixrisk.notes_for("Instance allows IMDSv1", cmd)["undo"]
    for extra in ({"State": "terminated"}, {"_imds_endpoint": "disabled"}):
        f, = _enrich([_finding("Instance allows IMDSv1", cat="Security")], _res({"ec2_instances": [_inst(**extra)]}))
        assert f.fix == ""


def test_collector_records_endpoint_and_delete_on_termination():
    from cloudsitrep.collectors import compute
    src = compute.__file__
    with open(src, encoding="utf-8") as fh:
        text = fh.read()
    assert '"_imds_endpoint"' in text and 'get("DeleteOnTermination")' in text


# 7
def test_rds_cluster_uses_the_cluster_command():
    check = "Database without deletion protection"
    assert tickets.command_for(check, "RDS Cluster", ["orders"], REGION) == (
        f"aws rds modify-db-cluster --db-cluster-identifier orders --deletion-protection --region {REGION}")
    assert "modify-db-instance --db-instance-identifier orders" in tickets.command_for(
        check, "RDS Instance", ["orders"], REGION)


# 8
def test_missing_network_is_not_idle():
    _, end = z.window(NOW)
    days = [(end - dt.timedelta(days=n)).date() for n in range(1, 31)]
    inst = {"InstanceId": "i-0a1", "LaunchTime": NOW - dt.timedelta(days=40)}
    series = {"c": {d: 1.0 for d in days}, "m": {d: 2.0 for d in days}, "i": {}, "o": {}, "r": {}, "w": {}}
    row = z.judge(inst, series, NOW, REGION)
    assert row["Verdict"] == "Not enough data" and row["DaysWithData30"] == 0
    series["i"] = {d: 1.0 for d in days}                       # NetworkOut still missing
    assert z.judge(inst, series, NOW, REGION)["Level"] == ""


class _CW:
    """get_metric_data answering with one status for one query id."""
    def __init__(self, bad_id, state):
        self.bad_id, self.state = bad_id, state

    def can_paginate(self, name):
        return False

    def get_metric_data(self, **kw):
        return {"MetricDataResults": [
            {"Id": q["Id"], "Timestamps": [], "Values": [],
             "StatusCode": self.state if q["Id"] == self.bad_id else "Complete"} for q in kw["MetricDataQueries"]]}


def test_incomplete_metrics_are_reported(monkeypatch):
    from cloudsitrep.collectors import diskspace
    for mod in (z, diskspace):
        monkeypatch.setattr(mod, "paginate", lambda client, op, key, **kw: client.get_metric_data(**kw)[key])
    got = z.fetch_batch(_CW("i0", "Forbidden"), ["i-1"], NOW, NOW)
    assert got["i-1"]["bad"] == [("NetworkIn", "Forbidden")]
    bad: list = []
    diskspace.fetch_latest(_CW("q0", "InternalError"), [{"Id": "q0"}], NOW, NOW, bad)
    assert bad == [("q0", "InternalError")]


# 9
def test_only_ec2_ids_are_rebooted():
    cmd = tickets.command_for("Patched but reboot pending", "EC2 Instance", ["i-1", "mi-0abc"], REGION)
    assert _live(cmd) == [f"aws ec2 reboot-instances --instance-ids i-1 --region {REGION}"]
    assert "mi-0abc is a hybrid" in cmd
    only = tickets.command_for("Patched but reboot pending", "EC2 Instance", ["mi-0abc"], REGION)
    assert only and not _live(only)


# 10
def test_rds_backups_wait_for_the_maintenance_window():
    cmd = tickets.command_for("RDS automated backups off", "RDS Instance", ["db"], REGION)
    assert all("--apply-immediately" not in ln for ln in _live(cmd))
    assert "every other pending change" in cmd
    n = fixrisk.notes_for("RDS automated backups off", cmd)
    assert "maintenance window" in n["impact"] and "other pending change" in n["before"]


# 11
def test_gp2_performance_claim_depends_on_size():
    def why(size):
        res = _res({"ebs_volumes": [{"Account": A, "Region": REGION, "VolumeId": "vol-1", "SizeGiB": size,
                                     "VolumeType": "gp2", "State": "in-use"}]})
        return savings_rows(res)[0]["Why"]
    assert "same baseline performance" in why(100)
    assert "same baseline performance" not in why(334) and "250 MiB/s" in why(334)


# 12
def test_undo_lines_and_advice_carry_the_region():
    for check, rtype in (("DynamoDB point-in-time recovery off", "DynamoDB Table"), (ZOMBIE, "EC2 Instance"),
                         ("VPC without flow logs", "VPC"), ("Instance allows IMDSv1", "EC2 Instance"),
                         ("KMS key scheduled for deletion", "KMS Key"),
                         ("Client VPN endpoint without connection logging", "Client VPN Endpoint"),
                         ("Security Hub not enabled in region", "Region")):
        undo = fixrisk.notes_for(check, tickets.command_for(check, rtype, ["x"], "eu-west-1"))["undo"]
        assert "--region eu-west-1" in undo, check
    undo = fixrisk.notes_for("x", tickets.replacement_command("asg:web", "eu-west-1"))["undo"]
    assert "--region eu-west-1" in undo
    res = _res({"redshift_clusters": [{"Account": A, "Region": REGION, "ClusterIdentifier": "rs", "Encrypted": False,
                                       "PubliclyAccessible": True, "SnapshotRetentionDays": 0}],
                "network_firewalls": [{"Account": A, "Region": REGION, "FirewallName": "fw", "DeleteProtection": False}],
                "emr_clusters": [{"Account": A, "Region": REGION, "ClusterId": "j-1", "State": "WAITING",
                                  "DaysRunning": 30, "IdleTimeoutSeconds": "none"}],
                "pending_maintenance": [{"Account": A, "Region": REGION, "Service": "RDS", "_arn": "arn:aws:rds:x",
                                         "Action": "system-update", "Resource": "db"}]})
    actions = [f.action for f in run_ops_checks(res)[0]]
    text = " ".join(actions)
    commands = [m for a in actions for m in re.findall(r"aws [a-z0-9-]+ [a-z-]+ .*", a)]
    assert len(commands) == 6
    assert all(f"--region {REGION}" in c for c in commands), commands
    assert "--cluster-identifier rs" in text and "--firewall-name fw" in text and "--cluster-id j-1" in text


# 13
def test_security_group_not_called_unused_when_interfaces_unread():
    rows = {"security_group_rules": [{"Account": A, "Region": REGION, "GroupId": "sg-1", "GroupName": "g",
                                      "Direction": "", "Source": "(no rules)"}], "network_interfaces": []}
    assert any(f.check == "Security group not used" for f in run_ops_checks(_res(dict(rows)))[0])
    res = _res(dict(rows))
    res.errors = [{"Account": A, "Region": REGION, "Collector": "network_interfaces", "Severity": "error"}]
    assert not any(f.check == "Security group not used" for f in run_ops_checks(res)[0])


# 14
@pytest.mark.parametrize("ports,exact", [("22", True), ("0-1024", False)])
def test_revoke_example_only_for_the_exact_rule(ports, exact):
    res = _res({"ec2_instances": [_inst(SecurityGroups="sg-9")],
                "inspector_reachability": [{"Account": A, "Region": REGION, "InstanceId": "i-0a1", "Ports": ports,
                                            "Protocol": "TCP", "ReachableFrom": "Internet"}],
                "security_group_rules": [{"Account": A, "Region": REGION, "GroupId": "sg-9", "Direction": "Inbound",
                                          "Protocol": "tcp", "Ports": ports, "Source": "0.0.0.0/0"}]})
    f, = [f for f in run_ops_checks(res)[0] if f.check.startswith("Instance ports reachable")]
    assert ("revoke-security-group-ingress --group-id sg-9 --protocol tcp --port 22" in f.action) is exact
    if not exact:
        assert "sg-9 allows tcp ports 0-1024" in f.action and "revoke" not in f.action


# 15
def test_forecasts_are_summed_per_account():
    svc = [{"Account": a, "Service": "EC2", "LastMonth": lm, "MonthToDate": 1.0, "Currency": "USD",
            "LastMonthPeriod": "Nov"} for a, lm in ((A, 900.0), (B, 150.0))]
    fc = [{"Account": a, "Period": "Next month", "Forecast": v, "Low": v - 1, "High": v + 1}
          for a, v in ((A, 1000.0), (B, 200.0))]
    c = cost_summary(_res({"cost_by_service": svc, "cost_forecast": fc}))
    assert c["forecast_next_month"] == c["baseline"] == 1200.0
    assert (c["next_low"], c["next_high"]) == (1198.0, 1202.0) and "per-account" in c["range_label"]
    c = cost_summary(_res({"cost_by_service": svc, "cost_forecast": fc[:1]}))
    assert c["baseline"] == 1150.0 and B in c["baseline_basis"] and "last month" in c["baseline_basis"]
    assert c["next_low"] is None
    assert [r["Account"] for r in by_service_rows(_res({"cost_by_service": svc}))] == [A, B]


# 16
def test_same_name_in_two_accounts_is_two_savings():
    fn = {"ResourceType": "Lambda function", "ResourceId": "worker", "Recommended": "128 MB"}
    res = _res({"compute_optimizer": [_co(**fn), _co(Account=B, **fn), _co(Region="us-west-2", **fn)],
                "cost_optimization_hub": [
                    {"Account": A, "Region": REGION, "ResourceType": "EbsVolume", "ResourceId": "", "Action": "Delete",
                     "RecommendationId": r, "MonthlySavings": 1.0} for r in ("r1", "r2")]})
    assert len(savings_rows(res)) == 5


# 17 and 19
class _Ctx:
    def __init__(self, fips=None, aws_fips=False):
        self.partition, self.account, self.fips = "aws", A, fips
        self.aws = type("Aws", (), {"fips": aws_fips})()
        self.notes, self.ce = [], boto3.client("ce", region_name=REGION)

    def client(self, service):
        return self.ce

    def note(self, code, message, severity="partial"):
        self.notes.append(code)


@pytest.mark.parametrize("today", [dt.date(2026, 12, 22), dt.date(2026, 12, 31)])
def test_forecast_starts_today(monkeypatch, today):
    monkeypatch.setattr(ccost, "_today", lambda: today)
    ctx = _Ctx()
    months = [{"TimePeriod": {"Start": s, "End": e}, "MeanValue": v} for s, e, v in (
        (today.isoformat(), "2027-01-01", "70"), ("2027-01-01", "2027-02-01", "130"))]
    with Stubber(ctx.ce) as st:
        st.add_response("get_cost_forecast", {"Total": {"Amount": "200", "Unit": "USD"},
                                              "ForecastResultsByTime": months},
                        {"TimePeriod": {"Start": today.isoformat(), "End": "2027-02-01"}, "Metric": "UNBLENDED_COST",
                         "Granularity": "MONTHLY", "PredictionIntervalLevel": 80,
                         "Filter": {"Dimensions": {"Key": "LINKED_ACCOUNT", "Values": [A]}}})
        rows = ccost.cost_forecast(ctx)
    assert [(r["Period"], r["Forecast"], r["End"]) for r in rows] == [
        ("Rest of this month", 70.0, "2026-12-31"), ("Next month", 130.0, "2027-01-31")]


def test_month_to_date_label_ends_yesterday(monkeypatch):
    monkeypatch.setattr(ccost, "_today", lambda: dt.date(2026, 12, 22))
    ctx = _Ctx()
    page = {"ResultsByTime": [{"Groups": [{"Keys": ["S3"], "Metrics": {"UnblendedCost": {"Amount": "1"}}}]}]}
    with Stubber(ctx.ce) as st:
        st.add_response("get_cost_and_usage", page)
        st.add_response("get_cost_and_usage", page)
        rows = ccost.cost_by_service(ctx)
    assert rows[0]["MonthToDatePeriod"] == "01 Dec - 21 Dec 2026"


def test_fips_uses_the_effective_setting():
    assert ccost._not_commercial(_Ctx(aws_fips=True), "Cost Explorer")
    assert not ccost._not_commercial(_Ctx(fips=False, aws_fips=True), "Cost Explorer")


# 18
def test_stopped_storage_counts_only_what_termination_deletes_and_once():
    stopped = _inst(State="stopped", StoppedSince="2025-01-01", _delete_on_termination=["vol-root", "vol-hub"])
    vols = [{"Account": A, "Region": REGION, "VolumeId": v, "SizeGiB": 100, "VolumeType": t, "State": "in-use",
             "AttachedTo": "i-0a1"} for v, t in (("vol-root", "gp2"), ("vol-kept", "gp2"), ("vol-hub", "gp3"))]
    res = _res({"ec2_instances": [stopped], "ebs_volumes": vols, "cost_optimization_hub": [
        {"Account": A, "Region": REGION, "Action": "Delete", "ResourceType": "EbsVolume", "ResourceId": "vol-hub",
         "MonthlySavings": 8.0}]})
    by = {r["ResourceId"]: r["MonthlySavings"] for r in savings_rows(res)}
    assert by["vol-root"] == 2.0 and by["i-0a1"] == 8.0      # 10.00 for the root volume, less its gp3 saving
    assert by["vol-hub"] == 8.0 and sum(by.values()) == 20.0  # plus vol-kept's 2.00


# 20
def test_ticket_files_when_everything_is_resolved(tmp_path, monkeypatch):
    from cloudsitrep import history
    from cloudsitrep.output import write_all
    monkeypatch.setattr(history, "changes", lambda *a, **k: {"resolved": [
        {"account": A, "check": PATCH, "resource": "i-1", "region": REGION, "severity": "High"}]})
    monkeypatch.setattr(history, "save", lambda *a, **k: None)
    res = _res({})
    out = write_all(res, tmp_path, ["json"], "T")
    assert not res.extras["ops"][0]
    tdir = next(p for p in out if p.name.endswith("Tickets"))
    rows = list(csv.DictReader(open(next(tdir.glob("*ServiceNow*.csv")), encoding="utf-8")))
    assert [r["cloudsitrep_status"] for r in rows] == ["Group", "Resolved"]


# 21
def test_each_batch_has_its_own_ids_severity_and_due():
    fs = [_finding(PATCH, rid=f"i-{n:03d}", sev="High" if n == 0 else "Low") for n in range(51)]
    for n, f in enumerate(fs):
        f.fix, f.finding_id, f.due = "x", f"CS-{n:010d}", "2027-01-01" if n == 0 else "2027-06-01"
    big, last = sorted(tickets.fix_command_rows(fs), key=lambda r: -r["Resources"])
    assert (last["Severity"], last["Due"], last["FindingIds"]) == ("Low", "2027-06-01", "CS-0000000050")
    assert big["Severity"] == "High"
    cut = tickets._cut([f"CS-{n:010d}" for n in range(500)])
    assert len(cut) <= 2000 and all(len(x) == 13 for x in cut.split(", "))


# 22
def test_jira_export_found_in_the_output_folder(tmp_path, monkeypatch):
    monkeypatch.delenv("CLOUDSITREP_JIRA_ISSUES", raising=False)
    (tmp_path / "jira-issues.csv").write_text("Issue key,Labels\n", encoding="utf-8")
    res = _res()
    res.extras["output_root"] = str(tmp_path)
    assert tickets.jira_issue_file(res) == tmp_path / "jira-issues.csv"


def test_output_root_is_set_but_not_saved_with_the_scan(tmp_path, monkeypatch):
    from cloudsitrep import cli, scandata
    seen = {}
    monkeypatch.setattr(cli, "write_all", lambda r, *a, **k: seen.update(r.extras) or [])
    monkeypatch.setattr(cli, "save_export_data", lambda *a, **k: None)
    res = _res()
    cli.finish_scan(res, tmp_path, ["json"], zip_output=False, quiet=True)
    assert seen["output_root"] == str(tmp_path)
    assert "output_root" not in scandata.KEEP_EXTRAS


# 23
def test_jira_needs_labels_and_reports_duplicates(tmp_path):
    fid = "CS-1234567890"
    p = tmp_path / "e.csv"
    p.write_text(f"Issue key,Summary\nOPS-42,patches: {fid}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Labels"):
        tickets.read_jira_export(p)
    assert tickets.read_jira_epics(p) == {}
    p.write_text(f"Issue key,Labels\nOPS-1,{fid}\nOPS-2,{fid}\n", encoding="utf-8")
    dups: dict = {}
    assert tickets.read_jira_export(p, dups)[fid]["key"] == "OPS-1" and dups == {fid: ["OPS-1", "OPS-2"]}
    res = _res()
    res.extras["output_root"] = str(tmp_path)
    p.rename(tmp_path / "jira-issues.csv")
    howto = tickets.write_jira(res, [], [], tmp_path, "b")[2].read_text(encoding="utf-8")
    assert "DUPLICATE LABELS" in howto and "OPS-2" in howto


# 24
def test_unnamed_fleets_get_their_own_parent():
    a = tickets.group_info(_res(accounts=[A, B], account="2 accounts"), [])
    b = tickets.group_info(_res(accounts=[A, "999999999999"], account="2 accounts"), [])
    same = tickets.group_info(_res(accounts=[B, A], account="2 accounts"), [])
    assert a["name"] == b["name"] == "2 accounts" and a["id"] != b["id"] and a["id"] == same["id"]
    assert tickets.group_info(_res(accounts=[A, B]), [], "PROD")["id"] == tickets.group_id("PROD")


# ---- sweep: every check that yields a command --------------------------------------------------------

SWEEP = [(c, "EC2 Instance") for c in (*tickets._PATCH_INSTALL, *tickets._INSPECTOR_PATCH)] + [
    (f"Critical or security patch missing over 30 days", "EC2 Instance"),
    ("Never scanned by Patch Manager", "EC2 Instance"), ("Patched but reboot pending", "EC2 Instance"),
    (ZOMBIE, "EC2 Instance"), ("SSM agent out of date", "EC2 Instance"),
    ("Running instance not managed by Systems Manager", "EC2 Instance"), ("Instance allows IMDSv1", "EC2 Instance"),
    ("Auto Scaling launches from a stale or deprecated image", "Auto Scaling group"),
    ("RDS automated backups off", "RDS Instance"), ("Database without deletion protection", "RDS Instance"),
    ("Database without deletion protection", "RDS Cluster"),
    ("DynamoDB point-in-time recovery off", "DynamoDB Table"), ("gp2 volume (gp3 is cheaper)", "EBS Volume"),
    ("Elastic Beanstalk environment without managed platform updates", "Beanstalk Environment"),
    ("Log group never expires (1 GB or more)", "Log Group"), ("Unattached network interface", "Network Interface"),
    ("Security group not used", "Security Group"), ("KMS key scheduled for deletion", "KMS Key"),
    ("VPC without flow logs", "VPC"), ("Network Firewall without delete protection", "Network Firewall"),
    ("Client VPN endpoint without connection logging", "Client VPN Endpoint"),
    ("Security Hub not enabled in region", "Region"), ("No IAM Access Analyzer in region", "Region"),
    ("ECR repository without scan on push", "ECR repository")]
_DESTRUCTIVE = re.compile(r"\baws \S+ (delete|terminate|deregister)-")


def _bash():
    exe = shutil.which("bash")
    if not exe:
        return None
    try:
        out = subprocess.run([exe, "-c", "echo ok"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    return exe if out.stdout.strip() == "ok" else None


def test_sweep_of_every_command(tmp_path):
    blocks = [tickets.command_for(c, t, ["i-1"], REGION) for c, t in SWEEP]
    assert all(blocks)
    blocks += [tickets.replacement_command(rb, REGION) for rb in ("asg:web", "eb:api")]
    stopped = _inst("i-0b2", State="stopped", StoppedSince="2025-01-01", _delete_on_termination=["vol-2"])
    res = _res({"ec2_instances": [_inst(_ena=False, Region=GOV), stopped],
                "compute_optimizer": [_co("i-0c3"), _co("fn", ResourceType="Lambda function", Recommended="128 MB")],
                "ebs_volumes": [
                    {"Account": A, "Region": REGION, "VolumeId": v, "SizeGiB": 500, "VolumeType": t, "State": s,
                     "AttachedTo": at} for v, t, s, at in (("vol-1", "gp3", "available", ""),
                                                            ("vol-2", "gp2", "in-use", "i-0b2"))],
                "elastic_ips": [{"Account": A, "Region": REGION, "PublicIp": "3.3.3.3", "AllocationId": "eipalloc-1"}],
                "ebs_snapshots": [{"Account": A, "Region": REGION, "SnapshotId": "snap-1", "SizeGiB": 1,
                                   "StartTime": "2020-01-01"}]})
    fixes = [r["Fix"] for r in savings_rows(res) if r["Fix"]]
    assert len(fixes) == 8
    for block in blocks + fixes:
        lines = _live(block)
        for n, line in enumerate(lines):
            for cmd in line.split(" && "):
                assert f"--region {REGION}" in cmd or f"--region {GOV}" in cmd, cmd
            if _DESTRUCTIVE.search(line):
                assert all(_DESTRUCTIVE.search(earlier) for earlier in lines[:n]), block
    bash = _bash()
    if bash:
        (tmp_path / "all.sh").write_text("\n".join(blocks + fixes) + "\n", encoding="utf-8", newline="\n")
        r = subprocess.run([bash, "-n", "all.sh"], cwd=tmp_path, capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
