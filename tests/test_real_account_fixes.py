"""Fix commands that can't work are left out (found on a real account scan, 12.2026)."""
import datetime as dt

from cloudsitrep.opschecks import OpsFinding
from cloudsitrep.registry import select
from cloudsitrep.runner import ScanResult
from cloudsitrep.tickets import command_for, enrich_findings, fix_command_rows

NOW = dt.datetime(2026, 12, 18, 3, 15, tzinfo=dt.timezone.utc)
ACCT, REGION = "123456789012", "us-east-1"
KEV = "Inspector: known-exploited CVE (CISA KEV) present"
UNMANAGED = "Running instance not managed by Systems Manager"


def _res(ec2=(), managed=(), errors=()):
    rows = {"ec2_instances": [dict(Account=ACCT, Region=REGION, **e) for e in ec2],
            "patch_compliance": [dict(Account=ACCT, Region=REGION, **m) for m in managed]}
    res = ScanResult(ACCT, "aws", f"arn:aws:iam::{ACCT}:user/x", [REGION], started=NOW, finished=NOW,
                     rows=rows, collectors=select(["ec2_instances", "patch_compliance"]))
    res.errors.extend(errors)
    return res


def _f(check, rid, sev="High"):
    return OpsFinding(ACCT, "Patching", sev, check, "EC2 Instance", rid, "n", REGION, "d", "do it")


def test_patch_command_only_for_running_managed_instances():
    res = _res(ec2=[{"InstanceId": "i-run", "State": "running"}, {"InstanceId": "i-stop", "State": "stopped"},
                    {"InstanceId": "i-unmanaged", "State": "running"}, {"InstanceId": "i-lost", "State": "running"}],
               managed=[{"InstanceId": "i-run", "SSMAgent": "Online"}, {"InstanceId": "i-stop", "SSMAgent": "Online"},
                        {"InstanceId": "i-lost", "SSMAgent": "ConnectionLost"}])
    fs = [_f(KEV, i) for i in ("i-run", "i-stop", "i-unmanaged", "i-lost")]
    enrich_findings(res, fs)
    assert {f.resource: bool(f.fix) for f in fs} == {"i-run": True, "i-stop": False, "i-unmanaged": False, "i-lost": False}
    (row,) = fix_command_rows(fs)
    assert row["_ids"] == ["i-run"] and "Values=i-run " in row["Command"]


def test_patch_command_kept_when_ssm_data_unread():
    """Couldn't read Systems Manager in that region: don't guess the instance is unmanaged."""
    res = _res(ec2=[{"InstanceId": "i-a", "State": "running"}],
               errors=[{"Collector": "patch_compliance", "Account": ACCT, "Region": REGION, "Severity": "error"}])
    (f,) = fs = [_f("Missing critical or security patches", "i-a")]
    enrich_findings(res, fs)
    assert "send-command" in f.fix


def test_instance_profile_attach_only_without_a_profile():
    res = _res(ec2=[{"InstanceId": "i-none", "State": "running", "IamInstanceProfile": ""},
                    {"InstanceId": "i-has", "State": "running", "IamInstanceProfile": "AmazonSSMRoleForInstancesQuickSetup"}])
    fs = [_f(UNMANAGED, "i-none"), _f(UNMANAGED, "i-has")]
    enrich_findings(res, fs)
    assert "associate-iam-instance-profile" in fs[0].fix and fs[1].fix == ""
    (row,) = fix_command_rows(fs)
    assert row["_ids"] == ["i-none"]


def test_only_red_zombies_get_a_stop_command():
    assert "stop-instances" in command_for("EC2 instance idle for 30 days (zombie)", "EC2 Instance", ["i-1"], REGION)
    assert command_for("EC2 instance with low utilization (zombie)", "EC2 Instance", ["i-1"], REGION) == ""


def test_poam_does_not_offer_a_command_that_was_left_out():
    from cloudsitrep.poam import poam_rows
    res = _res(ec2=[{"InstanceId": "i-stop", "State": "stopped"}], managed=[])
    fs = [_f(KEV, "i-stop")]
    enrich_findings(res, fs)
    (row,) = poam_rows(res, fs)
    assert not row["Fix Available"].startswith("Fix command")
