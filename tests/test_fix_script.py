"""The Fix Script.sh generator, and the command_for batches that must cover every resource."""
from __future__ import annotations

import datetime as dt
import os
import shutil
import subprocess

import pytest

from cloudsitrep.fixscript import write_fix_script
from cloudsitrep.tickets import command_for, replacement_command

REGION = "us-east-1"
ACCT = "111122223333"


def _bash():
    exe = shutil.which("bash")
    if not exe:
        return None
    try:
        out = subprocess.run([exe, "-c", "echo ok"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    return exe if out.returncode == 0 and out.stdout.strip() == "ok" else None


BASH = _bash()
needs_bash = pytest.mark.skipif(BASH is None, reason="bash not available")


def _row(sev, check, rtype, ids, acct=ACCT, region=REGION, due="2027-01-15", command=None):
    return {"Severity": sev, "Due": due, "Check": check, "Account": acct, "Region": region,
            "Resources": len(ids), "Command": command if command is not None else command_for(check, rtype, ids, region),
            "ResourceIds": ", ".join(ids), "_ids": list(ids), "FindingIds": "f-1"}


# ---- the command_for bug: every ID of the batch must appear ----------------------------------------

@pytest.mark.parametrize("check,rtype", [
    ("Auto Scaling launches from a stale or deprecated image", "Auto Scaling group"),
    ("RDS automated backups off", "RDS DB instance"),
    ("Database without deletion protection", "RDS DB instance"),
    ("DynamoDB point-in-time recovery off", "DynamoDB table"),
    ("ECR repository without scan on push", "ECR repository"),
])
def test_command_for_covers_every_resource(check, rtype):
    ids = ["res-one", "res-two", "res-three"]
    cmd = command_for(check, rtype, ids, REGION)
    lines = [ln for ln in cmd.splitlines() if not ln.startswith("#")]
    assert len(lines) == 3
    for i in ids:
        assert sum(i in ln for ln in lines) == 1
    assert all(f"--region {REGION}" in ln for ln in lines)


# ---- the generated script --------------------------------------------------------------------------

def _rows():
    return [
        _row("High", "Instance allows IMDSv1", "EC2 instance", ["i-1", "i-2"]),
        _row("High", "Instance allows IMDSv1", "EC2 instance", ["i-9"], acct="999999999999"),
        _row("Medium", "Running instance not managed by Systems Manager", "EC2 instance", ["i-3"]),
        _row("Medium", "VPC without flow logs", "VPC", ["vpc-1"]),
        _row("Medium", "Missing critical or security patches", "EC2 instance", ["i-4"],
             command=replacement_command("eb:api-prod", REGION)),
        _row("Low", "Security group not used", "Security group", ["sg-1"]),
        _row("Low", "KMS key scheduled for deletion", "KMS key", ["key-1"]),
    ]


def _write(tmp_path, rows=None, marking="CUI"):
    p = tmp_path / "Fix Script.sh"
    write_fix_script(rows or _rows(), p, "Example - Fix Script", marking, generated="2026-12-17")
    return p


def test_script_structure(tmp_path):
    p = _write(tmp_path)
    raw = p.read_bytes()
    assert b"\r" not in raw
    text = raw.decode("utf-8")
    assert text.startswith("#!/usr/bin/env bash\n# Example - Fix Script\n# CUI\n# Generated 2026-12-17\n")
    assert "set -u" in text and "set -e" not in text
    assert text.count("\ng1() {") == 1 and "\ng7() {" in text and "GROUP_COUNT=7" in text
    # settings only when some group needs them
    assert 'SSM_INSTANCE_PROFILE=""' in text and 'FLOW_LOG_BUCKET=""' in text
    assert "CLIENT_VPN_LOG_GROUP" not in text
    assert "PARTITION" in text and 'PARTITION=""' not in text
    assert 'arn:"${PARTITION}":s3:::"${FLOW_LOG_BUCKET}"' in text
    assert 'Name="${SSM_INSTANCE_PROFILE}"' in text
    assert "G_MANUAL[5]=1" in text and "G_MANUAL[1]=0" in text
    assert "G_DEL[6]=1" in text and "G_DEL[7]=0" in text and "G_DEL[1]=0" in text
    assert "run aws ec2 modify-instance-metadata-options --instance-id i-1" in text
    assert "run aws ec2 modify-instance-metadata-options --instance-id i-2" in text
    assert "note 'only if still needed'" in text


def test_no_settings_block_when_not_needed(tmp_path):
    p = _write(tmp_path, [_row("High", "Instance allows IMDSv1", "EC2 instance", ["i-1"])], marking="")
    text = p.read_text(encoding="utf-8")
    assert "Settings" not in text and "SSM_INSTANCE_PROFILE" not in text
    assert "# CUI" not in text and text.splitlines()[2].startswith("# Generated")


def test_deterministic(tmp_path):
    a = _write(tmp_path).read_bytes()
    b = _write(tmp_path).read_bytes()
    assert a == b


# ---- bash behaviour --------------------------------------------------------------------------------

def _sh(tmp_path, script, args=(), answers="", extra_env=None, bin_dir=None):
    env = dict(os.environ)
    if bin_dir is not None:
        env["PATH"] = str(bin_dir) + os.pathsep + env["PATH"]
    env.update(extra_env or {})
    r = subprocess.run([BASH, script.name, *args], cwd=tmp_path, input=answers.encode(), capture_output=True,
                       env=env, timeout=120)       # bytes in: text mode would turn "\n" into "\r\n" on Windows
    return subprocess.CompletedProcess(r.args, r.returncode, r.stdout.decode("utf-8", "replace"),
                                       r.stderr.decode("utf-8", "replace"))


def _stub(tmp_path, account=ACCT):
    d = tmp_path / "bin"
    d.mkdir(exist_ok=True)
    stub = d / "aws"
    stub.write_bytes((
        '#!/usr/bin/env bash\n'
        'echo "$*" >> "$STUB_LOG"\n'
        'if [ "$1 $2" = "sts get-caller-identity" ]; then\n'
        f'  printf \'{account}\\tarn:aws:iam::{account}:user/x\\n\'\n'
        '  exit 0\n'
        'fi\n'
        'case "$*" in *FAILME*) echo "boom" >&2; exit 1;; esac\n'
        'exit 0\n').encode("utf-8"))
    stub.chmod(0o755)
    return d


def _calls(tmp_path):
    f = tmp_path / "calls.log"
    return f.read_text().splitlines() if f.exists() else []


@needs_bash
def test_bash_syntax(tmp_path):
    p = _write(tmp_path)
    r = subprocess.run([BASH, "-n", p.name], cwd=tmp_path, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


@needs_bash
def test_preview_prints_everything_and_runs_nothing(tmp_path):
    p = _write(tmp_path)
    bin_dir = _stub(tmp_path)
    r = _sh(tmp_path, p, bin_dir=bin_dir, extra_env={"STUB_LOG": "calls.log"})
    assert r.returncode == 0, r.stderr
    assert _calls(tmp_path) == []
    out = r.stdout
    for n in range(1, 8):
        assert f"[{n}/7]" in out
    assert "[1/7] [High] Instance allows IMDSv1" in out
    assert "account 111122223333, region us-east-1, due 2027-01-15, 2 resource(s):" in out
    assert "[6/7] [Low] Security group not used (deletes resources)" in out
    assert "(deletes resources)" not in out.split("[7/7]")[1]
    assert "Needs manual values; run it by hand." in out
    assert "set SSM_INSTANCE_PROFILE at the top of this script" in out
    assert "aws ec2 modify-instance-metadata-options --instance-id i-2" in out
    assert "Preview only: 7 check(s) shown, nothing was run" in out


@needs_bash
def test_hostile_resource_ids_stay_data(tmp_path):
    hostile = "i-$(touch x)`touch y`'\"z\nq"
    rows = [_row("High", "Instance allows IMDSv1", "EC2 instance", [hostile, "i-ok"]),
            _row("High", "Security group not used", "Security group", ["sg-$(touch x)"])]
    p = _write(tmp_path, rows)
    r = _sh(tmp_path, p)
    assert r.returncode == 0, r.stderr
    assert not (tmp_path / "x").exists() and not (tmp_path / "y").exists()
    assert "$(touch x)" in r.stdout and "`touch y`" in r.stdout
    assert "sg-$(touch x)" in r.stdout
    # and when applied, the stub receives it as a single literal argument, nothing is executed
    bin_dir = _stub(tmp_path)
    r = _sh(tmp_path, p, ["--apply"], answers="a\n", bin_dir=bin_dir, extra_env={"STUB_LOG": "calls.log"})
    assert not (tmp_path / "x").exists() and not (tmp_path / "y").exists()
    assert "i-$(touch x)`touch y`'\"z" in _calls(tmp_path)[1]       # one literal argument (its newline splits the log)
    assert "sg-$(touch x)" in "\n".join(_calls(tmp_path))


def _simple_rows():
    return [_row("High", "Instance allows IMDSv1", "EC2 instance", ["i-1", "i-2"]),
            _row("Medium", "gp2 volume (gp3 is cheaper)", "EBS volume", ["vol-1"]),
            _row("Low", "Log group never expires", "Log group", ["/aws/lg1"])]


@needs_bash
def test_apply_asks_per_check(tmp_path):
    p = _write(tmp_path, _simple_rows())
    bin_dir = _stub(tmp_path)
    r = _sh(tmp_path, p, ["--apply", "--log", "run.log"], answers="y\nn\nq\n", bin_dir=bin_dir,
            extra_env={"STUB_LOG": "calls.log"})
    assert r.returncode == 0, r.stderr
    calls = [c for c in _calls(tmp_path) if not c.startswith("sts ")]
    assert calls == [f"ec2 modify-instance-metadata-options --instance-id i-1 --http-tokens required "
                     f"--http-endpoint enabled --region {REGION}",
                     f"ec2 modify-instance-metadata-options --instance-id i-2 --http-tokens required "
                     f"--http-endpoint enabled --region {REGION}"]
    assert "Checks: 1 run, 2 skipped, 0 with failures. Commands: 2 ok, 0 failed." in r.stdout
    log = (tmp_path / "run.log").read_text()
    assert "+ aws ec2 modify-instance-metadata-options --instance-id i-1" in log


@needs_bash
def test_apply_all_and_failure_exit_code(tmp_path):
    rows = _simple_rows() + [_row("Low", "gp2 volume (gp3 is cheaper)", "EBS volume", ["vol-FAILME"], region="eu-west-1")]
    p = _write(tmp_path, rows)
    bin_dir = _stub(tmp_path)
    r = _sh(tmp_path, p, ["--apply", "--log", "run.log"], answers="a\n", bin_dir=bin_dir,
            extra_env={"STUB_LOG": "calls.log"})
    assert r.returncode == 1
    assert "1 with failures" in r.stdout and "4 ok, 1 failed" in r.stdout
    assert len([c for c in _calls(tmp_path) if not c.startswith("sts ")]) == 5


@needs_bash
def test_apply_eof_means_quit(tmp_path):
    p = _write(tmp_path, _simple_rows())
    bin_dir = _stub(tmp_path)
    r = _sh(tmp_path, p, ["--apply", "--log", "run.log"], answers="", bin_dir=bin_dir,
            extra_env={"STUB_LOG": "calls.log"})
    assert r.returncode == 0
    assert [c for c in _calls(tmp_path) if not c.startswith("sts ")] == []


@needs_bash
def test_apply_skips_other_account_manual_and_missing_settings(tmp_path):
    p = _write(tmp_path)
    bin_dir = _stub(tmp_path)
    r = _sh(tmp_path, p, ["--apply", "--log", "run.log"], answers="n\nn\nn\n", bin_dir=bin_dir,
            extra_env={"STUB_LOG": "calls.log"})
    assert r.returncode == 0, r.stderr
    assert "run with credentials for account 999999999999" in r.stdout
    assert "Skipped: set SSM_INSTANCE_PROFILE at the top of this script." in r.stdout
    assert "Skipped: set FLOW_LOG_BUCKET at the top of this script." in r.stdout
    assert "Needs manual values; run it by hand." in r.stdout
    assert [c for c in _calls(tmp_path) if not c.startswith("sts ")] == []


@needs_bash
def test_settings_filled_in_and_partition_derived(tmp_path):
    rows = [_row("Medium", "VPC without flow logs", "VPC", ["vpc-1"]),
            _row("Medium", "Running instance not managed by Systems Manager", "EC2 instance", ["i-3"])]
    p = _write(tmp_path, rows)
    text = p.read_text(encoding="utf-8").replace('FLOW_LOG_BUCKET=""', 'FLOW_LOG_BUCKET="my-logs"').replace(
        'SSM_INSTANCE_PROFILE=""', 'SSM_INSTANCE_PROFILE="ssm-prof"')
    p.write_bytes(text.encode("utf-8"))
    bin_dir = _stub(tmp_path, account=ACCT)
    r = _sh(tmp_path, p, ["--apply", "--log", "run.log"], answers="a\n", bin_dir=bin_dir,
            extra_env={"STUB_LOG": "calls.log"})
    assert r.returncode == 0, r.stderr
    calls = "\n".join(_calls(tmp_path))
    assert "--log-destination arn:aws:s3:::my-logs" in calls
    assert "--iam-instance-profile Name=ssm-prof" in calls


@needs_bash
def test_severity_and_only_filters(tmp_path):
    p = _write(tmp_path)
    r = _sh(tmp_path, p, ["--severity", "High"])
    assert r.returncode == 0
    assert "[1/7]" in r.stdout and "[2/7]" in r.stdout and "[3/7]" not in r.stdout
    assert "Preview only: 2 check(s)" in r.stdout
    r = _sh(tmp_path, p, ["--severity", "medium"])
    assert "Preview only: 5 check(s)" in r.stdout
    r = _sh(tmp_path, p, ["--only", "FLOW LOGS", "--only", "kms"])
    assert "Preview only: 2 check(s)" in r.stdout
    assert "[4/7]" in r.stdout and "[7/7]" in r.stdout
    r = _sh(tmp_path, p, ["--severity", "urgent"])
    assert r.returncode == 2
    r = _sh(tmp_path, p, ["--bogus"])
    assert r.returncode == 2
    r = _sh(tmp_path, p, ["--help"])
    assert r.returncode == 0 and "--apply" in r.stdout


# ---- the report path -------------------------------------------------------------------------------

def test_write_all_writes_the_script(tmp_path):
    from cloudsitrep.output import write_all
    from cloudsitrep.registry import select as sel
    from cloudsitrep.runner import ScanResult
    started = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)
    ec2 = [{"Account": "123456789012", "Region": REGION, "InstanceId": "i-1", "Name": "web1", "State": "running",
            "InstanceType": "t3.small", "SSMAgent": "Online"}]
    pc = [{"Account": "123456789012", "Region": REGION, "InstanceId": "i-1", "InstanceName": "web1",
           "PatchStatus": "Non-compliant", "MissingCount": 1, "FailedCount": 0, "CriticalMissing": 1,
           "SecurityMissing": 1, "LastOperation": "Scan", "LastOperationEnd": started}]
    pd = [{"Account": "123456789012", "Region": REGION, "InstanceId": "i-1", "InstanceName": "web1",
           "State": "Missing", "Title": "openssl-3.0.7-27", "KBId": "openssl-3.0.7-27",
           "Classification": "Security", "Severity": "Critical", "CVEs": "CVE-2026-0001"}]
    res = ScanResult("123456789012", "aws", "arn:aws:iam::123456789012:user/jdoe", [REGION], started=started,
                     finished=started, rows={"ec2_instances": ec2, "patch_compliance": pc, "patch_details": pd},
                     collectors=sel(["ec2_instances", "patch_compliance", "patch_details"]))
    res.marking = "CUI"
    out = write_all(res, tmp_path / "o", ["xlsx"], "T")
    script = next(p for p in out if p.name.endswith("Fix Script.sh"))
    text = script.read_text(encoding="utf-8")
    assert text.startswith("#!/usr/bin/env bash") and "# CUI" in text
    assert "AWS-RunPatchBaseline" in text and "Values=i-1" in text
    assert any(p.name.endswith("Fix Commands.txt") for p in out)
    from openpyxl import load_workbook
    wb = load_workbook(next(p for p in out if p.suffix == ".xlsx"))
    note = " ".join(str(c.value) for r in wb["Fix Commands"].iter_rows() for c in r if c.value)
    assert "Fix Script.sh" in note


def test_fix_files_carry_no_tool_name(tmp_path):
    """The .txt and .sh go in the zip that is handed on: no tool branding, like the workbook."""
    from cloudsitrep.tickets import write_fix_commands_txt
    rows = _rows()
    txt = write_fix_commands_txt(rows, tmp_path / "f.txt", "Prod - AWS Situation Report - Fix Commands")
    sh = write_fix_script(rows, tmp_path / "f.sh", "Prod - AWS Situation Report - Fix Script", marking="CUI")
    for p in (txt, sh):
        text = p.read_text(encoding="utf-8").lower()
        assert "sitrep" not in text and "cloudcensus" not in text, p.name
