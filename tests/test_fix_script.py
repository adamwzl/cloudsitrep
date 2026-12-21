"""The Fix Script generators (Low Risk and Review First), and the command_for batches that must cover every resource."""
from __future__ import annotations

import datetime as dt
import os
import shlex
import shutil
import subprocess

import pytest

from cloudsitrep.fixrisk import LOW_CHECKS, notes_for, risk_for, risk_label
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
    cmd = command if command is not None else command_for(check, rtype, ids, region)
    raw = command if command is not None else command_for(check, rtype, ids, region, raw=True)
    return {"_raw": raw, "Severity": sev, "Risk": risk_label(risk_for(check, cmd)), "Due": due, "Check": check, "Account": acct,
            "Region": region, "Resources": len(ids), "Command": cmd,
            "Impact": notes_for(check, cmd).get("impact", ""),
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
        _row("High", "Database without deletion protection", "RDS DB instance", ["db-1", "db-2"]),
        _row("High", "Database without deletion protection", "RDS DB instance", ["db-9"], acct="999999999999"),
        _row("Medium", "Running instance not managed by Systems Manager", "EC2 instance", ["i-3"]),
        _row("Medium", "VPC without flow logs", "VPC", ["vpc-1"]),
        _row("Medium", "Security Hub not enabled in region", "Account", ["acct"],
             command="aws securityhub enable-security-hub --region <REGION-NAME>"),
        _row("Low", "DynamoDB point-in-time recovery off", "DynamoDB table", ["tbl-1"]),
        _row("Low", "KMS key scheduled for deletion", "KMS key", ["key-1"]),
    ]


def _write(tmp_path, rows=None, marking="CUI", risk="low", other="Other.sh"):
    p = tmp_path / ("Fix Script - Review First.sh" if risk == "review" else "Fix Script - Low Risk.sh")
    write_fix_script(rows or _rows(), p, "Example - Fix Script", marking, generated="2026-12-17", risk=risk,
                     other_name=other)
    return p


def test_script_structure(tmp_path):
    p = _write(tmp_path)
    raw = p.read_bytes()
    assert b"\r" not in raw
    text = raw.decode("utf-8")
    assert text.startswith("#!/usr/bin/env bash\n# Example - Fix Script\n# CUI\n# Generated 2026-12-17\n")
    assert "# Low-risk changes only: they interrupt no one, delete nothing and add no AWS charges. Changes that " \
           "can interrupt users, delete data or add charges are in 'Other.sh'." in text
    assert "set -u" in text and "set -e" not in text
    assert text.count("\ng1() {") == 1 and "\ng7() {" in text and "GROUP_COUNT=7" in text
    # settings only when some group needs them
    assert 'SSM_INSTANCE_PROFILE=""' in text and 'FLOW_LOG_BUCKET=""' in text
    assert "CLIENT_VPN_LOG_GROUP" not in text
    assert "PARTITION" in text and 'PARTITION=""' not in text
    assert 'arn:"${PARTITION}":s3:::"${FLOW_LOG_BUCKET}"' in text
    assert 'Name="${SSM_INSTANCE_PROFILE}"' in text
    assert "G_MANUAL[5]=1" in text and "G_MANUAL[1]=0" in text
    assert "G_DEL[1]=0" in text and "G_DEL[7]=0" in text
    assert "run aws rds modify-db-instance --db-instance-identifier db-1" in text
    assert "run aws rds modify-db-instance --db-instance-identifier db-2" in text
    assert "note 'only if still needed'" in text
    # none of the review machinery is in the low-risk script
    for word in ("G_IMPACT", "--change", "guard_eni", "Type the account ID"):
        assert word not in text
    assert "[a]ll remaining" in text


def test_no_settings_block_when_not_needed(tmp_path):
    p = _write(tmp_path, [_row("High", "Database without deletion protection", "RDS DB instance", ["db-1"])],
               marking="")
    text = p.read_text(encoding="utf-8")
    assert "Settings" not in text and "SSM_INSTANCE_PROFILE" not in text
    assert "# CUI" not in text and text.splitlines()[2].startswith("# Generated")
    no_other = _write(tmp_path, [_row("High", "Database without deletion protection", "RDS DB instance", ["db-1"])],
                      other="").read_text(encoding="utf-8")
    assert "Changes that can interrupt" not in no_other and "Low-risk changes only" in no_other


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
        'if [ "$1 $2" = "ec2 describe-network-interfaces" ]; then\n'
        '  if [ "$3" = "--network-interface-ids" ]; then want=$4; list=${STUB_ENI:-}; def=available\n'
        '  else want=${4##*Values=}; list=${STUB_SG:-}; def=0; fi\n'
        '  for kv in ${list//,/ }; do\n'
        '    if [ "${kv%%=*}" = "$want" ]; then echo "${kv#*=}"; exit 0; fi\n'
        '  done\n'
        '  echo "$def"; exit 0\n'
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
    assert "[1/7] [High] Database without deletion protection" in out
    assert "account 111122223333, region us-east-1, due 2027-01-15, 2 resource(s):" in out
    assert "(deletes resources)" not in out and "Impact:" not in out
    assert "Needs manual values; run it by hand." in out
    assert "set SSM_INSTANCE_PROFILE at the top of this script" in out
    assert "aws rds modify-db-instance --db-instance-identifier db-2" in out
    assert "Preview only: 7 check(s) shown, nothing was run" in out


@needs_bash
def test_hostile_resource_ids_stay_data(tmp_path):
    hostile = "i-$(touch x)`touch y`'\"z\nq"
    rows = [_row("High", "Database without deletion protection", "RDS DB instance", [hostile, "db-ok"]),
            _row("High", "DynamoDB point-in-time recovery off", "DynamoDB table", ["sg-$(touch x)"])]
    p = _write(tmp_path, rows)
    r = _sh(tmp_path, p)
    assert r.returncode == 0, r.stderr
    assert not (tmp_path / "x").exists() and not (tmp_path / "y").exists()
    assert "$(touch x)" in r.stdout and "`touch y`" in r.stdout
    assert r"sg-\$\(touch\ x\)" in r.stdout        # the id list is printed with printf %q
    assert "$'" in r.stdout        # a newline in an id is shown escaped, not as a real line
    # and when applied, the stub receives it as a single literal argument, nothing is executed
    bin_dir = _stub(tmp_path)
    r = _sh(tmp_path, p, ["--apply"], answers="a\n", bin_dir=bin_dir, extra_env={"STUB_LOG": "calls.log"})
    assert not (tmp_path / "x").exists() and not (tmp_path / "y").exists()
    assert "i-$(touch x)`touch y`'\"z" in _calls(tmp_path)[1]       # one literal argument (its newline splits the log)
    assert "sg-$(touch x)" in "\n".join(_calls(tmp_path))


def _simple_rows():
    return [_row("High", "Database without deletion protection", "RDS DB instance", ["i-1", "i-2"]),
            _row("Medium", "DynamoDB point-in-time recovery off", "DynamoDB table", ["vol-1"]),
            _row("Low", "ECR repository without scan on push", "ECR repository", ["/aws/lg1"])]


@needs_bash
def test_apply_asks_per_check(tmp_path):
    p = _write(tmp_path, _simple_rows())
    bin_dir = _stub(tmp_path)
    r = _sh(tmp_path, p, ["--apply", "--log", "run.log"], answers="y\nn\nq\n", bin_dir=bin_dir,
            extra_env={"STUB_LOG": "calls.log"})
    assert r.returncode == 0, r.stderr
    calls = [c for c in _calls(tmp_path) if not c.startswith("sts ")]
    assert calls == [f"rds modify-db-instance --db-instance-identifier i-1 --deletion-protection --region {REGION}",
                     f"rds modify-db-instance --db-instance-identifier i-2 --deletion-protection --region {REGION}"]
    assert "Checks: 1 run, 2 skipped, 0 with failures. Commands: 2 ok, 0 failed." in r.stdout
    log = (tmp_path / "run.log").read_text()
    assert "+ aws rds modify-db-instance --db-instance-identifier i-1" in log


@needs_bash
def test_apply_all_and_failure_exit_code(tmp_path):
    rows = _simple_rows() + [_row("Low", "DynamoDB point-in-time recovery off", "DynamoDB table", ["vol-FAILME"],
                            region="eu-west-1")]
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

# ---- the report path -------------------------------------------------------------------------------

def _scan_result():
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
    return res


def test_write_all_writes_the_review_script_for_patch_installs(tmp_path):
    from cloudsitrep.output import write_all
    out = write_all(_scan_result(), tmp_path / "o", ["xlsx"], "T")
    names = [p.name for p in out]
    assert not any(n.endswith("Fix Script.sh") for n in names)
    assert not any(n.endswith("Low Risk.sh") for n in names)      # an install is review first: no low-risk file
    script = next(p for p in out if p.name.endswith("Fix Script - Review First.sh"))
    text = script.read_text(encoding="utf-8")
    assert text.startswith("#!/usr/bin/env bash") and "# CUI" in text and "WARNING" in text
    assert "AWS-RunPatchBaseline" in text and "Values=i-1" in text and "RebootIfNeeded" in text
    assert "G_IMPACT[1]='Installs patches and reboots the instance" in text
    assert any(p.name.endswith("Fix Commands.txt") for p in out)
    txt = next(p for p in out if p.name.endswith("Fix Commands.txt")).read_text(encoding="utf-8")
    assert "# Risk: Review first - Installs patches" in txt
    from openpyxl import load_workbook
    wb = load_workbook(next(p for p in out if p.suffix == ".xlsx"))
    sh = wb["Fix Commands"]
    header = [c.value for c in sh[[r for r in range(1, 12) if sh.cell(r, 1).value == "Severity"][0]]]
    assert header.index("Risk") == header.index("Severity") + 1
    assert header.index("Impact") == header.index("Command") + 1
    risk_col = header.index("Risk") + 1
    hdr_row = [r for r in range(1, 12) if sh.cell(r, 1).value == "Severity"][0]
    cell = sh.cell(hdr_row + 1, risk_col)
    assert cell.value == "Review first" and cell.fill.start_color.rgb.endswith("F8CBAD")
    note = " ".join(str(c.value) for r in sh.iter_rows() for c in r if c.value)
    assert "Fix Script - Low Risk.sh" in note and "Fix Script - Review First.sh" in note


def _split_write(tmp_path, monkeypatch, rows):
    from cloudsitrep import tickets
    from cloudsitrep.output import write_all
    monkeypatch.setattr(tickets, "fix_command_rows", lambda f: rows)
    return write_all(_scan_result(), tmp_path / "o", ["xlsx"], "T")


def test_write_all_writes_both_scripts_and_cross_references(tmp_path, monkeypatch):
    rows = _rows() + _review_rows()
    out = _split_write(tmp_path, monkeypatch, rows)
    low = next(p for p in out if p.name.endswith("Fix Script - Low Risk.sh"))
    rev = next(p for p in out if p.name.endswith("Fix Script - Review First.sh"))
    assert not any(p.name.endswith(" - Fix Script.sh") for p in out)
    lt, rt = low.read_text(encoding="utf-8"), rev.read_text(encoding="utf-8")
    assert f"are in '{rev.name}'" in lt and f"are in '{low.name}'" in rt
    # low: deletion protection x2, instance profile; review: the 3 review rows + flow logs, Security Hub,
    # point-in-time recovery and the KMS key (they add charges)
    assert "GROUP_COUNT=3" in lt and "GROUP_COUNT=7" in rt
    assert "delete-network-interface" not in lt and "delete-network-interface" in rt


def test_write_all_only_one_script_when_only_one_kind(tmp_path, monkeypatch):
    out = _split_write(tmp_path, monkeypatch, _rows()[:3])
    names = [p.name for p in out]
    assert any(n.endswith("Fix Script - Low Risk.sh") for n in names)
    assert not any("Review First" in n or n.endswith(" - Fix Script.sh") for n in names)
    low = next(p for p in out if p.name.endswith("Low Risk.sh")).read_text(encoding="utf-8")
    assert "Low-risk changes only" in low and "Changes that can interrupt" not in low
    out = _split_write(tmp_path / "two", monkeypatch, _review_rows())
    names = [p.name for p in out]
    assert any(n.endswith("Review First.sh") for n in names) and not any("Low Risk" in n for n in names)


def test_fix_files_carry_no_tool_name(tmp_path):
    """The .txt and .sh go in the zip that is handed on: no tool branding, like the workbook."""
    from cloudsitrep.tickets import write_fix_commands_txt
    rows = _rows() + _review_rows()
    txt = write_fix_commands_txt(rows, tmp_path / "f.txt", "Prod - AWS Situation Report - Fix Commands")
    low = write_fix_script(rows[:7], tmp_path / "f.sh", "Prod - AWS Situation Report - Fix Script", marking="CUI")
    rev = write_fix_script(rows[7:], tmp_path / "g.sh", "Prod - AWS Situation Report - Fix Script", marking="CUI",
                           risk="review")
    for p in (txt, low, rev):
        text = p.read_text(encoding="utf-8").lower()
        assert "sitrep" not in text and "cloudcensus" not in text, p.name


# ---- classification --------------------------------------------------------------------------------

LOW_NAMES = ["Never scanned by Patch Manager", "SSM agent out of date",
             "Running instance not managed by Systems Manager", "Database without deletion protection",
             "Network Firewall without delete protection", "No IAM Access Analyzer in region",
             "ECR repository without scan on push"]

# Fixes that add AWS charges: never low risk (user's rule, 12.2026)
COST_CASES = [
    ("DynamoDB point-in-time recovery off", "DynamoDB table", ["tbl-1"]),
    ("KMS key scheduled for deletion", "KMS key", ["key-1"]),
    ("VPC without flow logs", "VPC", ["vpc-1"]),
    ("Client VPN endpoint without connection logging", "Client VPN endpoint", ["cvpn-endpoint-1"]),
    ("Security Hub not enabled in region", "Account", ["acct"]),
]

# (check, rtype, ids)
REVIEW_CASES = [
    ("Missing critical or security patches", "EC2 instance", ["i-1"]),
    ("Critical or security patch missing over 30 days", "EC2 instance", ["i-1"]),
    ("Inspector finds critical/high CVEs that Patch Manager calls compliant", "EC2 Instance", ["i-1"]),
    ("Patched but reboot pending", "EC2 instance", ["i-1"]),
    ("EC2 instance idle for 30 days (zombie)", "EC2 instance", ["i-1"]),
    *COST_CASES,
    ("Instance allows IMDSv1", "EC2 instance", ["i-1"]),
    ("Auto Scaling launches from a stale or deprecated image", "Auto Scaling group", ["asg"]),
    ("RDS automated backups off", "RDS DB instance", ["db"]),
    ("gp2 volume (gp3 is cheaper)", "EBS volume", ["vol-1"]),
    ("Log group never expires (no retention)", "Log group", ["/lg"]),
    ("Elastic Beanstalk environment without managed platform updates", "EB env", ["env"]),
    ("Unattached network interface", "ENI", ["eni-1"]),
    ("Security group not used", "Security group", ["sg-1"]),
]


def test_low_list_matches_the_spec():
    assert set(LOW_NAMES) == set(LOW_CHECKS)


@pytest.mark.parametrize("check", LOW_NAMES)
def test_low_checks_are_low(check):
    rtype = "RDS DB instance" if check.startswith("Database") else "x"
    cmd = command_for(check, rtype, ["res-1"], REGION)
    assert cmd, check
    assert risk_for(check, cmd) == "low"
    assert notes_for(check, cmd) == {}


@pytest.mark.parametrize("check,rtype,ids", REVIEW_CASES)
def test_review_checks_are_review_with_notes(check, rtype, ids):
    cmd = command_for(check, rtype, ids, REGION)
    assert cmd, check
    assert risk_for(check, cmd) == "review"
    n = notes_for(check, cmd)
    assert n["impact"] and n["before"] and n["undo"]
    assert n["impact"] != notes_for("Never heard of it", "aws foo bar")["impact"]


def test_specific_notes():
    assert "reboots the instance if a patch needs it" in notes_for(
        "Missing critical or security patches", command_for("Missing critical or security patches", "x", ["i-1"], REGION))["impact"]
    assert notes_for("Security group not used", "aws ec2 delete-security-group --group-id sg-1")["undo"].startswith("None;")
    assert notes_for("Unattached network interface", "aws ec2 delete-network-interface")["undo"] == "None."


def test_replacement_commands_are_review():
    asg = replacement_command("asg:web", REGION)
    eb = replacement_command("eb:api", REGION)
    for check in ("Missing critical or security patches", "Never scanned by Patch Manager"):
        assert risk_for(check, asg) == "review" and risk_for(check, eb) == "review"
    assert notes_for("Missing critical or security patches", asg)["impact"].startswith("Replaces every instance")
    assert notes_for("Missing critical or security patches", eb)["impact"].startswith("Updates the environment's platform")
    assert "rollback-instance-refresh" in notes_for("x", asg)["undo"]


def test_unknown_check_is_review_and_markers_win():
    assert risk_for("A check added next year", "aws foo bar") == "review"
    n = notes_for("A check added next year", "aws foo bar")
    assert n == {"impact": "Changes a running resource; this command isn't on the low-risk list.",
                 "before": "Read the command and test it on one resource first.", "undo": "Depends on the command."}
    assert risk_for("VPC without flow logs", "aws ec2 delete-flow-logs --flow-log-ids fl-1") == "review"
    assert risk_for("Database without deletion protection", "aws rds modify-db-instance --deletion-protection") == "low"
    assert risk_for("VPC without flow logs", "aws ec2 create-flow-logs") == "review"          # adds charges
    assert risk_for("Never scanned by Patch Manager", "aws autoscaling start-instance-refresh") == "review"
    assert risk_label("low") == "Low risk" and risk_label("review") == "Review first"


def test_fix_command_rows_carry_risk_and_impact():
    from cloudsitrep.opschecks import OpsFinding
    from cloudsitrep.tickets import fix_command_rows
    fs = []
    for check, rtype, rid in (("Instance allows IMDSv1", "EC2 instance", "i-1"),
                              ("VPC without flow logs", "VPC", "vpc-1")):
        f = OpsFinding("123456789012", "Security", "High", check, rtype, rid, "n", REGION, "d", "a")
        f.fix, f.finding_id, f.due = command_for(check, rtype, [rid], REGION), "CS-1", "2027-01-01"
        fs.append(f)
    rows = {r["Check"]: r for r in fix_command_rows(fs)}
    assert rows["Instance allows IMDSv1"]["Risk"] == "Review first" and "IMDSv1" in rows["Instance allows IMDSv1"]["Impact"]
    assert rows["VPC without flow logs"]["Risk"] == "Review first" and "charge" in rows["VPC without flow logs"]["Impact"]


# ---- the Review First script -----------------------------------------------------------------------

def _review_rows():
    return [
        _row("High", "Instance allows IMDSv1", "EC2 instance", ["i-1"]),
        _row("Medium", "Unattached network interface", "ENI", ["eni-1", "eni-2"]),
        _row("Low", "Security group not used", "Security group", ["sg-1", "sg-2"]),
    ]


def _review(tmp_path, rows=None):
    return _write(tmp_path, rows or _review_rows(), risk="review", other="Low.sh")


def _real_calls(tmp_path, keep_guards=False):
    out = []
    for c in _calls(tmp_path):
        if c.startswith("sts "):
            continue
        if not keep_guards and c.startswith("ec2 describe-network-interfaces"):
            continue
        out.append(c)
    return out


def _env(**kw):
    return {"STUB_LOG": "calls.log", **kw}


def test_review_script_structure(tmp_path):
    text = _review(tmp_path).read_text(encoding="utf-8")
    assert "# WARNING: the changes in this script can interrupt users, change running workloads, delete data or " \
           "add AWS charges." in text
    assert "change window" in text and "'Low.sh'" in text
    assert "G_IMPACT[1]=" in text and "G_BEFORE[1]=" in text and "G_UNDO[1]=" in text
    assert "G_DEL[2]=1" in text and "G_DEL[1]=0" in text
    assert "if guard_eni eni-1 us-east-1; then run aws ec2 delete-network-interface --network-interface-id eni-1 " \
           "--region us-east-1; fi" in text
    assert "if guard_sg sg-2 us-east-1; then run aws ec2 delete-security-group --group-id sg-2 " \
           "--region us-east-1; fi" in text
    assert "--change" in text and "Type the account ID" in text
    assert "Type yes to run this check, no to skip, quit to stop:" in text
    assert "[a]ll remaining" not in text and "RUN_ALL" not in text and "a = run this and all" not in text
    assert "Needs manual" in text and "'<PARTITION>'" in text


@needs_bash
def test_both_generated_scripts_pass_bash_n(tmp_path):
    for p in (_write(tmp_path), _review(tmp_path)):
        r = subprocess.run([BASH, "-n", p.name], cwd=tmp_path, capture_output=True, text=True)
        assert r.returncode == 0, (p.name, r.stderr)


@needs_bash
def test_review_preview_prints_notes_and_runs_nothing(tmp_path):
    p = _review(tmp_path)
    r = _sh(tmp_path, p, bin_dir=_stub(tmp_path), extra_env=_env())
    assert r.returncode == 0, r.stderr
    assert _calls(tmp_path) == []
    out = r.stdout
    assert "[1/3] [High] Instance allows IMDSv1" in out
    assert "[2/3] [Medium] Unattached network interface (deletes resources)" in out
    assert "  Impact: Requires IMDSv2" in out
    assert "  Before you run: Check that the instance's MetadataNoToken CloudWatch metric is 0." in out
    assert "  Undo: aws ec2 modify-instance-metadata-options --instance-id <id> --http-tokens optional" in out
    assert "  Impact: Deletes the network interfaces permanently" in out
    assert "checks that its status is still 'available'" in out
    assert "checks that no network interface uses it" in out
    assert "aws ec2 delete-network-interface --network-interface-id eni-2" in out
    assert "Preview only: 3 check(s) shown, nothing was run" in out


@needs_bash
def test_review_apply_needs_change_reference(tmp_path):
    p = _review(tmp_path)
    for args in (["--apply"], ["--apply", "--change", "   "]):
        r = _sh(tmp_path, p, args, answers=f"{ACCT}\nyes\n", bin_dir=_stub(tmp_path), extra_env=_env())
        assert r.returncode == 2, r.stdout
        assert "--change" in r.stderr
        assert _calls(tmp_path) == []
    r = _sh(tmp_path, p, ["--change"])
    assert r.returncode == 2
    assert "--change" in _sh(tmp_path, p, ["--help"]).stdout


@needs_bash
def test_review_wrong_account_typed_runs_nothing(tmp_path):
    p = _review(tmp_path)
    r = _sh(tmp_path, p, ["--apply", "--change", "CHG123", "--log", "run.log"], answers="999999999999\nyes\nyes\nyes\n",
            bin_dir=_stub(tmp_path), extra_env=_env())
    assert r.returncode == 1
    assert f"Account:          {ACCT}" in r.stdout and "Change reference: CHG123" in r.stdout
    assert "Checks selected:  3" in r.stdout and "Nothing was run." in r.stdout
    assert _real_calls(tmp_path, keep_guards=True) == []
    log = (tmp_path / "run.log").read_text()
    assert "Change reference: CHG123" in log and "Account ID typed: 999999999999" in log
    assert "Nothing was run" in log
    # end of input at the account prompt also stops
    r = _sh(tmp_path, p, ["--apply", "--change", "CHG123", "--log", "run2.log"], answers="", bin_dir=_stub(tmp_path),
            extra_env=_env())
    assert r.returncode == 1 and _real_calls(tmp_path, keep_guards=True) == []


@needs_bash
def test_review_only_the_word_yes_runs_a_check(tmp_path):
    p = _review(tmp_path)
    answers = f"{ACCT}\ny\nYES-ish\na\nall\nyes\nno\nquit\n"
    r = _sh(tmp_path, p, ["--apply", "--change", "CHG1", "--log", "run.log", "--only", "IMDS"], answers=answers,
            bin_dir=_stub(tmp_path), extra_env=_env())
    assert r.returncode == 0, r.stderr
    calls = _real_calls(tmp_path)
    assert calls == [f"ec2 modify-instance-metadata-options --instance-id i-1 --http-tokens required "
                     f"--http-endpoint enabled --region {REGION}"]
    assert r.stdout.count("Type yes to run this check") == 5     # y, YES-ish, a, all re-prompt; then yes runs
    assert "Checks: 1 run, 0 skipped, 0 with failures. Commands: 1 ok, 0 failed." in r.stdout
    log = (tmp_path / "run.log").read_text()
    assert "Change reference: CHG1" in log and "Account ID typed: " + ACCT in log
    assert "answered 'yes'" in log and "+ aws ec2 modify-instance-metadata-options --instance-id i-1" in log


@needs_bash
def test_review_no_and_quit_and_eof_run_nothing(tmp_path):
    p = _review(tmp_path)
    r = _sh(tmp_path, p, ["--apply", "--change", "C", "--log", "run.log"], answers=f"{ACCT}\nno\nquit\n",
            bin_dir=_stub(tmp_path), extra_env=_env())
    assert r.returncode == 0
    assert _real_calls(tmp_path) == []
    assert "Checks: 0 run, 3 skipped" in r.stdout
    log = (tmp_path / "run.log").read_text()
    assert "answered 'no'" in log and "answered 'quit'" in log
    r = _sh(tmp_path, p, ["--apply", "--change", "C", "--log", "run3.log"], answers=f"{ACCT}\n", bin_dir=_stub(tmp_path),
            extra_env=_env())
    assert r.returncode == 0 and _real_calls(tmp_path) == []


@needs_bash
def test_review_eni_guard_deletes_only_available(tmp_path):
    rows = [_row("Medium", "Unattached network interface", "ENI", ["eni-1", "eni-2", "eni-3"])]
    p = _review(tmp_path, rows)
    r = _sh(tmp_path, p, ["--apply", "--change", "C", "--log", "run.log"], answers=f"{ACCT}\nyes\n",
            bin_dir=_stub(tmp_path), extra_env=_env(STUB_ENI="eni-2=in-use,eni-3=attaching"))
    assert r.returncode == 0, r.stderr
    deletes = [c for c in _calls(tmp_path) if c.startswith("ec2 delete-network-interface")]
    assert deletes == [f"ec2 delete-network-interface --network-interface-id eni-1 --region {REGION}"]
    assert "Skipped eni-2: status is now in-use" in r.stdout and "Skipped eni-3: status is now attaching" in r.stdout
    assert "2 resource(s) skipped by the re-check" in r.stdout
    assert any(c == f"ec2 describe-network-interfaces --network-interface-ids eni-1 --region {REGION} "
                    f"--query NetworkInterfaces[0].Status --output text" for c in _calls(tmp_path))
    assert "Skipped eni-2: status is now in-use" in (tmp_path / "run.log").read_text()


@needs_bash
def test_review_sg_guard_deletes_only_when_unused(tmp_path):
    rows = [_row("Low", "Security group not used", "Security group", ["sg-1", "sg-2", "sg-3"])]
    p = _review(tmp_path, rows)
    r = _sh(tmp_path, p, ["--apply", "--change", "C", "--log", "run.log"], answers=f"{ACCT}\nyes\n",
            bin_dir=_stub(tmp_path), extra_env=_env(STUB_SG="sg-2=2,sg-3=unknown"))
    assert r.returncode == 0, r.stderr
    deletes = [c for c in _calls(tmp_path) if c.startswith("ec2 delete-security-group")]
    assert deletes == [f"ec2 delete-security-group --group-id sg-1 --region {REGION}"]
    assert "Skipped sg-2: 2 network interface(s) still use it" in r.stdout
    assert "Skipped sg-3:" in r.stdout
    assert (f"ec2 describe-network-interfaces --filters Name=group-id,Values=sg-1 --region {REGION} "
            f"--query length(NetworkInterfaces) --output text") in _calls(tmp_path)


@needs_bash
def test_review_hostile_ids_stay_quoted(tmp_path):
    hostile = "eni-$(touch x)`touch y`'\"z\nq"
    hostile_sg = "sg-$(touch x);touch y"
    rows = [_row("Medium", "Unattached network interface", "ENI", [hostile, "eni-ok"]),
            _row("Low", "Security group not used", "Security group", [hostile_sg]),
            _row("High", "Instance allows IMDSv1", "EC2 instance", ["i-$(touch x)"])]
    p = _review(tmp_path, rows)
    text = p.read_text(encoding="utf-8")
    assert f"guard_eni {shlex.quote(hostile)} us-east-1" in text
    assert f"--network-interface-id {shlex.quote(hostile)} --region" in text
    assert f"guard_sg {shlex.quote(hostile_sg)} us-east-1" in text
    chk = subprocess.run([BASH, "-n", p.name], cwd=tmp_path, capture_output=True, text=True)
    assert chk.returncode == 0, chk.stderr
    r = _sh(tmp_path, p)
    assert r.returncode == 0, r.stderr
    assert not (tmp_path / "x").exists() and not (tmp_path / "y").exists()
    assert "sg-$(touch x);touch y" in r.stdout
    r = _sh(tmp_path, p, ["--apply", "--change", "C", "--log", "run.log"], answers=f"{ACCT}\nyes\nyes\nyes\n",
            bin_dir=_stub(tmp_path), extra_env=_env())
    assert r.returncode == 0, r.stderr
    assert not (tmp_path / "x").exists() and not (tmp_path / "y").exists()
    joined = "\n".join(_calls(tmp_path))
    assert "eni-$(touch x)`touch y`'\"z" in joined and "sg-$(touch x);touch y" in joined


@needs_bash
def test_review_unparseable_delete_is_left_to_the_operator(tmp_path):
    cmd = "aws ec2 delete-network-interface --network-interface-id eni-1 --region us-east-1 --dry-run"
    p = _review(tmp_path, [_row("Medium", "Unattached network interface", "ENI", ["eni-1"], command=cmd)])
    text = p.read_text(encoding="utf-8")
    assert "G_MANUAL[1]=1" in text and "guard_eni eni-1" not in text and "\n  run aws" not in text
    r = _sh(tmp_path, p, ["--apply", "--change", "C", "--log", "run.log"], answers=f"{ACCT}\nyes\n",
            bin_dir=_stub(tmp_path), extra_env=_env())
    assert "Needs manual values; run it by hand." in r.stdout
    assert [c for c in _calls(tmp_path) if "delete" in c] == []


@needs_bash
def test_review_filters_and_other_account(tmp_path):
    rows = _review_rows() + [_row("High", "Instance allows IMDSv1", "EC2 instance", ["i-9"], acct="999999999999")]
    p = _review(tmp_path, rows)
    r = _sh(tmp_path, p, ["--severity", "High"])
    assert "Preview only: 2 check(s)" in r.stdout
    r = _sh(tmp_path, p, ["--apply", "--change", "C", "--log", "run.log", "--severity", "High"],
            answers=f"{ACCT}\nyes\nyes\n", bin_dir=_stub(tmp_path), extra_env=_env())
    assert "run with credentials for account 999999999999" in r.stdout
    assert "Checks selected:  2" in r.stdout


@pytest.mark.parametrize("check,rtype,ids", COST_CASES)
def test_fixes_that_add_charges_say_so(check, rtype, ids):
    cmd = command_for(check, rtype, ids, REGION)
    assert risk_for(check, cmd) == "review"
    impact = notes_for(check, cmd)["impact"]
    assert "charge" in impact or "billed" in impact
