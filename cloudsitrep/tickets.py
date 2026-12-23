"""Finding IDs, due dates, fix commands and the ticket export.

* Finding ID: a short hash of account + check + resource + region + resource type, so the same problem keeps the
  same ID from run to run (and a ticket can be updated instead of duplicated).
* First seen: from the sitrep history (today on the first run or with --no-history).
* Due date: for a missing patch that fixes a CISA known-exploited CVE, CISA's own dueDate from the
  KEV catalog (the earliest, when several apply). Otherwise first seen + days by severity:
  High 30, Medium 90, Low 180 (override with CLOUDSITREP_DUE_DAYS="High=15,Medium=60,Low=120").
* Fix command: the exact AWS CLI command that fixes the finding, for the operator to review and run.
  CloudSitrep never runs it - it stays read-only. Commands for many instances are batched per
  account, region and check (send-command takes up to 50 instance IDs).

Ticket export, keyed on the Finding ID, with a how-to for each:
* ServiceNow: Incident field-name columns; a transform map that coalesces on correlation_id updates
  the existing incident instead of creating a new one.
* Jira: the Finding ID is a label. Given your Jira export of CloudSitrep issues, findings that
  already have an issue go to an update file keyed on Issue Key (admin CSV import updates those);
  new findings go to a create file.
Grouping: every ticket sits under one parent named after the report name (-n/--name): a Jira Epic, a ServiceNow
parent incident. The group ID (CSG-...) comes from the name, so each month's run lands under the same parent.
This grouping is NOT yet tested against a live Jira or ServiceNow (see the how-to files; pilot with a few rows).
Findings resolved since the last sitrep are resolved in both; findings that couldn't be re-checked
(unreadable data) are left out, never closed.
"""
from __future__ import annotations

import csv
import hashlib
import os
import re
import shlex
from datetime import date, timedelta
from pathlib import Path

from .runner import ScanResult

_DEFAULT_DAYS = {"High": 30, "Medium": 90, "Low": 180}


def due_days() -> dict[str, int]:
    out = dict(_DEFAULT_DAYS)
    for part in os.environ.get("CLOUDSITREP_DUE_DAYS", "").split(","):
        k, _, v = part.partition("=")
        if k.strip().title() in out and v.strip().isdigit():
            out[k.strip().title()] = int(v)
    return out


def finding_id(account: str, check: str, resource: str, region: str, resource_type: str = "") -> str:
    # no type: a finding resolved from a history saved before the type was recorded
    raw = f"{account}|{check}|{resource}|{region}" + (f"|{resource_type}" if resource_type else "")
    return "CS-" + hashlib.sha256(raw.encode()).hexdigest()[:10].upper()


# ---- fix commands -------------------------------------------------------------------------------

_PLAIN = re.compile(r"[A-Za-z0-9._:/@+=,-]*")
_OPEN, _CLOSE = "\x02", "\x03"      # wrap a quoted value that is only safe in bash; flag_commands() resolves them
_FLAG = "# check first: a name has special characters - bash only: "
_DASH = "\x01"                      # inside _OPEN: the value starts with "-", so a command would read it as an option
_DASH_FLAG = "# not run: a value starts with a dash and would be read as an option: "
BASH_ONLY = "Bash only (CloudShell, Linux). Do not paste these into PowerShell or cmd.exe."


def _q(v) -> str:
    """shlex.quote for a value that came from AWS. Quoting is right for bash only: a value outside the plain
    set is marked, and flag_commands() then comments out the command line that holds it. A value starting with "-"
    is commented out in the bash form too."""
    text = str(v if v is not None else "")
    quoted = shlex.quote(text.replace(_OPEN, "").replace(_CLOSE, "").replace(_DASH, ""))
    if text.startswith("-"):
        return _OPEN + _DASH + quoted + _CLOSE
    return quoted if _PLAIN.fullmatch(text) else _OPEN + quoted + _CLOSE


def q_text(v) -> str:
    """A value inside a sentence of advice (not a command line): quoted when plain, else a pointer to the column."""
    text = str(v if v is not None else "")
    plain = _PLAIN.fullmatch(text) and not text.startswith("-")
    return shlex.quote(text) if plain else "<ID from the Resource column: it has special characters>"


def _printable(text: str) -> str:
    return "".join(ch if ch.isprintable() else (f"\\u{ord(ch):04x}" if ord(ch) < 0x10000 else f"\\U{ord(ch):08x}")
                   for ch in text)


def flag_commands(cmd: str, raw: bool = False) -> str:
    """Resolve the markers _q() leaves. raw=True: the bash command exactly as written (for the bash fix script).
    Otherwise every line that holds a value outside the plain set is commented out with a reason, so it cannot
    be pasted by mistake into PowerShell or cmd.exe, where quoting works differently."""
    if _OPEN not in cmd:
        return cmd
    if raw and _DASH not in cmd:
        return cmd.replace(_OPEN, "").replace(_CLOSE, "")
    # newlines in a value are escaped first, so it can't run past the line that gets commented out
    cmd = re.sub(_OPEN + "(.*?)" + _CLOSE, lambda m: (_DASH if m.group(1).startswith(_DASH) else _OPEN)
                 + _printable(m.group(1).lstrip(_DASH)), cmd, flags=re.S)
    out = []
    for line in cmd.split("\n"):
        if _DASH in line:
            line = _DASH_FLAG + line.replace(_DASH, "").replace(_OPEN, "").strip()
        elif _OPEN in line:
            line = line.replace(_OPEN, "") if raw else _FLAG + line.replace(_OPEN, "").strip()
        out.append(line)
    return "\n".join(out)


def _one_line(text) -> str:
    """Whitespace (a CR/LF in data) collapsed, so a value can't start a new line in a '#' comment."""
    return " ".join(str(text).split())


_PATCH_INSTALL = ("Missing critical or security patches", "Missing patch fixes a known-exploited CVE (CISA KEV)",
                  "Missing other patches", "Failed patch installs", "Non-compliant patches not counted as missing",
                  "Missing patches and no schedule installs them", "Critical or security patch missing over 30 days")


_INSPECTOR_PATCH = ("Inspector finds critical/high CVEs that Patch Manager calls compliant",
                    "Inspector: known-exploited CVE (CISA KEV) present")


def _run_patch(ids, region, operation="Install") -> str:
    reboot = "RebootIfNeeded" if operation == "Install" else "NoReboot"
    return ("aws ssm send-command --document-name AWS-RunPatchBaseline "
            f"--parameters Operation={operation},RebootOption={reboot} "
            f"--targets Key=InstanceIds,Values={_q(','.join(ids))} --region {_q(region)} "
            f"--comment {shlex.quote('Patch fix: ' + operation.lower())}")


def replacement_command(replaced_by: str, region: str, raw: bool = False) -> str:
    return flag_commands(_replacement_command(replaced_by, region), raw)


def _replacement_command(replaced_by: str, region: str) -> str:
    """For instances an Auto Scaling group or Beanstalk environment replaces: fix the source, not the copy."""
    kind, _, name = replaced_by.partition(":")
    if kind == "asg":
        return ("# after publishing a launch template version with a patched AMI:\n"
                f"aws autoscaling start-instance-refresh --auto-scaling-group-name {_q(name)} --region {_q(region)}")
    if kind == "eb":
        return (f"aws elasticbeanstalk apply-environment-managed-action --environment-name {_q(name)} "
                f"--action-id <ACTION-ID from describe-environment-managed-actions> --region {_q(region)}\n"
                "# or, instead, update the environment to the latest platform version of its branch:\n"
                f"# aws elasticbeanstalk update-environment --environment-name {_q(name)} "
                f"--platform-arn <LATEST-PLATFORM-ARN> --region {_q(region)}")
    return ""


def command_for(check: str, rtype: str, ids: list[str], region: str, name: str = "", raw: bool = False) -> str:
    return flag_commands(_command_for(check, rtype, ids, region, name), raw)


def _command_for(check: str, rtype: str, ids: list[str], region: str, name: str = "") -> str:
    """The CLI command that fixes `check` for these resources ('' when there is no safe one-liner)."""
    if not ids:
        return ""
    one = ids[0]
    if check in _PATCH_INSTALL or check.startswith("Critical or security patch missing over"):
        return _run_patch(ids, region)
    if check == "Never scanned by Patch Manager":
        return _run_patch(ids, region, "Scan")
    if check == "Patched but reboot pending":
        nodes = [i for i in ids if str(i).startswith("mi-")]     # hybrid nodes: EC2 can't reboot them
        lines = [f"# {q_text(i)} is a hybrid (non-EC2) node: reboot it from its operating system" for i in nodes]
        ec2 = [i for i in ids if i not in nodes]
        if ec2:
            lines.append(f"aws ec2 reboot-instances --instance-ids {' '.join(_q(i) for i in ec2)} --region {_q(region)}")
        return "\n".join(lines)
    if check == "EC2 instance idle for 30 days (zombie)":
        # red only: stop, never terminate (a stopped instance keeps its volumes and can be started again).
        # Yellow (low utilization) is "downsize or schedule it": no stop command.
        return f"aws ec2 stop-instances --instance-ids {' '.join(_q(i) for i in ids)} --region {_q(region)}"
    if check == "SSM agent out of date":
        return (f"aws ssm send-command --document-name AWS-UpdateSSMAgent "
                f"--targets Key=InstanceIds,Values={_q(','.join(ids))} --region {_q(region)}")
    if check == "Running instance not managed by Systems Manager":
        return "\n".join(f"aws ec2 associate-iam-instance-profile --instance-id {_q(i)} "
                         f"--iam-instance-profile Name=<PROFILE-WITH-AmazonSSMManagedInstanceCore> "
                         f"--region {_q(region)}" for i in ids)
    if check == "Instance allows IMDSv1":
        return "\n".join(f"aws ec2 modify-instance-metadata-options --instance-id {_q(i)} --http-tokens required "
                         f"--region {_q(region)}" for i in ids)
    if check == "Auto Scaling launches from a stale or deprecated image" and rtype == "Auto Scaling group":
        return "# after publishing a launch template version with a current AMI:\n" + "\n".join(
            f"aws autoscaling start-instance-refresh --auto-scaling-group-name {_q(i)} --region {_q(region)}"
            for i in ids)
    if check == "RDS automated backups off":
        return ("# applies in the next maintenance window; adding --apply-immediately applies it now, together with "
                "every other pending change\n") + "\n".join(
            f"aws rds modify-db-instance --db-instance-identifier {_q(i)} --backup-retention-period 7 "
            f"--region {_q(region)}" for i in ids)
    if check == "Database without deletion protection" and rtype.startswith("RDS"):
        what = "cluster" if rtype == "RDS Cluster" else "instance"
        return "\n".join(f"aws rds modify-db-{what} --db-{what}-identifier {_q(i)} --deletion-protection "
                         f"--region {_q(region)}" for i in ids)
    if check == "DynamoDB point-in-time recovery off":
        return "\n".join(f"aws dynamodb update-continuous-backups --table-name {_q(i)} "
                         f"--point-in-time-recovery-specification PointInTimeRecoveryEnabled=true "
                         f"--region {_q(region)}" for i in ids)
    if check == "gp2 volume (gp3 is cheaper)":
        return "\n".join(f"aws ec2 modify-volume --volume-id {_q(i)} --volume-type gp3 --region {_q(region)}"
                         for i in ids)
    if check == "Elastic Beanstalk environment without managed platform updates":
        return "\n".join(
            f"aws elasticbeanstalk update-environment --environment-name {_q(i)} --option-settings "
            "Namespace=aws:elasticbeanstalk:managedactions,OptionName=ManagedActionsEnabled,Value=true "
            "Namespace=aws:elasticbeanstalk:managedactions,OptionName=PreferredStartTime,Value=Sun:03:00 "
            "Namespace=aws:elasticbeanstalk:managedactions:platformupdate,OptionName=UpdateLevel,Value=minor "
            f"--region {_q(region)}" for i in ids)
    if check.startswith("Log group never expires"):
        return "\n".join(f"aws logs put-retention-policy --log-group-name {_q(i)} --retention-in-days 365 "
                          f"--region {_q(region)}" for i in ids)
    if check == "Unattached network interface":
        return "\n".join(f"aws ec2 delete-network-interface --network-interface-id {_q(i)} --region {_q(region)}"
                          for i in ids)
    if check == "Security group not used":
        return "\n".join(f"aws ec2 delete-security-group --group-id {_q(i)} --region {_q(region)}" for i in ids)
    if check == "KMS key scheduled for deletion":
        return "\n".join(f"aws kms cancel-key-deletion --key-id {_q(i)} --region {_q(region)}  # only if still needed"
                          for i in ids)
    if check == "VPC without flow logs":
        return "\n".join(f"aws ec2 create-flow-logs --resource-type VPC --resource-ids {_q(i)} --traffic-type ALL "
                          f"--log-destination-type s3 --log-destination arn:<PARTITION>:s3:::<FLOW-LOG-BUCKET> "
                          f"--region {_q(region)}" for i in ids)
    if check == "Network Firewall without delete protection":
        return "\n".join(f"aws network-firewall update-firewall-delete-protection --firewall-name {_q(i)} "
                          f"--delete-protection --region {_q(region)}" for i in ids)
    if check == "Client VPN endpoint without connection logging":
        return "\n".join(f"aws ec2 modify-client-vpn-endpoint --client-vpn-endpoint-id {_q(i)} "
                          f"--connection-log-options Enabled=true,CloudwatchLogGroup=<LOG-GROUP> --region {_q(region)}"
                          for i in ids)
    if check in _INSPECTOR_PATCH and rtype in ("EC2 Instance", "AWS_EC2_INSTANCE") and one.startswith("i-"):
        return _run_patch([i for i in ids if i.startswith("i-")], region)
    if check == "Security Hub not enabled in region":
        return f"aws securityhub enable-security-hub --enable-default-standards --region {_q(region)}"
    if check == "No IAM Access Analyzer in region":
        return (f"aws accessanalyzer create-analyzer --analyzer-name external-access --type ACCOUNT "
                f"--region {_q(region)}  # use --type ORGANIZATION from the management or delegated admin account")
    if check == "ECR repository without scan on push":
        return "\n".join(f"aws ecr put-image-scanning-configuration --repository-name {_q(i)} "
                         f"--image-scanning-configuration scanOnPush=true --region {_q(region)}" for i in ids)
    return ""


# ---- enrichment ---------------------------------------------------------------------------------

# Checks whose fix is an SSM Run Command on the instance: it only reaches a running, SSM-managed instance.
_SEND_COMMAND = _PATCH_INSTALL + _INSPECTOR_PATCH + ("Never scanned by Patch Manager", "SSM agent out of date")


_STALE_IMAGE = "Auto Scaling launches from a stale or deprecated image"
_ZOMBIE_STOP = "EC2 instance idle for 30 days (zombie)"


def _image_fixes(check: str) -> bool:
    """A check that installing patches or a new image fixes: only these justify an instance refresh."""
    return check in _PATCH_INSTALL or check in _INSPECTOR_PATCH or check.startswith("Critical or security patch missing over")


class _Instances:
    """What the scan knows about each EC2 instance, to leave out fix commands that can't work there
    (found on a real account: a patch install aimed at stopped, unmanaged instances)."""

    def __init__(self, res: ScanResult):
        def at(r):          # the same ID can exist in two accounts or two Regions
            return str(r.get("Account", res.account)), r.get("Region") or "", r.get("InstanceId")
        self.ec2 = {at(r): r for r in res.rows.get("ec2_instances", [])}
        self.managed = {at(r): r.get("SSMAgent", "") for r in res.rows.get("patch_compliance", [])}
        self.ssm_read = "patch_compliance" in res.rows
        self.ssm_unread = {(str(e.get("Account", res.account)), e.get("Region", "")) for e in res.errors
                           if e.get("Collector") == "patch_compliance" and e.get("Severity") != "info"}
        self.account = res.account
        # owner of each instance, from the zombie rows too (a cost-only scan has no inventory)
        self.zombie_owner = {at(r): r.get("_replaced_by", "") for r in res.rows.get("zombie_instances", [])}

    def key(self, f) -> tuple:
        return str(f.account or self.account), f.region or "", str(f.resource)

    def look(self, rows: dict, f, default=None):
        """The finding's instance in `rows`; a row that carries no Region matches any."""
        account, region, iid = self.key(f)
        return rows.get((account, region, iid), rows.get((account, "", iid), default))

    def row(self, f) -> dict:
        return self.look(self.ec2, f) or {}

    def owner(self, f) -> str:
        from .morechecks import replaced_by
        return replaced_by(self.row(f)) or self.look(self.zombie_owner, f, "")

    def can_run_command(self, f) -> bool:
        key = self.key(f)
        inst = self.row(f)
        if inst and inst.get("State") and inst.get("State") != "running":
            return False
        if self.ssm_read and (key[0], f.region) not in self.ssm_unread:
            ping = self.look(self.managed, f)
            if ping is None or ping in ("ConnectionLost", "Inactive"):
                return False
        return True

    def has_profile(self, f) -> bool:
        return bool(self.row(f).get("IamInstanceProfile"))


def _no_command(inst: _Instances, f) -> bool:
    if f.check == "Instance allows IMDSv1":
        row = inst.row(f)        # nothing to change on a terminated instance or a disabled endpoint
        return row.get("State") == "terminated" or row.get("_imds_endpoint") == "disabled"
    if f.resource_type not in ("EC2 Instance", "AWS_EC2_INSTANCE") or not str(f.resource).startswith("i-"):
        return False
    if f.check in _SEND_COMMAND or f.check.startswith("Critical or security patch missing over"):
        return not inst.can_run_command(f)
    if f.check == "Running instance not managed by Systems Manager":
        return inst.has_profile(f)     # already has one: add AmazonSSMManagedInstanceCore to its role instead
    return False


def enrich_findings(res: ScanResult, findings) -> None:
    """Stamp each finding with its ID, first-seen date, due date and fix command (idempotent)."""
    from .history import first_seen_of
    days = due_days()
    today = res.started.date()
    inst = _Instances(res)
    for f in findings:
        if getattr(f, "finding_id", ""):
            continue
        f.finding_id = finding_id(f.account, f.check, str(f.resource), f.region, f.resource_type)
        f.first_seen = first_seen_of(res, f) if res.extras.get("history") else today.isoformat()
        if f.kev_due:
            f.due = f.kev_due
            f.due_basis = "CISA KEV due date"
        else:
            start = date.fromisoformat(str(f.first_seen)[:10])
            f.due = (start + timedelta(days=days.get(f.severity, 180))).isoformat()
            f.due_basis = f"first seen + {days.get(f.severity, 180)} days ({f.severity})"
        f.overdue = f.due < today.isoformat()
        owner = inst.owner(f) if f.check == _ZOMBIE_STOP else ""
        if owner:      # a stopped group member is just replaced
            kind, _, name = owner.partition(":")
            group = "Auto Scaling group" if kind == "asg" else "Elastic Beanstalk environment"
            f.fix = ""
            f.action = (f"Part of {group} {name}: stopping it only gets it replaced, so change the group "
                        "(capacity or schedule) instead. ") + f.action
        elif getattr(f, "replaced_by", "") and _image_fixes(f.check) \
                and command_for(f.check, f.resource_type, [str(f.resource)], f.region):
            f.fix = replacement_command(f.replaced_by, f.region)
        elif _no_command(inst, f):
            f.fix = ""
        else:
            f.fix = command_for(f.check, f.resource_type, [str(f.resource)], f.region, f.name)


def _cut(items: list[str], limit: int = 2000) -> str:
    """Joined for a cell; when too long, cut at a separator so no ID is left half written."""
    text = ", ".join(items)
    return text if len(text) <= limit else text[:max(text.rfind(", ", 0, limit + 1), 0)]


def fix_command_rows(findings) -> list[dict]:
    """One command per (account, region, check), covering every affected resource (batched by 50)."""
    groups: dict[tuple, dict] = {}
    for f in findings:
        if not getattr(f, "fix", ""):
            continue
        rb = getattr(f, "replaced_by", "") if _image_fixes(f.check) else ""
        if f.check == _STALE_IMAGE and f.resource_type == "Auto Scaling group":
            rb = f"asg:{f.resource}"
        # one refresh per group and region, whichever checks ask for it
        key = (f.account, f.region, "", "", rb) if rb else (f.account, f.region, f.check, f.resource_type, "")
        g = groups.setdefault(key, {"ids": {}, "rtype": f.resource_type})
        g["ids"].setdefault(str(f.resource), []).append(f)
    from .fixrisk import notes_for, risk_for, risk_label
    rank = {"High": 0, "Medium": 1, "Low": 2}
    rows = []
    for (acct, region, _, _, rb), g in groups.items():
        ids = sorted(g["ids"])
        batches = [ids[n:n + 50] for n in range(0, len(ids), 50)] if not rb else [ids]
        for b in batches:
            members = [f for i in b for f in g["ids"][i]]       # severity, due date and IDs of this batch only
            worst = min(members, key=lambda f: rank.get(f.severity, 9))
            check = "; ".join(sorted({f.check for f in members}))
            marked = _replacement_command(rb, region) if rb else _command_for(check, g["rtype"], b, region)
            cmd, raw = flag_commands(marked), flag_commands(marked, raw=True)
            level = risk_for(check, raw)
            rows.append({"Severity": worst.severity, "Risk": risk_label(level),
                         "Due": min(f.due for f in members), "Check": check, "Account": acct,
                         "Region": region, "Resources": len(b), "Command": cmd, "_raw": raw,
                         "Impact": notes_for(check, cmd).get("impact", ""),
                         "ResourceIds": ", ".join(b), "_ids": list(b),
                         "FindingIds": _cut(sorted({f.finding_id for f in members}))})
    sev = {"High": 0, "Medium": 1, "Low": 2}
    rows.sort(key=lambda r: (sev.get(r["Severity"], 9), r["Due"], r["Check"], r["Account"], r["Region"]))
    return rows


def write_fix_commands_txt(rows: list[dict], path: Path, title: str) -> Path:
    lines = [f"# {title}",
             f"# {BASH_ONLY}",
             "# Commands that fix the findings in this report. Nothing here has been run.",
             "# Review each one, run it with an operator role, and re-run the scan to confirm.",
             "# Commands marked 'Risk: Review first' can interrupt users or delete data: use a change window.", ""]
    for r in rows:
        lines += [f"# [{r['Severity']}] {r['Check']} - {r['Resources']} resource(s), account {_one_line(r['Account'])}, "
                  f"{_one_line(r['Region'])}, due {r['Due']}"]
        if r.get("Risk") == "Review first":
            lines.append(" ".join(f"# Risk: Review first - {r.get('Impact', '')}".split()))
        lines += [r["Command"], ""]
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


# ---- ticket export ------------------------------------------------------------------------------

_JIRA_PRIORITY = {"High": "High", "Medium": "Medium", "Low": "Low"}
# ServiceNow computes Incident priority from impact x urgency. With the default priority matrix:
# impact 2 + urgency 1 -> 2 High, 2 + 2 -> 3 Moderate, 2 + 3 -> 4 Low.
_SNOW_IMPACT_URGENCY = {"High": ("2", "1"), "Medium": ("2", "2"), "Low": ("2", "3")}

# Columns named exactly like Incident fields, so "Auto Map Matching Fields" maps them with no typing.
SNOW_COLUMNS = ["correlation_id", "correlation_display", "short_description", "description", "impact", "urgency",
                "due_date", "category", "assignment_group", "caller_id", "state", "close_code", "close_notes",
                "cloudsitrep_status", "cloudsitrep_severity", "cloudsitrep_check", "cloudsitrep_resource",
                "cloudsitrep_account", "cloudsitrep_region", "cloudsitrep_parent"]
SNOW_COLUMNS_NO_PARENT = SNOW_COLUMNS[:-1]      # CLOUDSITREP_SNOW_PARENT=off: the format before grouping existed

SNOW_TRANSFORM_SCRIPT = """// CloudSitrep -> Incident transform: onBefore script
// (System Import Sets > Transform Maps > your map > Transform Scripts > New > When: onBefore)
(function runTransformScript(source, map, log, target /*undefined onStart*/ ) {
    var status = String(source.u_cloudsitrep_status);
    if (status == 'Group') {
        // the parent incident for the report: create it, or refresh its text; never resolve or skip it.
        // On update keep the analyst's assignment, caller, category and priority (blank those source cells).
        if (action == 'update') {
            source.u_impact = '';
            source.u_urgency = '';
            source.u_assignment_group = '';
            source.u_caller_id = '';
            source.u_category = '';
        }
        return;
    }
    if (status == 'Resolved' && action == 'insert') {
        ignore = true;          // fixed before a ticket ever existed: don't open one just to close it
        return;
    }
    if (status == 'Resolved' && (target.state == 6 || target.state == 7)) {
        ignore = true;          // already resolved or closed: leave it alone
        return;
    }
    var parentId = String(source.u_cloudsitrep_parent || '');
    if (parentId && !target.parent_incident) {
        // link the incident to the report's parent incident (found by its correlation_id); only when found,
        // and never over a parent an analyst set by hand
        var parentGr = new GlideRecord('incident');
        parentGr.addQuery('correlation_id', parentId);
        parentGr.setLimit(1);
        parentGr.query();
        if (parentGr.next()) {
            target.parent_incident = parentGr.getUniqueValue();
        }
    }
    if (status == 'Open' && action == 'update') {
        // keep the analyst's assignment, caller, category and priority: blank those source cells
        // ("Copy empty fields" is off, so blank cells don't overwrite); description and due date refresh
        source.u_impact = '';
        source.u_urgency = '';
        source.u_assignment_group = '';
        source.u_caller_id = '';
        source.u_category = '';
        if (target.state == 6) {
            source.u_state = '2';   // came back after being resolved: reopen as In Progress
        }
    }
})(source, map, log, target);
"""


def _snow_env(name: str, default: str = "") -> str:
    return os.environ.get(f"CLOUDSITREP_SNOW_{name}", default).strip()


_JIRA_WIKI = re.compile(r"([\\\[\]{}!|*_^~+?])")


def _jira_escape(text) -> str:
    """Text for a Jira Description, which Jira renders as wiki markup: a backslash before each markup character
    (links [..], images !..!, macros {..}, tables |, bold *, emphasis _ and the like) shows it literally."""
    return _JIRA_WIKI.sub(r"\\\1", _one_line(text))


def _description(f, plain: bool = True, jira: bool = False) -> str:
    e = _jira_escape if jira else _one_line
    parts = [f"Check: {e(f.check)}",
             f"Resource: {e(f.resource_type)} {e(f.resource)}" + (f" ({e(f.name)})" if f.name else ""),
             f"Account: {e(f.account)}  Region: {e(f.region)}", f"Detail: {e(f.detail)}", f"Action: {e(f.action)}",
             f"First seen: {e(f.first_seen)}  Due: {e(f.due)} ({e(f.due_basis)})"]
    if getattr(f, "fix", ""):
        if jira:     # a literal block: wiki markup inside is not interpreted, only its own closing tag could end it
            parts.append("Fix command (review before running):\n{noformat}\n"
                         + str(f.fix).replace("{noformat", "{ noformat") + "\n{noformat}")
        else:
            parts.append("Fix command (review before running):\n" + f.fix)
    from .checkdocs import reference_for
    if reference_for(f.check):
        parts.append(f"Reference: {reference_for(f.check)}")     # our own fixed URL: escaping would break the link
    parts.append(f"CloudSitrep finding ID: {e(f.finding_id)}")
    return "\n".join(parts)


_OFF = ("off", "0", "no", "false")


def group_name(res: ScanResult, name: str | None = None) -> str:
    """The parent's name: the report name (-n/--name), else what the report shows for the account(s)."""
    text = " ".join(str(name or "").split())
    return text or " ".join(str(res.account or "").split()) or "AWS"


def group_id(name: str) -> str:
    """CSG- plus a hash of the lower-cased name: the same report name gives the same parent every run."""
    return "CSG-" + hashlib.sha256(" ".join(name.split()).lower().encode()).hexdigest()[:10].upper()


def group_info(res: ScanResult, findings, name: str | None = None) -> dict:
    nm = group_name(res, name)
    counts = {s: sum(1 for f in findings if f.severity == s) for s in ("High", "Medium", "Low")}
    plain = (f"Report: {nm}. Scan date: {res.started.date().isoformat()}. Open findings: {len(findings)} "
             f"(High {counts['High']}, Medium {counts['Medium']}, Low {counts['Low']}). "
             "Every CloudSitrep ticket for this report is grouped under this one.")
    gid = group_id(nm)
    if not " ".join(str(name or "").split()) and len(res.accounts) > 1:
        # "2 accounts" names any pair: the parent is keyed on which accounts they are
        gid = group_id(f"{res.partition}|{','.join(sorted(map(str, res.accounts)))}")
    return {"name": nm, "id": gid, "title": f"{nm} - AWS findings", "text": plain}


def write_ticket_csvs(res: ScanResult, findings, folder: Path, base: str, name: str | None = None) -> list[Path]:
    """Jira and ServiceNow import files keyed on the stable finding ID, grouped under the report name."""
    from .opschecks import OpsFinding
    folder.mkdir(parents=True, exist_ok=True)
    chg = res.extras.get("changes") or {}
    resolved = []
    for r in chg.get("resolved", []):
        f = OpsFinding(r.get("account", ""), r.get("category", ""), r.get("severity", ""), r.get("check", ""),
                       r.get("resource_type") or "", r.get("resource", ""), r.get("name", ""), r.get("region", ""),
                       r.get("detail", ""), "")
        f.finding_id = finding_id(f.account, f.check, str(f.resource), f.region, f.resource_type)
        resolved.append(f)
    grp = group_info(res, findings, name)
    jira = write_jira(res, findings, resolved, folder, base, grp)
    snow = write_servicenow(res, findings, resolved, folder, base, grp)
    return [*jira, *snow]


# ---- Jira ---------------------------------------------------------------------------------------

_CS_ID = re.compile(r"\bCS-[0-9A-F]{10}\b")
_CSG_ID = re.compile(r"\bCSG-[0-9A-F]{10}\b")      # the group (epic) label; \bCS- does not match inside CSG-
JIRA_NEW_COLUMNS = ["Summary", "Issue Type", "Priority", "Due Date", "Labels", "Labels", "Labels", "Description"]
JIRA_EPIC_COLUMNS = ["Issue Id", "Parent", "Epic Name", "Epic Link"]      # appended when grouping under an epic
JIRA_UPDATE_COLUMNS = ["Issue Key", "Summary", "Priority", "Due Date", "Status", "Resolution", "Labels", "Labels",
                       "Labels", "Description"]


def _jira_env(name: str, default: str = "") -> str:
    return os.environ.get(f"CLOUDSITREP_JIRA_{name}", default).strip()


def jira_issue_file(res: ScanResult) -> Path | None:
    """Where your Jira export of CloudSitrep issues is read from: CLOUDSITREP_JIRA_ISSUES (or
    --jira-issues), else jira-issues.csv in the output folder (else found through the history folder)."""
    env = _jira_env("ISSUES")
    if env:
        return Path(env).expanduser()
    out = res.extras.get("output_root")
    if out and (Path(out) / "jira-issues.csv").is_file():
        return Path(out) / "jira-issues.csv"
    h = res.extras.get("history") or {}
    if h.get("path"):
        cand = Path(h["path"]).parent.parent / "jira-issues.csv"
        return cand if cand.is_file() else None
    return None


def read_jira_export(path: Path, duplicates: dict | None = None) -> dict[str, dict]:
    """Finding ID -> {key, status, priority} from a Jira CSV export (search 'labels = cloudsitrep',
    Export > CSV). Labels may be one per column or space-separated; unknown columns are ignored.
    A finding ID labelled on several issues keeps the first and is listed in `duplicates`."""
    out: dict[str, dict] = {}
    with open(path, newline="", encoding="utf-8-sig") as fh:
        rows = list(csv.reader(fh))
    if not rows:
        return out
    head = [h.strip().lower() for h in rows[0]]
    key_i = next((n for n, h in enumerate(head) if h in ("issue key", "key")), None)
    if key_i is None:
        raise ValueError(f"{path}: no 'Issue key' column - export the issues from a Jira search as CSV")
    label_i = [n for n, h in enumerate(head) if h in ("labels", "label")]
    if not label_i:      # summaries hold resource names, which can look like finding IDs
        raise ValueError(f"{path}: no 'Labels' column - export again with all fields, so issues can be matched")
    stat_i = next((n for n, h in enumerate(head) if h == "status"), None)
    prio_i = next((n for n, h in enumerate(head) if h == "priority"), None)
    for r in rows[1:]:
        if len(r) <= key_i or not r[key_i].strip():
            continue
        # only the Labels columns (never summaries, descriptions or comments, where anyone can type a CS- ID)
        text = " ".join(r[n] for n in label_i if n < len(r))
        for fid in dict.fromkeys(_CS_ID.findall(text)):
            if fid in out:
                if duplicates is not None:
                    duplicates.setdefault(fid, [out[fid]["key"]]).append(_safe(r[key_i].strip()))
                continue
            out[fid] = {"key": _safe(r[key_i].strip()),
                        "status": _safe(r[stat_i].strip()) if stat_i is not None and stat_i < len(r) else "",
                        "priority": _safe(r[prio_i].strip()) if prio_i is not None and prio_i < len(r) else ""}
    return out


def read_jira_epics(path: Path) -> dict[str, dict]:
    """Group ID (CSG-...) -> {key, id, summary} for issues in a Jira CSV export that carry that label. id is the
    numeric 'Issue id' column ('' when the export has none or it isn't a number)."""
    out: dict[str, dict] = {}
    with open(path, newline="", encoding="utf-8-sig") as fh:
        rows = list(csv.reader(fh))
    if not rows:
        return out
    head = [h.strip().lower() for h in rows[0]]
    key_i = next((n for n, h in enumerate(head) if h in ("issue key", "key")), None)
    if key_i is None or not {"labels", "label"} & set(head):
        return out
    label_i = [n for n, h in enumerate(head) if h in ("labels", "label")]
    summ_i = next((n for n, h in enumerate(head) if h == "summary"), None)
    id_i = next((n for n, h in enumerate(head) if h == "issue id"), None)
    for r in rows[1:]:
        if len(r) <= key_i or not r[key_i].strip():
            continue
        text = " ".join(r[n] for n in label_i if n < len(r))
        num = r[id_i].strip() if id_i is not None and id_i < len(r) else ""
        for gid in _CSG_ID.findall(text):
            out.setdefault(gid, {"key": _safe(r[key_i].strip()), "id": num if re.fullmatch(r"[0-9]{1,18}", num) else "",
                                 "summary": _safe(r[summ_i].strip()) if summ_i is not None and summ_i < len(r) else ""})
    return out


def write_jira(res: ScanResult, findings, resolved, folder: Path, base: str, group: dict | None = None) -> list[Path]:
    """Jira: new findings -> a create file; findings that already have an issue (from your Jira export)
    -> an update file keyed on Issue Key; plus a how-to. Optional settings (environment):
      CLOUDSITREP_JIRA_ISSUES         your Jira CSV export of CloudSitrep issues (default <output>/jira-issues.csv)
      CLOUDSITREP_JIRA_ISSUE_TYPE     default Task
      CLOUDSITREP_JIRA_DONE_STATUS    status for fixed findings, default Done
      CLOUDSITREP_JIRA_REOPEN_STATUS  status when a finding comes back, default To Do
      CLOUDSITREP_JIRA_EPIC           off (or 0/no/false): no epic, the file format from before grouping
    New issues go under one Epic named after the report. Not yet tested against a live Jira.
    """
    grp = group or group_info(res, findings)
    use_epic = _jira_env("EPIC", "on").lower() not in _OFF
    itype = _jira_env("ISSUE_TYPE", "Task")
    done, reopen = _jira_env("DONE_STATUS", "Done"), _jira_env("REOPEN_STATUS", "To Do")
    src = jira_issue_file(res)
    known: dict[str, dict] = {}
    epics: dict[str, dict] = {}
    note = ""
    if src is not None:
        try:
            dups: dict = {}
            known = read_jira_export(src, dups)
            epics = read_jira_epics(src) if use_epic else {}
            note = f"Matched against your Jira export {src} ({len(known)} CloudSitrep issues found)."
            if dups:
                note += ("\nDUPLICATE LABELS: these finding IDs are on more than one issue; only the first is updated: "
                         + "; ".join(f"{fid} ({', '.join(keys)})" for fid, keys in sorted(dups.items())) + ".")
        except (OSError, ValueError, csv.Error) as exc:
            note = f"Your Jira export {src} couldn't be read ({exc}); every open finding is in the new-issues file."
    else:
        note = ("No Jira export found, so every open finding is in the new-issues file. If CloudSitrep issues are "
                "already in Jira, export them first (see below) or this import will duplicate them.")
    done_words = {done.lower(), "done", "closed", "resolved"}

    def summary(f):
        return _safe(f"[{f.severity}] {f.check}: {f.name or f.resource}")[:250]

    new_path = folder / f"{base} - Jira 1 - new issues.csv"
    upd_path = folder / f"{base} - Jira 2 - updates.csv"
    n_new = n_upd = n_res = n_reopen = n_unmatched = 0
    todo = [f for f in findings if f.finding_id not in known]
    title = _safe(grp["title"])[:250]
    have = epics.get(grp["id"])
    epic_row = use_epic and bool(todo) and not have
    parent = ""                    # Parent of each new issue: the epic's Issue Id
    next_id = 1                    # Issue Id of the next row in the new-issues file
    if not use_epic:
        epic_note = "Grouping under an epic is off (CLOUDSITREP_JIRA_EPIC), so new issues are not grouped."
    elif not todo:
        epic_note = "No new issues this run, so no epic row. Issues already in Jira keep the epic they have."
    elif epic_row:
        parent = "1"
        next_id = 2
        epic_note = (f'The first row of "{new_path.name}" creates the epic "{grp["title"]}" ({grp["id"]}); every '
                     "new issue is placed under it. Import the rows in file order: the epic must come first.")
    elif have["id"]:
        parent = have["id"]
        next_id = int(have["id"]) + 1      # never reuse the epic's own number inside this file
        epic_note = (f'Your export already has the epic {have["key"]} ({grp["id"]}), so there is no epic row: new '
                     f'issues point at its Issue id {have["id"]} through Parent.')
    else:
        epic_note = (f'Your export has the epic {have["key"]} ({grp["id"]}) but no "Issue id" column, so Parent is '
                     "blank. Export again with all fields (the Issue id column), or move the new issues under the "
                     "epic in Jira afterwards (bulk change > Parent / Epic Link).")
    epic_link = (have["summary"] if have and have["summary"] else title) if use_epic else ""
    with open(new_path, "w", newline="", encoding="utf-8") as fn, \
            open(upd_path, "w", newline="", encoding="utf-8") as fu:
        wn, wu = csv.writer(fn), csv.writer(fu)
        wn.writerow(JIRA_NEW_COLUMNS + (JIRA_EPIC_COLUMNS if use_epic else []))
        wu.writerow(JIRA_UPDATE_COLUMNS)
        if epic_row:
            wn.writerow([title, "Epic", "Medium", "", "cloudsitrep", "cloudsitrep-epic", grp["id"],
                         _safe(_jira_escape(grp["text"])), "1", "", title, ""])
        for f in findings:
            hit = known.get(f.finding_id)
            labels = ["cloudsitrep", f.finding_id, _safe(f"cloudsitrep-{f.severity.lower()}")]
            if not hit:
                n_new += 1
                row = [summary(f), itype, _JIRA_PRIORITY.get(f.severity, "Medium"), f.due, *labels,
                       _safe(_description(f, jira=True))]
                if use_epic:
                    row += [str(next_id), parent, "", epic_link]
                    next_id += 1
                wn.writerow(row)
                continue
            was_done = hit["status"].lower() in done_words
            n_reopen += was_done
            n_upd += 1
            wu.writerow([hit["key"], summary(f), hit["priority"] or _JIRA_PRIORITY.get(f.severity, "Medium"), f.due,
                         reopen if was_done else hit["status"], "",
                         *labels, _safe(_description(f, jira=True))])
        for f in resolved:
            hit = known.get(f.finding_id)
            if not hit:
                n_unmatched += 1
                continue
            if hit["status"].lower() in done_words:
                continue
            n_res += 1
            wu.writerow([hit["key"], summary(f), hit["priority"] or _JIRA_PRIORITY.get(f.severity, "Medium"), "",
                         done, "Done", "cloudsitrep", f.finding_id, _safe(f"cloudsitrep-{(f.severity or 'low').lower()}"),
                         _safe(f"Resolved: no longer found by CloudSitrep on {res.started.date()}.")])
    howto = folder / "Jira - how to import.txt"
    howto.write_text(JIRA_HOWTO.format(new=new_path.name, upd=upd_path.name, note=note, n_new=n_new, n_upd=n_upd,
                                       n_res=n_res, n_reopen=n_reopen, n_unmatched=n_unmatched, itype=itype,
                                       done=done, reopen=reopen, epic_note=epic_note, gname=grp["name"],
                                       gid=grp["id"]), encoding="utf-8")
    return [new_path, upd_path, howto]


JIRA_HOWTO = """Importing CloudSitrep findings into Jira
=========================================

NOT YET TESTED AGAINST A LIVE JIRA. The epic grouping below was built from Atlassian's documentation only.
Pilot with a few rows first (delete all but a handful of rows from the new-issues file) and report problems.
To go back to the old format with no epic, set CLOUDSITREP_JIRA_EPIC=off and run again.

{note}
This run:  {n_new} new issue(s) in "{new}"
           {n_upd} update(s) and {n_res} resolution(s) in "{upd}" ({n_reopen} reopened: came back after Done)
           {n_unmatched} finding(s) fixed since the last sitrep with no matching Jira issue (nothing to do)

Every issue carries two labels: "cloudsitrep" and its finding ID (CS-...), which stays the same from
run to run. That label is how CloudSitrep finds the issue again next time.

GROUPING: every new issue goes under one Epic named after your report name ("{gname} - AWS findings").
The epic carries the label {gid}, which comes from the report name, so each month's run uses the same
epic. {epic_note}
Issues created before this version are not moved under the epic automatically (move them in Jira with
a bulk change if you want them grouped). The updates file does not change any issue's epic.

EACH SITREP (Jira admin, about 5 minutes)
0. Before running CloudSitrep: in Jira, search   labels = cloudsitrep   and use Export > Export CSV
   (all fields or current fields - it needs Issue key, Labels, Status and Priority). Save it as
   jira-issues.csv in the CloudSitrep output folder (~/cloudsitrep-output in CloudShell), or point
   CLOUDSITREP_JIRA_ISSUES (or --jira-issues) at it. First time: skip this step.
1. Settings > System > External System Import > CSV. Upload "{new}".
   Choose the project. On the field mapping page each column maps to the Jira field of the same
   name (Summary, Issue Type, Priority, Due Date, Labels, Description). Date format: yyyy-MM-dd.
   Epic columns: map Issue Id -> Issue Id, and on Jira Cloud Parent -> Parent. On Jira Data Center
   (not verified) map Epic Name -> Epic Name and Epic Link -> Epic Link instead. Map whichever of
   those the importer offers and leave the others unmapped. The rows must be imported in file order
   (the epic row first), so don't sort the file.
   Begin import. These are the new findings.
2. Only if "{upd}" has rows: External System Import > CSV again, upload "{upd}", same project, and
   map Issue Key -> Issue Key (this is what makes Jira update the existing issue instead of creating
   one; Atlassian requires Summary too, which is included). Status values map to your workflow's
   statuses: {done} for fixed findings, {reopen} for findings that came back.
   Use the admin import (External System Import). The importer under an issue list ("Import issues")
   can't update issues - it always creates new ones.

NOTES
- Updates keep each issue's current Status and Priority (read from your export), so an issue your
  team moved to In Progress stays there. Only Summary, Due Date, Labels and Description refresh.
- Atlassian notes that an update import can reset fields that aren't in the file. Try step 2 with a
  few rows first; if your instance resets a field you care about (Assignee, for example), add that
  column from your export to the update file before importing.
- Findings CloudSitrep couldn't read on this run aren't in either file, so their issues stay as they are.
- Issue type for new issues: {itype} (CLOUDSITREP_JIRA_ISSUE_TYPE). Priorities High/Medium/Low must
  exist in your priority scheme, or map them on the value-mapping page.
- Settings: CLOUDSITREP_JIRA_DONE_STATUS ({done}), CLOUDSITREP_JIRA_REOPEN_STATUS ({reopen}).
"""


def write_servicenow(res: ScanResult, findings, resolved, folder: Path, base: str,
                     group: dict | None = None) -> list[Path]:
    """Incident import file whose columns are Incident field names, plus the transform script and a
    step-by-step how-to. Optional settings (environment):
      CLOUDSITREP_SNOW_ASSIGNMENT_GROUP  assignment group name for new incidents
      CLOUDSITREP_SNOW_CALLER            caller (user ID or name), e.g. a CloudSitrep service account
      CLOUDSITREP_SNOW_CATEGORY          incident category value (must exist in your instance)
      CLOUDSITREP_SNOW_CLOSE_CODE        resolution code for fixed findings (default "Solution provided")
      CLOUDSITREP_SNOW_PARENT            off (or 0/no/false): no parent incident, the format from before grouping
    Findings become child incidents of one parent incident named after the report. Not yet tested on a live instance.
    """
    grp = group or group_info(res, findings)
    use_parent = _snow_env("PARENT", "on").lower() not in _OFF
    columns = SNOW_COLUMNS if use_parent else SNOW_COLUMNS_NO_PARENT
    parent_id = grp["id"] if use_parent else None
    group, caller = _snow_env("ASSIGNMENT_GROUP"), _snow_env("CALLER")
    category, close_code = _snow_env("CATEGORY"), _snow_env("CLOSE_CODE", "Solution provided")
    path = folder / f"{base} - Tickets (ServiceNow).csv"
    taken = res.started.date().isoformat()
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=columns, extrasaction="ignore")
        w.writeheader()
        if use_parent and (findings or resolved):
            w.writerow({
                "correlation_id": grp["id"], "correlation_display": "CloudSitrep",
                "short_description": _safe(grp["title"])[:160], "description": _safe(grp["text"]),
                "impact": "3", "urgency": "3", "category": category, "assignment_group": group, "caller_id": caller,
                "cloudsitrep_status": "Group", "cloudsitrep_parent": ""})
        for f in findings:
            impact, urgency = _SNOW_IMPACT_URGENCY.get(f.severity, ("2", "2"))
            w.writerow({
                "correlation_id": f.finding_id, "correlation_display": "CloudSitrep",
                "short_description": _safe(f"[{f.severity}] {f.check}: {f.name or f.resource}")[:160],
                "description": _safe(_description(f)), "impact": impact, "urgency": urgency,
                "due_date": _safe(f"{f.due} 23:59:59") if f.due else "", "category": category,
                "assignment_group": group, "caller_id": caller,
                "state": "",                        # blank: new incidents start New, open ones keep their state
                "close_code": "", "close_notes": "",
                "cloudsitrep_status": "Open", "cloudsitrep_severity": _safe(f.severity),
                "cloudsitrep_check": _safe(f.check), "cloudsitrep_resource": _safe(str(f.resource)),
                "cloudsitrep_account": _safe(f.account), "cloudsitrep_region": _safe(f.region),
                "cloudsitrep_parent": parent_id})
        for f in resolved:
            w.writerow({
                "correlation_id": f.finding_id, "correlation_display": "CloudSitrep",
                "short_description": _safe(f"[{f.severity}] {f.check}: {f.name or f.resource}")[:160],
                "state": "6", "close_code": close_code,
                "close_notes": f"No longer found by CloudSitrep on {taken}.",
                "cloudsitrep_status": "Resolved", "cloudsitrep_severity": _safe(f.severity),
                "cloudsitrep_check": _safe(f.check), "cloudsitrep_resource": _safe(str(f.resource)),
                "cloudsitrep_account": _safe(f.account), "cloudsitrep_region": _safe(f.region),
                "cloudsitrep_parent": parent_id})
    script = folder / "ServiceNow - transform script (onBefore).js"
    script.write_text(SNOW_TRANSFORM_SCRIPT, encoding="utf-8")
    howto = folder / "ServiceNow - how to import.txt"
    howto.write_text(SNOW_HOWTO.format(csv=path.name, group=group or "(not set)", caller=caller or "(not set)",
                                       category=category or "(not set)", close=close_code,
                                       gname=grp["name"], gid=grp["id"],
                                       parent_note=("on" if use_parent else "OFF (CLOUDSITREP_SNOW_PARENT)")),
                      encoding="utf-8")
    return [path, script, howto]


SNOW_HOWTO = """Importing CloudSitrep findings into ServiceNow as Incidents
==============================================================

NOT YET TESTED AGAINST A LIVE SERVICENOW. The parent incident grouping below was built from ServiceNow's
documentation only. Pilot with a few rows first (delete all but a handful of rows from the CSV, keeping the
first row, the parent) and report problems. To go back to the old format, set CLOUDSITREP_SNOW_PARENT=off.

File: {csv}
Grouping is {parent_note}: the first row is a parent incident "{gname} - AWS findings" (correlation_id
{gid}, cloudsitrep_status = Group), and every finding is a child of it (the cloudsitrep_parent column).
The ID comes from the report name, so every month's run uses the same parent.
One row per finding. correlation_id is the CloudSitrep finding ID, which stays the same from run
to run, so re-importing updates the same incident instead of creating a new one.
Settings used for this file: assignment group {group}; caller {caller}; category {category};
resolution code {close} (change them with CLOUDSITREP_SNOW_* - see the CloudSitrep README).

FIRST TIME (about 10 minutes, admin or import_admin role)
1. System Import Sets > Load Data. Create table, label "CloudSitrep Findings".
   Source: File. Upload {csv}. Submit.
2. Click "Create transform map". Target table: Incident [incident]. Save.
3. Click "Auto Map Matching Fields". Every column named like an Incident field maps itself
   (correlation_id, short_description, description, impact, urgency, due_date, category,
   assignment_group, caller_id, state, close_code, close_notes, correlation_display).
   The cloudsitrep_* columns stay unmapped (they are for the script and for searching the import set).
   cloudsitrep_parent in particular is for the script, which uses it to set Parent incident.
4. Open the correlation_id field map and tick Coalesce. Save.
   Leave "Copy empty fields" UNticked, so a blank cell never wipes a value in an existing incident.
5. Transform Scripts > New. When: onBefore. Paste the contents of
   "ServiceNow - transform script (onBefore).js". Save. The script:
     - does not open an incident for a finding that was already fixed,
     - leaves resolved or closed incidents alone,
     - on open incidents only refreshes the description and due date, keeping the analyst's state,
       assignment, caller, category and priority,
     - reopens a resolved incident (In Progress) if the finding comes back,
     - creates or refreshes the parent incident (the Group row), never resolving it,
     - sets each finding's Parent incident to the incident whose correlation_id is in cloudsitrep_parent.
   After upgrading CloudSitrep, paste the new script over the old one (it changed for grouping), and
   add the new column by loading the CSV into the CloudSitrep Findings table again.
6. Back on the import set, click Transform.

EVERY SITREP AFTER THAT (1 minute)
1. System Import Sets > Load Data > Existing table: CloudSitrep Findings. Upload the new {csv}.
2. Transform with the CloudSitrep map.
Result: still-present findings update their incident, new findings open one, fixed findings resolve
theirs (state 6 with the resolution code above). Findings CloudSitrep couldn't read on that run
aren't in the file, so their incidents stay as they are.

NOTES
- Priority is set through impact and urgency: High -> 2-High, Medium -> 3-Moderate, Low -> 4-Low
  with the default priority matrix.
- due_date is "YYYY-MM-DD 23:59:59". If your instance shows it a few hours off, set the field
  map's Date format to yyyy-MM-dd HH:mm:ss and the import time zone to UTC.
- If ServiceNow rejects the resolution code, set CLOUDSITREP_SNOW_CLOSE_CODE to one of the
  Resolution code values in your instance and re-run the sitrep.
- A finding that comes back after its incident was Closed (state 7) updates the closed record but
  doesn't reopen it (closed incidents are final in most instances). Search the import set for
  cloudsitrep_status = Open rows whose incident is Closed, or open a new incident for it.
- To automate: a Data Source (File, CSV) on the CloudSitrep Findings table plus a Scheduled Data
  Import using this transform map.
- First import can be large (one incident per finding). To pilot, delete the Medium and Low rows
  from the CSV before loading it.
"""


def _safe(text: str) -> str:
    """Neutralize spreadsheet formulas in exported text (same rule as the report CSVs)."""
    text = str(text)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text
