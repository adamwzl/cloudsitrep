"""Finding IDs, due dates, fix commands and the ticket export.

* Finding ID: a short hash of account + check + resource + region, so the same problem keeps the
  same ID from run to run (and a ticket can be updated instead of duplicated).
* First seen: from the sitrep history (today on the first run or with --no-history).
* Due date: for a missing patch that fixes a CISA known-exploited CVE, CISA's own dueDate from the
  KEV catalog (the earliest, when several apply). Otherwise first seen + days by severity:
  High 30, Medium 90, Low 180 (override with CLOUDSITREP_DUE_DAYS="High=15,Medium=60,Low=120").
* Fix command: the exact AWS CLI command that fixes the finding, for the operator to review and run.
  CloudSitrep never runs it - it stays read-only. Commands for many instances are batched per
  account, region and check (send-command takes up to 50 instance IDs).

Ticket export: one CSV for Jira and one for ServiceNow, keyed on the Finding ID. ServiceNow: import
into a transform map that coalesces on correlation_id, and a re-import updates the existing
incident instead of creating a new one. Jira: the Finding ID is a label on the issue; CSV import
creates issues, so use the label (for example in an Automation rule or a "labels = CS-..." search)
to update rather than re-import. Findings resolved since the last sitrep are exported as Resolved;
findings that couldn't be re-checked (unreadable data) are left out, never closed.
"""
from __future__ import annotations

import csv
import hashlib
import os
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


def finding_id(account: str, check: str, resource: str, region: str) -> str:
    raw = f"{account}|{check}|{resource}|{region}".encode()
    return "CS-" + hashlib.sha256(raw).hexdigest()[:10].upper()


def _kev_due(detail: str) -> str:
    from .kev import cves, due_date
    dates = sorted(d for d in (due_date(c) for c in cves(detail)) if d)
    return dates[0] if dates else ""


# ---- fix commands -------------------------------------------------------------------------------

def _q(v) -> str:
    return shlex.quote(str(v))


_PATCH_INSTALL = ("Missing critical or security patches", "Missing patch fixes a known-exploited CVE (CISA KEV)",
                  "Missing other patches", "Failed patch installs", "Non-compliant patches not counted as missing",
                  "Missing patches and no schedule installs them", "Critical or security patch missing over 30 days")


def _run_patch(ids, region, operation="Install") -> str:
    reboot = "RebootIfNeeded" if operation == "Install" else "NoReboot"
    return ("aws ssm send-command --document-name AWS-RunPatchBaseline "
            f"--parameters Operation={operation},RebootOption={reboot} "
            f"--targets Key=InstanceIds,Values={','.join(ids)} --region {_q(region)} "
            f"--comment {_q('CloudSitrep fix: ' + operation.lower())}")


def command_for(check: str, rtype: str, ids: list[str], region: str, name: str = "") -> str:
    """The CLI command that fixes `check` for these resources ('' when there is no safe one-liner)."""
    if not ids:
        return ""
    one = ids[0]
    if check in _PATCH_INSTALL or check.startswith("Critical or security patch missing over"):
        return _run_patch(ids, region)
    if check == "Never scanned by Patch Manager":
        return _run_patch(ids, region, "Scan")
    if check == "Patched but reboot pending":
        return f"aws ec2 reboot-instances --instance-ids {' '.join(ids)} --region {_q(region)}"
    if check == "SSM agent out of date":
        return (f"aws ssm send-command --document-name AWS-UpdateSSMAgent "
                f"--targets Key=InstanceIds,Values={','.join(ids)} --region {_q(region)}")
    if check == "Running instance not managed by Systems Manager":
        return "\n".join(f"aws ec2 associate-iam-instance-profile --instance-id {_q(i)} "
                         f"--iam-instance-profile Name=<PROFILE-WITH-AmazonSSMManagedInstanceCore> "
                         f"--region {_q(region)}" for i in ids)
    if check == "Instance allows IMDSv1":
        return "\n".join(f"aws ec2 modify-instance-metadata-options --instance-id {_q(i)} --http-tokens required "
                         f"--http-endpoint enabled --region {_q(region)}" for i in ids)
    if check == "Auto Scaling launches from a stale or deprecated image" and rtype == "Auto Scaling group":
        return ("# after publishing a launch template version with a current AMI:\n"
                f"aws autoscaling start-instance-refresh --auto-scaling-group-name {_q(one)} --region {_q(region)}")
    if check == "RDS automated backups off":
        return (f"aws rds modify-db-instance --db-instance-identifier {_q(one)} --backup-retention-period 7 "
                f"--apply-immediately --region {_q(region)}")
    if check == "Database without deletion protection" and rtype.startswith("RDS"):
        return (f"aws rds modify-db-instance --db-instance-identifier {_q(one)} --deletion-protection "
                f"--region {_q(region)}")
    if check == "DynamoDB point-in-time recovery off":
        return (f"aws dynamodb update-continuous-backups --table-name {_q(one)} "
                f"--point-in-time-recovery-specification PointInTimeRecoveryEnabled=true --region {_q(region)}")
    if check == "gp2 volume (gp3 is cheaper)":
        return "\n".join(f"aws ec2 modify-volume --volume-id {_q(i)} --volume-type gp3 --region {_q(region)}"
                         for i in ids)
    if check == "ECR repository without scan on push":
        return (f"aws ecr put-image-scanning-configuration --repository-name {_q(one)} "
                f"--image-scanning-configuration scanOnPush=true --region {_q(region)}")
    return ""


# ---- enrichment ---------------------------------------------------------------------------------

def enrich_findings(res: ScanResult, findings) -> None:
    """Stamp each finding with its ID, first-seen date, due date and fix command (idempotent)."""
    from .history import first_seen_of
    days = due_days()
    today = res.started.date()
    for f in findings:
        if getattr(f, "finding_id", ""):
            continue
        f.finding_id = finding_id(f.account, f.check, str(f.resource), f.region)
        f.first_seen = first_seen_of(res, f) if res.extras.get("history") else today.isoformat()
        kev_due = _kev_due(f.detail) if "known-exploited" in f.check.lower() else ""
        if kev_due:
            f.due = kev_due
            f.due_basis = "CISA KEV due date"
        else:
            start = date.fromisoformat(str(f.first_seen)[:10])
            f.due = (start + timedelta(days=days.get(f.severity, 180))).isoformat()
            f.due_basis = f"first seen + {days.get(f.severity, 180)} days ({f.severity})"
        f.overdue = f.due < today.isoformat()
        f.fix = command_for(f.check, f.resource_type, [str(f.resource)], f.region, f.name)


def fix_command_rows(findings) -> list[dict]:
    """One command per (account, region, check), covering every affected resource (batched by 50)."""
    groups: dict[tuple, dict] = {}
    for f in findings:
        if not getattr(f, "fix", ""):
            continue
        g = groups.setdefault((f.account, f.region, f.check, f.resource_type),
                              {"severity": f.severity, "ids": [], "due": f.due, "fids": []})
        g["ids"].append(str(f.resource))
        g["fids"].append(f.finding_id)
        g["due"] = min(g["due"], f.due)
        if {"High": 0, "Medium": 1, "Low": 2}.get(f.severity, 9) < {"High": 0, "Medium": 1, "Low": 2}.get(g["severity"], 9):
            g["severity"] = f.severity
    rows = []
    for (acct, region, check, rtype), g in groups.items():
        ids = sorted(dict.fromkeys(g["ids"]))
        batches = [ids[n:n + 50] for n in range(0, len(ids), 50)]
        for b in batches:
            cmd = command_for(check, rtype, b, region)
            rows.append({"Severity": g["severity"], "Due": g["due"], "Check": check, "Account": acct,
                         "Region": region, "Resources": len(b), "Command": cmd,
                         "ResourceIds": ", ".join(b), "FindingIds": ", ".join(sorted(set(g["fids"])))[:2000]})
    sev = {"High": 0, "Medium": 1, "Low": 2}
    rows.sort(key=lambda r: (sev.get(r["Severity"], 9), r["Due"], r["Check"], r["Account"], r["Region"]))
    return rows


def write_fix_commands_txt(rows: list[dict], path: Path, title: str) -> Path:
    lines = [f"# {title}",
             "# Commands that fix the findings in the sitrep. CloudSitrep does NOT run them.",
             "# Review each one, run it with an operator role, and re-run the sitrep to confirm.", ""]
    for r in rows:
        lines += [f"# [{r['Severity']}] {r['Check']} - {r['Resources']} resource(s), account {r['Account']}, "
                  f"{r['Region']}, due {r['Due']}", r["Command"], ""]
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
                "cloudsitrep_account", "cloudsitrep_region"]

SNOW_TRANSFORM_SCRIPT = """// CloudSitrep -> Incident transform: onBefore script
// (System Import Sets > Transform Maps > your map > Transform Scripts > New > When: onBefore)
(function runTransformScript(source, map, log, target /*undefined onStart*/ ) {
    var status = String(source.u_cloudsitrep_status);
    if (status == 'Resolved' && action == 'insert') {
        ignore = true;          // fixed before a ticket ever existed: don't open one just to close it
        return;
    }
    if (status == 'Resolved' && (target.state == 6 || target.state == 7)) {
        ignore = true;          // already resolved or closed: leave it alone
        return;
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


def _description(f, plain: bool = True) -> str:
    parts = [f"Check: {f.check}", f"Resource: {f.resource_type} {f.resource}" + (f" ({f.name})" if f.name else ""),
             f"Account: {f.account}  Region: {f.region}", f"Detail: {f.detail}", f"Action: {f.action}",
             f"First seen: {f.first_seen}  Due: {f.due} ({f.due_basis})"]
    if getattr(f, "fix", ""):
        parts.append("Fix command (review before running):\n" + f.fix)
    parts.append(f"CloudSitrep finding ID: {f.finding_id}")
    return "\n".join(parts)


def write_ticket_csvs(res: ScanResult, findings, folder: Path, base: str) -> list[Path]:
    """Jira and ServiceNow import files keyed on the stable finding ID."""
    from .opschecks import OpsFinding
    folder.mkdir(parents=True, exist_ok=True)
    chg = res.extras.get("changes") or {}
    resolved = []
    for r in chg.get("resolved", []):
        f = OpsFinding(r.get("account", ""), r.get("category", ""), r.get("severity", ""), r.get("check", ""),
                       "", r.get("resource", ""), r.get("name", ""), r.get("region", ""), r.get("detail", ""), "")
        f.finding_id = finding_id(f.account, f.check, str(f.resource), f.region)
        resolved.append(f)
    jira = folder / f"{base} - Tickets (Jira).csv"
    with open(jira, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["Summary", "Issue Type", "Priority", "Due Date", "Labels", "Labels", "Status", "Description"])
        for f in findings:
            w.writerow([_safe(f"[{f.severity}] {f.check}: {f.name or f.resource}")[:250], "Task",
                        _JIRA_PRIORITY.get(f.severity, "Medium"), f.due, "cloudsitrep", f.finding_id,
                        "Open", _safe(_description(f))])
        for f in resolved:
            w.writerow([_safe(f"[{f.severity}] {f.check}: {f.name or f.resource}")[:250], "Task",
                        _JIRA_PRIORITY.get(f.severity, "Medium"), "", "cloudsitrep", f.finding_id,
                        "Resolved", _safe(f"Resolved: no longer found by CloudSitrep on {res.started.date()}.")])
    snow = write_servicenow(res, findings, resolved, folder, base)
    return [jira, *snow]


def write_servicenow(res: ScanResult, findings, resolved, folder: Path, base: str) -> list[Path]:
    """Incident import file whose columns are Incident field names, plus the transform script and a
    step-by-step how-to. Optional settings (environment):
      CLOUDSITREP_SNOW_ASSIGNMENT_GROUP  assignment group name for new incidents
      CLOUDSITREP_SNOW_CALLER            caller (user ID or name), e.g. a CloudSitrep service account
      CLOUDSITREP_SNOW_CATEGORY          incident category value (must exist in your instance)
      CLOUDSITREP_SNOW_CLOSE_CODE        resolution code for fixed findings (default "Solution provided")
    """
    group, caller = _snow_env("ASSIGNMENT_GROUP"), _snow_env("CALLER")
    category, close_code = _snow_env("CATEGORY"), _snow_env("CLOSE_CODE", "Solution provided")
    path = folder / f"{base} - Tickets (ServiceNow).csv"
    taken = res.started.date().isoformat()
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=SNOW_COLUMNS)
        w.writeheader()
        for f in findings:
            impact, urgency = _SNOW_IMPACT_URGENCY.get(f.severity, ("2", "2"))
            w.writerow({
                "correlation_id": f.finding_id, "correlation_display": "CloudSitrep",
                "short_description": _safe(f"[{f.severity}] {f.check}: {f.name or f.resource}")[:160],
                "description": _safe(_description(f)), "impact": impact, "urgency": urgency,
                "due_date": f"{f.due} 23:59:59" if f.due else "", "category": category,
                "assignment_group": group, "caller_id": caller,
                "state": "",                        # blank: new incidents start New, open ones keep their state
                "close_code": "", "close_notes": "",
                "cloudsitrep_status": "Open", "cloudsitrep_severity": f.severity, "cloudsitrep_check": f.check,
                "cloudsitrep_resource": _safe(str(f.resource)), "cloudsitrep_account": f.account,
                "cloudsitrep_region": f.region})
        for f in resolved:
            w.writerow({
                "correlation_id": f.finding_id, "correlation_display": "CloudSitrep",
                "short_description": _safe(f"[{f.severity}] {f.check}: {f.name or f.resource}")[:160],
                "state": "6", "close_code": close_code,
                "close_notes": f"No longer found by CloudSitrep on {taken}.",
                "cloudsitrep_status": "Resolved", "cloudsitrep_severity": f.severity, "cloudsitrep_check": f.check,
                "cloudsitrep_resource": _safe(str(f.resource)), "cloudsitrep_account": f.account,
                "cloudsitrep_region": f.region})
    script = folder / "ServiceNow - transform script (onBefore).js"
    script.write_text(SNOW_TRANSFORM_SCRIPT, encoding="utf-8")
    howto = folder / "ServiceNow - how to import.txt"
    howto.write_text(SNOW_HOWTO.format(csv=path.name, group=group or "(not set)", caller=caller or "(not set)",
                                       category=category or "(not set)", close=close_code), encoding="utf-8")
    return [path, script, howto]


SNOW_HOWTO = """Importing CloudSitrep findings into ServiceNow as Incidents
==============================================================

File: {csv}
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
4. Open the correlation_id field map and tick Coalesce. Save.
   Leave "Copy empty fields" UNticked, so a blank cell never wipes a value in an existing incident.
5. Transform Scripts > New. When: onBefore. Paste the contents of
   "ServiceNow - transform script (onBefore).js". Save. The script:
     - does not open an incident for a finding that was already fixed,
     - leaves resolved or closed incidents alone,
     - on open incidents only refreshes the description and due date, keeping the analyst's state,
       assignment, caller, category and priority,
     - reopens a resolved incident (In Progress) if the finding comes back.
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
