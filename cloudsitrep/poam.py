"""POA&M (Plan of Action and Milestones): every open finding as one plan-of-action item.

Generic NIST-style columns. Dates come from the finding itself (tickets.enrich_findings): first
detected, scheduled completion (CISA KEV due date, else first detected plus a per-risk number of
days). Point of Contact is filled only from an EC2 instance's Owner tag; Milestones and Comments are
left for the system owner. Nothing here calls AWS.
"""
from __future__ import annotations

import csv
from datetime import date, timezone
from pathlib import Path

from .runner import ScanResult
from .xlsxutil import _csv_safe

POAM_COLUMNS = [
    "POAM ID", "Weakness", "Weakness Description", "Category", "Detected By", "Asset Type", "Asset ID",
    "Asset Name", "Account", "Region", "Risk Rating", "Original Detection Date (first scan)", "Scheduled Completion Date",
    "Due Basis", "Days Open", "Status", "Status Date", "Remediation Plan", "Fix Available", "Reference",
    "Point of Contact", "Milestones", "Comments",
]
SHEET = "POA&M"
OWNER_TAGS = ("Owner", "owner")
# Only security and compliance weaknesses belong on a POA&M. Cost findings (savings) and Housekeeping findings
# (tidy-up, health and capacity: no control is deficient) stay on Operations Checks only.
EXCLUDED_CATEGORIES = ("Cost", "Housekeeping")
_SEV = {"High": 0, "Medium": 1, "Low": 2}
# The same kind of asset under the names different sources give it (Inspector, Config, Security Hub), so one
# filter (export --where "Asset Type=EC2 Instance") finds every row for it.
EC2_TYPES = ("EC2 Instance", "AWS_EC2_INSTANCE", "AWS::EC2::Instance", "AwsEc2Instance")


def asset_type(rtype) -> str:
    return "EC2 Instance" if rtype in EC2_TYPES else rtype


def detected_by(category: str, check: str) -> str:
    """The data source behind a finding, from its check name and category."""
    c = check.lower()
    if "inspector" in c:
        return "Amazon Inspector"
    for word, name in (("security hub", "AWS Security Hub"), ("access analyzer", "IAM Access Analyzer"),
                       ("macie", "Amazon Macie"), ("guardduty", "Amazon GuardDuty")):
        if word in c:
            return name
    if category == "Patching":
        return "Systems Manager Patch Manager"
    return "AWS configuration review"


def scan_date(res: ScanResult) -> date:
    return res.started.astimezone(timezone.utc).date()


def _owners(res: ScanResult) -> dict:
    out = {}
    for r in res.rows.get("ec2_instances", []):
        tags = r.get("_tags") or {}
        owner = next((str(tags[k]) for k in OWNER_TAGS if tags.get(k)), "")
        if owner:
            out[(str(r.get("Account", "")), str(r.get("InstanceId", "")))] = owner
    return out


def _fix_available(f, ref: str) -> str:
    from .fixrisk import LOW, risk_for
    from .tickets import command_for
    # an enriched finding's fix is final: "" can mean no command works for this resource (stopped, unmanaged)
    cmd = f.fix if hasattr(f, "fix") else command_for(f.check, f.resource_type, [str(f.resource)], f.region, f.name)
    if any(ln.strip() and not ln.lstrip().startswith("#") for ln in cmd.split("\n")):   # advice alone is no command
        return "Fix command - low risk" if risk_for(f.check, cmd) == LOW else "Fix command - review first"
    return "Guide" if ref else ""


def poam_rows(res: ScanResult, findings) -> list[dict]:
    """One row per (already enriched) finding outside EXCLUDED_CATEGORIES: overdue first, then risk, then scheduled completion."""
    from .checkdocs import reference_for
    today = scan_date(res)
    stamp = today.isoformat()
    owners = _owners(res)
    rows = []
    for f in findings:
        if f.category in EXCLUDED_CATEGORIES:
            continue
        try:
            days_open = max(0, (today - date.fromisoformat(str(f.first_seen)[:10])).days)
        except ValueError:
            days_open = ""
        ref = reference_for(f.check)
        poc = owners.get((str(f.account), str(f.resource)), "") if f.resource_type in EC2_TYPES \
            or str(f.resource).startswith("i-") else ""
        rows.append({
            "POAM ID": f.finding_id, "Weakness": f.check, "Weakness Description": f.detail,
            "Category": f.category, "Detected By": detected_by(f.category, f.check),
            "Asset Type": asset_type(f.resource_type), "Asset ID": f.resource, "Asset Name": f.name, "Account": f.account,
            "Region": f.region, "Risk Rating": f.severity, "Original Detection Date (first scan)": f.first_seen,
            "Scheduled Completion Date": f.due, "Due Basis": f.due_basis, "Days Open": days_open,
            "Status": "Overdue" if f.overdue else "Open", "Status Date": stamp, "Remediation Plan": f.action,
            "Fix Available": _fix_available(f, ref), "Reference": ref, "Point of Contact": poc,
            "Milestones": "", "Comments": "",
        })
    rows.sort(key=lambda r: (r["Status"] != "Overdue", _SEV.get(r["Risk Rating"], 9),
                             str(r["Scheduled Completion Date"]), str(r["POAM ID"])))
    return rows


def due_note() -> str:
    from .tickets import due_days
    d = due_days()
    return (f"Due dates: CISA KEV due date for known-exploited CVEs; otherwise first detected + {d['High']}/"
            f"{d['Medium']}/{d['Low']} days by risk rating (High/Medium/Low; adjustable in the scan settings). "
            "Only security and compliance weaknesses are listed: Cost (savings) and Housekeeping (tidy-up, health "
            "and capacity) findings are left out; they are on Operations Checks. Original "
            "Detection Date is the first scan of this report's history that saw the finding, so on a new "
            "install it is the scan date and Days Open starts at 0. "
            "Fill in Point of Contact and Milestones before handing it on.")


def write_poam_csv(rows: list[dict], path: Path) -> Path:
    """Cells that a spreadsheet could run as formulas are neutralised (same rule as the other CSVs)."""
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=POAM_COLUMNS)
        w.writeheader()
        w.writerows({k: _csv_safe(v) for k, v in r.items()} for r in rows)
    return path


def write_poam_sheet(wb, res: ScanResult, findings, kit) -> None:
    """The POA&M sheet: a note on the due dates, then one row per open finding."""
    from openpyxl.styles import Alignment, PatternFill
    from openpyxl.utils import get_column_letter
    from .xlsxutil import _cell, banner
    Font = kit.Font
    rows = poam_rows(res, findings)
    sh = wb.create_sheet(SHEET)
    banner(sh, res)
    sh.append(("POA&M (Plan of Action and Milestones)",))
    sh.cell(row=sh.max_row, column=1).font = Font(bold=True, size=14)
    sh.append((due_note(),))
    note = sh.max_row
    sh.cell(row=note, column=1).font = Font(italic=True, color="666666")
    sh.cell(row=note, column=1).alignment = Alignment(wrap_text=True, vertical="top")
    sh.merge_cells(start_row=note, start_column=1, end_row=note, end_column=8)
    sh.row_dimensions[note].height = 48
    sh.append(())
    sh.append(POAM_COLUMNS)
    head = sh.max_row
    for c in range(1, len(POAM_COLUMNS) + 1):
        cell = sh.cell(row=head, column=c)
        cell.font, cell.fill = kit.head_font, kit.head_fill
    sev_fill = {"High": PatternFill("solid", fgColor="F8CBAD"), "Medium": PatternFill("solid", fgColor="FFE699")}
    overdue_fill = PatternFill("solid", fgColor="F8CBAD")
    risk_col, status_col = POAM_COLUMNS.index("Risk Rating") + 1, POAM_COLUMNS.index("Status") + 1
    wrap_cols = {POAM_COLUMNS.index(c) + 1 for c in ("Weakness Description", "Remediation Plan")}
    top = Alignment(vertical="top")
    wrap = Alignment(wrap_text=True, vertical="top")
    for r in rows:
        sh.append([_cell(r[c]) for c in POAM_COLUMNS])
        n = sh.max_row
        for c in range(1, len(POAM_COLUMNS) + 1):
            sh.cell(row=n, column=c).alignment = wrap if c in wrap_cols else top
        if r["Risk Rating"] in sev_fill:
            sh.cell(row=n, column=risk_col).fill = sev_fill[r["Risk Rating"]]
        if r["Status"] == "Overdue":
            sh.cell(row=n, column=status_col).fill = overdue_fill
    if not rows:
        sh.append(("", "No open findings (Cost and Housekeeping findings are not listed here)"))
    sh.auto_filter.ref = f"A{head}:{get_column_letter(len(POAM_COLUMNS))}{sh.max_row}"
    sh.freeze_panes = f"A{head + 1}"
    widths = {"POAM ID": 14, "Weakness": 40, "Weakness Description": 60, "Category": 18, "Detected By": 28,
              "Asset Type": 16, "Asset ID": 24, "Asset Name": 24, "Account": 14, "Region": 14, "Risk Rating": 12,
              "Original Detection Date (first scan)": 16, "Scheduled Completion Date": 16, "Due Basis": 30, "Days Open": 10,
              "Status": 11, "Status Date": 12, "Remediation Plan": 60, "Fix Available": 26, "Reference": 40,
              "Point of Contact": 22, "Milestones": 30, "Comments": 30}
    for i, c in enumerate(POAM_COLUMNS, 1):
        sh.column_dimensions[get_column_letter(i)].width = widths[c]
