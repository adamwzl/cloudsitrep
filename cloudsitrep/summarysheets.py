"""The Summary, Briefing, Changes, OS Summary and Software Summary sheets, the scan-errors workbook, workbook saving and document properties."""
from __future__ import annotations

import re
from datetime import timezone
from pathlib import Path

from .costsheets import money
from .runner import ScanResult
from .sections import NOT_RESOURCES, empty_collectors, section_of
from .xlsxutil import (DATA_HEADER_ROW, _cell, _neutralise_formulas, _rewrite_app_props, banner, caller_name,
                       internal_link, safe_filename)


def _summary_rows(res: ScanResult) -> list[tuple[str, str, int]]:
    return [(col.title, col.group, len(res.rows.get(col.key, []))) for col in res.collectors]


def os_summary(res: ScanResult) -> list[dict]:
    """Instance counts per operating system (from the ec2_instances rows)."""
    counts: dict[tuple[str, str], dict] = {}
    for r in res.rows.get("ec2_instances", []):
        key = (r.get("OS") or "Unknown", r.get("OSSupport", ""))
        c = counts.setdefault(key, {"OS": key[0], "OSSupport": key[1], "Running": 0, "Stopped": 0,
                                    "Other": 0, "Total": 0, "ViaSSM": 0})
        state = r.get("State")
        c["Running" if state == "running" else "Stopped" if state == "stopped" else "Other"] += 1
        c["Total"] += 1
        c["ViaSSM"] += r.get("OSSource") == "SSM agent"
    return sorted(counts.values(), key=lambda c: (-c["Total"], c["OS"]))


def report_title(res: ScanResult, account_name: str = "") -> str:
    """e.g. "PROD-GOV - AWS Situation Report - Dec 2026" (friendly name omitted if not given)."""
    month = res.started.strftime("%b %Y")
    name = account_name.strip()
    return f"{name} - AWS Situation Report - {month}" if name else f"AWS Situation Report - {month}"


def _status_text(res: ScanResult) -> str:
    from .runner import scan_status
    from .runner import policy_blocked_regions, no_route_regions
    st = scan_status(res)
    text = st if st == "Complete" else f"{st} - some data could not be read (see the Scan Errors workbook)"
    blocked = policy_blocked_regions(res)
    if blocked:
        text += f"; {len(blocked)} region(s) denied by organization policy (SCP), not scanned: {', '.join(blocked)}"
    unrouted = no_route_regions(res)
    if unrouted:
        text += (f"; {len(unrouted)} region(s) with no network route (no internet and no VPC endpoints), "
                 f"not scanned: {', '.join(unrouted)}")
    return text


def base_name(res: ScanResult, account_name: str = "") -> str:
    return safe_filename(report_title(res, account_name))


def _save_workbook(wb, res: ScanResult, path: Path, title: str, neutralise: bool = True) -> Path:
    """Save with the scan's caller as author and Excel-standard document properties."""
    path.parent.mkdir(parents=True, exist_ok=True)
    author = caller_name(res.arn)
    props = wb.properties
    props.creator = author
    props.lastModifiedBy = author
    props.title = title
    props.created = props.modified = res.started.astimezone(timezone.utc).replace(tzinfo=None)
    _provenance(wb, res)
    from .marking import apply_print_marking
    apply_print_marking(wb, res.marking)
    if res.marking:
        props.category = res.marking
        props.keywords = res.marking
    if neutralise:
        _neutralise_formulas(wb)
    wb.save(path)
    _rewrite_app_props(path)
    return path


def resumed_text(res: ScanResult) -> str:
    """Says so when part of the data was carried over from an interrupted run (older than the scan start)."""
    r = (getattr(res, "extras", None) or {}).get("resumed")
    if not r or not r.get("tasks"):
        return ""
    return (f"{r['tasks']} task(s) carried over from an interrupted run, oldest collected "
            f"{r['oldest'].astimezone(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')} UTC")


def _provenance(wb, res: ScanResult) -> None:
    """Custom document properties an assessor can check (File > Info > Properties > Custom)."""
    from openpyxl.packaging.custom import StringProperty
    from .runner import scan_status
    values = {"Scan status": scan_status(res),
              "Scanned by": res.arn,
              "Scan started (UTC)": res.started.strftime("%Y-%m-%d %H:%M:%S"),
              "Marking": res.marking or "(none)"}
    if resumed_text(res):
        values["Resumed tasks"] = resumed_text(res)
    existing = {p.name for p in wb.custom_doc_props.props}
    for name, value in values.items():
        if name not in existing:
            wb.custom_doc_props.append(StringProperty(name=name, value=str(value)))


def errors_title(res: ScanResult, account_name: str = "") -> str:
    return f"{report_title(res, account_name)} - Scan Errors"


def write_errors_xlsx(res: ScanResult, path: Path, account_name: str = "") -> Path:
    """Separate workbook listing every API call that failed or was skipped during the scan."""
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    def font(**kw):
        kw.setdefault("name", "Calibri")
        kw.setdefault("size", 11)
        return Font(**kw)

    titles = {c.key: c.title for c in res.collectors}
    wb = Workbook()
    ws = wb.active
    ws.title = "Scan Errors"
    banner(ws, res)
    ws.append((errors_title(res, account_name),))
    ws.cell(row=ws.max_row, column=1).font = font(bold=True, size=14)
    ws.append(())
    real = sum(e["Severity"] == "error" for e in res.errors)
    for label, value in (
        ("Account", res.account + (f" ({account_name})" if account_name else "")),
        ("Date (UTC)", res.started.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")),
        ("Errors", real),
        ("Regions denied by organization policy (SCP)",
         ", ".join(sorted({e["Region"] for e in res.errors if e["Severity"] == "policy"})) or "none"),
        ("Regions with no network route (no internet, no VPC endpoints)",
         ", ".join(sorted({e["Region"] for e in res.errors if e["Severity"] == "noroute"})) or "none"),
        ("Not enabled / not available", sum(e["Severity"] == "info" for e in res.errors)),
    ):
        ws.append((label, value))
        ws.cell(row=ws.max_row, column=1).font = font(bold=True)
        ws.cell(row=ws.max_row, column=2).alignment = Alignment(horizontal="left")
    ws.append(())
    cols = ["Resource type", "Region", "Severity", "Code", "Message"]
    ws.append(cols)
    hdr = ws.max_row
    for c in range(1, len(cols) + 1):
        cell = ws.cell(row=hdr, column=c)
        cell.font, cell.fill = font(bold=True, color="FFFFFF"), PatternFill("solid", fgColor="1F3B57")
    for e in sorted(res.errors, key=lambda e: (e["Severity"] != "error", titles.get(e["Collector"], ""),
                                                e["Region"])):
        ws.append((titles.get(e["Collector"], e["Collector"]), e["Region"], e["Severity"], e["Code"],
                   e["Message"]))
    ws.auto_filter.ref = f"A{hdr}:E{ws.max_row}"
    ws.freeze_panes = f"A{hdr + 1}"
    from .permissions import missing_permissions
    miss = missing_permissions(res)
    if miss:         # the full list the Briefing truncates
        ws.append(())
        ws.append(("Missing permissions (add these read-only actions to the scan role)",))
        ws.cell(row=ws.max_row, column=1).font = font(bold=True)
        ws.append(("Action", "", "", "Accounts", "Sheets"))      # long lists go in the wide columns
        for c in (1, 4, 5):
            cell = ws.cell(row=ws.max_row, column=c)
            cell.font, cell.fill = font(bold=True, color="FFFFFF"), PatternFill("solid", fgColor="1F3B57")
        for m in miss:
            ws.append((m["Action"], "", "", ", ".join(m["Accounts"]), ", ".join(m["Sheets"])))
    for i, w in enumerate((32, 16, 10, 28, 100), 1):
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.sheet_view.showGridLines = False
    return _save_workbook(wb, res, path, errors_title(res, account_name))


def software_summary(res: ScanResult) -> list[dict]:
    """Distinct software name/version/publisher with the number of instances it is installed on."""
    groups: dict[tuple, set] = {}
    for r in res.rows.get("software_inventory", []):
        key = (r.get("Software", ""), r.get("Version", ""), r.get("Publisher", ""))
        groups.setdefault(key, set()).add(r.get("InstanceId", ""))
    out = []
    for (name, ver, pub), ids in sorted(groups.items(), key=lambda kv: (kv[0][0].lower(), kv[0][1])):
        ids_sorted = sorted(ids)
        out.append({"Software": name, "Version": ver, "Publisher": pub, "Instances": len(ids_sorted),
                    "InstanceIds": ", ".join(ids_sorted[:25]) + (" ..." if len(ids_sorted) > 25 else "")})
    return out


def sitrep_summary(res: ScanResult, ops) -> dict:
    """The handful of numbers the briefing compares from run to run."""
    from .runner import scan_status
    findings, _ = ops
    out = {"status": scan_status(res), "accounts": len(res.accounts or [res.account]),
           "high": sum(f.severity == "High" for f in findings),
           "medium": sum(f.severity == "Medium" for f in findings),
           "low": sum(f.severity == "Low" for f in findings)}
    if "patch_compliance" in res.rows:
        from .patching import dashboard
        d = dashboard(res)
        out.update({"in_scope": d["in_scope"], "compliance_pct": d["compliance_pct"], "critical": d["critical"],
                    "kev_instances": d["kev_instances"], "overdue_instances": d["overdue_instances"],
                    "not_managed": dict(d["status"])["Not managed (no SSM agent)"]})
    if "patch_schedules" in res.rows and "ec2_instances" in res.rows:
        from .schedule import coverage_rows, coverage_summary
        out["unscheduled_gap"] = coverage_summary(coverage_rows(res))["gap"]
    from .sections import _has_lifecycle
    if _has_lifecycle(res):      # the End of Support register's own PAST / SOON (180-day) statuses
        from .lifecycle import PAST, SOON, support_rows
        sup = support_rows(res)
        out.update({"eos_past": sum(r["Status"] == PAST for r in sup), "eos_soon": sum(r["Status"] == SOON for r in sup)})
    if any(k in res.rows for k in ("cost_by_service", "cost_optimization_hub", "compute_optimizer")):
        from .cost import cost_summary
        c = cost_summary(res)
        out.update({"cost_last_month": c["last_month"], "cost_forecast_next": c["forecast_next_month"],
                    "cost_savings": c["savings"], "cost_next_if_done": c["next_if_done"]})
        if res.partition != "aws":
            from .cost import govcloud_estimate
            g = govcloud_estimate(res)
            if g:
                out["cost_gov_estimate"] = g["total"]
    return out


BRIEFING_ROWS = (
    ("status", "Scan status"), ("accounts", "Accounts"), ("in_scope", "Instances in patch scope"),
    ("compliance_pct", "Patch compliance (% of scanned)"), ("critical", "Critical patches missing"),
    ("kev_instances", "Instances missing known-exploited fixes (CISA KEV)"),
    ("overdue_instances", "Instances with overdue patches"),
    ("unscheduled_gap", "Instances missing patches that no schedule installs"),
    ("not_managed", "Instances not managed by SSM"),
    ("eos_past", "Resources past end of support"), ("eos_soon", "Resources whose support ends within 180 days"),
    ("cost_last_month", "AWS cost last month"), ("cost_forecast_next", "AWS forecast for next month"),
    ("cost_gov_estimate", "Estimated monthly run rate, EC2 + EBS (on-demand list price; not the bill)"),
    ("cost_savings", "Savings found (per month)"), ("cost_next_if_done", "Next month if every recommendation is done"),
    ("high", "High findings"), ("medium", "Medium findings"), ("low", "Low findings"))


def write_briefing(sh, res: ScanResult, ops, account_name, Font, head_font, head_fill, link_font) -> None:
    """One printable page: bottom line, key figures against the last run, top actions."""
    from openpyxl.styles import Alignment
    from .kev import as_of as kev_as_of
    from .marking import handling_note
    from .opschecks import CATEGORY_ORDER
    findings, _ = ops
    now = res.extras.get("summary") or sitrep_summary(res, ops)
    chg = res.extras.get("changes")
    prev = (chg or {}).get("summary_prev") or {}
    wrap = Alignment(wrap_text=True, vertical="top")
    left = Alignment(horizontal="left", vertical="top")
    banner(sh, res)
    sh.append((f"{report_title(res, account_name)} - Briefing",))
    sh.cell(row=sh.max_row, column=1).font = Font(bold=True, size=14)
    sh.append((f"Generated {res.started.astimezone(timezone.utc).strftime('%d %b %Y %H:%M')} UTC - partition "
               f"{res.partition}, {len(res.regions)} region(s), FIPS endpoints {'on' if res.fips else 'off'}",))
    sh.cell(row=sh.max_row, column=1).font = Font(italic=True, color="666666")
    sh.append(())

    # Bottom line up front
    parts = []
    if now.get("compliance_pct") is not None:
        parts.append(f"Patching {now['compliance_pct']}% compliant")
    if now.get("kev_instances"):
        parts.append(f"{now['kev_instances']} instance(s) missing fixes for actively exploited CVEs")
    if now.get("not_managed"):
        parts.append(f"{now['not_managed']} instance(s) invisible to Patch Manager")
    if now.get("eos_past"):
        parts.append(f"{now['eos_past']} resource(s) past end of support")
    parts.append(f"{now['high']} High finding(s)")
    if now["status"] != "Complete":
        parts.append(f"scan {now['status'].upper()} - see Scan Errors")
    sh.append(("BOTTOM LINE",))
    sh.cell(row=sh.max_row, column=1).font = Font(bold=True)
    sh.append(("; ".join(parts) + ".",))
    sh.cell(row=sh.max_row, column=1).font = Font(bold=True, size=12, color="C00000" if now["high"] else "375623")
    sh.cell(row=sh.max_row, column=1).alignment = wrap
    sh.merge_cells(start_row=sh.max_row, start_column=1, end_row=sh.max_row, end_column=4)
    sh.row_dimensions[sh.max_row].height = 34
    from .permissions import missing_summary
    miss = missing_summary(res)
    if miss:
        sh.append((miss,))
        sh.cell(row=sh.max_row, column=1).font = Font(bold=True, color="C00000")
        sh.cell(row=sh.max_row, column=1).alignment = wrap
        sh.merge_cells(start_row=sh.max_row, start_column=1, end_row=sh.max_row, end_column=4)
        sh.row_dimensions[sh.max_row].height = 62
    sh.append(())

    def header(*cols):
        sh.append(cols)
        for c in range(1, len(cols) + 1):
            cell = sh.cell(row=sh.max_row, column=c)
            cell.font, cell.fill = head_font, head_fill

    # Fix these first: the instances to patch first, and why (exploited CVEs x exposure x age)
    ff = res.extras.get("fix_first")
    if ff is None:
        from .fixfirst import fix_first_rows
        ff = fix_first_rows(res)
    from .fixfirst import unranked_note
    if not ff and unranked_note(res):
        sh.append(("FIX FIRST: " + unranked_note(res),))
        sh.cell(row=sh.max_row, column=1).font = Font(bold=True, color="C00000")
        sh.append(())
    if ff:
        header(f"Fix these {min(5, len(ff))} first", "Score", "Account", "Why")
        for r in ff[:5]:
            sh.append((f"{r['Rank']}. {r['Name'] or r['InstanceId']} ({r['InstanceId']})", r["Score"],
                       r["Account"], r["Why"]))
            a = sh.cell(row=sh.max_row, column=1)
            if "Fix First" in sh.parent.sheetnames:
                internal_link(a, "Fix First", r["Rank"] + DATA_HEADER_ROW)
                a.font = link_font
            for c in (1, 2, 3):
                sh.cell(row=sh.max_row, column=c).alignment = left
            sh.cell(row=sh.max_row, column=4).alignment = wrap
        if unranked_note(res):
            sh.append(("Also: " + unranked_note(res),))
            sh.cell(row=sh.max_row, column=1).font = Font(italic=True, color="C00000")
        sh.append(("", f"All {len(ff)} ranked ->" if len(ff) > 5 else "Ranking ->"))
        if "Fix First" in sh.parent.sheetnames:
            internal_link(sh.cell(row=sh.max_row, column=2), "Fix First")
            sh.cell(row=sh.max_row, column=2).font = link_font
        sh.append(())

    have_prev = bool(prev)
    header("Key figure", "Now", "Last run" if have_prev else "", "Change" if have_prev else "")
    for key, label in BRIEFING_ROWS:
        if key not in now:
            continue
        v, p = now.get(key), prev.get(key)
        delta = ""
        if have_prev and isinstance(v, (int, float)) and isinstance(p, (int, float)) and v != p:
            delta = f"{v - p:+}"
        fmt = (lambda x: f"{x}%") if key == "compliance_pct" else (lambda x: money(x)) if key.startswith("cost_") \
            else (lambda x: x)
        shown = "n/a" if v is None else fmt(v)
        before = "" if not have_prev or p is None else fmt(p)
        if key.startswith("cost_") and delta:
            delta = f"{'+' if v - p > 0 else '-'}{money(abs(round(v - p, 2)))}"
        sh.append((label, shown, before, delta))
        for c in (2, 3, 4):
            sh.cell(row=sh.max_row, column=c).alignment = left
    trend = [t for t in res.extras.get("trend") or [] if t.get("compliance_pct") is not None]
    if trend:
        line = " -> ".join(f"{t['taken'][5:10]} {t['compliance_pct']}%" for t in trend)
        sh.append(("Patch compliance trend", f"{line} -> now {now.get('compliance_pct')}%"))
    sh.append(())

    # Top actions: High findings grouped by check (patching first), topped up with Medium
    header("Top actions", "Resources", "Severity", "Suggested action")
    groups: dict = {}
    for f in findings:
        g = groups.setdefault((f.severity, f.category, f.check), {"n": 0, "action": f.action})
        g["n"] += 1
    sev = {"High": 0, "Medium": 1, "Low": 2}
    ranked = sorted(groups.items(), key=lambda kv: (sev.get(kv[0][0], 9), CATEGORY_ORDER.index(kv[0][1])
                                                     if kv[0][1] in CATEGORY_ORDER else 9, -kv[1]["n"]))
    shown = [kv for kv in ranked if kv[0][0] in ("High", "Medium")][:10]
    for (severity, _, check_name), g in shown:
        sh.append((check_name, g["n"], severity, g["action"]))
        for c in (1, 2, 3):
            sh.cell(row=sh.max_row, column=c).alignment = left
        sh.cell(row=sh.max_row, column=4).alignment = wrap
    if not shown:
        sh.append(("No High or Medium findings.",))
    sh.append(("", "All findings ->"))
    internal_link(sh.cell(row=sh.max_row, column=2), "Operations Checks")
    sh.cell(row=sh.max_row, column=2).font = link_font
    sh.append(())

    # Changes since the last run
    sh.append(("Since the last run",))
    sh.cell(row=sh.max_row, column=1).font = Font(bold=True)
    if chg is None:
        sh.append(("History is off for this run (--no-history).",))
    elif chg["first_run"]:
        sh.append(("First report for these accounts: changes and patch aging start from the next run.",))
    else:
        new_high = sum(f.severity == "High" for f in chg["new"])
        sh.append((f"Previous run {chg['previous_taken'][:10]}: {len(chg['new'])} new findings ({new_high} High), "
                   f"{len(chg['resolved'])} resolved, {len(chg['status'])} instance(s) changed patch status"
                   + (f"; {len(chg['not_rechecked'])} not re-checked (data unreadable this run)"
                      if chg.get("not_rechecked") else "") + ".",))
        sh.append(("", "Details ->"))
        internal_link(sh.cell(row=sh.max_row, column=2), "Changes")
        sh.cell(row=sh.max_row, column=2).font = link_font
    sh.append(())
    if res.rows.get("ec2_instances"):
        # for scanners that report only an IP address: one line, so the sheet is found from the front page
        from .history import ip_history_rows
        if ip_history_rows(res):
            sh.append(("Which instance had an IP address?", "IP lookup ->"))
            internal_link(sh.cell(row=sh.max_row, column=2), "IP Address History")
            sh.cell(row=sh.max_row, column=2).font = link_font
            sh.append(())
    note = handling_note(res.marking)
    sh.append((f"Known-exploited CVE data: CISA KEV {kev_as_of()}." + (f" {note}" if note else ""),))
    sh.cell(row=sh.max_row, column=1).font = Font(italic=True, color="666666", size=9)
    sh.column_dimensions["A"].width = 52
    sh.column_dimensions["B"].width = 14
    sh.column_dimensions["C"].width = 14
    sh.column_dimensions["D"].width = 70
    sh.sheet_view.showGridLines = False
    sh.page_setup.orientation = "portrait"
    sh.page_setup.fitToWidth = 1
    sh.page_setup.fitToHeight = 1
    sh.sheet_properties.pageSetUpPr.fitToPage = True


def write_changes(sh, res: ScanResult, Font, head_font, head_fill) -> None:
    chg = res.extras["changes"]
    banner(sh, res)
    sh.append(("Changes since the last run",))
    sh.cell(row=sh.max_row, column=1).font = Font(bold=True, size=14)
    if chg["first_run"]:
        sh.append(("This is the first report for these accounts; the next run will list what changed.",))
        return
    sh.append((f"Compared with the run of {chg['previous_taken'][:10]}.",))
    sh.cell(row=sh.max_row, column=1).font = Font(italic=True, color="666666")

    def table(title, cols, rows):
        sh.append(())
        sh.append((f"{title} ({len(rows)})",))
        sh.cell(row=sh.max_row, column=1).font = Font(bold=True)
        sh.append(cols)
        for c in range(1, len(cols) + 1):
            cell = sh.cell(row=sh.max_row, column=c)
            cell.font, cell.fill = head_font, head_fill
        for r in rows:
            sh.append([_cell(x) for x in r])
        if not rows:
            sh.append(("None",))

    table("New findings", ("Severity", "Check", "Resource", "Name", "Account", "Region", "Detail"),
          [(f.severity, f.check, f.resource, f.name, f.account, f.region, f.detail) for f in chg["new"]])
    table("Resolved findings", ("Severity", "Check", "Resource", "Name", "Account", "Region", "Was"),
          [(f["severity"], f["check"], f["resource"], f.get("name", ""), f.get("account", ""), f["region"],
            f.get("detail", "")) for f in chg["resolved"]])
    if chg.get("not_rechecked"):
        table("Not re-checked this run - data unreadable, carried forward (not resolved)",
              ("Severity", "Check", "Resource", "Name", "Account", "Region", "Last seen"),
              [(f["severity"], f["check"], f["resource"], f.get("name", ""), f.get("account", ""), f["region"],
                f.get("detail", "")) for f in chg["not_rechecked"]])
    carried = (res.extras.get("history") or {}).get("carried_patches")
    if carried:
        sh.append(())
        sh.append((f"{carried} missing patch(es) on instances whose patch data couldn't be read this run keep "
                   "their first-seen dates, so patch aging does not restart.",))
        sh.cell(row=sh.max_row, column=1).font = Font(italic=True, color="666666")
    table("Patch status changes", ("InstanceId", "Name", "Account", "Region", "Was", "Now"),
          [(r["InstanceId"], r["Name"], r["Account"], r["Region"], r["Was"], r["Now"]) for r in chg["status"]])
    for letter, width in zip("ABCDEFG", (12, 46, 24, 22, 14, 15, 60)):
        sh.column_dimensions[letter].width = width


def write_summary_sheet(ws, res: ScanResult, account_name: str, ops, kit):
    """The Summary sheet: run details, link rows to the other report sheets, the resource-type table
    and the per-region table. Returns (sheet_for, ops_link_row, ssm_link_row, patch_link_row,
    os_link_row, sw_link_row): the collector -> sheet title map, and the rows whose column B is
    turned into a link once the sheet it points at exists."""
    from openpyxl.styles import Alignment
    Font, head_font, head_fill, link_font = kit.Font, kit.head_font, kit.head_fill, kit.link_font
    left = Alignment(horizontal="left")
    grey = Font(color="999999")

    def ts(dt):
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if dt else ""

    def table_header(cols):
        ws.append(cols)
        for c in range(1, len(cols) + 1):
            cell = ws.cell(row=ws.max_row, column=c)
            cell.font, cell.fill = head_font, head_fill

    # Installed packages are attributes of instances, not resources: keep them out of the totals
    total = sum(len(v) for k, v in res.rows.items() if k not in NOT_RESOURCES)
    banner(ws, res)
    ws.append((report_title(res, account_name),))
    ws.cell(row=ws.max_row, column=1).font = Font(bold=True, size=14)
    ws.append(())
    meta = [
        ("Account", res.account + (f" ({account_name})" if account_name else "")),
        ("Partition", res.partition),
        ("Regions scanned", f"{len(res.regions)} (breakdown below)"),
        ("Scope", f"Authorization boundary file {res.boundary}" if res.boundary
         else "Regions chosen at scan time (no boundary file)"),
        ("API endpoints", "FIPS" if res.fips else "Standard (non-FIPS)"),
        ("Date (UTC)", ts(res.started)),
    ]
    if resumed_text(res):
        meta.append(("Resumed data", resumed_text(res)))
    meta += [
        ("Total resources", total),
        ("Scan status", _status_text(res)),
    ]
    for label, value in meta:
        ws.append((label, value))
        ws.cell(row=ws.max_row, column=1).font = Font(bold=True)
        ws.cell(row=ws.max_row, column=2).alignment = left
    os_link_row = sw_link_row = ops_link_row = None
    if ops is not None:
        findings, results = ops
        n_high = sum(f.severity == "High" for f in findings)
        partly = sum(bool(c.not_checked) for c in results)
        ws.append(("Operations checks", f"{len(findings)} findings ({n_high} high) from {len(results)} checks"
                   + (f", {partly} partly checked" if partly else "") + " ->"))
        ws.cell(row=ws.max_row, column=1).font = Font(bold=True)
        ops_link_row = ws.max_row
    ssm_link_row = None
    if "ssm_managed_nodes" in res.rows:
        from .ssm import coverage
        c = coverage(res)
        ws.append(("Systems Manager", f"{c['managed']} managed ({c['offline']} offline); {c['not_managed']} EC2 "
                   f"instances not managed ({c['running_not_managed']} running)"
                   + (f"; {c['unknown']} unknown" if c["unknown"] else "") + " ->"))
        ws.cell(row=ws.max_row, column=1).font = Font(bold=True)
        ssm_link_row = ws.max_row
    patch_link_row = None
    if "patch_compliance" in res.rows:
        from .patching import dashboard as _dash
        d = _dash(res)
        pct = "n/a" if d["compliance_pct"] is None else f"{d['compliance_pct']}%"
        ws.append(("Patching", f"{pct} of scanned instances compliant; {d['critical']} critical missing; "
                   f"{dict(d['status'])['Not managed (no SSM agent)']} not managed ->"))
        ws.cell(row=ws.max_row, column=1).font = Font(bold=True)
        patch_link_row = ws.max_row
    if res.rows.get("ec2_instances"):
        ws.append(("Operating systems", "OS Summary ->"))
        ws.cell(row=ws.max_row, column=1).font = Font(bold=True)
        os_link_row = ws.max_row
    if "software_inventory" in res.rows:
        running = [r for r in res.rows.get("ec2_instances", []) if r.get("State") == "running"]
        with_sw = {r["InstanceId"] for r in res.rows["software_inventory"]}
        covered = sum(r["InstanceId"] in with_sw for r in running)
        ws.append(("Installed software", f"{covered} of {len(running)} running instances inventoried"))
        ws.cell(row=ws.max_row, column=1).font = Font(bold=True)
        ws.cell(row=ws.max_row, column=2).alignment = left
        if res.rows["software_inventory"]:
            ws.append(("", "Software Summary ->"))
            sw_link_row = ws.max_row
    ws.append(())

    used_titles = {"Summary", "Operations Checks", "Patch Dashboard", "Missing Patches", "OS Summary",
                   "Software Summary", "SSM Not Managed", "Briefing", "Changes"}
    sheet_for: dict[str, str] = {}
    for col in res.collectors:
        title = re.sub(r"\s+", " ", re.sub(r"[\[\]:*?/\\]", " ", col.title)).strip()[:31]
        n = 2
        while title in used_titles:
            title = f"{title[:28]}_{n}"
            n += 1
        used_titles.add(title)
        sheet_for[col.key] = title

    nothing = empty_collectors(res)
    hidden = {c.key for c in nothing}
    table_header(("Resource type", "Section", "Count"))
    for (title, group, count), col in zip(_summary_rows(res), res.collectors):
        if col.key in hidden:
            continue
        ws.append((title, section_of(col.key), count))
        r = ws.max_row
        if count:
            internal_link(ws.cell(row=r, column=1), sheet_for[col.key])
            ws.cell(row=r, column=1).font = link_font
        else:
            for c in range(1, 4):
                ws.cell(row=r, column=c).font = grey
    if nothing:     # one short list instead of a tab each
        import textwrap
        names = ", ".join(c.title for c in nothing)
        lines = textwrap.wrap(f"Nothing found ({len(nothing)}): {names}", 100)
        ws.append(())
        for i, line in enumerate(lines):
            ws.append((line,))
            ws.cell(row=ws.max_row, column=1).font = Font(bold=(i == 0), italic=True, color="666666")
        ws.append(("No sheet is written for these (or for services not enabled in the scanned regions).",))
        ws.cell(row=ws.max_row, column=1).font = Font(italic=True, color="999999")
    ws.append(())

    # Resources per region, busiest first; empty regions listed last in grey.
    per_region = {r: 0 for r in res.regions}
    for key, rows in res.rows.items():
        if key in NOT_RESOURCES:
            continue
        for row in rows:
            reg = row.get("Region", "")
            per_region[reg] = per_region.get(reg, 0) + 1
    table_header(("Region", "Resources"))
    for reg, cnt in sorted(per_region.items(), key=lambda kv: (kv[1] == 0, -kv[1], kv[0])):
        ws.append((reg, cnt))
        ws.cell(row=ws.max_row, column=2).alignment = left
        if cnt == 0:
            for c in range(1, 3):
                ws.cell(row=ws.max_row, column=c).font = grey

    ws.column_dimensions["A"].width = 34
    ws.column_dimensions["B"].width = 24
    ws.column_dimensions["C"].width = 11
    ws.sheet_view.showGridLines = False
    return sheet_for, ops_link_row, ssm_link_row, patch_link_row, os_link_row, sw_link_row


def write_os_summary_sheet(wb, res: ScanResult, summary: list[dict], pos: int, kit) -> None:
    """The OS Summary sheet (the caller checks there is something to show, then links the Summary row)."""
    from openpyxl.styles import PatternFill
    Font = kit.Font
    start_table, style_header, filter_all, autosize = (kit.start_table, kit.style_header, kit.filter_all,
                                                        kit.autosize)
    sh = wb.create_sheet("OS Summary", pos)
    cols = list(summary[0])
    start_table(sh, cols)
    for r in summary:
        sh.append([r[c] for c in cols])
    style_header(sh, len(cols))
    filter_all(sh)
    autosize(sh, summary, cols)
    warn = PatternFill("solid", fgColor="FCE4D6")
    for row in sh.iter_rows(min_row=DATA_HEADER_ROW + 1):
        if row[1].value:
            for cell in row:
                cell.fill = warn
    from .osinfo import support_table_as_of
    sh.append(())
    sh.append((f"End-of-support dates as of {support_table_as_of()}, from vendor lifecycle pages "
               "(bundled end-of-support table, one source per row). Versions not listed are not flagged.",))
    sh.cell(row=sh.max_row, column=1).font = Font(italic=True, color="666666")


def write_software_summary_sheet(wb, sw: list[dict], pos: int, kit) -> None:
    """The Software Summary sheet (the caller checks there is something to show, then links the Summary row)."""
    start_table, style_header, filter_all, autosize = (kit.start_table, kit.style_header, kit.filter_all,
                                                        kit.autosize)
    sh = wb.create_sheet("Software Summary", pos)
    cols = list(sw[0])
    start_table(sh, cols)
    for r in sw:
        sh.append([r[c] for c in cols])
    style_header(sh, len(cols))
    filter_all(sh)
    autosize(sh, sw, cols)
