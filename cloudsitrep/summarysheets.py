"""The Summary, Briefing, Changes, OS Summary and Software Summary sheets, the scan-errors workbook, workbook saving and document properties."""
from __future__ import annotations

import re
from datetime import timezone
from pathlib import Path

from .cost_mode import note_lines
from .runner import ScanResult
from .sections import NOT_RESOURCES, empty_collectors, section_of
from .xlsxutil import (DATA_HEADER_ROW, _cell, _neutralise_formulas, _rewrite_app_props, banner, caller_name,
                       clean_properties, guard_cells, internal_link, safe_filename)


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


def _fips_used(res: ScanResult) -> dict:
    from .coverage import of
    return {a: e["fips"] for a, e in of(res).items() if e["read"]}


def fips_word(res: ScanResult) -> str:
    """"on", "off" or "mixed": the short form of _endpoint_words, for the Briefing and the HTML."""
    used = _fips_used(res)
    if len(set(used.values())) > 1:
        return "mixed"
    return "on" if next(iter(used.values()), res.fips) else "off"


def _endpoint_words(res: ScanResult) -> str:
    """FIPS, standard, or both: a combined report says which account used which."""
    used = _fips_used(res)
    if fips_word(res) == "mixed":
        return (f"Mixed: FIPS for {', '.join(sorted(a for a, f in used.items() if f))}; standard (non-FIPS) for "
                f"{', '.join(sorted(a for a, f in used.items() if not f))}")
    return "FIPS" if fips_word(res) == "on" else "Standard (non-FIPS)"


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


def zip_base_name(res: ScanResult, account_name: str = "") -> str:
    """The download's name carries the day the scan started (UTC), e.g. "PROD - AWS Situation Report - 17 Dec 2026",
    so runs on different days don't pile up as (2), (3)... The files inside keep the month title."""
    day = res.started.strftime("%d %b %Y").lstrip("0")
    name = account_name.strip()
    return safe_filename(f"{name} - AWS Situation Report - {day}" if name else f"AWS Situation Report - {day}")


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
    clean_properties(wb)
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


def _version() -> str:
    from . import version_label
    return version_label()


def _provenance(wb, res: ScanResult) -> None:
    """Custom document properties an assessor can check (File > Info > Properties > Custom)."""
    from openpyxl.packaging.custom import StringProperty
    from .runner import scan_status
    values = {"Scan status": scan_status(res),
              "Scanned by": res.arn,
              "Scan started (UTC)": res.started.strftime("%Y-%m-%d %H:%M:%S"),
              "Marking": res.marking or "(none)",
              "Report version": _version()}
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
    guard_cells()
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
    cols = ["Resource type", "Account", "Region", "Severity", "Code", "Message"]
    ws.append(cols)
    hdr = ws.max_row
    for c in range(1, len(cols) + 1):
        cell = ws.cell(row=hdr, column=c)
        cell.font, cell.fill = font(bold=True, color="FFFFFF"), PatternFill("solid", fgColor="1F3B57")
    for e in sorted(res.errors, key=lambda e: (e["Severity"] != "error", titles.get(e["Collector"], ""),
                                                e["Region"])):
        ws.append((titles.get(e["Collector"], e["Collector"]), str(e.get("Account") or ""), e["Region"], e["Severity"], e.get("Code", ""),
                   e.get("Message", "")))
    ws.auto_filter.ref = f"A{hdr}:F{ws.max_row}"
    ws.freeze_panes = f"A{hdr + 1}"
    from .permissions import missing_permissions, unconfirmed_denials
    miss = missing_permissions(res)
    if miss:         # the full list the Briefing truncates
        ws.append(())
        ws.append(("Missing permissions (add these read-only actions to the scan role)",))
        ws.cell(row=ws.max_row, column=1).font = font(bold=True)
        ws.append(("Action", "", "", "", "Accounts", "Sheets"))      # long lists go in the wide columns
        for c in (1, 5, 6):
            cell = ws.cell(row=ws.max_row, column=c)
            cell.font, cell.fill = font(bold=True, color="FFFFFF"), PatternFill("solid", fgColor="1F3B57")
        for m in miss:
            ws.append((m["Action"], "", "", "", ", ".join(m["Accounts"]), ", ".join(m["Sheets"])))
    unsure = unconfirmed_denials(res)
    if unsure:
        ws.append(())
        ws.append(("Access denied, action not named (one of these, or another policy)",))
        ws.cell(row=ws.max_row, column=1).font = font(bold=True)
        ws.append(("Sheet", "", "", "", "Accounts", "Actions the sheet uses"))
        for c in (1, 5, 6):
            cell = ws.cell(row=ws.max_row, column=c)
            cell.font, cell.fill = font(bold=True, color="FFFFFF"), PatternFill("solid", fgColor="1F3B57")
        for u in unsure:
            ws.append((u["Sheet"], "", "", "", ", ".join(u["Accounts"]), ", ".join(u["Candidates"])))
    for i, w in enumerate((32, 16, 16, 10, 28, 100), 1):
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.sheet_view.showGridLines = False
    return _save_workbook(wb, res, path, errors_title(res, account_name))


def _instance(res: ScanResult, row: dict) -> tuple:
    """One instance: the same ID can exist in two accounts or Regions."""
    return str(row.get("Account") or res.account), str(row.get("Region") or ""), row.get("InstanceId", "")


def software_summary(res: ScanResult) -> list[dict]:
    """Distinct software name/version/publisher with the number of instances it is installed on."""
    groups: dict[tuple, set] = {}
    for r in res.rows.get("software_inventory", []):
        key = (r.get("Software", ""), r.get("Version", ""), r.get("Publisher", ""))
        groups.setdefault(key, set()).add(_instance(res, r))
    out = []
    for (name, ver, pub), ids in sorted(groups.items(), key=lambda kv: (kv[0][0].lower(), kv[0][1])):
        ids_sorted = sorted(i[2] for i in ids)
        out.append({"Software": name, "Version": ver, "Publisher": pub, "Instances": len(ids_sorted),
                    "InstanceIds": ", ".join(ids_sorted[:25]) + (" ..." if len(ids_sorted) > 25 else "")})
    return out


def disk_summary(res: ScanResult) -> dict:
    """Disk Space figures: disks Critical and Warning, the instances they are on, and running instances whose disks
    were not read (no agent data, not checked, or no recent data)."""
    rows = res.rows.get("disk_space", [])
    crit = [r for r in rows if r.get("Status") == "Critical"]
    warn = [r for r in rows if r.get("Status") == "Warning"]

    def inst(rs):
        return len({_instance(res, r) for r in rs})
    measured = {_instance(res, r) for r in rows if r.get("Status") in ("Critical", "Warning", "OK")}
    unread = {_instance(res, r) for r in rows} - measured
    return {"disks_critical": len(crit), "disks_warning": len(warn), "disk_instances_critical": inst(crit),
            "disk_instances_warning": inst(warn), "disk_instances_measured": len(measured),
            "disk_instances_unread": len(unread)}


def unconfirmed_counts(res: ScanResult) -> set[str]:
    """Which of CriticalMissing / SecurityMissing are only upper bounds in the Patch Dashboard: without an
    instance's Patch Details, AWS's count also takes in patches waiting for a reboot or rejected."""
    from .patching import instance_key, status_rows, urgent_absent
    rows = [r for r in status_rows(res) if r["State"] in ("running", "managed (non-EC2)")]
    absent = urgent_absent(res, rows)
    return {f for r in rows if absent[instance_key(res, r)] is None and (r["MissingCount"] or r["FailedCount"])
            for f in ("CriticalMissing", "SecurityMissing") if r[f]}


_PATCH_SOURCES = ("patch_compliance", "ec2_instances")
# Briefing figure -> the collectors its number comes from
FIGURE_SOURCES = {
    "in_scope": ("ec2_instances",),
    **dict.fromkeys(("compliance_pct", "critical", "not_managed"), _PATCH_SOURCES),
    **dict.fromkeys(("kev_instances", "overdue_instances"), ("patch_details", "ec2_instances")),
    "unscheduled_gap": ("patch_schedules", *_PATCH_SOURCES),
    **dict.fromkeys(("disks_critical", "disks_warning"), ("disk_space",)),
    "zombies": ("zombie_instances",),
}


def figure_flags(res: ScanResult, checks=()) -> dict:
    """{"cov_<figure>": 1 (a lower bound: not everything was read) or 0 (not checked)}, only for figures whose
    sources weren't fully read. Numbers, so the run history keeps them beside the figures."""
    from .coverage import asked, extent, left_alone, not_offered, read_anything
    from .sections import LIFECYCLE_SOURCES
    eos = tuple(k for k in LIFECYCLE_SOURCES if asked(res, k))
    out = {}
    for key, sources in {**FIGURE_SOURCES, "eos_past": eos, "eos_soon": eos}.items():
        if not sources:
            continue
        if not_offered(res, sources):      # nothing was looked at: not a measured zero
            out[f"cov_{key}"] = 0
            continue
        got = extent(res, sources)
        if key.startswith("eos") and got == "none" and any(extent(res, (k,)) != "none" for k in sources):
            got = "some"                # a register of many resource types: one of them is enough for "at least"
        if got != "all":
            out[f"cov_{key}"] = 1 if got == "some" else 0
    if any(e.get("Collector") == "kev" for e in res.errors):     # no catalog: no CVE can be called exploited
        out["cov_kev_instances"] = 0
        out.setdefault("cov_overdue_instances", 1)
    # a service left alone on purpose is said once, on its own check: EC2 Image Builder has no FIPS endpoint in
    # GovCloud, and would otherwise turn every count there into "at least"
    sources = {s for c in checks for s in c.sources if asked(res, s) and not left_alone(res, (s,))}
    if any(extent(res, (s,)) != "all" for s in sources):
        out.update(dict.fromkeys(("cov_high", "cov_medium", "cov_low"), 1 if read_anything(res) else 0))
    return out


def sitrep_summary(res: ScanResult, ops) -> dict:
    """The handful of numbers the briefing compares from run to run."""
    from .runner import scan_status
    from .coverage import asked
    findings, checks = ops
    out = {"status": scan_status(res), "accounts": len(res.accounts or [res.account]),
           "high": sum(f.severity == "High" for f in findings),
           "medium": sum(f.severity == "Medium" for f in findings),
           "low": sum(f.severity == "Low" for f in findings)}
    if asked(res, "patch_compliance"):
        from .patching import dashboard
        d = dashboard(res)
        out.update({"in_scope": d["in_scope"], "compliance_pct": d["compliance_pct"], "critical": d["critical"],
                    "kev_instances": d["kev_instances"], "overdue_instances": d["overdue_instances"],
                    "not_managed": dict(d["status"])["Not managed (no SSM agent)"]})
        if "CriticalMissing" in unconfirmed_counts(res):
            out["upper_critical"] = 1
        from .history import time_to_patch
        ttp = time_to_patch(res)
        out.update({"ttp_median": ttp["median"] if ttp["count"] else None, "ttp_count": ttp["count"] or None})
    if asked(res, "patch_schedules") and asked(res, "ec2_instances"):
        from .schedule import coverage_rows, coverage_summary
        out["unscheduled_gap"] = coverage_summary(coverage_rows(res))["gap"]
    from .sections import LIFECYCLE_SOURCES
    if any(asked(res, k) for k in LIFECYCLE_SOURCES):      # the End of Support register's own PAST / SOON (180-day) statuses
        from .lifecycle import PAST, SOON, support_rows
        sup = support_rows(res)
        out.update({"eos_past": sum(r["Status"] == PAST for r in sup), "eos_soon": sum(r["Status"] == SOON for r in sup)})
    if asked(res, "zombie_instances"):
        zs = [z for z in res.rows.get("zombie_instances", []) if z.get("Verdict") == "Zombie"]
        out["zombies"] = len(zs)
        out["zombie_cost"] = round(sum(z["EstMonthlyCost"] for z in zs if isinstance(z.get("EstMonthlyCost"), (int, float))), 2)
        red = [z for z in zs if z.get("Level") == "Red"]
        out["zombies_red"] = len(red)
        out["zombie_red_cost"] = round(sum(z["EstMonthlyCost"] for z in red
                                           if isinstance(z.get("EstMonthlyCost"), (int, float))), 2)
    if asked(res, "disk_space"):
        out.update(disk_summary(res))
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
    for flag, how in figure_flags(res, checks).items():
        key = flag[4:]
        if key in out:
            out[flag] = how
            if not how:
                out[key] = None          # nothing read: there is no number, not a zero
    if out.get("cov_zombies") == 0:
        out.pop("zombie_cost", None)
    return out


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


def _terms() -> list[tuple[str, str]]:
    """Plain definitions of the words the report uses, taken from what the code actually counts."""
    from .kev import as_of as kev_as_of
    from .lifecycle import SOON_DAYS
    from .patching import PATCH_SLA_DAYS
    from .tickets import due_days
    d = due_days()
    return [
        ("In patch scope", "Running EC2 instances, plus servers outside EC2 that Systems Manager manages. Stopped "
                           "and terminated instances are not counted."),
        ("Managed by SSM", "Registered with Systems Manager (agent installed, instance profile allowing it). Patch "
                           "Manager can only scan and patch managed instances."),
        ("Compliant", "Patch Manager's latest scan found no missing, failed or rejected patch. Compliance % is compliant "
                      "instances divided by instances with a scan result; never-scanned, not-managed and unreadable "
                      "instances are left out of the percentage. An instance waiting only for a reboot counts as "
                      "non-compliant, as in AWS."),
        ("Known-exploited (KEV)", f"A CVE on CISA's Known Exploited Vulnerabilities catalog ({kev_as_of()}): "
                                  "attackers are using it now. A missing patch that fixes one is flagged and ranked first."),
        ("Overdue", f"A patch that has been missing or failed for more than {PATCH_SLA_DAYS} days, counted from when this "
                    "report first saw it missing."),
        ("End of support", "The vendor no longer provides fixes. 'Past' has already ended; the planning window is "
                           f"{SOON_DAYS} days. Extended support is paid support after standard support ends: it is listed "
                           "on the End of Support sheet but is not 'past'."),
        ("High / Medium / Low", f"The severity of a finding. High: fix first, due in {d['High']} days by default. "
                                f"Medium: plan it, due in {d['Medium']} days. Low: housekeeping, due in {d['Low']} days. "
                                "Days count from when the finding was first seen."),
        ("n/a", "The figure could not be worked out, usually because the data could not be read. The Briefing says why."),
    ]


def write_summary_sheet(ws, res: ScanResult, account_name: str, ops, kit):
    """The Summary sheet: what was scanned, how complete it is, what is there, and how to read the workbook
    (status rules and terms; the sheet guide is added at the end once every sheet exists). Returns
    (sheet_for, ops_link_row, ssm_link_row, patch_link_row, os_link_row, sw_link_row): the collector -> sheet
    title map, and the rows whose column B is turned into a link once the sheet it points at exists."""
    import math
    from openpyxl.styles import Alignment, PatternFill
    from .briefing import account_text, partition_words, compliance_na_clause
    from .sections import SECTIONS
    from .statusrules import STATUS_STYLE, rule_lines
    Font, head_font, head_fill, link_font = kit.Font, kit.head_font, kit.head_fill, kit.link_font
    left = Alignment(horizontal="left", vertical="top")
    wrap = Alignment(wrap_text=True, vertical="top")
    grey = Font(color="999999")
    full, tail = 142, 108          # characters per line across A:D, and across B:D

    def ts(dt):
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if dt else ""

    def table_header(cols):
        ws.append(cols)
        for c in range(1, len(cols) + 1):
            cell = ws.cell(row=ws.max_row, column=c)
            cell.font, cell.fill = head_font, head_fill

    def para(text, font, c1=1, chars=full, label=""):
        """Wrapped text across c1..D; with a label in column A the text starts in B."""
        ws.append((label, text) if c1 == 2 else (text,))
        r = ws.max_row
        cell = ws.cell(row=r, column=c1)
        cell.font, cell.alignment = font, wrap
        ws.merge_cells(start_row=r, start_column=c1, end_row=r, end_column=4)
        n = max(1, math.ceil(len(str(text)) / chars))
        if n > 1:
            ws.row_dimensions[r].height = 15 * n + 2
        return r

    def kv(label, value):
        r = para(value, Font(), 2, tail, label=label)
        ws.cell(row=r, column=1).font = Font(bold=True)
        ws.cell(row=r, column=1).alignment = Alignment(vertical="top")
        if isinstance(value, (int, float)):
            ws.cell(row=r, column=2).alignment = left
        return r

    def explain(text):
        para(text, Font(italic=True, color="666666", size=10), 2, tail)

    def heading(text, tells):
        ws.append(())
        ws.append((text,))
        ws.cell(row=ws.max_row, column=1).font = Font(bold=True, size=13, color="1F3B57")
        para("What this tells you: " + tells, Font(italic=True, color="666666"))

    # Installed packages are attributes of instances, not resources: keep them out of the totals
    total = sum(len(v) for k, v in res.rows.items() if k not in NOT_RESOURCES)
    banner(ws, res)
    ws.append((report_title(res, account_name),))
    ws.cell(row=ws.max_row, column=1).font = Font(bold=True, size=14)

    # 1. What was scanned
    heading("What was scanned", "which accounts, regions and settings this report covers, so you know what is and "
                                "is not in it.")
    for line in note_lines(res):
        kv("Scan type", line)
    accounts = list(res.accounts or [res.account])
    if len(accounts) == 1:
        kv("Account", res.account + (f" ({account_name})" if account_name else ""))
    else:
        kv("Accounts", account_text(res, account_name) if len(accounts) <= 5
           else f"{len(accounts)} accounts (each listed under 'By account' below)")
    kv("Regions", ", ".join(res.regions) if res.regions else "none")
    if any(c.is_global for c in res.collectors):
        explain("Global services (for example IAM, Route 53 and CloudFront) are read once and listed under region "
                "'global'.")
    kv("Scope", f"Authorization boundary file {res.boundary}" if res.boundary
       else "Regions chosen at scan time (no boundary file)")
    kv("Partition", partition_words(res.partition))
    kv("API endpoints", _endpoint_words(res))
    kv("Marking", res.marking or "none")
    kv("Started (UTC)", ts(res.started))
    if res.finished:
        secs = max(0, int((res.finished - res.started).total_seconds()))
        kv("Finished (UTC)", f"{ts(res.finished)} (took {secs // 60} min {secs % 60} s)" if secs >= 60
           else f"{ts(res.finished)} (took {secs} s)")
    if resumed_text(res):
        kv("Resumed data", resumed_text(res))
    kv("Report version", _version())

    # 2. How complete it is
    heading("How complete it is", "whether you can trust the figures: what could not be read, and which checks ran.")
    kv("Scan status", _status_text(res))
    explain("Complete: every read succeeded. Partial: some data could not be read, so figures from those areas are "
            "missing, not zero. Failed: nothing could be read.")
    real = sum(e["Severity"] in ("error", "partial") for e in res.errors)
    info = sum(e["Severity"] == "info" for e in res.errors)
    if res.errors:
        kv("Reads that failed", f"{real} failed" + (f"; {info} not enabled or not available in the region" if info else "")
           + ". All are listed in the separate Scan Errors workbook, written next to this report.")
    from .permissions import missing_summary
    if missing_summary(res):
        kv("Missing permissions", missing_summary(res))
    os_link_row = sw_link_row = ops_link_row = None
    if ops is not None:
        findings, results = ops
        n_high = sum(f.severity == "High" for f in findings)
        partly = sum(bool(c.not_checked) for c in results)
        ops_link_row = kv("Operations checks", f"{len(findings)} findings ({n_high} high) from {len(results)} checks"
                          + (f", {partly} partly checked" if partly else "") + " ->")
        explain("A check marked 'partly checked' ran on only some of its data (a permission or region could not be "
                "read), so it cannot show a clean result for the rest.")
    ssm_link_row = None
    if "ssm_managed_nodes" in res.rows:
        from .ssm import coverage
        c = coverage(res)
        ssm_link_row = kv("Systems Manager", f"{c['managed']} managed ({c['offline']} offline); {c['not_managed']} EC2 "
                          f"instances not managed ({c['running_not_managed']} running)"
                          + (f"; {c['unknown']} unknown" if c["unknown"] else "") + " ->")
        explain("Managed: registered with Systems Manager. Offline: registered but not checking in. Not managed: no "
                "agent registered, so Patch Manager cannot see it. Unknown: the Systems Manager data could not be "
                "read, so the answer is not known.")
    patch_link_row = None
    if "patch_compliance" in res.rows:
        from .patching import dashboard as _dash
        from .statusrules import figure_text
        d = _dash(res)
        now = {"compliance_pct": d["compliance_pct"], "in_scope": d["in_scope"], **figure_flags(res)}
        pct = "n/a" if d["compliance_pct"] is None else f"{d['compliance_pct']}%"
        patch_link_row = kv("Patching", "not checked: the patch or instance data wasn't read ->"
                            if now.get("cov_compliance_pct") == 0 else
                            f"{figure_text(now, 'compliance_pct', pct)} of scanned instances compliant; "
                            f"{figure_text(now, 'critical', d['critical'])} "
                            f"critical {'non-compliant' if 'CriticalMissing' in unconfirmed_counts(res) else 'missing'}; "
                            f"{figure_text(now, 'not_managed', dict(d['status'])['Not managed (no SSM agent)'])} "
                            "not managed ->")
        clause, _ = compliance_na_clause(res, now)
        explain("Compliance is measured on instances Patch Manager has scanned." +
                (f" It is n/a because {clause}." if clause else ""))
    if res.rows.get("ec2_instances"):
        os_link_row = kv("Operating systems", "OS Summary ->")
    if "software_inventory" in res.rows:
        running = [r for r in res.rows.get("ec2_instances", []) if r.get("State") == "running"]
        with_sw = {_instance(res, r) for r in res.rows["software_inventory"]}
        covered = sum(_instance(res, r) in with_sw for r in running)
        kv("Installed software", f"{covered} of {len(running)} running instances inventoried")
        explain("Software is read through Systems Manager, so instances it cannot reach are missing from the inventory.")
        if res.rows["software_inventory"]:
            sw_link_row = kv("", "Software Summary ->")
    if "disk_space" in res.rows:
        from .collectors.diskspace import CRIT_PCT, WARN_PCT
        ds = disk_summary(res)
        unread = figure_flags(res).get("cov_disks_critical")
        kv("Disk space", "not checked: the disk data wasn't read" if unread == 0 else
           ("Not all disk data was read, so these are minimums. " if unread else "") + f"{ds['disks_critical']} disk(s) {CRIT_PCT}% or more full on {ds['disk_instances_critical']} "
           f"instance(s); {ds['disks_warning']} disk(s) {WARN_PCT}% or more full on {ds['disk_instances_warning']}; "
           f"{ds['disk_instances_measured']} running instance(s) measured, {ds['disk_instances_unread']} without "
           "disk data")
        explain("From the CloudWatch agent's disk metrics (see the Disk Space sheet and the DiskStatus column on EC2 "
                "Instances). Instances without disk data have no agent sending disk metrics, so they are not checked.")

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

    # 3. What is there
    heading("What is there", "how many resources were found, of which types and where.")
    kv("Total resources", total)
    nothing = empty_collectors(res)
    hidden = {c.key for c in nothing}
    order = {name: n for n, (name, _, _, _) in enumerate(SECTIONS)}
    rows = [(section_of(col.key), title, count, col) for (title, _, count), col in zip(_summary_rows(res), res.collectors)
            if col.key not in hidden and col.key not in NOT_RESOURCES and count]
    ws.append(())
    table_header(("Section", "Resource type", "Count"))
    last = None
    for section, title, count, col in sorted(rows, key=lambda t: order.get(t[0], 99)):
        ws.append((section if section != last else "", title, count))
        last = section
        r = ws.max_row
        internal_link(ws.cell(row=r, column=2), sheet_for[col.key])
        ws.cell(row=r, column=2).font = link_font
        ws.cell(row=r, column=3).alignment = left
    if not rows:
        ws.append(("No resources found.",))
    explain("Counts are resources only. Rows about instances (patch status, Systems Manager nodes, installed "
            "software) and about billing are not resources and are not counted; see their own sheets.")

    # Resources per region and per account, busiest first; empty ones listed last in grey.
    per_region = {r: 0 for r in res.regions}
    per_account = {a: 0 for a in accounts}
    for key, rws in res.rows.items():
        if key in NOT_RESOURCES:
            continue
        for row in rws:
            reg = row.get("Region", "")
            per_region[reg] = per_region.get(reg, 0) + 1
            if row.get("Account"):
                per_account[row["Account"]] = per_account.get(row["Account"], 0) + 1

    def count_table(title, counts):
        ws.append(())
        table_header((title, "Resources"))
        for k, cnt in sorted(counts.items(), key=lambda kv: (kv[1] == 0, -kv[1], kv[0])):
            ws.append((k, cnt))
            ws.cell(row=ws.max_row, column=2).alignment = left
            if cnt == 0:
                for c in range(1, 3):
                    ws.cell(row=ws.max_row, column=c).font = grey

    count_table("By region", per_region)
    if len(accounts) > 1:
        count_table("By account", per_account)
    if nothing:     # one short list instead of a tab each
        from .coverage import asked, extent, not_offered
        skipped = [c for c in nothing if asked(res, c.key)      # not offered, or no FIPS endpoint: not "none"
                   and (not_offered(res, (c.key,)) or extent(res, (c.key,)) == "none")]
        found = [c for c in nothing if c not in skipped]
        ws.append(())
        if found:
            para(f"Nothing found ({len(found)}): {', '.join(c.title for c in found)}", Font(bold=True, color="666666"))
        if skipped:
            para(f"Not checked ({len(skipped)}): {', '.join(c.title for c in skipped)}. AWS doesn't offer these here, "
                 "or they were skipped on purpose; the Scan Errors workbook says why.",
                 Font(bold=True, color="9C5700"))
        para("No sheet is written for these (or for services not enabled in the scanned regions). A scan setting "
             "keeps a sheet for every type; see the README.", Font(italic=True, color="999999"))

    # 4. How to read this workbook
    heading("How to read this workbook", "where to start, what the statuses on the Briefing mean, and what the "
                                         "terms in the report mean.")
    para("Start with the Briefing (one page). This Summary explains the report. The other sheets follow, grouped by "
         "section (tab colour); the guide below lists them. Every sheet has '< Briefing', '< Previous' and 'Next >' "
         "links on its first row.", Font())
    ws.append(())
    ws.append(("Status rules",))
    ws.cell(row=ws.max_row, column=1).font = Font(bold=True, size=12)
    explain("Every figure on the Briefing gets a status from these fixed rules; the verdict at the top is the worst "
            "one. Low findings, instances in scope, accounts and cost figures carry no status.")
    for status, text in rule_lines():
        r = para(text, Font(), 2, tail, label=status)
        colour, fill = STATUS_STYLE[status]
        ws.cell(row=r, column=1).font = Font(bold=True, color=colour)
        ws.cell(row=r, column=1).fill = PatternFill("solid", fgColor=fill)
        ws.cell(row=r, column=1).alignment = Alignment(vertical="top")
    ws.append(())
    ws.append(("Terms",))
    ws.cell(row=ws.max_row, column=1).font = Font(bold=True, size=12)
    for term, meaning in _terms():
        kv(term, meaning)

    for letter, width in zip("ABCD", (30, 38, 12, 62)):
        ws.column_dimensions[letter].width = width
    ws.sheet_view.showGridLines = False
    ws.page_setup.orientation = "portrait"
    ws.page_setup.fitToWidth = 1
    ws.page_setup.fitToHeight = 0
    ws.sheet_properties.pageSetUpPr.fitToPage = True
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
