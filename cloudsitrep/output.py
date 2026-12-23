"""Write scan results as an Excel workbook, CSV files, or JSON."""
from __future__ import annotations

import os

from pathlib import Path

from .costsheets import write_cost_dashboard, write_savings_sheets
from .datafiles import split_inventory, write_csv, write_json  # noqa: F401
from .fixsheets import write_fix_commands, write_operations_checks
from .briefing import write_briefing
from .navigation import add_navigation, sheet_counts, write_workbook_guide
from .patchsheets import (_colour_status, write_end_of_support, write_fix_first, write_missing_patches,
                          write_patch_coverage, write_patch_dashboard, write_ssm_not_managed)
from .runner import ScanResult
from .sections import _has_lifecycle, empty_collectors
from .summarysheets import (_save_workbook, base_name, os_summary, report_title, sitrep_summary,
                            software_summary, write_changes, write_errors_xlsx,
                            write_os_summary_sheet, write_software_summary_sheet, write_summary_sheet)
from .xlsxutil import (GROUPED_SHEETS, SheetKit, _cell, _colour_column, _columns, _unique, internal_link,
                       link_blocks, owner_only, write_grouped_rows)

# Re-exported for other modules and the tests, which import these names from here.
from .costsheets import money  # noqa: F401
from .sections import SECTION_NOTES, SECTIONS  # noqa: F401
from .summarysheets import resumed_text  # noqa: F401
from .xlsxutil import _csv_safe, banner, guard_cells, safe_filename  # noqa: F401

FORMATS = ("xlsx", "html", "csv", "json")


def _regions(rs) -> str:
    rs = sorted(set(rs))
    return ", ".join(rs) if len(rs) <= 4 else f"{len(rs)} Regions ({', '.join(rs[:3])} ...)"


def open_ports_note(res: ScanResult) -> str:
    """Why the Open Ports (Inspector) sheet is empty: Inspector, or its EC2 scanning, is off in some Regions
    (network reachability findings exist only for EC2), or it ran and found nothing reachable."""
    def where(code):
        return [e.get("Region", "") for e in res.errors
                if e.get("Collector") == "inspector_reachability" and e.get("Code") == code]
    off, ec2_off = where("InspectorOff"), where("InspectorEc2ScanningOff")
    bits = []
    if ec2_off:
        bits.append(f"Inspector EC2 scanning is off in {_regions(ec2_off)} (Inspector may still scan container "
                    "images or Lambda there, but open-port findings exist only for EC2)")
    if off:
        bits.append(f"Amazon Inspector is not activated in {_regions(off)}")
    if bits:
        return ("(no open ports to show: " + "; ".join(bits) + ". Turn on EC2 scanning in Amazon Inspector to fill "
                "this sheet. The Security Group Rules sheet's OpenToWorld column shows rules open to the Internet "
                "meanwhile.)")
    return "(no open ports: Inspector EC2 scanning is on and found no port reachable from outside the VPC)"


def _nothing_note(res: ScanResult, key: str) -> str:
    from .coverage import SUSPECT
    codes = sorted({e.get("Code", "") for e in res.errors if e.get("Collector") == key
                    and (e.get("Severity") != "info" or e.get("Code") in SUSPECT)})
    if codes:
        return f"(not read: {', '.join(codes)} - see the Scan Errors workbook)"
    from .cost_mode import keys_left_out
    if keys_left_out(res, key):
        return f"(not read for account(s) {', '.join(keys_left_out(res, key))}: left out of the no-cost scan)"
    from .coverage import asked, extent, none_text, not_offered
    if asked(res, key) and (not_offered(res, (key,)) or extent(res, (key,)) != "all"):
        return f"({none_text(res, (key,), 'no resources found')})"
    if key == "zombie_instances":
        from datetime import timezone
        from .collectors.zombie import RED_DAYS, ZOMBIE_DAYS, ZOMBIE_LOW_DAYS, aged_running
        if "ec2_instances" not in res.rows:
            return "(no zombie instances found)"
        now = res.started if res.started.tzinfo else res.started.replace(tzinfo=timezone.utc)
        n = aged_running(res.rows["ec2_instances"], now)
        return (f"(no zombie instances: {n} running instance(s) were checked; none was idle every day for {RED_DAYS} "
                f"days (red) or had low use on {ZOMBIE_LOW_DAYS} or more of the last {ZOMBIE_DAYS} days (yellow))"
                if n else f"(no zombie instances: no instance has been running {ZOMBIE_LOW_DAYS}+ days)")
    if key == "disk_space":
        return "(no running EC2 instances)"
    if key == "inspector_reachability":
        return open_ports_note(res)
    return "(no resources found)"


def _drop_dead_links(wb) -> None:
    """Hyperlinks to a sheet that isn't in the workbook (left out as empty) become plain text."""
    import re
    from openpyxl.styles import Font
    names = set(wb.sheetnames)
    for ws in wb.worksheets:
        for row in ws.iter_rows():
            for c in row:
                h = c.hyperlink
                if h is not None and h.location:
                    m = re.match(r"'(.*)'!", h.location)
                    if m and m.group(1) not in names:
                        c.hyperlink = None
                        f = c.font
                        c.font = Font(name=f.name, size=f.sz, bold=f.b, italic=f.i)


def write_ip_history(wb, res: ScanResult, kit) -> None:
    """The IP Address History sheet (only when there is something to show)."""
    from openpyxl.styles import PatternFill
    from .history import IP_COLUMNS, ip_history_rows
    rows = ip_history_rows(res)
    if not rows:
        return
    sh = wb.create_sheet("IP Address History")
    kit.start_table(sh, IP_COLUMNS)
    for r in rows:
        sh.append([_cell(r[c]) for c in IP_COLUMNS])
    kit.style_header(sh, len(IP_COLUMNS))
    kit.filter_all(sh)
    kit.autosize(sh, rows, IP_COLUMNS)
    _colour_column(sh, "Status", PatternFill, {"Current": "C6EFCE", "Not current": "FFE699",
                                               "Instance gone": "FFE699", "Not re-checked": "EDEDED"})


def write_xlsx(res: ScanResult, path: Path, account_name: str = "", ops=None, capture: dict | None = None) -> Path:
    from openpyxl import Workbook
    from openpyxl.styles import PatternFill

    kit = SheetKit()
    guard_cells()
    wb = Workbook()
    start_table, style_header, filter_all, autosize = (kit.start_table, kit.style_header, kit.filter_all,
                                                        kit.autosize)

    # Summary
    ws = wb.active
    ws.title = "Summary"
    sheet_for, ops_link_row, ssm_link_row, patch_link_row, os_link_row, sw_link_row = write_summary_sheet(
        ws, res, account_name, ops, kit)
    skipped = {c.key for c in empty_collectors(res)}     # nothing found: listed on the Summary, no sheet
    sheet_for = {k: v for k, v in sheet_for.items() if k not in skipped}

    # Operations Checks (right after Summary): what needs doing, then the per-check status
    if ops is not None:
        write_operations_checks(wb, res, ops, kit)
        if ops_link_row:
            cell = ws.cell(row=ops_link_row, column=2)
            internal_link(cell, "Operations Checks")
            cell.font = kit.link_font

    # Patch Manager: dashboard, then (with the collector sheets) Patch Compliance per instance
    pos = 1 + (ops is not None)
    if "patch_compliance" in res.rows:
        write_patch_dashboard(wb.create_sheet("Patch Dashboard", pos), res, kit.Font, kit.head_font, kit.head_fill,
                              kit.link_font, sheet_for)
        pos += 1
        if patch_link_row:
            cell = ws.cell(row=patch_link_row, column=2)
            internal_link(cell, "Patch Dashboard")
            cell.font = kit.link_font
        if "patch_details" in res.rows:
            write_missing_patches(wb, res, pos, kit)
            pos += 1

    # Patch schedule coverage: what patches each instance, when, and the gaps
    if "patch_schedules" in res.rows and "ec2_instances" in res.rows:
        write_patch_coverage(wb, res, kit)

    # Lifecycle: the End of Support register
    if _has_lifecycle(res):
        write_end_of_support(wb, res, kit)

    # Compute: every IP address seen on an EC2 instance, current and past
    if "ec2_instances" in res.rows:
        write_ip_history(wb, res, kit)

    # Systems Manager: EC2 instances SSM doesn't manage, with the likely cause and the fix
    if "ssm_managed_nodes" in res.rows:
        write_ssm_not_managed(wb, res, kit)
        if ssm_link_row:
            cell = ws.cell(row=ssm_link_row, column=2)
            internal_link(cell, "SSM Not Managed")
            cell.font = kit.link_font

    # OS summary
    summary = os_summary(res)
    if summary:
        write_os_summary_sheet(wb, res, summary, pos, kit)
        if os_link_row:
            cell = ws.cell(row=os_link_row, column=2)
            internal_link(cell, "OS Summary")
            cell.font = kit.link_font

    # Software summary (distinct software, how many instances have it)
    sw = software_summary(res)
    if sw:
        write_software_summary_sheet(wb, sw, pos + bool(summary), kit)
        if sw_link_row:
            cell = ws.cell(row=sw_link_row, column=2)
            internal_link(cell, "Software Summary")
            cell.font = kit.link_font

    # One sheet per collector
    for col in res.collectors:
        if col.key in skipped:
            continue
        rows = res.rows.get(col.key, [])
        if col.key == "patch_compliance":
            from .patching import status_rows
            rows = status_rows(res)   # every instance, including those Patch Manager can't see
        elif col.key == "ssm_managed_nodes":
            from .ssm import managed_rows
            rows = managed_rows(res)
        sh = wb.create_sheet(sheet_for[col.key])
        cols = _columns(rows) or ["Account", "Region", _nothing_note(res, col.key)]
        start_table(sh, cols)
        if col.key in GROUPED_SHEETS and rows:
            write_grouped_rows(sh, rows, cols, GROUPED_SHEETS[col.key])
        else:
            for r in rows:
                sh.append([_cell(r.get(c, "")) for c in cols])
        style_header(sh, len(cols))
        if rows:
            filter_all(sh)
        autosize(sh, rows, cols)

    if "ec2_instances" in sheet_for and "software_inventory" in sheet_for:
        link_blocks(wb, sheet_for["ec2_instances"], sheet_for["software_inventory"], kit.link_font)
    if "patch_compliance" in sheet_for and "patch_details" in sheet_for:
        link_blocks(wb, sheet_for["patch_compliance"], sheet_for["patch_details"], kit.link_font,
                    link_header="PatchDetails")
    if "patch_compliance" in sheet_for:
        _colour_status(wb[sheet_for["patch_compliance"]], PatternFill)
    if "ssm_managed_nodes" in sheet_for:
        _colour_column(wb[sheet_for["ssm_managed_nodes"]], "Health", PatternFill,
                       {"Offline - agent not checking in": "F8CBAD", "Agent out of date": "FFE699", "Healthy": "C6EFCE"})
    if "image_age" in sheet_for:
        _colour_column(wb[sheet_for["image_age"]], "Status", PatternFill,
                       {"Deprecated": "F8CBAD", "Stale": "FFE699", "OK": "C6EFCE", "Unknown": "EDEDED"})
    if "zombie_instances" in sheet_for:
        _colour_column(wb[sheet_for["zombie_instances"]], "Level", PatternFill, {"Red": "F8CBAD", "Yellow": "FFE699"})
    if "disk_space" in sheet_for:
        _colour_column(wb[sheet_for["disk_space"]], "Status", PatternFill,
                       {"Critical": "F8CBAD", "Warning": "FFE699", "OK": "C6EFCE"})
    if "ec2_instances" in sheet_for:
        _colour_column(wb[sheet_for["ec2_instances"]], "DiskStatus", PatternFill,
                       {"Critical": "F8CBAD", "Warning": "FFE699", "OK": "C6EFCE"})
    if "SSM Not Managed" in wb.sheetnames:
        _colour_column(wb["SSM Not Managed"], "Status", PatternFill,
                       {"Not managed": "F8CBAD", "Unknown (SSM data unreadable)": "EDEDED"})
    if ops is not None and "patch_compliance" in res.rows:
        write_fix_first(wb, res, kit)
    if any(k in res.rows for k in ("cost_by_service", "cost_forecast", "cost_optimization_hub", "compute_optimizer")):
        write_savings_sheets(wb, res, kit)
        write_cost_dashboard(wb.create_sheet("Cost Dashboard"), res, kit.Font, kit.head_font, kit.head_fill,
                             kit.link_font)
    from .netdiagram import diagrams_for
    if diagrams_for(res):
        from .netsheet import SHEET, write_network_sheet
        write_network_sheet(wb.create_sheet(SHEET), res, diagrams_for(res), account_name, kit.Font)
    if ops is not None and ops[0]:
        write_fix_commands(wb, ops, kit)
    if ops is not None:
        from .poam import write_poam_sheet
        write_poam_sheet(wb, res, ops[0], kit)
    if ops is not None:
        write_briefing(wb.create_sheet("Briefing", 0), res, ops, account_name, kit.Font, kit.head_font, kit.head_fill, kit.link_font)
    if res.extras.get("changes") is not None:
        write_changes(wb.create_sheet("Changes"), res, kit.Font, kit.head_font, kit.head_fill)
    # Group the tabs: each section's sheets together, in reading order, with the section's tab colour
    order, colour = [], {}
    for name, tab, lead, keys in SECTIONS:
        names = lead + [k[2:] if k.startswith("__") else sheet_for.get(k) for k in keys]
        for n in names:
            if n and n in wb.sheetnames and wb[n] not in order:
                order.append(wb[n])
                colour[n] = tab
    order += [ws for ws in wb.worksheets if ws not in order]
    wb._sheets = order   # noqa: SLF001 - openpyxl has no public reorder
    _drop_dead_links(wb)
    for ws in wb.worksheets:
        ws.sheet_properties.tabColor = colour.get(ws.title, "A6A6A6")
    if "Briefing" in wb.sheetnames:
        write_workbook_guide(wb, sheet_for, kit.Font, kit.head_font, kit.head_fill, kit.link_font, counts=sheet_counts(res, sheet_for), skipped=len(skipped))
    add_navigation(wb, res, kit.link_font)
    wb.active = 0
    if capture is not None:            # the HTML report reads the finished workbook from memory
        from .htmlreport import workbook_sheets
        capture["sheets"] = workbook_sheets(wb)
    return _save_workbook(wb, res, path, report_title(res, account_name))


def _clock() -> float:
    import time
    return time.monotonic()


def _progress(msg: str, detail: bool = False) -> None:
    """Progress on stderr while the reports are written (big accounts take a while). Quiet with -q."""
    import sys
    if os.environ.get("CLOUDSITREP_QUIET") == "1" or (detail and not msg.strip()):
        return
    print(msg, file=sys.stderr, flush=True)


def write_all(res: ScanResult, out_dir: Path, formats: list[str], account_name: str = "") -> list[Path]:
    base = base_name(res, account_name)
    from .opschecks import run_ops_checks
    from .patching import enrich
    enrich(res)                     # known-exploited CVEs on missing patches
    ops = run_ops_checks(res)
    res.extras["ops"] = ops          # for the export data saved after the reports
    summary = sitrep_summary(res, ops)
    res.extras["summary"] = summary
    from . import history
    status = []
    if "patch_compliance" in res.rows:
        from .patching import status_rows
        status = status_rows(res)
    res.extras["changes"] = history.changes(res, ops[0], status, summary, checks=ops[1])
    res.extras["trend"] = history.trend(res)
    from .tickets import enrich_findings
    enrich_findings(res, ops[0])       # finding IDs, first seen, due dates, fix commands
    inv = split_inventory(res)
    written = []
    captured: dict = {}
    want_html = "html" in formats
    rows_total = sum(len(v) for v in res.rows.values())
    for fmt in sorted(formats, key=lambda f: f != "xlsx"):        # the HTML is built from the workbook
        t0 = _clock()
        if fmt == "xlsx":
            _progress(f"Writing the Excel report ({rows_total:,} rows)...")
            written.append(write_xlsx(inv, _unique(out_dir / f"{base}.xlsx"), account_name, ops,
                                      capture=captured if want_html else None))
        elif fmt == "html":
            from .htmlreport import write_html
            _progress("Writing the HTML report...")
            if "sheets" not in captured:     # html without xlsx: build the workbook in a scratch folder
                import shutil
                import tempfile
                tmp = Path(tempfile.mkdtemp(prefix=".cloudsitrep-html-", dir=out_dir))
                try:
                    write_xlsx(inv, tmp / "report.xlsx", account_name, ops, capture=captured)
                finally:
                    shutil.rmtree(tmp, ignore_errors=True)
            written.append(write_html(inv, _unique(out_dir / f"{base}.html"), account_name, ops,
                                      sheets=captured["sheets"]))
        elif fmt == "csv":
            _progress("Writing CSV...")
            written.append(write_csv(inv, _unique(out_dir / f"{base} CSV"), ops))
        elif fmt == "json":
            _progress("Writing JSON...")
            written.append(write_json(inv, _unique(out_dir / f"{base}.json"), ops))
        else:
            raise ValueError(f"unknown format {fmt!r}; choose from {', '.join(FORMATS)}")
        _progress(f"  done in {_clock() - t0:.0f}s", detail=True)
    from .netdiagram import diagrams_for
    if diagrams_for(inv) and ("xlsx" in formats or "html" in formats):
        from .drawio import to_drawio
        dpath = _unique(out_dir / f"{base} - Network Diagram.drawio")
        dpath.write_text(to_drawio(diagrams_for(inv), res.marking, report_title(res, account_name)), encoding="utf-8")
        written.append(dpath)
    if ops[0]:
        from .fixscript import write_fix_script
        from .tickets import fix_command_rows, write_fix_commands_txt
        fixes = fix_command_rows(ops[0])
        if fixes:
            written.append(write_fix_commands_txt(fixes, _unique(out_dir / f"{base} - Fix Commands.txt"),
                                                  report_title(res, account_name) + " - Fix Commands"))
            from .fixrisk import risk_for
            low = [r for r in fixes if risk_for(r["Check"], r["Command"]) == "low"]
            review = [r for r in fixes if risk_for(r["Check"], r["Command"]) != "low"]
            low_path = _unique(out_dir / f"{base} - Fix Script - Low Risk.sh") if low else None
            review_path = _unique(out_dir / f"{base} - Fix Script - Review First.sh") if review else None
            title = report_title(res, account_name)
            if low_path:
                written.append(write_fix_script(low, low_path, title + " - Fix Script - Low Risk", res.marking,
                                                risk="low", other_name=review_path.name if review_path else ""))
            if review_path:
                written.append(write_fix_script(review, review_path, title + " - Fix Script - Review First",
                                                res.marking, risk="review",
                                                other_name=low_path.name if low_path else ""))
        from .poam import poam_rows, write_poam_csv
        written.append(write_poam_csv(poam_rows(res, ops[0]), _unique(out_dir / f"{base} - POA&M.csv")))
    if ops[0] or (res.extras.get("changes") or {}).get("resolved"):   # the last closure must reach the tickets
        from .tickets import write_ticket_csvs
        tdir = _unique(out_dir / f"{base} Tickets")
        write_ticket_csvs(res, ops[0], tdir, base, account_name)
        written.append(tdir)
    if res.errors:  # kept out of the report itself; written as its own workbook
        written.append(write_errors_xlsx(res, _unique(out_dir / f"{base} - Scan Errors.xlsx"), account_name))
    history.save(res, ops[0], status, summary)   # only after the reports were written
    for p in written:
        owner_only(p)
    return written
