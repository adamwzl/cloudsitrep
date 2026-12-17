"""The workbook guide on the Briefing and the navigation links (previous/next bar, key figures, instance IDs, print titles)."""
from __future__ import annotations

from .runner import ScanResult
from .sections import SECTION_NOTES, SECTIONS, SHEET_NOTES, _has_lifecycle
from .xlsxutil import _find, _link, internal_link


def workbook_guide(wb, sheet_for: dict) -> list[tuple[str, str, str, list[tuple[str, str]]]]:
    """[(section, tab colour, section note, [(sheet name, note), ...]), ...] in tab order, for the
    sheets actually in this workbook."""
    note_of = {sheet_for.get(k, k): n for k, n in SHEET_NOTES.items()}
    colour_of = {name: tab for name, tab, _, _ in SECTIONS}
    groups: dict[str, list] = {}
    for ws in wb.worksheets:
        section = next((name for name, _, lead, keys in SECTIONS
                        if ws.title in lead or ws.title in [k[2:] if k.startswith("__") else sheet_for.get(k)
                                                            for k in keys]), "Other")
        groups.setdefault(section, []).append((ws.title, note_of.get(ws.title, "")))
    return [(s, colour_of.get(s, "A6A6A6"), SECTION_NOTES.get(s, ""), groups[s]) for s in groups]


def write_workbook_guide(wb, sheet_for: dict, Font, head_font, head_fill, link_font, collapsed: bool = True,
                         counts: dict | None = None, skipped: int = 0) -> None:
    """Workbook guide at the foot of the Briefing: a colour legend for the tab sections, each
    section a collapsible group (+/-) listing its sheets as links with a one-line description."""
    from openpyxl.styles import Alignment, PatternFill
    from openpyxl.worksheet.pagebreak import Break
    sh = wb["Briefing"]
    sh.append(())
    sh.row_breaks.append(Break(id=sh.max_row))   # the guide prints on its own page
    sh.append(("WORKBOOK GUIDE",))
    sh.cell(row=sh.max_row, column=1).font = Font(bold=True, size=12)
    sh.append(("Tab colours mark the section. Click + beside a section to list its sheets; click a sheet name to "
               "open it. Every sheet has '< Briefing', '< Previous' and 'Next >' links on its first row.",))
    sh.cell(row=sh.max_row, column=1).font = Font(italic=True, color="666666")
    sh.cell(row=sh.max_row, column=1).alignment = Alignment(wrap_text=True, vertical="top")
    sh.merge_cells(start_row=sh.max_row, start_column=1, end_row=sh.max_row, end_column=4)
    sh.row_dimensions[sh.max_row].height = 30
    sh.append(("Section (tab colour)", "Size", "", "What it covers"))
    for c in range(1, 5):
        cell = sh.cell(row=sh.max_row, column=c)
        cell.font, cell.fill = head_font, head_fill
    sh.sheet_properties.outlinePr.summaryBelow = False   # +/- on the section row
    top = Alignment(vertical="top")
    wrap = Alignment(wrap_text=True, vertical="top")
    for section, colour, note, sheets in workbook_guide(wb, sheet_for):
        sh.append((section, f"{len(sheets)} sheet{'s' if len(sheets) != 1 else ''}", "", note))
        hr = sh.max_row
        sh.cell(row=hr, column=1).fill = PatternFill("solid", fgColor=colour)
        sh.cell(row=hr, column=1).font = Font(bold=True, color="FFFFFF")
        sh.cell(row=hr, column=1).alignment = top
        sh.cell(row=hr, column=2).alignment = top
        sh.cell(row=hr, column=4).alignment = wrap
        sh.cell(row=hr, column=4).font = Font(bold=True)
        for title, desc in sheets:
            n = (counts or {}).get(title)
            size = "" if n is None else ("empty" if n == 0 else f"{n:,} row{'s' if n != 1 else ''}")
            sh.append((title, size, "", desc))
            r = sh.max_row
            cell = sh.cell(row=r, column=1)
            internal_link(cell, title)
            cell.font = link_font
            cell.alignment = Alignment(indent=2, vertical="top")
            sh.cell(row=r, column=2).alignment = top
            if n == 0:
                sh.cell(row=r, column=2).font = Font(italic=True, color="999999")
            sh.cell(row=r, column=4).alignment = wrap
        if sheets:
            sh.row_dimensions.group(hr + 1, sh.max_row, outline_level=1, hidden=collapsed)
            if collapsed:
                sh.row_dimensions[hr].collapsed = True
    if skipped:
        sh.append((f"{skipped} resource type(s) had nothing to report and have no sheet; the Summary lists them. "
                   "A scan setting (see the README) keeps a sheet for every type.",))
        sh.cell(row=sh.max_row, column=1).font = Font(italic=True, color="666666")
    # the Briefing is now more than one page: fit to width only
    sh.page_setup.fitToHeight = 0


def sheet_counts(res: ScanResult, sheet_for: dict) -> dict:
    """Data rows per sheet, for the guide's Size column (report-only sheets are left out)."""
    counts = {sheet_for[k]: len(v) for k, v in res.rows.items() if k in sheet_for}
    if "patch_compliance" in sheet_for:
        from .patching import missing_patch_rows, status_rows
        counts[sheet_for["patch_compliance"]] = len(status_rows(res))
        counts["Missing Patches"] = len(missing_patch_rows(res))
    if "ssm_managed_nodes" in sheet_for:
        from .ssm import unmanaged_rows
        counts["SSM Not Managed"] = len(unmanaged_rows(res))
    if "patch_schedules" in res.rows and "ec2_instances" in res.rows:
        from .schedule import coverage_rows
        counts["Patch Coverage"] = len(coverage_rows(res))
    if "ec2_instances" in res.rows:
        from .history import ip_history_rows
        counts["IP Address History"] = len(ip_history_rows(res))
    if _has_lifecycle(res):
        from .lifecycle import support_rows
        counts["End of Support"] = len(support_rows(res))
    if "patch_compliance" in res.rows:
        from .fixfirst import fix_first_rows
        counts["Fix First"] = len(fix_first_rows(res))
    if any(k in res.rows for k in ("cost_by_service", "cost_optimization_hub", "compute_optimizer")):
        from .cost import savings_rows
        recs = savings_rows(res)
        counts["Savings Recommendations"] = len(recs)
        counts["Delete Candidates"] = sum(r["DeleteCandidate"] for r in recs)
    return counts


# Briefing key figure -> sheet that explains it (first one present)
FIGURE_SHEETS = {
    "Scan status": ["Summary"], "Accounts": ["Summary"],
    "Instances in patch scope": ["Patch Dashboard", "Patch Compliance"],
    "Patch compliance (% of scanned)": ["Patch Dashboard", "Patch Compliance"],
    "Critical patches missing": ["Missing Patches", "Patch Dashboard"],
    "Instances missing known-exploited fixes (CISA KEV)": ["Missing Patches", "Patch Compliance"],
    "Instances with overdue patches": ["Patch Compliance"],
    "Resources past end of support": ["End of Support"],
    "Resources whose support ends within 180 days": ["End of Support"],
    "Instances not managed by SSM": ["SSM Not Managed", "Patch Compliance"],
    "Instances missing patches that no schedule installs": ["Patch Coverage"],
    "AWS cost last month": ["Cost Dashboard"], "AWS forecast for next month": ["Cost Dashboard"],
    "Savings found (per month)": ["Savings Recommendations"],
    "Next month if every recommendation is done": ["Cost Dashboard"],
    "High findings": ["Operations Checks"], "Medium findings": ["Operations Checks"],
    "Low findings": ["Operations Checks"], "Patch compliance trend": ["Changes", "Patch Dashboard"],
}


def add_navigation(wb, res: ScanResult, link_font) -> None:
    """Links that let the report be read by clicking instead of scrolling tabs:
    - row 1 of every sheet except the Briefing: < Briefing | < Previous | Next > and where you are
      (section, n of m): beside the marking on report sheets, across the top of data sheets (whose
      row 1 is kept free for it); it stays in view while scrolling
    - Briefing key figures and top actions open the sheet (and row) behind them
    - instance IDs on the patch, SSM and findings sheets open that instance's EC2 Instances row
    - header rows repeat on every printed page"""
    from openpyxl.styles import Font as _F
    bold_link = _F(name="Calibri", size=11, bold=True, underline="single", color=link_font.color)
    where_font = _F(name="Calibri", size=10, italic=True, color="666666")
    from openpyxl.styles import PatternFill
    nav_fill = PatternFill("solid", fgColor="F2F2F2")
    names = wb.sheetnames
    section_of_sheet = {}
    for name, _, lead, keys in SECTIONS:
        for t in lead:
            section_of_sheet[t] = name
    for ws in wb.worksheets:   # collector sheets: section from the tab colour
        if ws.title not in section_of_sheet:
            colour = (ws.sheet_properties.tabColor.rgb or "")[-6:] if ws.sheet_properties.tabColor else ""
            section_of_sheet[ws.title] = next((n for n, tab, _, _ in SECTIONS if tab == colour), "Other")

    # 1. navigation bar
    for i, ws in enumerate(wb.worksheets):
        if ws.title == "Briefing":
            continue
        has_banner = bool(res.marking) and ws.cell(row=1, column=1).value == res.marking
        data_sheet = not has_banner and ws.cell(row=1, column=1).value is None
        last_col, last_row = ws.max_column, ws.max_row     # the printed part: links don't print
        col = 9 if has_banner else (1 if data_sheet else ws.max_column + 2)
        if data_sheet:
            for c in range(1, max(ws.max_column, 4) + 1):
                ws.cell(row=1, column=c).fill = nav_fill
        links = [("< Briefing", "Briefing")]
        if i > 0:
            links.append(("< Previous", names[i - 1]))
        if i + 1 < len(names):
            links.append(("Next >", names[i + 1]))
        for text, target in links:
            cell = ws.cell(row=1, column=col)
            cell.value = text
            _link(cell, target, 1, bold_link)
            col += 1
        section = section_of_sheet.get(ws.title, "Other")
        same = [n for n in names if section_of_sheet.get(n) == section]
        cell = ws.cell(row=1, column=col)
        cell.value = f"{section}: sheet {same.index(ws.title) + 1} of {len(same)}"
        cell.font = where_font
        from openpyxl.utils import get_column_letter
        ws.print_area = f"A{2 if data_sheet else 1}:{get_column_letter(last_col)}{last_row}"

    # 2. Briefing: key figures and top actions open what is behind them
    if "Briefing" in names:
        br = wb["Briefing"]
        ops_sheet = wb["Operations Checks"] if "Operations Checks" in names else None
        check_row = {}
        if ops_sheet is not None:
            hit = _find(ops_sheet, "Check")
            if hit:
                hr, hc = hit
                for r in range(hr + 1, ops_sheet.max_row + 1):
                    v = ops_sheet.cell(row=r, column=hc).value
                    if v is None and ops_sheet.cell(row=r, column=1).value is None:
                        break                              # end of the findings table
                    check_row.setdefault(v, r)
        in_actions = False
        for r in range(1, br.max_row + 1):
            a = br.cell(row=r, column=1)
            if a.value == "Top actions":
                in_actions = True
                continue
            if in_actions:
                if not a.value:
                    in_actions = False
                elif a.value in check_row:
                    _link(a, "Operations Checks", check_row[a.value], link_font)
                continue
            if a.value == "WORKBOOK GUIDE":
                break
            target = next((t for t in FIGURE_SHEETS.get(a.value, []) if t in names), None)
            if target and a.hyperlink is None:
                _link(a, target, 1, link_font)

    # 3. instance IDs -> their EC2 Instances row
    if "EC2 Instances" in names:
        ec2 = wb["EC2 Instances"]
        hit = _find(ec2, "InstanceId")
        rows = {}
        if hit:
            hr, hc = hit
            for r in range(hr + 1, ec2.max_row + 1):
                v = ec2.cell(row=r, column=hc).value
                if isinstance(v, str) and v.startswith("i-"):
                    rows.setdefault(v, r)
        for title, header in (("Patch Compliance", "InstanceId"), ("SSM Managed", "InstanceId"),
                              ("Fix First", "InstanceId"),
                              ("Patch Coverage", "InstanceId"), ("Patch Run Failures", "InstanceId"),
                              ("EC2 Health and Events", "InstanceId"), ("Inspector Findings", "ResourceId"),
                              ("Open Ports (Inspector)", "InstanceId"),
                              ("End of Support", "Resource"), ("IP Address History", "InstanceId"),
                              ("SSM Not Managed", "InstanceId"), ("Operations Checks", "Resource")):
            if title not in names or not rows:
                continue
            ws = wb[title]
            hit = _find(ws, header)
            if not hit:
                continue
            hr, hc = hit
            for r in range(hr + 1, ws.max_row + 1):
                cell = ws.cell(row=r, column=hc)
                if cell.value in rows and cell.hyperlink is None:
                    _link(cell, "EC2 Instances", rows[cell.value], link_font)

    # 4. repeat the header row(s) on every printed page
    for ws in wb.worksheets:
        fp = ws.freeze_panes
        if fp and fp[0] == "A" and fp[1:].isdigit() and int(fp[1:]) > 1:
            last = int(fp[1:]) - 1
            first = last if ws.cell(row=1, column=1).value == "< Briefing" else 1   # data sheet: header row only
            ws.print_title_rows = f"{first}:{last}"
