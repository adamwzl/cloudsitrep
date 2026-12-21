"""The Operations Checks and Fix Commands sheets."""
from __future__ import annotations

from .runner import ScanResult
from .xlsxutil import DATA_HEADER_ROW, _cell, banner


def write_operations_checks(wb, res: ScanResult, ops, kit) -> None:
    """The Operations Checks sheet (right after Summary): what needs doing, then the per-check status."""
    from openpyxl.styles import Alignment, PatternFill
    from openpyxl.utils import get_column_letter
    Font, head_font, head_fill = kit.Font, kit.head_font, kit.head_fill
    left = Alignment(horizontal="left")
    from .opschecks import FINDING_COLUMNS, NOT_COVERED, check_rows, finding_rows
    findings, results = ops
    sh = wb.create_sheet("Operations Checks", 1)
    banner(sh, res)
    sh.append(("Operations Checks",))
    sh.cell(row=sh.max_row, column=1).font = Font(bold=True, size=14)
    sh.append((f"Read-only findings from this scan, highest severity first. {NOT_COVERED}",))
    note = sh.max_row
    sh.cell(row=note, column=1).font = Font(italic=True, color="666666")
    sh.cell(row=note, column=1).alignment = Alignment(wrap_text=True, vertical="top")
    sh.merge_cells(start_row=note, start_column=1, end_row=note, end_column=len(FINDING_COLUMNS))
    sh.row_dimensions[note].height = 32
    sh.append(())
    sh.append(FINDING_COLUMNS)
    head = sh.max_row
    for c in range(1, len(FINDING_COLUMNS) + 1):
        cell = sh.cell(row=head, column=c)
        cell.font, cell.fill = head_font, head_fill
    sev_fill = {"High": PatternFill("solid", fgColor="F8CBAD"), "Medium": PatternFill("solid", fgColor="FFE699")}
    frows = finding_rows(findings)
    for r in frows:
        sh.append([_cell(r[c]) for c in FINDING_COLUMNS])
        if r["Severity"] in sev_fill:
            sh.cell(row=sh.max_row, column=1).fill = sev_fill[r["Severity"]]
    if not frows:
        sh.append(("None", "", "No operations findings in the data collected"))
    sh.auto_filter.ref = f"A{head}:{get_column_letter(len(FINDING_COLUMNS))}{sh.max_row}"
    sh.freeze_panes = f"A{head + 1}"
    sh.append(())
    sh.append(())
    sh.append(("Check status",))
    crow = sh.max_row
    sh.cell(row=crow, column=1).font = Font(bold=True)
    cols = ("Findings", "Category", "Check", "Checked", "Status", "Reference")   # lines up with the widths above
    sh.append(cols)
    for c in range(1, len(cols) + 1):
        cell = sh.cell(row=sh.max_row, column=c)
        cell.font, cell.fill = head_font, head_fill
    orange = Font(color="C65911")
    for r in check_rows(results):
        sh.append([r[c] for c in cols])
        for c in (1, 4):
            sh.cell(row=sh.max_row, column=c).alignment = left
        if r["Status"].startswith("Partly"):
            sh.cell(row=sh.max_row, column=5).font = orange
    for letter, width in zip("ABCDEFGHIJ", (11, 22, 46, 18, 34, 22, 14, 15, 60, 70)):
        sh.column_dimensions[letter].width = width


def write_fix_commands(wb, ops, kit) -> None:
    """The Fix Commands sheet: ready-to-run CLI fixes per check."""
    from openpyxl.styles import Alignment, PatternFill
    from openpyxl.utils import get_column_letter
    Font = kit.Font
    start_table, style_header, filter_all, autosize = (kit.start_table, kit.style_header, kit.filter_all,
                                                        kit.autosize)
    from .tickets import fix_command_rows
    fixes = fix_command_rows(ops[0])
    sh = wb.create_sheet("Fix Commands")
    cols = ["Severity", "Risk", "Due", "Check", "Account", "Region", "Resources", "Command", "Impact",
            "ResourceIds", "FindingIds"]
    start_table(sh, cols)
    for r in fixes:
        sh.append([_cell(r[c]) for c in cols])
    if not fixes:
        sh.append(("", "", "No finding has a one-line CLI fix"))
    style_header(sh, len(cols))
    if fixes:
        filter_all(sh)
    autosize(sh, fixes, cols)
    sh.column_dimensions[get_column_letter(cols.index("Command") + 1)].width = 90
    for row in sh.iter_rows(min_row=DATA_HEADER_ROW + 1, min_col=cols.index("Command") + 1,
                            max_col=cols.index("Command") + 1):
        row[0].alignment = Alignment(wrap_text=True, vertical="top")
    impact_col = cols.index("Impact") + 1
    sh.column_dimensions[get_column_letter(impact_col)].width = 60
    review_fill = PatternFill("solid", start_color="F8CBAD", end_color="F8CBAD")
    risk_col = cols.index("Risk") + 1
    for row in sh.iter_rows(min_row=DATA_HEADER_ROW + 1, max_row=DATA_HEADER_ROW + len(fixes)):
        row[impact_col - 1].alignment = Alignment(wrap_text=True, vertical="top")
        if row[risk_col - 1].value == "Review first":
            row[risk_col - 1].fill = review_fill
    from .tickets import BASH_ONLY
    cmd_col = cols.index("Command") + 1
    sh.cell(row=1, column=cmd_col).value = BASH_ONLY        # row 1 is the navigation bar's row; its links stop at D
    sh.cell(row=1, column=cmd_col).font = Font(bold=True, color="C00000")
    sh.append(())
    sh.append(("", "", BASH_ONLY + " These are never run automatically. Review each command, run it with an operator role, "
                       "then re-run the scan to confirm. Also saved as '... - Fix Commands.txt', and as two scripts "
                       "that preview and run them check by check: '... - Fix Script - Low Risk.sh' (protection, "
                       "logging, scanning) and '... - Fix Script - Review First.sh' (changes that can interrupt "
                       "users or delete data, with extra safeguards)."))
    sh.cell(row=sh.max_row, column=3).font = Font(italic=True, color="666666")
