"""Write scan results as an Excel workbook, CSV files, or JSON."""
from __future__ import annotations

import csv
import json
import re
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from .runner import ScanResult

FORMATS = ("xlsx", "csv", "json")


def _cell(v: Any) -> Any:
    """Normalise a value for tabular output."""
    if isinstance(v, datetime):
        return v.astimezone(timezone.utc).replace(tzinfo=None) if v.tzinfo else v
    if isinstance(v, (list, tuple, set)):
        return ", ".join(str(x) for x in v)
    if isinstance(v, dict):
        return json.dumps(v, default=str)
    if v is None:
        return ""
    return v


# Characters that make Excel/LibreOffice treat a CSV cell as a formula (OWASP "CSV injection").
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe(v: Any) -> Any:
    """Neutralise text that a spreadsheet would execute, e.g. a tag value of =HYPERLINK(...)."""
    v = _cell(v)
    if isinstance(v, str) and v.startswith(_FORMULA_PREFIXES):
        return "'" + v
    return v


def _neutralise_formulas(wb) -> None:
    """CloudCensus never writes formulas, so any cell openpyxl parsed as one came from AWS data
    (a tag, name or description starting with '='). Store it as plain text instead."""
    for ws in wb.worksheets:
        for row in ws.iter_rows():
            for c in row:
                if c.data_type == "f":
                    c.data_type = "s"


def _columns(rows: list[dict]) -> list[str]:
    cols: list[str] = []
    for r in rows:
        for k in r:
            if k not in cols and not k.startswith("_"):  # "_" keys are internal (raw tags, ARNs)
                cols.append(k)
    return cols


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
    """e.g. "PROD-GOV - AWS Asset Inventory - Dec 2026" (friendly name omitted if not given)."""
    month = res.started.strftime("%b %Y")
    name = account_name.strip()
    return f"{name} - AWS Asset Inventory - {month}" if name else f"AWS Asset Inventory - {month}"


def _status_text(res: ScanResult) -> str:
    from .runner import scan_status
    st = scan_status(res)
    return st if st == "Complete" else f"{st} - some data could not be read (see the Scan Errors workbook)"


def security_title(res: ScanResult, account_name: str = "") -> str:
    """Title of the security evidence workbook - deliberately distinct from the inventory report."""
    month = res.started.strftime("%b %Y")
    name = account_name.strip()
    return (f"{name} - NIST 800-53 Security Evidence - {month}" if name
            else f"NIST 800-53 Security Evidence - {month}")


def caller_name(arn: str) -> str:
    """Person/role behind the credentials: user/jdoe -> jdoe, assumed-role/Role/jdoe -> jdoe."""
    tail = arn.split(":", 5)[-1] if arn else ""
    if tail == "root":
        return "root"
    parts = tail.split("/")
    return parts[-1] if len(parts) > 1 else tail


def safe_filename(text: str) -> str:
    """Keep letters, digits, spaces and . _ - so the name survives every OS and download path."""
    cleaned = re.sub(r"[^\w .\-]", "", text, flags=re.UNICODE)
    return re.sub(r"\s+", " ", cleaned).strip(" .-") or "AWS Asset Inventory"


def base_name(res: ScanResult, account_name: str = "") -> str:
    return safe_filename(report_title(res, account_name))


def _unique(path: Path) -> Path:
    """Don't overwrite an earlier report from the same month: add " (2)", " (3)", ..."""
    if not path.exists():
        return path
    n = 2
    while True:
        cand = path.with_name(f"{path.stem} ({n}){path.suffix}")
        if not cand.exists():
            return cand
        n += 1


def _app_xml() -> str:
    """Extended properties naming the real producing application (never a false one)."""
    from . import __version__
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" '
            'xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">'
            f"<Application>CloudCensus {__version__}</Application><DocSecurity>0</DocSecurity>"
            "<ScaleCrop>false</ScaleCrop><LinksUpToDate>false</LinksUpToDate><SharedDoc>false</SharedDoc>"
            "<HyperlinksChanged>false</HyperlinksChanged></Properties>")


def _rewrite_app_props(path: Path) -> None:
    import zipfile
    tmp = path.with_suffix(".tmp")
    with zipfile.ZipFile(path) as src, zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as dst:
        for item in src.infolist():
            data = _app_xml().encode() if item.filename == "docProps/app.xml" else src.read(item.filename)
            dst.writestr(item, data)
    tmp.replace(path)


def write_xlsx(res: ScanResult, path: Path, account_name: str = "", ops=None) -> Path:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, PatternFill
    from openpyxl.styles import Font as _Font

    def Font(**kw):  # noqa: N802 - always pin the workbook font so styled cells match
        kw.setdefault("name", "Calibri")
        kw.setdefault("size", 11)
        return _Font(**kw)
    from openpyxl.utils import get_column_letter

    wb = Workbook()
    head_font = Font(bold=True, color="FFFFFF")
    head_fill = PatternFill("solid", fgColor="1F3B57")

    def style_header(ws, ncols):
        for c in range(1, ncols + 1):
            cell = ws.cell(row=1, column=c)
            cell.font, cell.fill = head_font, head_fill
            cell.alignment = Alignment(vertical="center")
        ws.freeze_panes = "A2"

    def autosize(ws, rows, cols):
        for i, name in enumerate(cols, 1):
            width = max([len(str(name))] + [min(len(str(_cell(r.get(name, "")))), 60) for r in rows[:500]])
            ws.column_dimensions[get_column_letter(i)].width = max(10, width + 2)

    # Summary
    ws = wb.active
    ws.title = "Summary"
    left = Alignment(horizontal="left")
    link_font = Font(color="0563C1", underline="single")
    grey = Font(color="999999")
    group_label = {"core": "Core infrastructure", "iam": "IAM & identity",
                   "security": "Security & compliance", "stack": "Platform services", "ops": "IT operations"}

    def ts(dt):
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if dt else ""

    def table_header(cols):
        ws.append(cols)
        for c in range(1, len(cols) + 1):
            cell = ws.cell(row=ws.max_row, column=c)
            cell.font, cell.fill = head_font, head_fill

    # Installed packages are attributes of instances, not resources: keep them out of the totals
    total = sum(len(v) for k, v in res.rows.items() if k not in NOT_RESOURCES)
    ws.append((report_title(res, account_name),))
    ws.cell(row=1, column=1).font = Font(bold=True, size=14)
    ws.append(())
    meta = [
        ("Account", res.account + (f" ({account_name})" if account_name else "")),
        ("Partition", res.partition),
        ("Regions scanned", f"{len(res.regions)} (breakdown below)"),
        ("Scope", f"Authorization boundary file {res.boundary}" if res.boundary
         else "Regions chosen at scan time (no boundary file)"),
        ("API endpoints", "FIPS" if res.fips else "Standard (non-FIPS)"),
        ("Date (UTC)", ts(res.started)),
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

    used_titles = {"Summary", "Operations Checks", "OS Summary", "Software Summary"}
    sheet_for: dict[str, str] = {}
    for col in res.collectors:
        title = re.sub(r"\s+", " ", re.sub(r"[\[\]:*?/\\]", " ", col.title)).strip()[:31]
        n = 2
        while title in used_titles:
            title = f"{title[:28]}_{n}"
            n += 1
        used_titles.add(title)
        sheet_for[col.key] = title

    table_header(("Resource type", "Group", "Count"))
    for (title, group, count), col in zip(_summary_rows(res), res.collectors):
        ws.append((title, group_label.get(group, group), count))
        r = ws.max_row
        if count:
            internal_link(ws.cell(row=r, column=1), sheet_for[col.key])
            ws.cell(row=r, column=1).font = link_font
        else:
            for c in range(1, 4):
                ws.cell(row=r, column=c).font = grey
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

    # Operations Checks (right after Summary): what needs doing, then the per-check status
    if ops is not None:
        from .opschecks import FINDING_COLUMNS, NOT_COVERED, check_rows, finding_rows
        findings, results = ops
        sh = wb.create_sheet("Operations Checks", 1)
        sh.append(("Operations Checks",))
        sh.cell(row=1, column=1).font = Font(bold=True, size=14)
        sh.append((f"Read-only findings from this scan, highest severity first. {NOT_COVERED}",))
        sh.cell(row=2, column=1).font = Font(italic=True, color="666666")
        sh.cell(row=2, column=1).alignment = Alignment(wrap_text=True, vertical="top")
        sh.merge_cells(start_row=2, start_column=1, end_row=2, end_column=len(FINDING_COLUMNS))
        sh.row_dimensions[2].height = 32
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
        cols = ("Findings", "Category", "Check", "Checked", "Status")   # lines up with the widths above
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
        for letter, width in zip("ABCDEFGHI", (11, 22, 46, 18, 34, 22, 15, 60, 70)):
            sh.column_dimensions[letter].width = width
        if ops_link_row:
            cell = ws.cell(row=ops_link_row, column=2)
            internal_link(cell, "Operations Checks")
            cell.font = link_font

    # OS summary
    summary = os_summary(res)
    if summary:
        sh = wb.create_sheet("OS Summary", 2 if ops is not None else 1)
        cols = list(summary[0])
        sh.append(cols)
        for r in summary:
            sh.append([r[c] for c in cols])
        style_header(sh, len(cols))
        sh.auto_filter.ref = sh.dimensions
        autosize(sh, summary, cols)
        warn = PatternFill("solid", fgColor="FCE4D6")
        for row in sh.iter_rows(min_row=2):
            if row[1].value:
                for cell in row:
                    cell.fill = warn
        from .osinfo import support_table_as_of
        sh.append(())
        sh.append((f"End-of-support dates as of {support_table_as_of()}, from vendor lifecycle pages "
                   "(cloudcensus/data/os_support.csv, one source per row). Versions not listed are not flagged.",))
        sh.cell(row=sh.max_row, column=1).font = Font(italic=True, color="666666")
        if os_link_row:
            cell = ws.cell(row=os_link_row, column=2)
            internal_link(cell, "OS Summary")
            cell.font = link_font

    # Software summary (distinct software, how many instances have it)
    sw = software_summary(res)
    if sw:
        sh = wb.create_sheet("Software Summary", 1 + (ops is not None) + bool(summary))
        cols = list(sw[0])
        sh.append(cols)
        for r in sw:
            sh.append([r[c] for c in cols])
        style_header(sh, len(cols))
        sh.auto_filter.ref = sh.dimensions
        autosize(sh, sw, cols)
        if sw_link_row:
            cell = ws.cell(row=sw_link_row, column=2)
            internal_link(cell, "Software Summary")
            cell.font = link_font

    # One sheet per collector
    for col in res.collectors:
        rows = res.rows.get(col.key, [])
        sh = wb.create_sheet(sheet_for[col.key])
        cols = _columns(rows) or ["Account", "Region", "(no resources found)"]
        sh.append(cols)
        if col.key in GROUPED_SHEETS and rows:
            write_grouped_rows(sh, rows, cols, GROUPED_SHEETS[col.key])
        else:
            for r in rows:
                sh.append([_cell(r.get(c, "")) for c in cols])
        style_header(sh, len(cols))
        if rows:
            sh.auto_filter.ref = sh.dimensions
        autosize(sh, rows, cols)

    if "ec2_instances" in sheet_for and "software_inventory" in sheet_for:
        link_blocks(wb, sheet_for["ec2_instances"], sheet_for["software_inventory"], link_font)
    return _save_workbook(wb, res, path, report_title(res, account_name))


# Sheets written as one collapsible group per instance: key -> (label column, unit word)
GROUPED_SHEETS = {"software_inventory": ("Software", "packages"), "patch_details": ("Title", "patches")}


def write_grouped_rows(ws, rows: list[dict], cols: list[str], spec: tuple[str, str],
                       collapsed: bool = True) -> None:
    """One bold header row per instance ("web1 (i-0abc) - 214 packages") with that instance's
    rows grouped beneath it (Excel outline level 1), collapsed by default; the +/- sits on the
    header row. Rows must already be sorted so each instance's rows are contiguous."""
    from openpyxl.styles import Font, PatternFill
    label_col, unit = spec
    bold = Font(name="Calibri", size=11, bold=True)
    fill = PatternFill("solid", fgColor="DDEBF7")
    ws.sheet_properties.outlinePr.summaryBelow = False   # +/- on the header row above its group
    i = 0
    while i < len(rows):
        iid = rows[i].get("InstanceId", "")
        j = i
        while j < len(rows) and rows[j].get("InstanceId", "") == iid:
            j += 1
        first = rows[i]
        header = {c: "" for c in cols}
        header.update({k: first.get(k, "") for k in ("Account", "Region", "InstanceId", "InstanceName")
                       if k in header})
        name = first.get("InstanceName") or ""
        header[label_col] = f"{name + ' (' + iid + ')' if name else iid} - {j - i} {unit}"
        ws.append([_cell(header.get(c, "")) for c in cols])
        hr = ws.max_row
        for c in range(1, len(cols) + 1):
            ws.cell(row=hr, column=c).font, ws.cell(row=hr, column=c).fill = bold, fill
        for r in rows[i:j]:
            ws.append([_cell(r.get(c, "")) for c in cols])
        if j > i:
            ws.row_dimensions.group(hr + 1, ws.max_row, outline_level=1, hidden=collapsed)
            if collapsed:
                ws.row_dimensions[hr].collapsed = True
        i = j


def internal_link(cell, sheet: str, row: int = 1) -> None:
    """A real in-workbook hyperlink (location), not an external '#...' target."""
    from openpyxl.worksheet.hyperlink import Hyperlink
    cell.hyperlink = Hyperlink(ref=cell.coordinate, location=f"'{sheet}'!A{row}")


def link_blocks(wb, src: str, dst: str, link_font, id_header: str = "InstanceId",
                link_header: str = "InstalledSoftware") -> None:
    """For each row of sheet `src`, turn its `link_header` cell into a link to the first row of
    that instance's (contiguous) block on sheet `dst`; that first row links back."""
    if src not in wb.sheetnames or dst not in wb.sheetnames:
        return
    s_ws, d_ws = wb[src], wb[dst]
    s_hdr, d_hdr = [c.value for c in s_ws[1]], [c.value for c in d_ws[1]]
    if id_header not in s_hdr or link_header not in s_hdr or id_header not in d_hdr:
        return
    d_id = d_hdr.index(id_header) + 1
    first_row: dict[str, int] = {}
    for r in range(2, d_ws.max_row + 1):
        first_row.setdefault(d_ws.cell(row=r, column=d_id).value, r)
    s_id, s_link = s_hdr.index(id_header) + 1, s_hdr.index(link_header) + 1
    for r in range(2, s_ws.max_row + 1):
        iid = s_ws.cell(row=r, column=s_id).value
        if iid in first_row:
            cell = s_ws.cell(row=r, column=s_link)
            internal_link(cell, dst, first_row[iid])
            cell.font = link_font
            back = d_ws.cell(row=first_row[iid], column=d_id)
            internal_link(back, src, r)
            back.font = link_font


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
    if neutralise:
        _neutralise_formulas(wb)
    wb.save(path)
    _rewrite_app_props(path)
    return path


def _provenance(wb, res: ScanResult) -> None:
    """Custom document properties an assessor can check (File > Info > Properties > Custom)."""
    from openpyxl.packaging.custom import StringProperty
    from . import __version__
    from .audit import build_manifest_digest
    from .runner import scan_status
    values = {"CloudCensus version": __version__,
              "Build manifest SHA-256": build_manifest_digest() or "(not run from a verified bundle)",
              "Scan status": scan_status(res),
              "Scanned by": res.arn,
              "Scan started (UTC)": res.started.strftime("%Y-%m-%d %H:%M:%S")}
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
    ws.append((errors_title(res, account_name),))
    ws["A1"].font = font(bold=True, size=14)
    ws.append(())
    real = sum(e["Severity"] == "error" for e in res.errors)
    for label, value in (
        ("Account", res.account + (f" ({account_name})" if account_name else "")),
        ("Date (UTC)", res.started.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")),
        ("Errors", real),
        ("Not enabled / not available", len(res.errors) - real),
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
    for i, w in enumerate((32, 16, 10, 28, 100), 1):
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.sheet_view.showGridLines = False
    return _save_workbook(wb, res, path, errors_title(res, account_name))


def write_csv(res: ScanResult, directory: Path, ops=None) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    if ops is not None:
        from .opschecks import FINDING_COLUMNS, finding_rows
        with open(directory / "Operations Checks.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(FINDING_COLUMNS))
            w.writeheader()
            w.writerows({k: _csv_safe(v) for k, v in r.items()} for r in finding_rows(ops[0]))
    for col in res.collectors:
        rows = res.rows.get(col.key, [])
        if not rows:
            continue
        cols = _columns(rows)
        with open(directory / f"{safe_filename(col.title)}.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            for r in rows:
                w.writerow({c: _csv_safe(r.get(c, "")) for c in cols})
    summary = os_summary(res)
    if summary:
        with open(directory / "OS Summary.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(summary[0]))
            w.writeheader()
            w.writerows({k: _csv_safe(v) for k, v in r.items()} for r in summary)
    sw = software_summary(res)
    if sw:
        with open(directory / "Software Summary.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(sw[0]))
            w.writeheader()
            w.writerows({k: _csv_safe(v) for k, v in r.items()} for r in sw)
    return directory


def write_json(res: ScanResult, path: Path, ops=None) -> Path:
    def default(o):
        if isinstance(o, (datetime, date)):
            return o.isoformat()
        if isinstance(o, set):
            return sorted(o)
        return str(o)

    doc = {
        "account": res.account, "partition": res.partition, "caller": res.arn, "regions": res.regions,
        "started": res.started, "finished": res.finished,
        "resources": {k: [{c: v for c, v in r.items() if not c.startswith("_")} for r in rows]
                      for k, rows in res.rows.items()},
        "os_summary": os_summary(res),
    }
    if ops is not None:
        from .opschecks import check_rows, finding_rows
        doc["operations_checks"] = {"findings": finding_rows(ops[0]), "checks": check_rows(ops[1])}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, default=default, indent=2), encoding="utf-8")
    return path


NOT_RESOURCES = ("software_inventory",)

# Security-configuration sheets: delivered in the security evidence workbook, never in the inventory.
SECURITY_SHEETS = ("patch_compliance", "patch_details", "security_group_rules", "cloudtrail_trails", "config_recorders",
                   "guardduty_detectors", "securityhub", "kms_keys")


def split_inventory(res: ScanResult) -> tuple[ScanResult, list]:
    """Inventory view of the scan (security sheets removed) and the security collectors that ran."""
    from dataclasses import replace
    inv_cols = [c for c in res.collectors if c.key not in SECURITY_SHEETS]
    # Installed software sits right after the instances it belongs to (sheets, Summary table, CSVs)
    keys = [c.key for c in inv_cols]
    if "software_inventory" in keys and "ec2_instances" in keys:
        sw = inv_cols.pop(keys.index("software_inventory"))
        inv_cols.insert([c.key for c in inv_cols].index("ec2_instances") + 1, sw)
    sec_cols = [c for c in res.collectors if c.key in SECURITY_SHEETS]
    rows = {k: v for k, v in res.rows.items() if k not in SECURITY_SHEETS}
    if "software_inventory" in rows:
        # Group each instance's software together (by instance name, then ID), A-Z within it,
        # so the EC2 sheet can link straight to one instance's block.
        rows["software_inventory"] = sorted(
            rows["software_inventory"],
            key=lambda r: ((r.get("InstanceName") or "~").lower(), r.get("InstanceId", ""),
                           str(r.get("Software", "")).lower(), str(r.get("Version", ""))))
    if "software_inventory" in rows and "ec2_instances" in rows:
        # Per-instance software coverage on the EC2 sheet (copies - the scan result is untouched)
        per: dict[str, int] = {}
        for r in rows["software_inventory"]:
            per[r["InstanceId"]] = per.get(r["InstanceId"], 0) + 1
        rows["ec2_instances"] = [
            {**r, "InstalledSoftware": f"{per[r['InstanceId']]} packages" if per.get(r["InstanceId"])
             else ("Not collected (SSM Inventory)" if r.get("State") == "running" else "")}
            for r in rows["ec2_instances"]]
    inv = replace(res, collectors=inv_cols, rows=rows)
    return inv, sec_cols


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


def write_all(res: ScanResult, out_dir: Path, formats: list[str], account_name: str = "",
              iiw: bool = False, iiw_template: Path | None = None, evidence: bool = False) -> list[Path]:
    base = base_name(res, account_name)
    inv, sec_cols = split_inventory(res)
    from .opschecks import run_ops_checks
    ops = run_ops_checks(res)     # from the full scan: patch data lives in the security sheets
    written = []
    for fmt in formats:
        if fmt == "xlsx":
            written.append(write_xlsx(inv, _unique(out_dir / f"{base}.xlsx"), account_name, ops))
        elif fmt == "csv":
            written.append(write_csv(inv, _unique(out_dir / f"{base} CSV"), ops))
        elif fmt == "json":
            written.append(write_json(inv, _unique(out_dir / f"{base}.json"), ops))
        else:
            raise ValueError(f"unknown format {fmt!r}; choose from {', '.join(FORMATS)}")
    if iiw or iiw_template:
        from .iiw import write_iiw
        written.append(write_iiw(res, _unique(out_dir / f"{base} - Integrated Inventory Workbook.xlsx"),
                                 account_name, iiw_template))
    if evidence or sec_cols:
        # Written whenever security data was collected, so it is never lost; the control
        # analysis sheets are included unless --no-evidence was given.
        from .evidence import write_evidence
        written.append(write_evidence(
            res, _unique(out_dir / f"{safe_filename(security_title(res, account_name))}.xlsx"), account_name,
            include_checks=evidence))
    if res.errors:  # kept out of the report itself; written as its own workbook
        written.append(write_errors_xlsx(res, _unique(out_dir / f"{base} - Scan Errors.xlsx"), account_name))
    return written
