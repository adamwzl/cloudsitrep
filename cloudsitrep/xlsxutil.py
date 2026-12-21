"""Shared spreadsheet helpers: cell and CSV normalisation, file names and permissions, banner, in-workbook links, grouped rows, colouring, and SheetKit (the fonts and table helpers the sheet writers share)."""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .runner import ScanResult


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
    if isinstance(v, str):
        return _cap(strip_illegal(v))
    return v


MAX_CELL = 32767          # Excel's limit per cell; longer text makes Excel offer to repair the file


def _cap(text: str) -> str:
    """`text` cut to Excel's cell limit, with a marker."""
    if len(text) <= MAX_CELL:
        return text
    mark = "...(truncated)"
    return text[:MAX_CELL - len(mark)] + mark


def strip_illegal(text: str) -> str:
    """`text` without the control characters an .xlsx can't hold."""
    from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
    return ILLEGAL_CHARACTERS_RE.sub("", text)


def clean_properties(wb) -> None:
    """The document properties (title, author, custom properties) go into the XML as they are, and an illegal
    character there makes a file Excel and openpyxl can't open: clean them before saving."""
    props = wb.properties
    for attr in ("creator", "lastModifiedBy", "title", "subject", "description", "category", "keywords"):
        v = getattr(props, attr, None)
        if isinstance(v, str):
            setattr(props, attr, strip_illegal(v))
    for p in wb.custom_doc_props.props:
        if isinstance(getattr(p, "value", None), str):
            p.value = strip_illegal(p.value)
        p.name = strip_illegal(p.name)


def guard_cells() -> None:
    """Make openpyxl drop control characters from text instead of raising IllegalCharacterError for them.
    One AWS string with a BEL in it (an SSM inventory software name) would otherwise abort the whole report.
    Done once, in the cell's own string check, so every way of writing a cell (append, cell(value=), .value =)
    is covered without touching each sheet writer. Call before creating a Workbook."""
    from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE, Cell
    if getattr(Cell.check_string, "_clean", False):
        return
    original = Cell.check_string

    def check_string(self, value):
        if isinstance(value, str):
            value = _cap(ILLEGAL_CHARACTERS_RE.sub("", value))
        return original(self, value)

    check_string._clean = True
    Cell.check_string = check_string


# Characters that make Excel/LibreOffice treat a CSV cell as a formula (OWASP "CSV injection").
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe(v: Any) -> Any:
    """Neutralise text that a spreadsheet would execute, e.g. a tag value of =HYPERLINK(...)."""
    v = _cell(v)
    if isinstance(v, str) and v.startswith(_FORMULA_PREFIXES):
        return "'" + v
    return v


def _neutralise_formulas(wb) -> None:
    """CloudSitrep never writes formulas, so any cell openpyxl parsed as one came from AWS data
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
    return re.sub(r"\s+", " ", cleaned).strip(" .-") or "AWS Situation Report"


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
    """Extended properties with no producing-application name (never a false one)."""
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" '
            'xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">'
            "<DocSecurity>0</DocSecurity>"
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


# Data sheets: row 1 is the navigation bar, row 2 the column headers
DATA_HEADER_ROW = 2


MARKING_PURPLE, MARKING_RED = "502B85", "C00000"   # CUI, everything else (the diagram picture uses them too)


def banner(ws, res: ScanResult) -> None:
    """On-screen handling banner as the first row(s) of a sheet (the print header carries it too)."""
    from openpyxl.styles import Alignment, Font, PatternFill
    if not res.marking:
        return
    ws.append((res.marking,))
    cell = ws.cell(row=ws.max_row, column=1)
    cell.font = Font(name="Calibri", size=12, bold=True, color="FFFFFF")
    colour = MARKING_PURPLE if res.marking == "CUI" else MARKING_RED
    cell.alignment = Alignment(horizontal="left")
    for c in range(1, 9):
        ws.cell(row=ws.max_row, column=c).fill = PatternFill("solid", fgColor=colour)
    if res.designation:
        ws.append((res.designation,))
        ws.cell(row=ws.max_row, column=1).font = Font(name="Calibri", size=10, bold=True)


def _find(ws, header: str, max_rows: int = 12):
    """(header row, column) of the first cell reading `header` near the top of a sheet, or None."""
    for row in ws.iter_rows(min_row=1, max_row=min(max_rows, ws.max_row)):
        for c in row:
            if c.value == header:
                return c.row, c.column
    return None


def _link(cell, sheet: str, row: int, font) -> None:
    internal_link(cell, sheet, row)
    cell.font = font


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
        hr = ws._current_row          # the row just appended (ws.max_row rescans the sheet: quadratic)
        for c in range(1, len(cols) + 1):
            ws.cell(row=hr, column=c).font, ws.cell(row=hr, column=c).fill = bold, fill
        for r in rows[i:j]:
            ws.append([_cell(r.get(c, "")) for c in cols])
        if j > i:
            ws.row_dimensions.group(hr + 1, hr + (j - i), outline_level=1, hidden=collapsed)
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
    h = DATA_HEADER_ROW
    s_hdr, d_hdr = [c.value for c in s_ws[h]], [c.value for c in d_ws[h]]
    if id_header not in s_hdr or link_header not in s_hdr or id_header not in d_hdr:
        return
    d_id = d_hdr.index(id_header) + 1
    first_row: dict[str, int] = {}
    for r in range(h + 1, d_ws.max_row + 1):
        first_row.setdefault(d_ws.cell(row=r, column=d_id).value, r)
    s_id, s_link = s_hdr.index(id_header) + 1, s_hdr.index(link_header) + 1
    for r in range(h + 1, s_ws.max_row + 1):
        iid = s_ws.cell(row=r, column=s_id).value
        if iid in first_row:
            cell = s_ws.cell(row=r, column=s_link)
            internal_link(cell, dst, first_row[iid])
            cell.font = link_font
            back = d_ws.cell(row=first_row[iid], column=d_id)
            internal_link(back, src, r)
            back.font = link_font


def _colour_column(ws, header: str, PatternFill, colours: dict) -> None:
    hdr = [c.value for c in ws[DATA_HEADER_ROW]]
    if header not in hdr:
        return
    col = hdr.index(header) + 1
    for r in range(DATA_HEADER_ROW + 1, ws.max_row + 1):
        colour = colours.get(ws.cell(row=r, column=col).value)
        if colour:
            ws.cell(row=r, column=col).fill = PatternFill("solid", fgColor=colour)


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def owner_only(path: Path) -> None:
    """Reports describe the environment: owner read/write only (folders 700, files 600), however
    CloudSitrep was started (zip, run.sh, pip install, --no-zip)."""
    path = Path(path)
    try:
        if path.is_dir():
            os.chmod(path, 0o700)
            for f in path.rglob("*"):
                os.chmod(f, 0o700 if f.is_dir() else 0o600)
        elif path.exists():
            os.chmod(path, 0o600)
    except OSError:
        pass   # e.g. a filesystem without POSIX permissions


class SheetKit:
    """What write_xlsx's closures held: the pinned workbook font, the header font/fill, the link
    font, and the table helpers every sheet writer shares. Built once per workbook."""

    def __init__(self) -> None:
        from openpyxl.styles import PatternFill
        self.head_font = self.Font(bold=True, color="FFFFFF")
        self.head_fill = PatternFill("solid", fgColor="1F3B57")
        self.link_font = self.Font(color="0563C1", underline="single")

    def Font(self, **kw):  # noqa: N802 - always pin the workbook font so styled cells match
        from openpyxl.styles import Font as _Font
        kw.setdefault("name", "Calibri")
        kw.setdefault("size", 11)
        return _Font(**kw)

    def style_header(self, ws, ncols):
        from openpyxl.styles import Alignment
        for c in range(1, ncols + 1):
            cell = ws.cell(row=DATA_HEADER_ROW, column=c)
            cell.font, cell.fill = self.head_font, self.head_fill
            cell.alignment = Alignment(vertical="center")
        ws.freeze_panes = f"A{DATA_HEADER_ROW + 1}"   # navigation bar and header stay in view

    def start_table(self, ws, cols):
        ws.append(())          # row 1: navigation bar (filled in once every sheet exists)
        ws.append(cols)        # row 2: column headers

    def filter_all(self, ws):
        from openpyxl.utils import get_column_letter
        ws.auto_filter.ref = f"A{DATA_HEADER_ROW}:{get_column_letter(ws.max_column)}{ws.max_row}"

    def autosize(self, ws, rows, cols):
        from openpyxl.utils import get_column_letter
        for i, name in enumerate(cols, 1):
            width = max([len(str(name))] + [min(len(str(_cell(r.get(name, "")))), 60) for r in rows[:500]])
            ws.column_dimensions[get_column_letter(i)].width = max(10, width + 2)
