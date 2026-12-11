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


def _columns(rows: list[dict]) -> list[str]:
    cols: list[str] = []
    for r in rows:
        for k in r:
            if k not in cols:
                cols.append(k)
    return cols


def _summary_rows(res: ScanResult) -> list[tuple[str, str, int, int]]:
    out = []
    for col in res.collectors:
        errs = sum(1 for e in res.errors if e["Collector"] == col.key and e["Severity"] == "error")
        out.append((col.title, col.group, len(res.rows.get(col.key, [])), errs))
    return out


def base_name(res: ScanResult) -> str:
    return f"cloudcensus_{res.account}_{res.started.strftime('%Y%m%dT%H%M%SZ')}"


def write_xlsx(res: ScanResult, path: Path, account_name: str = "") -> Path:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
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
    meta = [
        ("Account", res.account + (f" ({account_name})" if account_name else "")),
        ("Caller", res.arn),
        ("Partition", res.partition),
        ("Regions", ", ".join(res.regions)),
        ("Started (UTC)", res.started.replace(tzinfo=None)),
        ("Finished (UTC)", res.finished.replace(tzinfo=None) if res.finished else ""),
        ("", ""),
    ]
    for r in meta:
        ws.append(r)
        ws.cell(row=ws.max_row, column=1).font = Font(bold=True)
    hdr = ws.max_row + 1
    ws.append(("Resource type", "Group", "Count", "Errors"))
    for c in range(1, 5):
        ws.cell(row=hdr, column=c).font, ws.cell(row=hdr, column=c).fill = head_font, head_fill
    used_titles = {"Summary", "Errors"}
    sheet_for: dict[str, str] = {}
    for col in res.collectors:
        title = re.sub(r"[\[\]:*?/\\]", "", col.title)[:31]
        n = 2
        while title in used_titles:
            title = f"{title[:28]}_{n}"
            n += 1
        used_titles.add(title)
        sheet_for[col.key] = title
    for (title, group, count, errs), col in zip(_summary_rows(res), res.collectors):
        ws.append((title, group, count, errs))
        if count:
            link = ws.cell(row=ws.max_row, column=1)
            link.hyperlink = f"#'{sheet_for[col.key]}'!A1"
            link.font = Font(color="0563C1", underline="single")
    ws.column_dimensions["A"].width = 34
    ws.column_dimensions["B"].width = 70
    ws.column_dimensions["C"].width = 10
    ws.column_dimensions["D"].width = 10

    # One sheet per collector
    for col in res.collectors:
        rows = res.rows.get(col.key, [])
        sh = wb.create_sheet(sheet_for[col.key])
        cols = _columns(rows) or ["Account", "Region", "(no resources found)"]
        sh.append(cols)
        for r in rows:
            sh.append([_cell(r.get(c, "")) for c in cols])
        style_header(sh, len(cols))
        if rows:
            sh.auto_filter.ref = sh.dimensions
        autosize(sh, rows, cols)

    # Errors
    if res.errors:
        sh = wb.create_sheet("Errors")
        cols = ["Collector", "Region", "Severity", "Code", "Message"]
        sh.append(cols)
        for e in sorted(res.errors, key=lambda e: (e["Severity"], e["Collector"], e["Region"])):
            sh.append([e[c] for c in cols])
        style_header(sh, len(cols))
        sh.auto_filter.ref = sh.dimensions
        autosize(sh, res.errors, cols)

    path.parent.mkdir(parents=True, exist_ok=True)
    wb.save(path)
    return path


def write_csv(res: ScanResult, directory: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    for col in res.collectors:
        rows = res.rows.get(col.key, [])
        if not rows:
            continue
        cols = _columns(rows)
        with open(directory / f"{col.key}.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            for r in rows:
                w.writerow({c: _cell(r.get(c, "")) for c in cols})
    if res.errors:
        with open(directory / "_errors.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=["Collector", "Region", "Severity", "Code", "Message"])
            w.writeheader()
            w.writerows(res.errors)
    return directory


def write_json(res: ScanResult, path: Path) -> Path:
    def default(o):
        if isinstance(o, (datetime, date)):
            return o.isoformat()
        if isinstance(o, set):
            return sorted(o)
        return str(o)

    doc = {
        "account": res.account, "partition": res.partition, "caller": res.arn, "regions": res.regions,
        "started": res.started, "finished": res.finished,
        "resources": {k: v for k, v in res.rows.items()},
        "errors": res.errors,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, default=default, indent=2), encoding="utf-8")
    return path


def write_all(res: ScanResult, out_dir: Path, formats: list[str], account_name: str = "") -> list[Path]:
    base = base_name(res)
    written = []
    for fmt in formats:
        if fmt == "xlsx":
            written.append(write_xlsx(res, out_dir / f"{base}.xlsx", account_name))
        elif fmt == "csv":
            written.append(write_csv(res, out_dir / f"{base}_csv"))
        elif fmt == "json":
            written.append(write_json(res, out_dir / f"{base}.json"))
        else:
            raise ValueError(f"unknown format {fmt!r}; choose from {', '.join(FORMATS)}")
    return written
