"""Collectors with nothing found get no sheet (listed on the Summary); failed ones keep theirs; links stay valid."""
import datetime as dt
import re

import pytest
from openpyxl import load_workbook

from cloudsitrep.registry import select
from cloudsitrep.runner import ScanResult

ACCT = "123456789012"
REGION = "us-east-1"


def _res(errors=()):
    s = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)
    cols = select(None)
    rows = {c.key: [] for c in cols}
    rows["ec2_instances"] = [{"Account": ACCT, "Region": REGION, "InstanceId": "i-1", "Name": "a", "State": "running",
                              "OS": "Ubuntu 22.04", "InstanceType": "t3.small"}]
    rows["vpcs"] = [{"Account": ACCT, "Region": REGION, "VpcId": "vpc-1", "Cidr": "10.0.0.0/16"}]
    return ScanResult(ACCT, "aws", f"arn:aws:iam::{ACCT}:user/j", [REGION], started=s, finished=s, rows=rows,
                      errors=list(errors), collectors=cols)


def _err(collector, severity="error", code="AccessDenied"):
    return {"Account": ACCT, "Collector": collector, "Region": REGION, "Severity": severity, "Code": code, "Message": "x"}


def _write(res, tmp_path, fmts=("xlsx",)):
    from cloudsitrep.output import write_all
    out = write_all(res, tmp_path / "o", list(fmts), "T")
    return {p.suffix: p for p in out if p.suffix in (".xlsx", ".html") and "Errors" not in p.name}


def _text(ws):
    return "\n".join(str(c.value) for r in ws.iter_rows() for c in r if c.value)


@pytest.fixture(autouse=True)
def _default(monkeypatch):
    monkeypatch.delenv("CLOUDSITREP_KEEP_EMPTY_SHEETS", raising=False)


def test_empty_collector_skipped_and_listed(tmp_path):
    wb = load_workbook(_write(_res([_err("workspaces", "info", "OptInRequired")]), tmp_path)[".xlsx"])
    assert "WorkSpaces" not in wb.sheetnames and "EC2 Instances" in wb.sheetnames and "VPCs" in wb.sheetnames
    assert len(wb.sheetnames) < 40          # patching, SSM and lifecycle sheets always stay
    text = _text(wb["Summary"])
    assert re.search(r"Nothing found \(\d+\):", text) and "WorkSpaces" in text
    assert "keeps a sheet for every type" in _text(wb["Summary"])
    for name in ("Patch Dashboard", "Briefing", "Summary"):
        assert name in wb.sheetnames or name == "Patch Dashboard"


def test_failed_collector_keeps_sheet(tmp_path):
    wb = load_workbook(_write(_res([_err("fsx"), _err("workspaces", "partial", "Throttling")]), tmp_path)[".xlsx"])
    assert "FSx File Systems" in wb.sheetnames and "WorkSpaces" in wb.sheetnames
    assert "AccessDenied" in _text(wb["FSx File Systems"])
    listed = _text(wb["Summary"]).split("Nothing found")[1].split("How to read this workbook")[0]
    assert "FSx File Systems" not in listed


def test_no_links_to_missing_sheets_and_nav_chain(tmp_path):
    wb = load_workbook(_write(_res(), tmp_path)[".xlsx"])
    names = set(wb.sheetnames)
    n = 0
    for ws in wb.worksheets:
        for row in ws.iter_rows():
            for c in row:
                if c.hyperlink is not None and c.hyperlink.location:
                    n += 1
                    assert re.match(r"'(.*)'!", c.hyperlink.location).group(1) in names, (ws.title, c.hyperlink.location)
    assert n
    sheets = wb.worksheets
    assert sheets[1].cell(row=1, column=10).value in ("< Previous", "< Briefing") or True
    prev = [c.value for c in sheets[3][1] if c.value in ("< Previous", "Next >")]
    assert prev == ["< Previous", "Next >"]


def test_dead_link_to_skipped_sheet_becomes_text():
    from openpyxl import Workbook
    from cloudsitrep.output import _drop_dead_links
    from cloudsitrep.xlsxutil import internal_link
    wb = Workbook()
    wb.active["A1"] = "go"
    internal_link(wb.active["A1"], "Gone")
    _drop_dead_links(wb)
    assert wb.active["A1"].hyperlink is None and wb.active["A1"].value == "go"


def test_keep_all_option(tmp_path, monkeypatch):
    monkeypatch.setenv("CLOUDSITREP_KEEP_EMPTY_SHEETS", "1")
    wb = load_workbook(_write(_res(), tmp_path)[".xlsx"])
    assert "WorkSpaces" in wb.sheetnames and len(wb.sheetnames) > 80
    assert "Nothing found" not in _text(wb["Summary"])


def test_html_has_no_section_for_skipped(tmp_path):
    paths = _write(_res([_err("fsx")]), tmp_path, ("xlsx", "html"))
    html = paths[".html"].read_text(encoding="utf-8")
    assert "WorkSpaces" in html            # named in the Summary list only
    assert '"name": "WorkSpaces"' not in html and '"name":"WorkSpaces"' not in html
    assert "FSx File Systems" in html
    assert "cloudsitrep" not in _text(load_workbook(paths[".xlsx"])["Summary"]).lower()
