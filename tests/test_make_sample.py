"""tools/make_sample.py: the sample report builds offline, from a made-up account, with nothing branded in it."""
import importlib.util
import re
import sys
from pathlib import Path

import pytest
from openpyxl import load_workbook

pytest.importorskip("moto")
TOOL = Path(__file__).resolve().parent.parent / "tools" / "make_sample.py"
BRAND = re.compile(r"cloudsitrep|sitrep", re.I)


@pytest.fixture(scope="module")
def sample(tmp_path_factory):
    out = tmp_path_factory.mktemp("sample")
    spec = importlib.util.spec_from_file_location("make_sample", TOOL)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["make_sample"] = mod
    spec.loader.exec_module(mod)
    import os
    saved = dict(os.environ)
    try:
        rc = mod.main([str(out)])
    finally:
        os.environ.clear()
        os.environ.update(saved)
    # The sample turns moto's built-in images off, and moto keeps that EC2 state until it has been used once more:
    # use it here, so the next test that needs an image finds them.
    import boto3
    from moto import mock_aws
    with mock_aws():
        for region in mod.REGIONS:
            boto3.client("ec2", region_name=region).describe_images(Owners=["self"])
    assert rc in (0, 3)
    return out


def test_both_files_are_written(sample):
    assert (sample / "sample-report.xlsx").stat().st_size > 10_000
    assert (sample / "sample-report.html").stat().st_size > 10_000


def test_sheets_and_marking(sample):
    wb = load_workbook(sample / "sample-report.xlsx")
    assert {"Briefing", "Disk Space", "EC2 Instances", "Patch Dashboard", "End of Support"} <= set(wb.sheetnames)
    cells = [str(c.value) for row in wb["Briefing"].iter_rows(min_row=1, max_row=6) for c in row if c.value]
    assert any("SAMPLE DATA" in c for c in cells)
    status = {row[2].value for row in wb["Disk Space"].iter_rows(min_row=3) if row[2].value}
    assert {"Critical", "Warning", "OK", "No agent data"} <= status


def test_the_forecast_covers_next_month(sample):
    """One forecast entry per month, like AWS: a single entry left "next month" as n/a in the published sample."""
    ws = load_workbook(sample / "sample-report.xlsx")["Cost Forecast"]
    rows = {row[2]: row[5] for row in ws.iter_rows(min_row=3, values_only=True)}
    assert rows["Next month"] > 0


def test_nothing_branded_and_only_documentation_addresses(sample):
    wb = load_workbook(sample / "sample-report.xlsx")
    props = wb.properties
    for value in (props.creator, props.lastModifiedBy, props.title, props.subject, props.description,
                  props.keywords, props.category, props.identifier, props.language):
        assert not BRAND.search(str(value or "")), value
    for ws in wb:
        assert not BRAND.search(ws.title)
        for row in ws.iter_rows():
            for c in row:
                assert not BRAND.search(str(c.value or "")), (ws.title, c.coordinate)
    html = (sample / "sample-report.html").read_text(encoding="utf-8")
    assert not BRAND.search(html)
    allowed = ("10.", "172.31.", "169.254.", "0.0.0.0", "203.0.113.", "198.51.100.", "192.0.2.")
    for ip in re.findall(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", html):
        assert ip.startswith(allowed), ip
