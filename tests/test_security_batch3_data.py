"""Security hardening, batch 3 (data): one-pass HTML templating, scan data ID/Region checks, control stripping,
CSV header neutralising, the xlsx cell cap, strict diagnostics patterns."""
import csv
import gzip
import json
from datetime import datetime, timezone

import pytest

from cloudsitrep import diagnostics, scandata
from cloudsitrep.netdiagram import MAX_ITEMS, _name, build
from cloudsitrep.runner import ScanResult
from cloudsitrep.xlsxutil import MAX_CELL, _cell, _csv_safe

A = "123456789012"
NOW = datetime(2026, 12, 15, tzinfo=timezone.utc)
BASE = {"Account": "111111111111", "Region": "us-east-1"}


def _doc(**over):
    r = {"account": A, "partition": "aws", "arn": "", "regions": ["us-east-1"], "started": {"__dt__": NOW.isoformat()},
         "finished": None, "rows": {}, "errors": [], "collectors": [], "fips": False, "boundary": "",
         "accounts": [A], "marking": "", "designation": "", "extras": {}}
    r.update(over)
    r.setdefault("coverage", {x: {"started": {"__dt__": NOW.isoformat()}, "fips": False, "read": {}}
                              for x in r["accounts"] or [r["account"]]})
    return {"format": scandata.FORMAT, "version": scandata.VERSION, "tool_version": "1.0", "account_name": "", "result": r}


def _write(tmp_path, doc, name="x - Scan Data.json.gz"):
    p = tmp_path / name
    p.write_bytes(gzip.compress(json.dumps(doc).encode(), mtime=0))
    return p


# ---- 1. one-pass templating

def _net_result(vpc_name):
    rows = {
        "vpcs": [{**BASE, "VpcId": "vpc-1", "Name": vpc_name}],
        "subnets": [{**BASE, "SubnetId": "subnet-1", "VpcId": "vpc-1", "CidrBlock": "10.0.1.0/24",
                     "AvailabilityZone": "us-east-1a"}],
        "route_tables": [{**BASE, "RouteTableId": "rtb-1", "VpcId": "vpc-1", "Routes": "", "_subnets": []}],
        "mq_brokers": [{**BASE, "BrokerName": f"b{n:02d}", "State": "RUNNING", "_subnets": ["subnet-1"]}
                       for n in range(MAX_ITEMS + 30)],
    }
    return ScanResult(account="111111111111", partition="aws", arn="", regions=["us-east-1"], started=NOW, rows=rows)


def test_placeholder_text_in_a_name_does_not_copy_the_payload(tmp_path):
    from cloudsitrep.htmlreport import write_html
    res = _net_result("{{DATA}}")
    assert build(res)[0].hidden                                   # rows the diagram left out carry the VPC name
    page = write_html(res, tmp_path / "r.html", "T", ([], []), sheets=[]).read_text(encoding="utf-8")
    assert page.count('"meta"') == 1
    assert "{{DATA}}" not in page and "{{META}}" not in page
    assert len(page) < 2_000_000


def test_name_is_cleaned():
    assert "{{" not in _name({"Name": "{{DATA}}", "VpcId": "vpc-1"}, "VpcId")
    assert _name({"Name": "caf\u00e9", "VpcId": "vpc-1"}, "VpcId") == "caf? (vpc-1)"
    assert _name({"VpcId": "vpc-1"}, "VpcId") == "vpc-1"


# ---- 2. scan data validation

@pytest.mark.parametrize("field,value", [("InstanceId", "i-1;rm -rf /"), ("InstanceId", "i-0abc123\n"),
                                         ("VolumeId", "vol-$(id)"), ("SnapshotId", "snap-`id`"),
                                         ("AllocationId", "eipalloc-1 --x"), ("InstanceId", "mi-0abc'x"),
                                         ("Region", "us-east-1;id"), ("Region", "us-east-1\n"), ("Region", 5)])
def test_load_rejects_malformed_ids_and_regions(tmp_path, field, value):
    p = _write(tmp_path, _doc(rows={"ec2_instances": [{field: value}]}))
    with pytest.raises(scandata.ScanDataError, match=f"not a valid scan data file: bad {field}"):
        scandata.load(p)


def test_load_rejects_a_bad_region_in_errors(tmp_path):
    with pytest.raises(scandata.ScanDataError, match="bad Region"):
        scandata.load(_write(tmp_path, _doc(errors=[{"Region": "x;y"}])))


@pytest.mark.parametrize("region", ["us-east-1", "us-gov-west-1", "cn-north-1", "us-isob-east-1", "il-central-1",
                                    "mx-central-1", "ap-southeast-4", "global", ""])
def test_load_accepts_real_regions_and_ids(tmp_path, region):
    row = {"Region": region, "InstanceId": "i-0123456789abcdef0", "VolumeId": "vol-0123456789abcdef0",
           "SnapshotId": "snap-0123456789abcdef0", "AllocationId": "eipalloc-0123456789abcdef0",
           "ImageId": "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"}
    res, _, _ = scandata.load(_write(tmp_path, _doc(rows={"x": [row, {"InstanceId": ""}, {"InstanceId": None}]})))
    assert res.rows["x"][0]["Region"] == region


def test_strip_control_removes_surrogates_c1_and_bidi():
    doc = {"a": "x\ud800y\u0085z\u202ew\u2067v\u200eu\u200ft\u061cs", "\u202eK": ["p\x9fq"]}
    out = scandata.strip_control(json.loads(json.dumps(doc)))
    assert out == {"a": "xyzwvuts", "K": ["pq"]}
    out["a"].encode("utf-8")


def test_load_survives_a_lone_surrogate(tmp_path):
    p = tmp_path / "s - Scan Data.json.gz"
    raw = json.dumps(_doc(extras={"k": "a\ud800b"})).encode()          # json.dumps writes \ud800 as an escape
    p.write_bytes(gzip.compress(raw, mtime=0))
    res, _, _ = scandata.load(p)
    assert res.extras["k"] == "ab"


def test_max_bytes_is_256_mib():
    assert scandata.MAX_BYTES == 256 << 20


# ---- 3. CSV headers

def test_datafiles_csv_header_is_neutralised(tmp_path):
    from cloudsitrep import datafiles
    from cloudsitrep.registry import COLLECTORS, load_all
    load_all()
    key = next(iter(COLLECTORS))
    col = COLLECTORS[key]
    res = ScanResult(account=A, partition="aws", arn="", regions=["us-east-1"], started=NOW,
                     rows={key: [{"=HYPERLINK(1)": "v", "ok": "w"}]}, collectors=[col])
    datafiles.write_csv(res, tmp_path, ([], []))
    files = list(tmp_path.rglob("*.csv"))
    heads = [next(csv.reader(open(f, newline="", encoding="utf-8"))) for f in files]
    assert any("'=HYPERLINK(1)" in h for h in heads) and not any("=HYPERLINK(1)" in h for h in heads)


def test_csv_safe_prefixes_a_formula_header():
    assert _csv_safe("=1+1").startswith("'")


# ---- 4. xlsx cell cap

def test_cell_text_is_capped_at_excels_limit():
    assert _cell("a" * MAX_CELL) == "a" * MAX_CELL
    out = _cell("a" * (MAX_CELL + 500))
    assert len(out) == MAX_CELL and out.endswith("...(truncated)")


def test_guard_cells_caps_direct_cell_writes():
    from openpyxl import Workbook
    from cloudsitrep.xlsxutil import guard_cells
    guard_cells()
    ws = Workbook().active
    ws["A1"] = "b" * 40000
    assert len(ws["A1"].value) == MAX_CELL


# ---- 5. diagnostics patterns

@pytest.mark.parametrize("pat", [diagnostics._REGION, diagnostics._CODE])
def test_diagnostics_patterns_reject_a_trailing_newline(pat):
    assert not pat.fullmatch("us-east-1\n") and not pat.fullmatch("Throttling\n")


def test_diagnostics_safe_rejects_a_trailing_newline():
    assert diagnostics._safe("us-east-1\nx", diagnostics._REGION) == "?"
    assert diagnostics._safe("us-east-1", diagnostics._REGION) == "us-east-1"
