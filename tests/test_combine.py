"""combine: one report from several single-account scans, built offline from their saved scan data."""
import copy
import gzip
import json
import os
import zipfile
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import boto3
import pytest
from moto import mock_aws
from openpyxl import load_workbook

from cloudsitrep import scandata, version_label
from cloudsitrep.cli import main
from cloudsitrep.registry import load_all, select
from cloudsitrep.runner import run_scan
from cloudsitrep.session import AwsContext

REGION = "us-east-1"
A, B, C = "111111111111", "222222222222", "333333333333"
OK = (0, 3)       # Complete or Partial: moto lacks a few calls, which is not what is tested here


@pytest.fixture(autouse=True)
def env(monkeypatch, tmp_path):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
                 "AWS_SESSION_TOKEN": "testing", "AWS_DEFAULT_REGION": REGION}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.setenv("CLOUDSITREP_PROBE", "off")
    monkeypatch.setenv("CLOUDSITREP_OUTPUT_ROOT", str(tmp_path / "root"))
    monkeypatch.delenv("CLOUDSITREP_SCANDATA", raising=False)
    monkeypatch.delenv("CLOUDSITREP_MARKING", raising=False)


@mock_aws
def _base_result(name="web1"):
    ec2 = boto3.client("ec2", region_name=REGION)
    ami = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1, InstanceType="t3.micro",
                      TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": name}]}])
    return run_scan(AwsContext(), select(["ec2_instances", "ec2_health"]), [REGION], workers=2, quiet=True)


def _as_account(base, account, marking="FOR INTERNAL USE ONLY", partition=None):
    """The scan of another (made-up) account: the same shape of data under another account ID."""
    res = copy.deepcopy(base)
    old = res.account
    res.account = account
    res.arn = f"arn:aws:iam::{account}:user/test"
    res.marking = marking
    if partition:
        res.partition = partition
    for rows in res.rows.values():
        for r in rows:
            if r.get("Account") == old:
                r["Account"] = account
    for e in res.errors:
        if e.get("Account") == old:
            e["Account"] = account
    if old in res.coverage:
        res.coverage[account] = res.coverage.pop(old)
    return res


def _file(tmp_path, res, name):
    return scandata.write(scandata.serialize(res, name), tmp_path / f"{name} - Scan Data.json.gz")


def _zip(tmp_path, res, name):
    """A report-shaped zip holding only the Data folder (what `combine` reads)."""
    path = tmp_path / f"{name}.zip"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr(f"Data/{name}{scandata.SUFFIX}", scandata.serialize(res, name))
    return path


def _combine(tmp_path, *inputs, extra=(), out="out"):
    return main(["combine", *map(str, inputs), "-o", str(tmp_path / out), "-q", *extra])


def test_scandata_round_trip_keeps_dates(tmp_path):
    base = _base_result()
    base.rows["ec2_health"] = [{"Account": base.account, "Region": REGION, "NotBefore": datetime(2026, 1, 2, 3, 4, tzinfo=timezone.utc),
                                "Day": date(2026, 5, 6), "Tags": {"b", "a"}, "N": 3}]
    base.extras["resumed"] = {"tasks": 2, "oldest": datetime(2026, 1, 1, tzinfo=timezone.utc)}
    base.extras["ops"] = object()           # not kept
    path = _file(tmp_path, base, "x")
    if os.name != "nt":
        assert path.stat().st_mode & 0o777 == 0o600
    back, name, ver = scandata.load(path)
    row = back.rows["ec2_health"][0]
    assert row["NotBefore"] == datetime(2026, 1, 2, 3, 4, tzinfo=timezone.utc) and isinstance(row["NotBefore"], datetime)
    assert row["Day"] == date(2026, 5, 6) and not isinstance(row["Day"], datetime)
    assert row["Tags"] == ["a", "b"] and row["N"] == 3
    assert back.extras == {"resumed": base.extras["resumed"]}
    assert back.started == base.started and back.account == base.account
    assert [c.key for c in back.collectors] == [c.key for c in base.collectors]
    assert name == "x" and ver


@mock_aws
def test_scan_zip_contains_scan_data(tmp_path, capsys):
    ec2 = boto3.client("ec2", region_name=REGION)
    ami = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1, InstanceType="t3.micro")
    assert main(["scan", "-r", REGION, "-s", "ec2_instances", "-n", "Acme", "-o", str(tmp_path / "o"), "-q"]) in OK
    zpath = Path(capsys.readouterr().out.strip().splitlines()[-1])
    names = zipfile.ZipFile(zpath).namelist()
    data = [n for n in names if n.startswith("Data/")]
    assert len(data) == 1 and data[0].endswith(" - Scan Data.json.gz")
    assert data[0].split("/")[1].startswith("Acme - AWS Situation Report - ")
    # the step-by-step guide to combining, in its own folder, readable in Notepad (Windows line endings)
    assert "Combine All Reports/How to Combine All Reports.txt" in names
    guide = zipfile.ZipFile(zpath).read("Combine All Reports/How to Combine All Reports.txt").decode("utf-8")
    assert "\r\n" in guide and "\n" not in guide.replace("\r\n", "")
    for step in ("STEP 1", "STEP 2", "STEP 3", "STEP 4", "STEP 5", "run.cmd menu", "Combine scans",
                 "cloudsitrep-portable.zip", f"made by CloudSitrep {version_label()}",
                 "Use admin privileges when installing py.exe", 'Asset Type=EC2 Instance'):
        assert step in guide, step
    assert "{" not in guide and "}" not in guide        # every placeholder filled
    # the zip itself can be combined (with a second scan)
    other = _file(tmp_path, _as_account(_base_result(), B), "other")
    assert _combine(tmp_path, zpath, other, extra=["--no-history"]) in OK


@mock_aws
def test_scan_data_can_be_turned_off(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("CLOUDSITREP_SCANDATA", "off")
    assert main(["scan", "-r", REGION, "-s", "ec2_instances", "-o", str(tmp_path / "o"), "-q"]) in OK
    zpath = Path(capsys.readouterr().out.strip().splitlines()[-1])
    names = zipfile.ZipFile(zpath).namelist()
    assert not [n for n in names if n.startswith("Data/")]
    assert not [n for n in names if n.startswith("Combine All Reports/")]   # no data: nothing to combine


@mock_aws
def test_scan_no_zip_writes_scan_data_next_to_reports(tmp_path, capsys):
    assert main(["scan", "-r", REGION, "-s", "ec2_instances", "-f", "xlsx", "--no-zip",
                 "-o", str(tmp_path / "o"), "-q"]) in OK
    printed = capsys.readouterr().out.strip().splitlines()
    assert any(p.endswith(" - Scan Data.json.gz") for p in printed)
    assert all(Path(p).exists() for p in printed)


def test_combine_two_accounts(tmp_path, capsys):
    base = _base_result()
    ra, rb = _as_account(base, A), _as_account(base, B)
    za, zb = _zip(tmp_path, ra, "a"), _file(tmp_path, rb, "b")
    assert _combine(tmp_path, za, zb) in OK
    zpath = Path(capsys.readouterr().out.strip().splitlines()[-1])
    assert zpath.suffix == ".zip" and zpath.parent == tmp_path / "out"
    with zipfile.ZipFile(zpath) as z:
        names = z.namelist()
        assert {"Report", "Data"} <= {n.split("/")[0] for n in names}
        xlsx = [n for n in names if n.startswith("Report/") and n.endswith(".xlsx")][0]
        z.extract(xlsx, tmp_path / "x")
    wb = load_workbook(tmp_path / "x" / xlsx)
    ws = wb["EC2 Instances"]
    header = [c.value for c in next(r for r in ws.iter_rows() if "Account" in [c.value for c in r])]
    col = header.index("Account")
    accts = {r[col].value for r in ws.iter_rows() if r[col].value in (A, B)}
    assert accts == {A, B}
    # the same sheets as the merged result written directly
    from cloudsitrep.output import write_all
    from cloudsitrep.runner import merge_results
    from cloudsitrep.history import apply_history
    merged = merge_results([copy.deepcopy(ra), copy.deepcopy(rb)], arn=ra.arn)
    merged.marking = ra.marking
    apply_history(merged, tmp_path / "ref-history")
    ref = write_all(merged, tmp_path / "ref", ["xlsx"])
    assert load_workbook(ref[0]).sheetnames == wb.sheetnames


def test_combine_result_shape():
    from cloudsitrep.combine import combine_results
    base = _base_result()
    m = combine_results([_as_account(base, A), _as_account(base, B)])
    assert m.accounts == [A, B] and m.account == "2 accounts"
    assert len(m.rows["ec2_instances"]) == 2


def test_combine_again(tmp_path, capsys):
    base = _base_result()
    assert _combine(tmp_path, _file(tmp_path, _as_account(base, A), "a"), _file(tmp_path, _as_account(base, B), "b"),
                    extra=["--no-history"]) in OK
    first = Path(capsys.readouterr().out.strip().splitlines()[-1])
    third = _file(tmp_path, _as_account(base, C), "c")
    assert _combine(tmp_path, first, third, out="out2", extra=["--no-history"]) in OK
    second = Path(capsys.readouterr().out.strip().splitlines()[-1])
    with zipfile.ZipFile(second) as z:
        d = [n for n in z.namelist() if n.startswith("Data/")][0]
        doc = json.loads(gzip.decompress(z.read(d)))
    assert doc["result"]["accounts"] == [A, B, C]
    assert len(doc["result"]["rows"]["ec2_instances"]) == 3
    # and a combined scan can't be combined with one of its own accounts
    assert _combine(tmp_path, first, _file(tmp_path, _as_account(base, B), "b2"), out="out3") == 2


def _nothing_written(tmp_path, out="out"):
    d = tmp_path / out
    return not d.exists() or not [p for p in d.iterdir() if not p.name.startswith(".")]


def test_refuse_duplicate_account(tmp_path, capsys):
    base = _base_result()
    a1, a2 = _file(tmp_path, _as_account(base, A), "one"), _file(tmp_path, _as_account(base, A), "two")
    assert _combine(tmp_path, a1, a2) == 2
    err = capsys.readouterr().err
    assert f"account {A} is in both one - Scan Data.json.gz and two - Scan Data.json.gz" in err
    assert _nothing_written(tmp_path)


def test_refuse_mixed_partitions(tmp_path, capsys):
    base = _base_result()
    a = _file(tmp_path, _as_account(base, A), "a")
    b = _file(tmp_path, _as_account(base, B, partition="aws-us-gov", marking="CUI"), "b")
    assert _combine(tmp_path, a, b) == 2
    assert "can't combine aws and aws-us-gov scans" in capsys.readouterr().err
    assert _nothing_written(tmp_path)


def test_refuse_one_input(tmp_path, capsys):
    a = _file(tmp_path, _as_account(_base_result(), A), "a")
    assert _combine(tmp_path, a) == 2
    assert "combine needs at least two scans" in capsys.readouterr().err
    assert _nothing_written(tmp_path)


def test_refuse_zip_without_scan_data(tmp_path, capsys):
    a = _file(tmp_path, _as_account(_base_result(), A), "a")
    old = tmp_path / "old.zip"
    with zipfile.ZipFile(old, "w") as z:
        z.writestr("Report/x.xlsx", b"x")
    assert _combine(tmp_path, a, old) == 2
    err = capsys.readouterr().err
    assert "old.zip has no scan data - it was made by an older CloudSitrep version or with CLOUDSITREP_SCANDATA=off; " \
           "run the scan again with this version" in err
    assert _nothing_written(tmp_path)


def test_refuse_unreadable_and_wrong_format(tmp_path, capsys):
    a = _file(tmp_path, _as_account(_base_result(), A), "a")
    junk = tmp_path / "junk.json.gz"
    junk.write_bytes(b"not gzip")
    assert _combine(tmp_path, a, junk) == 2
    assert "could not read junk.json.gz" in capsys.readouterr().err
    wrong = tmp_path / "wrong.json.gz"
    wrong.write_bytes(gzip.compress(json.dumps({"format": "other"}).encode()))
    assert _combine(tmp_path, a, wrong) == 2
    assert "wrong.json.gz is not a scan data file" in capsys.readouterr().err
    assert _combine(tmp_path, a, tmp_path / "missing.zip") == 2
    assert "could not read" in capsys.readouterr().err
    assert _nothing_written(tmp_path)


def test_marking_mismatch_needs_marking(tmp_path, capsys):
    base = _base_result()
    a = _file(tmp_path, _as_account(base, A), "a")
    b = _file(tmp_path, _as_account(base, B, marking="CUI"), "b")
    assert _combine(tmp_path, a, b) == 2
    assert "pass --marking" in capsys.readouterr().err
    assert _nothing_written(tmp_path)
    assert _combine(tmp_path, a, b, extra=["--marking", "FOR INTERNAL USE ONLY", "--no-history"]) in OK


def test_version_mismatch_warns(tmp_path, capsys):
    base = _base_result()
    a = _file(tmp_path, _as_account(base, A), "a")
    doc = json.loads(gzip.decompress((tmp_path / "a - Scan Data.json.gz").read_bytes()))
    doc["tool_version"] = "0.0.1"
    doc["result"]["account"] = B
    doc["result"]["accounts"] = []
    doc["result"]["coverage"][B] = doc["result"]["coverage"].pop(A)
    for rows in doc["result"]["rows"].values():
        for r in rows:
            r["Account"] = B
    for e in doc["result"]["errors"]:
        e["Account"] = B
    b = tmp_path / "b.json.gz"
    b.write_bytes(gzip.compress(json.dumps(doc).encode()))
    assert _combine(tmp_path, a, b, extra=["--no-history"]) in OK
    assert "different versions" in capsys.readouterr().err


def test_combined_run_feeds_export(tmp_path, capsys):
    """The master list: after combine, `export -s ec2_instances` reads the combined data (both accounts)."""
    base = _base_result()
    # an older single-account scan already in the folder must not be picked instead
    out = tmp_path / "out"
    from cloudsitrep.cli import save_export_data
    now = datetime.now(timezone.utc)
    older = _as_account(base, A)
    older.started = now - timedelta(hours=1)
    save_export_data(older, out, "", True)
    ra, rb = _as_account(base, A), _as_account(base, B)
    ra.started = rb.started = now - timedelta(hours=2)     # the combined run starts "earlier" than the other scan
    za, zb = _file(tmp_path, ra, "a"), _file(tmp_path, rb, "b")
    assert _combine(tmp_path, za, zb, extra=["--no-history"]) in OK
    capsys.readouterr()
    assert main(["export", "-s", "ec2_instances", "-f", "csv", "-o", str(out), "-q"]) in OK
    csvs = list((out / "exports").rglob("*.csv"))
    assert csvs
    text = "\n".join(p.read_text(encoding="utf-8-sig") for p in csvs)
    assert A in text and B in text


def test_launcher_routes_combine():
    import ast
    src = (Path(__file__).parent.parent / "launch.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    routed = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    assert "combine" in routed
    assert 'if cmd in ("export", "diagnostics", "combine"):' in src
