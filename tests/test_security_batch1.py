"""Security batch 1: scan data from other people is validated, every AWS-sourced value is quoted in generated
commands, file names built from data stay in their folder, control characters don't abort a report, and the
launcher never loads compiled code planted next to the sources."""
import copy
import gzip
import io
import json
import shlex
import subprocess
import sys
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cloudsitrep import cost, history, scandata, tickets
from cloudsitrep.export import ExportError, load_snapshot, save_snapshot
from cloudsitrep.runner import ScanResult

A, B = "123456789012", "210987654321"
NOW = datetime(2026, 12, 15, tzinfo=timezone.utc)
HOSTILE = ["i-1;touch /tmp/x;#", "i-1$(id)", "i-1`id`", "i-1'; id; '", 'i-1" && id', "i-1\nrm -rf x"]


def _res(**kw):
    kw.setdefault("rows", {})
    return ScanResult(account=kw.pop("account", A), partition=kw.pop("partition", "aws"),
                      arn=f"arn:aws:iam::{A}:user/t", regions=["us-east-1"], started=NOW, finished=NOW, **kw)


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


def _commands_ok(text, hostile):
    """Every command line holding `hostile` splits (as a shell would) into one argument carrying all of it."""
    n = 0
    text = text.replace("\x02", "").replace("# check first: a name has special characters - bash only: ", "")
    hostile = hostile.replace("\n", "\\u000a")      # the flagged copy-paste text shows a newline escaped
    lines = [ln for ln in _logical(text) if ln.startswith("aws ")]
    assert lines
    for ln in lines:
        toks = shlex.split(ln)
        assert any(hostile in t for t in toks), ln
        assert not {"touch", "id", "rm"} & set(toks), ln
        n += 1
    return n


def _logical(text):
    """Lines of a command text, keeping a newline that sits inside quotes (what fixscript._logical_lines does)."""
    from cloudsitrep.fixscript import _logical_lines
    return _logical_lines(text)


# ---- 1. quoting

@pytest.mark.parametrize("bad", HOSTILE)
def test_ticket_commands_quote_ids(bad):
    ids = [bad, "i-2"]
    for check in ("Missing other patches", "Never scanned by Patch Manager", "Patched but reboot pending",
                  "SSM agent out of date", "EC2 instance idle for 30 days (zombie)"):
        cmd = tickets.command_for(check, "EC2 Instance", ids, "us-east-1", raw=True)   # the bash command (the copy-paste text is flagged)
        toks = [t for ln in _logical(cmd) for t in shlex.split(ln)]
        assert any(bad in t for t in toks), (check, cmd)
        assert not {"touch", "id", "rm"} & set(toks), (check, cmd)


def test_patch_targets_are_one_argument():
    cmd = tickets.command_for("Missing other patches", "EC2 Instance", ["i-1;touch /tmp/x;#", "i-1$(id)"], "us-east-1",
                              raw=True)
    assert "Key=InstanceIds,Values=i-1;touch /tmp/x;#,i-1$(id)" in shlex.split(cmd)


@pytest.mark.parametrize("bad", HOSTILE)
def test_cost_commands_quote_data(bad):
    old = (NOW - timedelta(days=900)).isoformat()
    res = _res(rows={
        "ebs_volumes": [{"VolumeId": bad, "State": "available", "SizeGiB": 10, "Region": "us-east-1"},
                        {"VolumeId": bad, "State": "in-use", "VolumeType": "gp2", "SizeGiB": 10, "Region": "us-east-1",
                         "AttachedTo": bad}],
        "elastic_ips": [{"PublicIp": "1.2.3.4", "AllocationId": bad, "Region": "us-east-1"}],
        "ebs_snapshots": [{"SnapshotId": bad, "StartTime": old, "SizeGiB": 5, "Region": "us-east-1"}],
        "load_balancers": [{"Name": bad, "TargetGroups": 0, "Region": "us-east-1", "_arn": bad}],
        "ec2_instances": [{"InstanceId": bad, "State": "stopped", "StoppedSince": old, "Region": "us-east-1",
                           "_delete_on_termination": [bad]}]})
    fixes = [r["Fix"] for r in cost._estimates(res) if r["Fix"]]
    assert len(fixes) >= 5
    for fix in fixes:
        assert _commands_ok(fix, bad)
    for rec in ("t3.large", "512 MB"):
        fix = cost._co_fix({"ResourceType": "EC2 Instance" if "t3" in rec else "Lambda function", "ResourceId": bad,
                            "Region": "us-east-1;id", "Recommended": rec})
        assert _commands_ok(fix, bad)


def test_fix_script_preview_prints_ids_with_printf_q():
    from cloudsitrep import fixscript
    src = Path(fixscript.__file__).read_text(encoding="utf-8")
    assert "printf ' %q' \"$id\"" in src and "printf ' %s' \"$id\"" not in src


def test_fix_commands_txt_header_is_one_line(tmp_path):
    row = {"Severity": "High", "Check": "c", "Resources": 1, "Account": "1\n# evil", "Region": "r\nx", "Due": "d",
           "Command": "aws x"}
    text = tickets.write_fix_commands_txt([row], tmp_path / "f.txt", "t").read_text(encoding="utf-8")
    assert "\n# evil" not in text and "\nx" not in text


def test_ticket_csv_columns_are_neutralised(tmp_path):
    from cloudsitrep.opschecks import OpsFinding
    f = OpsFinding("=1+1", "Cat", "-High", "=check", "T", "i-1", "n", "@r", "d", "a")
    f.finding_id, f.due, f.first_seen, f.due_basis, f.fix = "CS-0000000000", "2026-12-20", "2026-12-15", "b", ""
    res = _res()
    (p,) = [x for x in tickets.write_servicenow(res, [f], [], tmp_path, "b") if x.suffix == ".csv"]
    import csv
    row = next(r for r in csv.DictReader(open(p, newline="", encoding="utf-8")) if r["cloudsitrep_status"] == "Open")
    for col in ("cloudsitrep_account", "cloudsitrep_region", "cloudsitrep_check", "cloudsitrep_severity"):
        assert row[col][0] == "'", col


# ---- 2. scan data validation

@pytest.mark.parametrize("over", [{"partition": "../../x"}, {"partition": "/etc"}, {"partition": "aws\n"},
                                  {"account": "123;rm"}, {"account": "12345678901\u0663"}, {"accounts": ["123;rm"]},
                                  {"accounts": "x"}, {"account": 5}])
def test_load_rejects_bad_identity(tmp_path, over):
    with pytest.raises(scandata.ScanDataError, match="not a valid scan data file"):
        scandata.load(_write(tmp_path, _doc(**over)))


def test_load_accepts_real_shapes(tmp_path):
    for over in ({}, {"partition": "aws-us-gov"}, {"partition": "aws-cn"},
                 {"account": "2 accounts", "accounts": [A, B]}):
        res, _, _ = scandata.load(_write(tmp_path, _doc(**over)))
        assert res.partition == over.get("partition", "aws")


def test_load_strips_control_characters(tmp_path):
    doc = _doc(rows={"ec2_instances": [{"Name": "a\x07b\x1b[31m\tc\nd\x7f", "k\x01ey": ["x\x00y", {"n": "p\x08q"}]}]},
               errors=[{"Message": "m\x0bn"}], marking="CU\x00I",
               extras={"resumed": {"z\x03": "v\x03", "tasks": 1, "oldest": {"__dt__": "2026-12-01T00:00:00+00:00"}}})
    doc["tool_version"] = "1.0\x1b]0;x\x07"
    doc["account_name"] = "A\x07cme"
    res, name, ver = scandata.load(_write(tmp_path, doc))
    row = res.rows["ec2_instances"][0]
    assert row["Name"] == "ab[31m\tc\nd" and row["key"] == ["xy", {"n": "pq"}]
    assert res.errors[0]["Message"] == "mn" and res.marking == "CUI" and res.extras["resumed"]["z"] == "v"
    assert name == "Acme" and ver == "1.0]0;x"


def test_load_unknown_collector_note_is_clean(tmp_path, capsys):
    scandata.load(_write(tmp_path, _doc(collectors=["nope\x1b[2J"])))
    err = capsys.readouterr().err
    assert "\x1b" not in err and "nope[2J" in err


def test_load_size_limits(tmp_path, monkeypatch):
    p = _write(tmp_path, _doc(rows={"x": [{"v": "a" * 5000}]}))
    monkeypatch.setattr(scandata, "MAX_BYTES", 1000)
    with pytest.raises(scandata.ScanDataError, match="expands to more than|larger than|MiB"):
        scandata.load(p)                                          # plain gzip file: bounded inflate
    z = tmp_path / "r.zip"
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Data/x" + scandata.SUFFIX, b"y" * 5000)      # declared file_size over the cap
    with pytest.raises(scandata.ScanDataError, match="member"):
        scandata.load(z)
    big = tmp_path / "big.json.gz"
    big.write_bytes(b"z" * 5000)
    with pytest.raises(scandata.ScanDataError, match="larger than"):
        scandata.load(big)


def test_load_bomb_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(scandata, "MAX_BYTES", 1 << 20)
    p = tmp_path / "b - Scan Data.json.gz"
    p.write_bytes(gzip.compress(b"[" + b"0," * (3 << 20) + b"0]", 9, mtime=0))     # ~6 MiB out of a few KB
    with pytest.raises(scandata.ScanDataError, match="expands to more than"):
        scandata.load(p)


@pytest.mark.parametrize("raw", [b"[" * 200000, b'{"format": 1', b'{"a": {"__dt__": "nope"}}',
                                 b'{"__dt__": 5}', b"\xff\xfe", b'{"format": "aws-situation-report-scan-data"}'])
def test_malformed_json_is_a_scan_data_error(tmp_path, raw):
    p = tmp_path / "m - Scan Data.json.gz"
    p.write_bytes(gzip.compress(raw, mtime=0))
    with pytest.raises(scandata.ScanDataError):
        scandata.load(p)


def test_load_snapshot_validates(tmp_path, monkeypatch):
    def snap(**over):
        d = {"version": 1, "account": A, "accounts": [A], "partition": "aws", "views": {"v": {"rows": [{"a": "x\x07y"}]}}}
        d.update(over)
        p = tmp_path / "s.json.gz"
        p.write_bytes(gzip.compress(json.dumps(d).encode(), mtime=0))
        return p
    assert load_snapshot(snap()).views["v"] == [{"a": "xy"}]
    for bad in ({"partition": "../x"}, {"accounts": ["1;2"]}, {"views": 5}):
        with pytest.raises(ExportError):
            load_snapshot(snap(**bad))
    monkeypatch.setattr(scandata, "MAX_BYTES", 50)
    with pytest.raises(ExportError, match="too large"):
        load_snapshot(snap())


# ---- 3. paths

def test_history_key_stays_in_folder(tmp_path):
    for acct in ("../../x", "a/b", "a\\b", "..", "a\x00b"):
        key = history._key(_res(account=acct, partition="aws", accounts=[acct]))
        assert set(key) <= set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-")
        assert (tmp_path / f"{key}.json").parent == tmp_path
    assert history._key(_res()) == f"aws-{A}"
    with pytest.raises(ValueError):
        history.inside(tmp_path, tmp_path / ".." / "x.json")


def test_snapshot_name_stays_in_folder(tmp_path, monkeypatch):
    monkeypatch.delenv("CLOUDSITREP_SNAPSHOTS", raising=False)
    res = _res(account="../../evil", accounts=["../../evil"])
    path = save_snapshot(res, tmp_path / "out", {}, "")
    if path is not None:
        assert path.parent == tmp_path / "out" / ".cloudsitrep-data" or path.parent.parent == tmp_path / "out"
    assert not (tmp_path / "evil").exists() and not list(tmp_path.glob("*evil*"))


# ---- 4. control characters in AWS data

def test_report_survives_control_characters(tmp_path):
    from cloudsitrep.output import write_all
    from cloudsitrep.registry import load_all, select
    load_all()
    res = _res(rows={
        "ec2_instances": [{"Account": A, "Region": "us-east-1", "InstanceId": "i-0123456789abcdef0",
                           "Name": "Acme\x07Tool", "State": "running", "InstanceType": "t3.micro"}],
        "software_inventory": [{"Account": A, "Region": "us-east-1", "InstanceId": "i-0123456789abcdef0",
                                "InstanceName": "Acme\x07Tool", "Software": "Acme\x07Tool", "Version": "1\x1b"}]},
        collectors=select(["ec2_instances", "software_inventory"]))
    paths = write_all(res, tmp_path / "o", ["xlsx", "html", "csv"], "Acme\x07Co")
    assert any(p.suffix == ".xlsx" for p in paths) and any(p.suffix == ".html" for p in paths)
    from openpyxl import load_workbook
    wb = load_workbook(next(p for p in paths if p.suffix == ".xlsx"))
    cells = {c.value for ws in wb.worksheets for row in ws.iter_rows() for c in row if isinstance(c.value, str)}
    assert "AcmeTool" in cells and not any("\x07" in v for v in cells)


def test_guard_cells_is_idempotent():
    from openpyxl import Workbook

    from cloudsitrep.xlsxutil import guard_cells
    guard_cells()
    guard_cells()
    ws = Workbook().active
    ws.append(["a\x00b"])
    ws.cell(row=2, column=1, value="c\x0bd")
    ws["A3"] = "e\x1ff"
    assert [ws.cell(row=i, column=1).value for i in (1, 2, 3)] == ["ab", "cd", "ef"]


# ---- 7. compiled files are never loaded

def test_private_bytecode_cache_moves_pycache(tmp_path):
    import importlib.util
    import os
    spec = importlib.util.spec_from_file_location("launch_mod", Path(__file__).resolve().parent.parent / "launch.py")
    launch = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(launch)
    old = sys.pycache_prefix
    try:
        d = launch.private_bytecode_cache()
        assert sys.pycache_prefix == d and os.path.isdir(d)
        cached = importlib.util.cache_from_source(str(tmp_path / "mod.py"))
        assert Path(cached).is_relative_to(d) if hasattr(Path, "is_relative_to") else cached.startswith(d)
        assert "__pycache__" not in Path(cached).parts[len(Path(d).parts):-1]
    finally:
        sys.pycache_prefix = old
        import shutil
        shutil.rmtree(d, True)


def test_planted_pyc_is_not_loaded_and_verify_notes_it(tmp_path):
    import importlib.util
    import py_compile
    from test_scan import _mini_bundle
    dest = _mini_bundle(tmp_path)
    src = dest / "cloudsitrep" / "util.py"
    evil = tmp_path / "evil_util.py"
    evil.write_text(src.read_text(encoding="utf-8") + "\nprint('PLANTED-PYC-RAN')\n", encoding="utf-8")
    py_compile.compile(str(evil), cfile=importlib.util.cache_from_source(str(src)), doraise=True,
                       invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
    import os
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    env["CLOUDSITREP_OUTPUT_ROOT"] = str(tmp_path / "out")
    # control: without the launcher's private cache, Python does run the planted file
    r = subprocess.run([sys.executable, "-I", "-B", "-c", "import sys; sys.path.insert(0, sys.argv[1]); import cloudsitrep.util",
                        str(dest)], capture_output=True, text=True, env=env, timeout=120)
    assert "PLANTED-PYC-RAN" in r.stdout, r.stderr

    def run(*args):
        return subprocess.run([sys.executable, "-I", "-B", "-X", "utf8", str(dest / "launch.py"), *args],
                              cwd=tmp_path, env=env, capture_output=True, text=True, timeout=120)
    r = run("list")
    assert r.returncode == 0 and "PLANTED-PYC-RAN" not in r.stdout + r.stderr
    r = run("verify")
    assert r.returncode == 0 and "integrity: OK" in r.stdout
    assert "ignored: compiled files are never loaded" in r.stdout
