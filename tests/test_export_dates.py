"""export --where with date / age / number comparisons (< > <= >=)."""
from datetime import datetime, timezone
from pathlib import Path

import pytest
from openpyxl import load_workbook

from cloudsitrep import export as ex
from cloudsitrep.cli import main, save_export_data
from cloudsitrep.registry import COLLECTORS, load_all

NOW = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def fixed_now(monkeypatch):
    monkeypatch.setattr(ex, "_now", lambda: NOW)


ROWS = [
    {"Name": "old", "LaunchTime": "2024-05-01T12:00:00+00:00", "DaysMissing": 90},
    {"Name": "mid", "LaunchTime": "2026-11-01 08:00:00", "DaysMissing": "30"},
    {"Name": "new", "LaunchTime": datetime(2026, 12, 10, 1, 0), "DaysMissing": 5},
    {"Name": "day", "LaunchTime": "2025-01-01", "DaysMissing": 31},
    {"Name": "none", "LaunchTime": "", "DaysMissing": ""},
    {"Name": "junk", "LaunchTime": "n/a", "DaysMissing": "n/a"},
]


def names(spec):
    return [r["Name"] for r in ex.apply_filters(ROWS, [ex.parse_where(spec)])]


def test_parse_each_operator():
    for op in ("<", ">", "<=", ">="):
        f = ex.parse_where(f"LaunchTime{op}2025-01-01")
        assert (f.column, f.op, f.values, f.view) == ("LaunchTime", op, ["2025-01-01"], None)
    f = ex.parse_where("ec2_instances.LaunchTime > 30d")
    assert (f.view, f.column, f.op, f.values) == ("ec2_instances", "LaunchTime", ">", ["30d"])


def test_parse_errors():
    for bad in ("LaunchTime<yesterday", "LaunchTime<", "<5"):
        with pytest.raises(ex.ExportError):
            ex.parse_where(bad)


def test_iso_dates():
    assert names("LaunchTime<2025-01-01") == ["old"]
    assert names("LaunchTime<=2025-01-01") == ["old", "day"]
    assert names("LaunchTime>2025-01-01") == ["mid", "new"]
    assert names("LaunchTime>=2025-01-01") == ["mid", "new", "day"]


def test_days_suffix_is_age():
    # >30d = more than 30 days ago (cutoff 2026-11-15 12:00); <30d = within the last 30 days
    assert names("LaunchTime>30d") == ["old", "mid", "day"]
    assert names("LaunchTime<30d") == ["new"]
    assert names("LaunchTime>=5d") == ["old", "mid", "new", "day"]
    assert names("LaunchTime<=400d") == ["mid", "new"]


def test_numeric_columns():
    assert names("DaysMissing>30") == ["old", "day"]
    assert names("DaysMissing>=30") == ["old", "mid", "day"]
    assert names("DaysMissing<30") == ["new"]
    assert names("DaysMissing<=5") == ["new"]


def test_unparseable_cells_excluded():
    for spec in ("LaunchTime<2099-01-01", "LaunchTime>0d", "DaysMissing<999"):
        assert "none" not in names(spec) and "junk" not in names(spec)
    # a plain number is not a date, and a date is not a number
    assert names("DaysMissing<2099-01-01") == []
    assert names("LaunchTime<999") == []


def test_existing_operators_unchanged():
    rows = [{"Name": "web1", "State": "running"}, {"Name": "db,1", "State": "stopped"}]
    f = ex.parse_where("State=running, stopped")
    assert (f.op, f.values) == ("=", ["running", "stopped"])
    assert ex.parse_where("State!=running").op == "!="
    assert ex.parse_where("Name~web").op == "~"
    assert ex.parse_where("Name=db,1").values == ["db", "1"]
    assert [r["Name"] for r in ex.apply_filters(rows, [ex.parse_where("State!=running")])] == ["db,1"]
    assert [r["Name"] for r in ex.apply_filters(rows, [ex.parse_where("Name~WEB")])] == ["web1"]
    assert ex.parse_where("State=running").text() == "State = running"


def test_filter_text_reads_naturally():
    assert ex.parse_where("LaunchTime<2025-01-01").text() == "LaunchTime before 2025-01-01"
    assert ex.parse_where("LaunchTime>2025-01-01").text() == "LaunchTime after 2025-01-01"
    assert ex.parse_where("DaysMissing>30").text() == "DaysMissing over 30"
    assert ex.parse_where("DaysMissing<=30").text() == "DaysMissing at most 30"
    assert ex.parse_where("LaunchTime>30d").text() == "LaunchTime more than 30 days ago"
    assert ex.parse_where("LaunchTime<30d").text() == "LaunchTime within the last 30 days"


def test_check_filters_needs_a_column():
    ex.check_filters({"ec2_instances": ROWS}, [ex.parse_where("launchtime>30d")])
    with pytest.raises(ex.ExportError):
        ex.check_filters({"ec2_instances": ROWS}, [ex.parse_where("Launch>30d")])
    assert [r["Name"] for r in ex.apply_filters(ROWS, [ex.parse_where("launchtime<30d")])] == ["new"]


def test_command_line_round_trip(monkeypatch):
    monkeypatch.setattr(ex.os, "name", "posix")     # Windows shows no line for < and > (test_security_batch4_data)
    for spec in ("LaunchTime<2025-01-01", "LaunchTime>30d", "ec2_instances.DaysMissing>=30", "State=a,b"):
        f = ex.parse_where(spec)
        cmd = ex.command_line(["ec2_instances"], [f], ["xlsx"], False)
        import shlex
        arg = shlex.split(cmd)[shlex.split(cmd).index("--where") + 1]
        assert arg == spec
        g = ex.parse_where(arg)
        assert (g.view, g.column, g.op, g.values) == (f.view, f.column, f.op, f.values)
    shown = ex.command_line(["ec2_instances"], [ex.parse_where("LaunchTime>30d")], ["xlsx"], False)
    assert "'LaunchTime>30d'" in shown          # quoted so a shell does not redirect


def _synthetic(rows):
    from cloudsitrep.runner import ScanResult
    load_all()
    for rs in rows.values():
        for r in rs:
            r.setdefault("Account", "123456789012")
            r.setdefault("Region", "us-east-1")
    return ScanResult("123456789012", "aws", "arn:aws:iam::123456789012:user/x", ["us-east-1"], started=NOW,
                      finished=NOW, rows=rows, collectors=[COLLECTORS[k] for k in rows if k in COLLECTORS],
                      marking="COMPANY CONFIDENTIAL")


def test_cli_export_with_date_filter(tmp_path, capsys):
    out = tmp_path / "out"
    res = _synthetic({"ec2_instances": [
        {"InstanceId": "i-1", "Name": "old", "State": "running", "LaunchTime": "2024-05-01T12:00:00+00:00"},
        {"InstanceId": "i-2", "Name": "new", "State": "running", "LaunchTime": "2026-12-10T01:00:00+00:00"},
        {"InstanceId": "i-3", "Name": "blank", "State": "running", "LaunchTime": ""}]})
    save_export_data(res, out, "Prod", quiet=True)
    capsys.readouterr()
    assert main(["export", "-s", "ec2_instances", "--where", "LaunchTime<2025-01-01", "-o", str(out), "-q"]) == 0
    path = Path(capsys.readouterr().out.strip().splitlines()[-1])
    ws = load_workbook(path)["EC2 Instances"]
    rows = [[c.value for c in r] for r in ws.iter_rows()]
    hdr = next(i for i, r in enumerate(rows) if "InstanceId" in r)
    assert [dict(zip(rows[hdr], r))["Name"] for r in rows[hdr + 1:]] == ["old"]
    assert "before 2025-01-01" in path.name
    # a bad value and a bad column are usage errors, not "export everything"
    assert main(["export", "-s", "ec2_instances", "--where", "LaunchTime<soon", "-o", str(out), "-q"]) == 2
    assert main(["export", "-s", "ec2_instances", "--where", "Launch<2025-01-01", "-o", str(out), "-q"]) == 2
