"""Security review 12.21.2026 #3: R3 (command line shown), R4 (accounts in combined files), R5 (values starting
with "-"), R6 (oversized scan data and pictures), R7 (Jira Issue id), R8 (schedule expressions) and clean errors
for malformed scan data and history files."""
import copy
import gzip
import json
import shlex
from datetime import datetime, timedelta, timezone

import pytest

from cloudsitrep import export as ex
from cloudsitrep import history, menu, netdiagram, netsheet, rasterdiagram, scandata, schedule, tickets
from cloudsitrep.registry import COLLECTORS, load_all
from cloudsitrep.runner import ScanResult, merge_results

NOW = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)
A, B = "123456789012", "210987654321"


# ---- R3 -----------------------------------------------------------------------------------------

@pytest.mark.parametrize("osname,prog", [("nt", "run.cmd"), ("posix", "./run.sh")])
def test_ordinary_command_line_on_both_systems(monkeypatch, osname, prog):
    monkeypatch.setattr(ex.os, "name", osname)
    line = ex.command_line(["ec2_instances", "ebs_volumes"], [ex.parse_where("State=stopped,running")],
                           ["csv"], True, ["us-east-1"], "my profile", ["Name", "State"])
    assert line.startswith(prog + " export -s ")
    if osname == "nt":
        assert '"ec2_instances,ebs_volumes"' in line and '"State=stopped,running"' in line
        assert ex.shell_line(["--where", "State=stopped"]) == "run.cmd --where State=stopped"
        assert '-p "my profile"' in line and "-r us-east-1" in line and "'" not in line
    else:
        assert shlex.split(line)[1:4] == ["export", "-s", "ec2_instances,ebs_volumes"]
    got = menu.command_line({"services": ["all"], "regions": ["us"], "formats": ["xlsx"], "name": "Acme, Inc.",
                             "classification": "internal"})
    assert got.startswith(prog + " -s all -r us -f xlsx -n ")


@pytest.mark.parametrize("value", ["web&echo X&", "a|b", "a<b", "a>b", "x^y", "%PATH%", "a!b", "$(whoami)",
                                   "a`b", "it's", 'say "hi"', "a;b", "(x)", "~", "caf\u00e9", "\u201csmart\u201d",
                                   "ends with space\\", ""])
def test_windows_shows_no_line_for_an_unsafe_value(monkeypatch, value):
    monkeypatch.setattr(ex.os, "name", "nt")
    assert ex.shell_line(["-n", value]) == ex.NO_COMMAND_LINE
    f = ex.Filter(None, "Name", "=", [value or "&"])
    assert ex.command_line(["ec2_instances"], [f], ["xlsx"], False) == ex.NO_COMMAND_LINE


def test_windows_comparison_filter_is_refused_and_paths_are_quoted(monkeypatch):
    monkeypatch.setattr(ex.os, "name", "nt")
    for spec in ("LaunchTime<30d", "DaysMissing>=30", "Name~web", "State!=x"):
        assert ex.command_line(["ec2_instances"], [ex.parse_where(spec)], ["xlsx"], False) == ex.NO_COMMAND_LINE
    assert ex.shell_line(["-o", r"C:\Users\Ann Lee\out", "@x", r"C:\out" + "\\"]) == \
        'run.cmd -o "C:\\Users\\Ann Lee\\out" "@x" C:\\out\\'


@pytest.mark.parametrize("osname", ["nt", "posix"])
@pytest.mark.parametrize("value", ["a\x1b[2Jb", "a\u202eb", "a\nb", "a\x9bb"])
def test_control_characters_never_reach_the_terminal(monkeypatch, osname, value):
    monkeypatch.setattr(ex.os, "name", osname)
    line = ex.shell_line(["-n", value])
    assert line.startswith("(no command line") and line.isascii() and line.isprintable()


# ---- scan data helpers ----------------------------------------------------------------------------

def _result(account=A, **kw):
    load_all()
    rows = {"ec2_instances": [{"Account": account, "Region": "us-east-1", "InstanceId": "i-0abc",
                               "VpcId": "vpc-0a1", "SubnetId": "subnet-0a1"}],
            "internet_gateways": [{"Account": account, "Region": "us-east-1", "VpcId": "vpc-0a1, vpc-0b2"}],
            "opensearch_domains": [{"Account": account, "Region": "us-east-1", "VpcId": "(public)"}],
            "network_interfaces": [{"Account": account, "Region": "us-east-1", "NetworkInterfaceId": "eni-0a1",
                                    "VpcId": None, "SubnetId": ""}],
            "security_group_rules": [{"Account": account, "Region": "us-east-1", "GroupId": "sg-0a1"}],
            "compute_optimizer": [{"Account": account, "Region": "us-east-1", "ResourceType": "EC2 Instance",
                                   "ResourceId": "i-0abc"},
                                  {"Account": account, "Region": "us-east-1", "ResourceType": "Lambda function",
                                   "ResourceId": "my-function"}]}
    res = ScanResult(account, "aws", f"arn:aws:iam::{account}:user/x", ["us-east-1"], started=NOW, finished=NOW,
                     rows=rows, collectors=[COLLECTORS["ec2_instances"]])
    for k, v in kw.items():
        setattr(res, k, v)
    return res


def _load(tmp_path, res=None, edit=None):
    doc = json.loads(gzip.decompress(scandata.serialize(res or _result(), "acct")))
    if edit:
        edit(doc)
    p = tmp_path / "x - Scan Data.json.gz"
    p.write_bytes(gzip.compress(json.dumps(doc).encode()))
    return scandata.load(p)


def _refused(tmp_path, edit, res=None):
    with pytest.raises(scandata.ScanDataError):
        _load(tmp_path, res, edit)


def test_normal_scan_data_still_loads(tmp_path):
    res, name, _ = _load(tmp_path)
    assert name == "acct" and res.rows["ec2_instances"][0]["InstanceId"] == "i-0abc"


# ---- R4 -------------------------------------------------------------------------------------------

def test_row_or_error_for_another_account_is_refused(tmp_path):
    _refused(tmp_path, lambda d: d["result"]["rows"]["ec2_instances"][0].update(Account=B))
    _refused(tmp_path, lambda d: d["result"]["rows"]["compute_optimizer"][0].update(Account=B))
    _refused(tmp_path, lambda d: d["result"]["rows"]["ec2_instances"][0].update(Account=int(A)))
    _refused(tmp_path, lambda d: d["result"].update(errors=[
        {"Account": B, "Collector": "ec2_instances", "Region": "us-east-1", "Severity": "error"}]))


def test_multi_account_file_still_loads(tmp_path):
    res, _, _ = _load(tmp_path, merge_results([_result(A), _result(B)]))
    assert res.account == "2 accounts" and {r["Account"] for r in res.rows["ec2_instances"]} == {A, B}


def test_skipped_account_in_errors_is_allowed(tmp_path):
    denied = {"Account": B, "Collector": "account-access", "Region": "global", "Severity": "error",
              "Code": "AssumeRoleFailed", "Message": "no"}
    res, _, _ = _load(tmp_path, merge_results([_result(A)], [denied]))
    assert res.accounts == [A] and res.errors == [denied]


# ---- R5 -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("sheet,field", [("ec2_instances", "VpcId"), ("ec2_instances", "SubnetId"),
                                         ("security_group_rules", "GroupId"),
                                         ("network_interfaces", "NetworkInterfaceId"),
                                         ("compute_optimizer", "ResourceId")])
def test_option_like_ids_are_refused(tmp_path, sheet, field):
    _refused(tmp_path, lambda d: d["result"]["rows"][sheet][0].update({field: "--endpoint-url=http://x"}))


def test_one_bad_vpc_in_a_list_is_refused(tmp_path):
    _refused(tmp_path, lambda d: d["result"]["rows"]["internet_gateways"][0].update(VpcId="vpc-0a1, -x"))


def test_value_starting_with_a_dash_is_commented_out_in_both_forms():
    for check, rtype in (("Unattached network interface", "Network Interface"), ("gp2 volume (gp3 is cheaper)", "x")):
        for raw in (False, True):
            cmd = tickets.command_for(check, rtype, ["--endpoint-url=http://x", "eni-0a1"], "us-east-1", raw=raw)
            lines = cmd.split("\n")
            assert lines[0].startswith("# not run:") and lines[1].startswith("aws ") and "eni-0a1" in lines[1]
    multi = tickets.command_for("Patched but reboot pending", "EC2 Instance", ["i-1", "-x\ny"], "us-east-1", raw=True)
    assert all(ln.startswith("#") for ln in multi.split("\n"))


def test_fix_script_does_not_run_a_dash_value(tmp_path):
    from cloudsitrep.fixscript import write_fix_script
    marked = tickets._command_for("Unattached network interface", "x", ["-x", "eni-0a1"], "us-east-1", "")
    row = {"Severity": "Low", "Check": "Unattached network interface", "Account": A, "Region": "us-east-1",
           "Due": "2026-12-31", "Resources": 2, "Command": tickets.flag_commands(marked),
           "_raw": tickets.flag_commands(marked, raw=True), "_ids": ["-x", "eni-0a1"]}
    text = write_fix_script([row], tmp_path / "f.sh", "t", risk="review").read_text(encoding="utf-8")
    runs = [ln for ln in text.split("\n") if "delete-network-interface" in ln and ln.strip().startswith(("run ", "if "))]
    assert len(runs) == 1 and "eni-0a1" in runs[0] and " -x " not in runs[0]


def test_ordinary_values_are_unchanged():
    assert tickets._q("web-01") == "web-01" and tickets.q_text("a-b") == "a-b"
    assert tickets.q_text("-x").startswith("<")
    assert tickets.command_for("Security group not used", "x", ["sg-1"], "us-east-1") == \
        "aws ec2 delete-security-group --group-id sg-1 --region us-east-1"
    cmd = tickets.command_for("Security group not used", "x", ["a b"], "us-east-1", raw=True)
    assert cmd == "aws ec2 delete-security-group --group-id 'a b' --region us-east-1"


# ---- R6 -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("limit,payload", [("MAX_CONTAINERS", [[]] * 2000), ("MAX_COMMAS", [1.5] * 2000)])
def test_too_many_values_refused_before_parsing(tmp_path, monkeypatch, limit, payload):
    monkeypatch.setattr(scandata, limit, 1000)
    with monkeypatch.context() as m:
        def never(*a, **k):
            raise AssertionError("parsed")
        data = gzip.compress(json.dumps({"format": scandata.FORMAT, "x": payload}).encode())
        snap = gzip.compress(json.dumps({"views": {}, "x": payload}).encode())
        p, q = tmp_path / "a.json.gz", tmp_path / "b.json.gz"
        p.write_bytes(data)
        q.write_bytes(snap)
        m.setattr(json, "loads", never)
        with pytest.raises(scandata.ScanDataError, match="far more"):
            scandata.load(p)
        with pytest.raises(ex.ExportError, match="far more"):
            ex.load_snapshot(q)


def test_ordinary_saved_export_data_loads(tmp_path):
    p = tmp_path / "s.json.gz"
    p.write_bytes(gzip.compress(json.dumps({"partition": "aws", "accounts": [A],
                                            "views": {"ec2_instances": {"rows": [{"Name": "a"}]}}}).encode()))
    assert ex.load_snapshot(p).views["ec2_instances"] == [{"Name": "a"}]


def test_huge_picture_is_skipped_with_a_note(monkeypatch):
    openpyxl = pytest.importorskip("openpyxl")
    d = netdiagram.Diagram.__new__(netdiagram.Diagram)
    d.title, d.account, d.region, d.width, d.height, d.shapes, d.hidden = "t", A, "us-east-1", 100, 100, [], []
    assert rasterdiagram.to_png(d, 2)[:4] == b"\x89PNG"
    monkeypatch.setattr(rasterdiagram, "MAX_PIXELS", 5000)
    notes: list = []
    assert rasterdiagram.to_png(d, 2, notes=notes) is None
    assert "too large to draw as a picture" in notes[0]
    ws = openpyxl.Workbook().active
    said: list = []
    netsheet.write_network_sheet(ws, _result(), [d], "", openpyxl.styles.Font, said)
    assert not ws._images and said
    assert any("too large to draw" in str(c.value) for row in ws.iter_rows() for c in row)


def test_long_peering_id_is_cut():
    res = _result()
    vpc = lambda i: {"Account": A, "Region": "us-east-1", "VpcId": i}   # noqa: E731
    pid = "pcx-" + "a" * 100_000
    res.rows = {"vpcs": [vpc("vpc-0a"), vpc("vpc-0b")],
                "vpc_peering": [{"Account": A, "Region": "us-east-1", "VpcPeeringConnectionId": pid,
                                 "Status": "active", "RequesterVpc": "vpc-0a", "AccepterVpc": "vpc-0b"}]}
    d = netdiagram.diagrams_for(res)[0]
    labels = [s.label for s in d.shapes if isinstance(s, netdiagram.Line) and s.label]
    assert labels and max(map(len, labels)) <= 30 and d.width < 3000


# ---- R7 -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("num,want", [("10042", "10042"), ("\u00b2", ""), ("9" * 5000, ""), ("\u0661", ""),
                                      ("-1", ""), ("", "")])
def test_jira_issue_id(tmp_path, num, want):
    p = tmp_path / "j.csv"
    p.write_text(f"Issue key,Issue id,Labels,Summary\nAB-1,{num},CSG-0123456789,s\n", encoding="utf-8")
    assert tickets.read_jira_epics(p)["CSG-0123456789"]["id"] == want


# ---- R8 -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("expr", ["rate(0 days)", "rate(0 minutes)", "rate(9999999999999 days)", "rate(999999999 days)",
                                  "at(2026-13-45T99:00)", "cron(0 25 * * ? *)", "cron(99 2 * * ? *)",
                                  "cron(0-9999999999999 2 * * ? *)", "cron(0 2 * * ? * )x", "cron(0/0 2 * * ? *)"])
def test_bad_schedule_expressions_give_none(expr):
    assert schedule.next_run(expr, NOW) is None


@pytest.mark.parametrize("unit,n,ago", [("minute", 1, timedelta(days=3)), ("hours", 5, timedelta(hours=50)),
                                        ("days", 7, timedelta(days=3)), ("days", 1, timedelta(days=-2))])
def test_rate_matches_stepping(unit, n, ago):
    last = NOW - ago
    step = timedelta(**{unit.rstrip("s") + "s": n})
    nxt = last + step
    while nxt <= NOW:
        nxt += step
    assert schedule.next_run(f"rate({n} {unit})", NOW, last) == nxt


def test_rate_with_an_ancient_last_run_is_quick():
    got = schedule.next_run("rate(1 minute)", NOW, datetime(1, 1, 2, tzinfo=timezone.utc))
    assert got == NOW + timedelta(minutes=1)


def test_normal_schedules():
    assert schedule.next_run("cron(0 2 ? * SUN *)", NOW) == datetime(2026, 12, 27, 2, tzinfo=timezone.utc)
    assert schedule.next_run("cron(0/15 * * * ? *)", NOW) == NOW + timedelta(minutes=15)
    assert schedule.next_run("at(2027-01-01T00:00)", NOW) == datetime(2027, 1, 1, tzinfo=timezone.utc)


# ---- malformed scan data --------------------------------------------------------------------------

@pytest.mark.parametrize("key,value", [
    ("rows", {"ec2_instances": {"a": 1}}), ("rows", {"ec2_instances": ["x"]}), ("rows", {"ec2_instances": None}),
    ("errors", ["x"]), ("errors", [{"Severity": None}]),
    ("errors", [{"Collector": "a", "Region": 1, "Severity": "policy"}]),
    ("marking", 5), ("designation", ["a"]), ("arn", 1), ("boundary", {}), ("regions", ["us-east-1", 3]),
    ("started", {"__dt__": "2026-12-21T12:00:00"}), ("finished", {"__dt__": "2026-12-21T12:00:00"}),
    ("extras", {"resumed": "yes"}), ("extras", {"resumed": {"tasks": "1", "oldest": 2}}),
])
def test_malformed_scan_data_is_a_clean_error(tmp_path, key, value):
    _refused(tmp_path, lambda d: d["result"].update({key: value}))


def test_error_entry_missing_fields_gets_them(tmp_path):
    res, _, _ = _load(tmp_path, edit=lambda d: d["result"].update(errors=[{"Message": "m"}]))
    assert res.errors == [{"Message": "m", "Collector": "", "Region": "", "Severity": "error"}]


def test_bad_account_name_is_a_clean_error(tmp_path):
    _refused(tmp_path, lambda d: d.update(account_name=["x"]))


def test_combine_exits_2_on_malformed_data(tmp_path, capsys, monkeypatch):
    from cloudsitrep.cli import main
    monkeypatch.setenv("CLOUDSITREP_OUTPUT_ROOT", str(tmp_path / "root"))
    good = tmp_path / "a - Scan Data.json.gz"
    good.write_bytes(scandata.serialize(_result(B), "b"))
    doc = json.loads(gzip.decompress(scandata.serialize(_result(), "a")))
    doc["result"]["rows"] = {"ec2_instances": "nope"}
    bad = tmp_path / "b - Scan Data.json.gz"
    bad.write_bytes(gzip.compress(json.dumps(doc).encode()))
    assert main(["combine", str(good), str(bad), "-o", str(tmp_path / "out")]) == 2
    assert "not a valid scan data file" in capsys.readouterr().err


# ---- malformed history ----------------------------------------------------------------------------

FINDING = {"key": "k", "check": "c", "severity": "High", "resource": "r", "region": "us-east-1", "account": A,
           "first_seen": "2026-12-01"}


def _apply(tmp_path, prev):
    res = _result()
    (tmp_path / f"aws-{A}.json").write_text(prev if isinstance(prev, str) else json.dumps(prev), encoding="utf-8")
    history.apply_history(res, tmp_path)
    return res


@pytest.mark.parametrize("bad", [
    [1], 5, "x", {"patch_first_seen": [1]}, {"patch_first_seen": {"nobar": "2026-01-01"}},
    {"patch_first_seen": {"a|b": 5}}, {"patch_first_seen": {"a|b": "soon"}}, {"patch_region": [1]},
    {"patch_meta": "x"}, {"findings": {}}, {"findings": [1]}, {"findings": [{"key": "k"}]},
    {"findings": [dict(FINDING, first_seen="zzz")]}, {"status": [1]}, {"summary": []},
    {"summary": {"high": "many"}}, {"taken": 1}, {"patch_fixed": {}}, {"ip_history": [1]},
    {"ip_history": [{"ip": "10.0.0.1", "instance_id": "i-1", "last_seen": 5}]},
])
def test_badly_shaped_history_is_no_history(tmp_path, bad):
    prev = {"version": history.VERSION, **bad} if isinstance(bad, dict) else json.dumps(bad)
    res = _apply(tmp_path, prev)
    assert res.extras["history"]["previous"] is None


def test_good_history_is_still_used_and_bad_trend_lines_are_dropped(tmp_path):
    prev = {"version": history.VERSION, "taken": NOW.isoformat(), "findings": [FINDING],
            "summary": {"status": "Complete", "high": 1, "compliance_pct": 99.5, "ttp_median": None},
            "patch_first_seen": {f"{A}|i-1|t|k": "2026-12-01"}, "status": {f"{A}|i-1": "Compliant"},
            "ip_history": [{"ip": "10.0.0.1", "instance_id": "i-1", "last_seen": "2026-12-01", "account": A}]}
    res = _apply(tmp_path, prev)
    assert res.extras["history"]["previous"] == prev
    good = {"taken": "2026-12-01T00:00:00", "compliance_pct": 90}
    (tmp_path / f"aws-{A}-trend.jsonl").write_text(f"[1]\n5\n{json.dumps(good)}\n", encoding="utf-8")
    assert history.trend(res) == [good]


def test_history_with_an_empty_region_is_still_used():
    from cloudsitrep import history
    f = {"key": "k", "check": "c", "severity": "High", "resource": "r", "region": None}
    assert history._well_formed({"version": history.VERSION, "taken": "", "findings": [f], "status": {"a|i-1": None}})
    assert not history._well_formed({"version": history.VERSION, "findings": [dict(f, region=[1])]})
