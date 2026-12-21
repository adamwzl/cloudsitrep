"""Ticket grouping: every ticket sits under one parent named after the report (Jira epic, ServiceNow parent
incident). Not yet tested against a live Jira or ServiceNow; these tests check the files only."""
import csv
import datetime as dt
import io

import pytest

from cloudsitrep import tickets
from cloudsitrep.opschecks import OpsFinding
from cloudsitrep.runner import ScanResult

NAME = "PROD-GOV"


def _res(account="123456789012"):
    now = dt.datetime(2026, 12, 21, 12, 0, tzinfo=dt.timezone.utc)
    return ScanResult(account=account, partition="aws", arn="arn:aws:iam::123456789012:user/t", regions=["us-east-1"],
                      started=now, finished=now, rows={})


def _f(n=1, sev="High"):
    f = OpsFinding("123456789012", "Cat", sev, f"check {n}", "T", f"i-{n}", f"n{n}", "us-east-1", "d", "a")
    f.finding_id, f.due, f.first_seen, f.due_basis, f.fix = f"CS-{n:010d}", "2026-12-30", "2026-12-21", "b", ""
    return f


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for k in ("CLOUDSITREP_JIRA_EPIC", "CLOUDSITREP_SNOW_PARENT", "CLOUDSITREP_JIRA_ISSUES"):
        monkeypatch.delenv(k, raising=False)


def _rows(path):
    return list(csv.reader(open(path, newline="", encoding="utf-8")))


def _new(tmp_path, findings, name=NAME, res=None):
    out = tickets.write_ticket_csvs(res or _res(), findings, tmp_path, "b", name)
    return next(p for p in out if p.name.endswith("new issues.csv")), out


def _export(tmp_path, header, rows):
    p = tmp_path / "jira.csv"
    with open(p, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        w.writerows(rows)
    return p


def test_group_id_is_stable_and_name_derived():
    a = tickets.group_id("PROD-GOV")
    assert a == tickets.group_id("  prod-gov ") and a.startswith("CSG-") and len(a) == 14
    assert a != tickets.group_id("DEV")


def test_group_name_defaults_to_the_account_label():
    assert tickets.group_name(_res(), None) == "123456789012"
    assert tickets.group_name(_res("3 accounts"), "  ") == "3 accounts"
    assert tickets.group_name(_res(), " X ") == "X"


def test_jira_epic_row_first_and_children_point_at_it(tmp_path):
    p, _ = _new(tmp_path, [_f(1), _f(2, "Low")])
    rows = _rows(p)
    h = rows[0]
    assert h[-4:] == ["Issue Id", "Parent", "Epic Name", "Epic Link"] and h.count("Labels") == 3
    col = {n: i for i, n in enumerate(h) if h.count(n) == 1}
    gid = tickets.group_id(NAME)
    epic = rows[1]
    assert epic[col["Issue Id"]] == "1" and epic[col["Issue Type"]] == "Epic"
    assert epic[col["Summary"]] == f"{NAME} - AWS findings" == epic[col["Epic Name"]]
    assert gid in epic and "cloudsitrep-epic" in epic and epic[col["Due Date"]] == ""
    assert "Open findings: 2" in epic[col["Description"]]
    kids = rows[2:]
    assert [k[col["Issue Id"]] for k in kids] == ["2", "3"]
    assert all(k[col["Parent"]] == "1" and k[col["Epic Link"]] == f"{NAME} - AWS findings" for k in kids)


def test_jira_existing_epic_in_export_has_no_epic_row(tmp_path, monkeypatch):
    gid = tickets.group_id(NAME)
    exp = _export(tmp_path, ["Issue key", "Issue id", "Summary", "Labels", "Status"],
                  [["P-9", "10042", "PROD-GOV - AWS findings", f"cloudsitrep {gid}", "To Do"]])
    monkeypatch.setenv("CLOUDSITREP_JIRA_ISSUES", str(exp))
    out_dir = tmp_path / "o"
    p, _ = _new(out_dir, [_f(1), _f(2)])
    rows = _rows(p)
    h = rows[0]
    assert len(rows) == 3 and all(r[h.index("Issue Type")] == "Task" for r in rows[1:])
    assert all(r[h.index("Parent")] == "10042" for r in rows[1:])
    assert all(r[h.index("Epic Link")] == "PROD-GOV - AWS findings" for r in rows[1:])
    ids = [r[h.index("Issue Id")] for r in rows[1:]]
    assert len(set(ids)) == 2 and "10042" not in ids          # row numbers never collide with the epic's id


def test_jira_existing_epic_without_issue_id_leaves_parent_blank(tmp_path, monkeypatch):
    gid = tickets.group_id(NAME)
    exp = _export(tmp_path, ["Issue key", "Summary", "Labels"], [["P-9", "t", f"cloudsitrep {gid}"]])
    monkeypatch.setenv("CLOUDSITREP_JIRA_ISSUES", str(exp))
    p, out = _new(tmp_path / "o", [_f(1)])
    rows = _rows(p)
    assert len(rows) == 2 and rows[1][rows[0].index("Parent")] == ""
    howto = next(x for x in out if x.name.startswith("Jira - how")).read_text(encoding="utf-8")
    assert "no \"Issue id\" column" in howto


def test_jira_epic_label_does_not_look_like_a_finding(tmp_path):
    exp = _export(tmp_path, ["Issue key", "Issue id", "Summary", "Labels"],
                  [["P-9", "5", "t", f"cloudsitrep {tickets.group_id(NAME)}"]])
    assert tickets.read_jira_export(exp) == {}
    assert tickets.read_jira_epics(exp)[tickets.group_id(NAME)]["id"] == "5"


def test_jira_opt_out_gives_the_old_headers(tmp_path, monkeypatch):
    for v in ("off", "0", "no", "false"):
        monkeypatch.setenv("CLOUDSITREP_JIRA_EPIC", v)
        p, _ = _new(tmp_path / v, [_f(1)])
        rows = _rows(p)
        assert rows[0] == ["Summary", "Issue Type", "Priority", "Due Date", "Labels", "Labels", "Labels", "Description"]
        assert len(rows) == 2


def test_jira_howto_has_caveat_and_mapping(tmp_path):
    _, out = _new(tmp_path, [_f(1)])
    t = next(x for x in out if x.name.startswith("Jira - how")).read_text(encoding="utf-8")
    assert "NOT YET TESTED" in t and "Epic Link" in t and "file order" in t and "not moved under the epic" in t


def test_snow_parent_row_first_and_children_carry_the_parent(tmp_path):
    _, out = _new(tmp_path, [_f(1), _f(2)])
    path = next(p for p in out if p.suffix == ".csv" and "ServiceNow" in p.name)
    rows = list(csv.DictReader(open(path, newline="", encoding="utf-8")))
    gid = tickets.group_id(NAME)
    assert list(rows[0]) == tickets.SNOW_COLUMNS and tickets.SNOW_COLUMNS[-1] == "cloudsitrep_parent"
    p = rows[0]
    assert (p["correlation_id"], p["cloudsitrep_status"], p["correlation_display"]) == (gid, "Group", "CloudSitrep")
    assert p["short_description"] == f"{NAME} - AWS findings" and (p["impact"], p["urgency"]) == ("3", "3")
    assert p["cloudsitrep_parent"] == ""
    assert [r["cloudsitrep_parent"] for r in rows[1:]] == [gid, gid]


def test_snow_resolved_rows_carry_the_parent_too(tmp_path):
    res = _res()
    res.extras["changes"] = {"resolved": [{"account": "a", "check": "c", "severity": "High", "resource": "r",
                                           "region": "x"}]}
    _, out = _new(tmp_path, [_f(1)], res=res)
    path = next(p for p in out if p.suffix == ".csv" and "ServiceNow" in p.name)
    rows = list(csv.DictReader(open(path, newline="", encoding="utf-8")))
    assert [r["cloudsitrep_status"] for r in rows] == ["Group", "Open", "Resolved"]
    assert rows[2]["cloudsitrep_parent"] == tickets.group_id(NAME)


def test_snow_opt_out_is_the_old_format(tmp_path, monkeypatch):
    monkeypatch.setenv("CLOUDSITREP_SNOW_PARENT", "off")
    _, out = _new(tmp_path, [_f(1)])
    path = next(p for p in out if p.suffix == ".csv" and "ServiceNow" in p.name)
    rows = list(csv.DictReader(open(path, newline="", encoding="utf-8")))
    assert list(rows[0]) == tickets.SNOW_COLUMNS[:-1] and len(rows) == 1 and rows[0]["cloudsitrep_status"] == "Open"


def test_transform_script_handles_group_and_parent_lookup():
    s = tickets.SNOW_TRANSFORM_SCRIPT
    assert "status == 'Group'" in s and "u_cloudsitrep_parent" in s
    assert "new GlideRecord('incident')" in s and "addQuery('correlation_id', parentId)" in s
    assert "target.parent_incident = parentGr.getUniqueValue()" in s
    assert "addEncodedQuery" not in s and s.count("ignore = true") == 2
    assert s.index("status == 'Group'") < s.index("status == 'Resolved'")        # the Group row is never resolved


def test_hostile_report_name_is_neutralised(tmp_path):
    name = "=cmd|' /C calc'!A0"
    p, out = _new(tmp_path, [_f(1)], name=name)
    rows = _rows(p)
    h = rows[0]
    epic = rows[1]
    assert epic[h.index("Summary")].startswith("'=") and epic[h.index("Epic Name")].startswith("'=")
    assert rows[2][h.index("Epic Link")].startswith("'=")
    path = next(x for x in out if x.suffix == ".csv" and "ServiceNow" in x.name)
    srows = list(csv.DictReader(open(path, newline="", encoding="utf-8")))
    assert srows[0]["short_description"].startswith("'=")
    assert srows[0]["description"].startswith("Report:")          # starts with our own text, not the name
