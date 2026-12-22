"""The Briefing (one page: scope, verdict, themed panels with status, top actions) and the Summary
(what was scanned, how complete, what is there, how to read it)."""
import datetime as dt
import re

from openpyxl import load_workbook

from cloudsitrep import statusrules as sr
from cloudsitrep.registry import select
from cloudsitrep.runner import ScanResult

ACCT = "123456789012"
REGION = "us-east-1"


def _res(rows, keys, errors=(), partition="aws", accounts=None, regions=None, marking=""):
    started = dt.datetime(2026, 12, 1, 9, 30, tzinfo=dt.timezone.utc)
    return ScanResult(ACCT if not accounts else f"{len(accounts)} accounts", partition,
                      f"arn:{partition}:iam::{ACCT}:user/jdoe", regions or [REGION], started=started, finished=started,
                      rows=rows, errors=list(errors), collectors=select(keys), accounts=accounts or [], marking=marking)


def _write(res, tmp_path, name="out"):
    from cloudsitrep.output import write_all
    return write_all(res, tmp_path / name, ["xlsx", "html"], "Prod")


def _xlsx(paths):
    return load_workbook(next(p for p in paths if p.suffix == ".xlsx"))


def _rows(ws):
    return [[c.value for c in r] for r in ws.iter_rows()]


def _text(ws):
    return "\n".join(str(c.value) for r in ws.iter_rows() for c in r if c.value)


def _inst(iid, os_name="Windows Server 2012 R2", support="End of support (2023-10-10)", acct=ACCT):
    return {"Account": acct, "Region": REGION, "InstanceId": iid, "Name": iid, "State": "running", "OS": os_name,
            "OSSupport": support, "InstanceType": "t3.small"}


# ---- the status rules --------------------------------------------------------------------------------

def test_status_rules_act_watch_ok():
    clean = {"status": "Complete", "accounts": 1, "high": 0, "medium": 0, "low": 4, "in_scope": 3, "compliance_pct": 100,
             "critical": 0, "kev_instances": 0, "overdue_instances": 0, "unscheduled_gap": 0, "not_managed": 0,
             "eos_past": 0, "eos_soon": 0, "cost_last_month": 12.0}
    assert sr.overall_status(clean) == "On track"
    for key in sr.STATUS_KEYS:
        assert sr.figure_status(key, clean) == "OK", key
    for key in ("low", "in_scope", "accounts", "cost_last_month", "cost_savings"):
        assert sr.figure_status(key, {**clean, "low": 9}) == ""         # context only, never a status
    for key in ("high", "kev_instances", "critical", "overdue_instances", "eos_past", "not_managed", "unscheduled_gap"):
        assert sr.figure_status(key, {**clean, key: 1}) == "Act", key
        assert sr.overall_status({**clean, key: 1}) == "Needs action"
    assert sr.figure_status("status", {**clean, "status": "Partial"}) == "Act"
    assert sr.figure_status("compliance_pct", {**clean, "compliance_pct": None}) == "Act"     # can't be stated
    assert sr.figure_status("compliance_pct", {**clean, "compliance_pct": None, "in_scope": 0}) == "OK"
    for key, extra in (("medium", {"medium": 2}), ("eos_soon", {"eos_soon": 1}), ("compliance_pct", {"compliance_pct": 80})):
        assert sr.figure_status(key, {**clean, **extra}) == "Watch", key
        assert sr.overall_status({**clean, **extra}) == "Watch"
    assert sr.overall_status({**clean, "medium": 1, "high": 1}) == "Needs action"
    assert sr.overall_status({}) == "On track"           # keys that are absent are skipped


def test_rule_lines_cover_every_rule():
    lines = sr.rule_lines()
    assert [s for s, _ in lines].count("Act") == len(sr.ACT_RULES)
    assert [s for s, _ in lines].count("Watch") == len(sr.WATCH_RULES)
    assert lines[-1][0] == "OK"
    assert not any("{" in t for _, t in lines)           # placeholders filled in


# ---- the Briefing -------------------------------------------------------------------------------------

def test_briefing_layout_verdict_panels_and_one_page(tmp_path):
    res = _res({"ec2_instances": [_inst("i-old"), _inst("i-soon", "Ubuntu 20.04", "Support ends 2027-03-01")],
                "vpcs": []}, ["ec2_instances", "vpcs"], marking="COMPANY CONFIDENTIAL")
    wb = _xlsx(_write(res, tmp_path))
    br = wb["Briefing"]
    rows = _rows(br)
    assert rows[0][0] == "COMPANY CONFIDENTIAL" and br.oddHeader.center.text == "COMPANY CONFIDENTIAL"
    assert rows[1][0] == "Prod - AWS Situation Report - Dec 2026 - Briefing"
    scope = [r[0] for r in rows[2:5]]
    assert scope[0] == f"Account: Prod ({ACCT})  |  Regions: {REGION}  |  AWS commercial, FIPS endpoints off"
    assert scope[1].startswith("Marking: COMPANY CONFIDENTIAL  |  Generated 01 Dec 2026 09:30 UTC  |  Scan status: ")
    verdict = next(r for r in br.iter_rows() if str(r[0].value).startswith("Verdict:"))
    assert verdict[0].value == "Verdict: Needs action" and verdict[0].font.color.rgb.endswith("C00000")
    assert verdict[0].font.bold
    sentences = [br.cell(row=verdict[0].row + n, column=1).value for n in (1, 2, 3)]
    assert 2 <= len([s for s in sentences if s]) <= 3
    assert any("past end of support" in s for s in sentences if s)
    # panels: heading row doubles as the column header
    heads = [r for r in rows if r[1] == "Now"]
    assert [h[0] for h in heads] == ["End of support", "Security and findings", "Scan"]
    assert heads[0][5] == "What it means"
    eos = next(r for r in br.iter_rows() if r[0].value == "Resources past end of support")
    assert eos[1].value == 1 and eos[4].value == "Act"
    assert eos[4].fill.fgColor.rgb.endswith("FFC7CE") and eos[4].font.color.rgb.endswith("C00000")
    assert eos[5].value and len(eos[5].value) < 110                              # one short sentence
    soon = next(r for r in br.iter_rows() if r[0].value == "Resources whose support ends within 180 days")
    assert soon[4].value == "Watch" and soon[4].fill.fgColor.rgb.endswith("FFEB9C")
    low = next(r for r in br.iter_rows() if r[0].value == "Low findings")
    assert low[4].value in (None, "")                                            # no status on context figures
    ok = next(r for r in br.iter_rows() if r[0].value == "Medium findings")
    assert ok[4].fill.fgColor.rgb.endswith("FFEB9C") or ok[4].value == "OK"
    # no guide on the Briefing; a link to the Summary instead
    text = _text(br)
    assert "WORKBOOK GUIDE" not in text and "Sheets and sections" not in text
    foot = next(r for r in br.iter_rows() if str(r[0].value).startswith("How to read this report and the status rules"))
    assert foot[0].hyperlink.location == "'Summary'!A1"
    # one printed page, portrait
    assert br.page_setup.orientation == "portrait" and br.page_setup.fitToWidth == 1 and br.page_setup.fitToHeight == 1
    assert br.sheet_properties.pageSetUpPr.fitToPage
    assert br.max_row <= 80
    assert "sitrep" not in text.lower().replace("situation report", "")
    # every internal link points at a sheet in the workbook
    names = set(wb.sheetnames)
    for ws in (br, wb["Summary"]):
        for row in ws.iter_rows():
            for c in row:
                if c.hyperlink is not None and c.hyperlink.location:
                    assert re.match(r"'(.*)'!", c.hyperlink.location).group(1) in names, c.value


def test_top_actions_have_due_and_fix_columns(tmp_path):
    wb = _xlsx(_write(_res({"ec2_instances": [_inst("i-old")]}, ["ec2_instances"]), tmp_path))
    br = wb["Briefing"]
    head = next(r for r in br.iter_rows() if r[0].value == "Top actions")
    assert [c.value for c in head] == ["Top actions", "Resources", "Severity", "Due", "Fix", "Suggested action"]
    first = br.cell(row=head[0].row + 1, column=1).value
    assert first == "Operating system past or near end of support"
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", br.cell(row=head[0].row + 1, column=4).value)
    assert br.cell(row=head[0].row + 1, column=5).value in ("command", "guide", None)
    assert br.cell(row=head[0].row + 1, column=6).value


def test_partial_scan_explains_why_compliance_is_unavailable(tmp_path):
    pc_err = {"Account": ACCT, "Collector": "patch_compliance", "Region": REGION, "Severity": "error",
              "Code": "AccessDenied", "Message": "denied"}
    res = _res({"ec2_instances": [_inst("i-1", "RHEL 9", ""), _inst("i-2", "RHEL 9", "")], "patch_compliance": []},
               ["ec2_instances", "patch_compliance"], errors=[pc_err])
    wb = _xlsx(_write(res, tmp_path))
    text = _text(wb["Briefing"])
    assert "Patch compliance can't be stated: patch data couldn't be read in us-east-1 (see Scan Errors)." in text
    row = next(r for r in wb["Briefing"].iter_rows() if r[0].value == "Patch compliance (% of scanned)")
    assert row[1].value == "not checked" and row[4].value == "Act"
    assert "Not checked: patch data couldn't be read" in row[5].value
    assert next(r for r in wb["Briefing"].iter_rows() if r[0].value == "Scan status")[4].value == "Act"
    assert wb["Briefing"].cell(row=1, column=1).value.endswith("Briefing")


def test_missing_permission_line_stays_under_the_verdict(tmp_path):
    err = {"Account": ACCT, "Collector": "vpcs", "Region": REGION, "Severity": "error", "Code": "UnauthorizedOperation",
           "Message": "You are not authorized to perform: ec2:DescribeVpcs"}
    wb = _xlsx(_write(_res({"vpcs": []}, ["vpcs"], errors=[err]), tmp_path))
    rows = [r[0] for r in _rows(wb["Briefing"])]
    v = next(i for i, t in enumerate(rows) if str(t).startswith("Verdict:"))
    assert any(str(t).startswith("The scan role is missing") for t in rows[v + 1:v + 6])


def test_govcloud_cost_figures_are_explained(tmp_path):
    gov = [{"InstanceId": "i-0abc", "Name": "web", "State": "running", "InstanceType": "m5.large", "Platform": "Linux/UNIX",
            "Account": ACCT, "Region": "us-gov-west-1", "OS": "RHEL 9", "OSSupport": ""}]
    res = _res({"ec2_instances": gov, "ebs_volumes": [], "cost_by_service": [], "cost_optimization_hub": [],
                "compute_optimizer": []},
               ["ec2_instances", "cost_by_service", "compute_optimizer"], partition="aws-us-gov",
               regions=["us-gov-west-1"], marking="CUI")
    wb = _xlsx(_write(res, tmp_path))
    br = wb["Briefing"]
    assert "AWS GovCloud (US)" in br["A3"].value and "CUI" in br["A4"].value
    last = next(r for r in br.iter_rows() if r[0].value == "AWS cost last month")
    assert last[1].value == "n/a" and "paired commercial account" in last[5].value and last[4].value in (None, "")
    est = next(r for r in br.iter_rows() if r[0].value == "Estimated monthly run rate, EC2 + EBS")
    assert str(est[1].value).startswith("$") and est[4].value in (None, "") and "not the bill" in est[5].value
    assert next(r for r in br.iter_rows() if r[0].value == "Cost").__getitem__(0).hyperlink.location == "'Cost Dashboard'!A1"


def test_multi_account_scope_and_summary_by_account(tmp_path):
    accts = ["111111111111", "222222222222", "333333333333", "444444444444", "555555555555"]
    rows = [_inst(f"i-{n}", "RHEL 9", "", acct=a) for n, a in enumerate(accts)]
    res = _res({"ec2_instances": rows}, ["ec2_instances"], accounts=accts, regions=["us-east-1", "us-west-2"])
    wb = _xlsx(_write(res, tmp_path))
    scope = wb["Briefing"]["A2"].value
    assert scope.startswith("Account: 5 accounts (111111111111, 222222222222, 333333333333 and 2 more)  |  Regions: us-east-1, us-west-2")
    summ = _rows(wb["Summary"])
    assert any(r[0] == "Accounts" and r[1].startswith("5 accounts") for r in summ)
    i = next(n for n, r in enumerate(summ) if r[0] == "By account")
    assert [summ[i + 1 + k][:2] for k in range(5)] == [[a, 1] for a in accts]


def test_many_regions_are_counted_not_listed(tmp_path):
    regs = [f"r-{n}" for n in range(6)]
    res = _res({"vpcs": []}, ["vpcs"], regions=regs)
    wb = _xlsx(_write(res, tmp_path))
    assert "Regions: 6 regions" in wb["Briefing"]["A2"].value
    meta = {r[0]: r[1] for r in _rows(wb["Summary"]) if r[0]}
    assert meta["Regions"] == ", ".join(regs)


# ---- the Summary --------------------------------------------------------------------------------------

def test_summary_blocks_rules_terms_and_guide(tmp_path):
    res = _res({"ec2_instances": [_inst("i-1", "RHEL 9", "")], "vpcs": [{"Account": ACCT, "Region": REGION, "VpcId": "vpc-1"}],
                "s3_buckets": []}, ["ec2_instances", "vpcs", "s3_buckets"])
    wb = _xlsx(_write(res, tmp_path))
    sm = wb["Summary"]
    rows = _rows(sm)
    first_col = [r[0] for r in rows]
    heads = ["What was scanned", "How complete it is", "What is there", "How to read this workbook", "Sheets and sections"]
    idx = [first_col.index(h) for h in heads]
    assert idx == sorted(idx)
    for h in heads[:4]:
        assert rows[first_col.index(h) + 1][0].startswith("What this tells you: ")
        c = sm.cell(row=first_col.index(h) + 1, column=1)
        assert c.font.bold and sm.cell(row=first_col.index(h) + 2, column=1).font.italic
    meta = {r[0]: r[1] for r in rows if r[0] and r[1] is not None}
    assert meta["Partition"] == "AWS commercial" and meta["API endpoints"] == "Standard (non-FIPS)"
    assert meta["Marking"] == "none" and meta["Regions"] == REGION
    # only types with something in them, each linked to its sheet
    i = first_col.index("Section")
    table = []
    for r in sm.iter_rows(min_row=i + 2):
        if r[2].value is None:
            break
        table.append((r[1].value, r[2].value, r[1].hyperlink.location if r[1].hyperlink else None))
    assert ("EC2 Instances", 1, "'EC2 Instances'!A1") in table and ("VPCs", 1, "'VPCs'!A1") in table
    assert all(count for _, count, _ in table)
    assert "Nothing found" in _text(sm) and "S3 Buckets" in next(v for v in first_col if str(v).startswith("Nothing found"))
    # status rules come from the same definitions as the Briefing
    rule_rows = [(r[0], r[1]) for r in rows if r[0] in ("Act", "Watch", "OK")]
    assert rule_rows == list(sr.rule_lines())
    act = next(r for r in sm.iter_rows() if r[0].value == "Act")
    assert act[0].fill.fgColor.rgb.endswith("FFC7CE")
    for term in ("In patch scope", "Managed by SSM", "Compliant", "Known-exploited (KEV)", "Overdue", "End of support",
                 "High / Medium / Low"):
        assert term in first_col
    # the guide lives here, sized and linked
    guide = {r[0].value: r for r in sm.iter_rows(min_row=idx[-1] + 1) if r[0].hyperlink is not None}
    assert set(guide) == set(wb.sheetnames) and guide["EC2 Instances"][1].value == "1 row"
    assert sm.page_setup.orientation == "portrait" and sm.page_setup.fitToWidth == 1
    assert "sitrep" not in _text(sm).lower().replace("situation report", "")


def test_html_report_still_carries_both_sheets(tmp_path):
    paths = _write(_res({"ec2_instances": [_inst("i-1", "RHEL 9", "")]}, ["ec2_instances"]), tmp_path)
    html = next(p for p in paths if p.suffix == ".html").read_text(encoding="utf-8")
    assert '"name":"Briefing"' in html.replace(" ", "") and '"name":"Summary"' in html.replace(" ", "")
    assert "Verdict: " in html and "How to read this workbook" in html
