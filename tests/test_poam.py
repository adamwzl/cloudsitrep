"""POA&M: the plan-of-action view over open findings (rows, sheet, CSV, export source)."""
import csv
import datetime as dt

from openpyxl import load_workbook

from cloudsitrep.opschecks import OpsFinding
from cloudsitrep.poam import POAM_COLUMNS, poam_rows
from cloudsitrep.registry import select
from cloudsitrep.runner import ScanResult
from cloudsitrep.tickets import enrich_findings

NOW = dt.datetime(2026, 12, 17, 15, 0, tzinfo=dt.timezone.utc)
ACCT, REGION = "123456789012", "us-east-1"
KEV_CHECK = "Missing patch fixes a known-exploited CVE (CISA KEV)"
PATCH_CHECK = "Missing critical or security patches"


def _res(rows=None, keys=("ec2_instances",)):
    return ScanResult(ACCT, "aws", f"arn:aws:iam::{ACCT}:user/x", [REGION], started=NOW, finished=NOW,
                      rows=rows or {}, collectors=select(list(keys)))


def _f(check="VPC without flow logs", sev="Medium", rid="vpc-1", rtype="VPC", detail="d", cat="Security", **kw):
    return OpsFinding(ACCT, cat, sev, check, rtype, rid, kw.get("name", "n"), REGION, detail, "do the thing")


def _enriched(res, findings):
    enrich_findings(res, findings)
    return findings


def test_columns_and_order():
    assert POAM_COLUMNS[:5] == ["POAM ID", "Weakness", "Weakness Description", "Category", "Detected By"]
    assert POAM_COLUMNS[-3:] == ["Point of Contact", "Milestones", "Comments"]
    assert len(POAM_COLUMNS) == 23
    res = _res()
    (row,) = poam_rows(res, _enriched(res, [_f()]))
    assert list(row) == POAM_COLUMNS
    assert row["Status Date"] == "2026-12-17" and row["Remediation Plan"] == "do the thing"
    assert row["POAM ID"].startswith("CS-") and row["Milestones"] == "" and row["Comments"] == ""


def test_due_basis_severity_days_and_env_override(monkeypatch):
    res = _res()
    rows = poam_rows(res, _enriched(res, [_f(sev="High", rid="a"), _f(sev="Medium", rid="b"), _f(sev="Low", rid="c")]))
    by = {r["Asset ID"]: r for r in rows}
    assert by["a"]["Scheduled Completion Date"] == "2027-01-16" and "30 days" in by["a"]["Due Basis"]
    assert by["b"]["Scheduled Completion Date"] == "2027-03-17"
    assert by["c"]["Scheduled Completion Date"] == "2027-06-15"
    monkeypatch.setenv("CLOUDSITREP_DUE_DAYS", "High=7")
    res = _res()
    (r,) = poam_rows(res, _enriched(res, [_f(sev="High")]))
    assert r["Scheduled Completion Date"] == "2026-12-24"


def test_kev_due_date_wins(monkeypatch):
    from cloudsitrep import tickets
    monkeypatch.setattr(tickets, "_kev_due", lambda detail: "2026-12-01")
    res = _res()
    (r,) = poam_rows(res, _enriched(res, [_f(KEV_CHECK, "High", "i-1", "EC2 Instance", "CVE-2024-1", cat="Patching")]))
    assert r["Due Basis"] == "CISA KEV due date" and r["Status"] == "Overdue"
    assert r["Detected By"] == "Systems Manager Patch Manager"


def test_overdue_first_then_risk_then_due_and_days_open():
    res = _res()
    fs = [_f(sev="High", rid="h"), _f(sev="Low", rid="l"), _f(sev="Medium", rid="m")]
    _enriched(res, fs)
    low = next(f for f in fs if f.resource == "l")
    low.first_seen, low.due, low.overdue = "2026-01-01", "2026-06-30", True
    high = next(f for f in fs if f.resource == "h")
    high.first_seen = "2026-12-07"
    rows = poam_rows(res, fs)
    assert [r["Asset ID"] for r in rows] == ["l", "h", "m"]
    assert rows[0]["Status"] == "Overdue" and rows[1]["Status"] == "Open"
    assert rows[0]["Days Open"] == 350 and rows[1]["Days Open"] == 10 and rows[2]["Days Open"] == 0


def test_detected_by():
    from cloudsitrep.poam import detected_by
    assert detected_by("Patching", "SSM agent offline") == "Systems Manager Patch Manager"
    assert detected_by("Security", "Inspector: known-exploited CVE (CISA KEV) present") == "Amazon Inspector"
    assert detected_by("Security", "Security Hub not enabled in region") == "AWS Security Hub"
    assert detected_by("Security", "No IAM Access Analyzer in region") == "IAM Access Analyzer"
    assert detected_by("Security", "Macie is off") == "Amazon Macie"
    assert detected_by("Cost", "Snapshot older than 365 days") == "AWS configuration review"


def test_fix_available_low_review_guide():
    res = _res()
    rows = poam_rows(res, _enriched(res, [
        _f("No IAM Access Analyzer in region", rid="vpc-1", rtype="Region"),
        _f(PATCH_CHECK, "High", "i-1", "EC2 Instance", cat="Patching"),
        _f("SSM agent offline", "High", "i-2", "EC2 Instance", cat="Patching")]))
    fix = {r["Asset ID"]: r["Fix Available"] for r in rows}
    assert fix == {"vpc-1": "Fix command - low risk", "i-1": "Fix command - review first", "i-2": "Guide"}
    assert next(r for r in rows if r["Asset ID"] == "i-2")["Reference"].startswith("https://docs.aws.amazon.com/")


def test_point_of_contact_from_owner_tag():
    inst = [{"Account": ACCT, "InstanceId": "i-1", "_tags": {"Owner": "jdoe"}},
            {"Account": ACCT, "InstanceId": "i-2", "_tags": {"Team": "x"}}]
    res = _res({"ec2_instances": inst})
    rows = poam_rows(res, _enriched(res, [_f("SSM agent offline", "High", "i-1", "EC2 Instance", cat="Patching"),
                                          _f("SSM agent offline", "High", "i-2", "EC2 Instance", cat="Patching"),
                                          _f("VPC without flow logs")]))
    poc = {r["Asset ID"]: r["Point of Contact"] for r in rows}
    assert poc == {"i-1": "jdoe", "i-2": "", "vpc-1": ""}


def _write(res, tmp_path, findings):
    from cloudsitrep.output import write_all
    from cloudsitrep.opschecks import run_ops_checks
    ops = run_ops_checks(res)
    findings.extend(ops[0])
    return write_all(res, tmp_path, ["xlsx", "html"], "T")


def _scan_with_findings():
    res = _res({"ec2_instances": [{"Account": ACCT, "Region": REGION, "InstanceId": "i-old", "Name": "old",
                                   "State": "running", "OS": "Windows Server 2012 R2",
                                   "OSSupport": "End of support (2023-10-10)", "InstanceType": "t3.small",
                                   "_tags": {"Owner": "=HYPERLINK(\"x\")"}}]})
    return res


def test_sheet_in_workbook_with_note_fills_and_csv(tmp_path, monkeypatch):
    monkeypatch.setenv("CLOUDSITREP_DUE_DAYS", "High=10,Medium=20,Low=30")
    res = _scan_with_findings()
    written = _write(res, tmp_path, [])
    xlsx = next(p for p in written if p.suffix == ".xlsx")
    wb = load_workbook(xlsx)
    assert "POA&M" in wb.sheetnames
    sh = wb["POA&M"]
    text = "\n".join(str(c.value) for r in sh.iter_rows() for c in r if c.value is not None)
    assert "first detected + 10/20/30 days by risk rating" in text
    assert "Fill in Point of Contact and Milestones" in text
    head = next(r for r in sh.iter_rows() if r[0].value == "POAM ID")
    assert [c.value for c in head][:len(POAM_COLUMNS)] == POAM_COLUMNS
    assert sh.freeze_panes == f"A{head[0].row + 1}" and sh.auto_filter.ref
    first = sh.cell(row=head[0].row + 1, column=POAM_COLUMNS.index("Risk Rating") + 1)
    assert first.value in ("High", "Medium", "Low")
    if first.value == "High":
        assert first.fill.fgColor.rgb.endswith("F8CBAD")
    # the tab sits in Security & compliance and the guide describes it
    assert "Every open finding as a plan-of-action item" in "\n".join(
        str(c.value) for r in wb["Summary"].iter_rows() for c in r if c.value)
    # html lists it too
    html = next(p for p in written if p.suffix == ".html").read_text(encoding="utf-8")
    assert "POA\\u0026M" in html and "Scheduled Completion Date" in html
    assert not any(w in text.lower() for w in ("sitrep", "cloudsitrep", "fedramp"))
    # CSV
    path = next(p for p in written if p.name.endswith(" - POA&M.csv"))
    raw = path.read_text(encoding="utf-8")
    assert not any(w in raw.lower() for w in ("sitrep", "cloudsitrep", "fedramp"))
    rows = list(csv.DictReader(raw.splitlines()))
    assert rows and list(rows[0]) == POAM_COLUMNS
    assert all(not c.startswith("=") for r in rows for c in r.values())
    assert any(r["Point of Contact"] == "'=HYPERLINK(\"x\")" for r in rows)


def test_overdue_cell_filled(tmp_path):
    from cloudsitrep.poam import write_poam_sheet
    from cloudsitrep.xlsxutil import SheetKit
    from openpyxl import Workbook
    res = _res()
    fs = _enriched(res, [_f(sev="High")])
    fs[0].overdue = True
    wb = Workbook()
    write_poam_sheet(wb, res, fs, SheetKit.default() if hasattr(SheetKit, "default") else _kit())
    sh = wb["POA&M"]
    head = next(r for r in sh.iter_rows() if r[0].value == "POAM ID")[0].row
    cell = sh.cell(row=head + 1, column=POAM_COLUMNS.index("Status") + 1)
    assert cell.value == "Overdue" and cell.fill.fgColor.rgb.endswith("F8CBAD")


def _kit():
    from openpyxl.styles import Font, PatternFill
    from types import SimpleNamespace
    return SimpleNamespace(Font=Font, head_font=Font(bold=True), head_fill=PatternFill("solid", fgColor="DDDDDD"))


def test_no_findings_one_row_and_no_csv(tmp_path):
    from cloudsitrep.poam import write_poam_sheet
    from openpyxl import Workbook
    res = _res()
    wb = Workbook()
    write_poam_sheet(wb, res, [], _kit())
    assert any(c.value == "No open findings (Cost and Housekeeping findings are not listed here)" for r in wb["POA&M"].iter_rows() for c in r)


def test_export_source_poam():
    from cloudsitrep import export as ex
    from cloudsitrep.opschecks import run_ops_checks
    assert ex.DERIVED["poam"][0] == "POA&M"
    res = _scan_with_findings()
    ops = run_ops_checks(res)
    enrich_findings(res, ops[0])
    views = ex.build_views(res, ops)
    assert views["poam"] and list(views["poam"][0]) == POAM_COLUMNS


def test_cost_findings_are_left_out_and_dates_are_explained():
    from cloudsitrep.poam import due_note
    res = _res()
    rows = poam_rows(res, _enriched(res, [
        _f("gp2 volume (gp3 is cheaper)", "Low", "vol-1", "EBS Volume", cat="Cost"),
        _f("EC2 instance idle for 30 days (zombie)", "Medium", "i-9", "EC2 Instance", cat="Cost"),
        _f("Security group not used", "Low", "sg-1", "Security Group", cat="Housekeeping"),
        _f()]))
    assert sorted(r["Category"] for r in rows) == ["Security"]
    assert "Original Detection Date (first scan)" in POAM_COLUMNS and "Original Detection Date" not in POAM_COLUMNS
    note = due_note()
    assert "Cost" in note and "Housekeeping" in note and "left out" in note and "first scan" in note and "Days Open starts at 0" in note
    assert "sitrep" not in note.lower()


def test_categories_match_what_belongs_on_a_poam():
    """Health, capacity and tidy-up checks are Housekeeping (off the POA&M); credential rotation and image
    scanning are Security weaknesses (on it)."""
    from cloudsitrep.opschecks import run_ops_checks
    cols = select(None)
    res = ScanResult(ACCT, "aws", f"arn:aws:iam::{ACCT}:user/x", [REGION], started=NOW, finished=NOW,
                     rows={c.key: [] for c in cols}, collectors=cols)
    cat = {r.check: r.category for r in run_ops_checks(res)[1]}
    for c in ("Secret not rotated", "ECR repository without scan on push"):
        assert cat[c] == "Security"
    for c in ("EC2 status check failing", "VPN tunnel down", "Service quota nearly used", "CloudWatch alarm in ALARM state",
              "Previous-generation instance type", "Auto Scaling group uses a launch configuration",
              "EC2 scheduled event (retirement, reboot, maintenance)",
              "Redshift cluster on DC1 node type (previous generation)", "Security group not used"):
        assert cat[c] == "Housekeeping"
    for c in ("RDS automated backups off", "Certificate expired or expiring soon", "VPC without flow logs",
              "Operating system past or near end of support"):
        assert cat[c] not in ("Cost", "Housekeeping")


def test_ec2_asset_type_is_one_name_for_every_source():
    """Inspector, Config and Security Hub name EC2 instances differently; the POA&M uses one name, so
    export --where "Asset Type=EC2 Instance" gives the whole EC2 POA&M."""
    res = _res()
    found = [_f("SSM agent offline", "High", "i-1", "EC2 Instance", cat="Patching"),
             _f("Inspector critical CVE", "High", "i-2", "AWS_EC2_INSTANCE"),
             _f("Config rule noncompliant", "Medium", "i-3", "AWS::EC2::Instance"),
             _f("Security Hub failed control", "Medium", "i-4", "AwsEc2Instance"),
             _f("VPC without flow logs")]
    rows = poam_rows(res, _enriched(res, found))
    types = {r["Asset ID"]: r["Asset Type"] for r in rows}
    assert types == {"i-1": "EC2 Instance", "i-2": "EC2 Instance", "i-3": "EC2 Instance",
                     "i-4": "EC2 Instance", "vpc-1": "VPC"}
