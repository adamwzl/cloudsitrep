"""Third outside review, report side: combined costs over different months or currencies, exports of data that was
never collected, the FIPS wording of a combined report, figures for services AWS doesn't offer, and instance IDs that
repeat across Regions."""
from datetime import datetime, timezone

from openpyxl import Workbook, load_workbook

from cloudsitrep import export as ex
from cloudsitrep.briefing import cost_na_reason, write_briefing
from cloudsitrep.cost import by_service_rows, cost_summary, savings_rows
from cloudsitrep.htmlreport import write_html
from cloudsitrep.opschecks import run_ops_checks
from cloudsitrep.output import _nothing_note, write_all
from cloudsitrep.registry import COLLECTORS, load_all
from cloudsitrep.runner import ScanResult
from cloudsitrep.summarysheets import disk_summary, figure_flags, sitrep_summary, software_summary

load_all()
A, B = "123456789012", "210987654321"
R1, R2 = "us-east-1", "us-west-2"
NOW = datetime(2026, 12, 20, 12, tzinfo=timezone.utc)


def _res(rows, accounts=(A,), errors=(), read=None, fips=None, regions=(R1,), partition="aws"):
    accounts = list(accounts)
    res = ScanResult(accounts[0] if len(accounts) == 1 else f"{len(accounts)} accounts", partition, "arn", list(regions),
                     started=NOW, finished=NOW, rows=rows, errors=list(errors),
                     collectors=[COLLECTORS[k] for k in rows if k in COLLECTORS],
                     accounts=accounts if len(accounts) > 1 else [])
    if read is None:
        read = {k: {r: "ok" for r in regions} for k in rows}
    res.coverage = {a: {"started": NOW, "fips": bool((fips or {}).get(a)), "read": read} for a in accounts}
    return res


# ---- combined costs -------------------------------------------------------------------------------

def _account(acct, month="Nov 2026", currency="USD", lm=900.0, forecast=True):
    nxt = {"Nov 2026": ("2026-12-20", "2027-01-01"), "Dec 2026": ("2027-01-05", "2027-02-01")}[month]
    svc = [{"Account": acct, "Service": "EC2", "LastMonth": lm, "MonthToDate": 10.0, "Currency": currency,
            "LastMonthPeriod": month}]
    fc = [{"Account": acct, "Period": p, "Start": s, "Forecast": v, "Low": v - 1, "High": v + 1, "Currency": currency}
          for p, s, v in (("Rest of this month", nxt[0], 100.0), ("Next month", nxt[1], 1000.0))] if forecast else []
    return svc, fc


def _combined(*parts, **extra):
    accts = [p[0][0]["Account"] for p in parts]
    rows = {"cost_by_service": [r for p in parts for r in p[0]], "cost_forecast": [r for p in parts for r in p[1]],
            **extra}
    return _res(rows, accounts=accts)


FIGURES = ("last_month", "month_to_date", "forecast_this_month", "forecast_next_month", "baseline", "next_if_done")


def test_the_same_month_is_added_up_as_before():
    c = cost_summary(_combined(_account(A), _account(B, lm=150.0, forecast=False)))
    assert "mixed" not in c and "per_account" not in c
    assert (c["last_month"], c["month_to_date"], c["currency"], c["last_month_period"]) == (1050.0, 20.0, "USD", "Nov 2026")
    assert c["forecast_next_month"] == 1150.0 and B in c["baseline_basis"]     # filled with its last month
    assert c["forecast_this_month"] == 260.0 and c["next_if_done"] == 1150.0


def test_different_months_are_not_added_up_in_either_order():
    one, two = _account(A), _account(B, month="Dec 2026", lm=150.0)
    got = [cost_summary(_combined(*order)) for order in ((one, two), (two, one))]
    assert got[0] == got[1]
    c = got[0]
    assert all(c[k] is None for k in FIGURES) and c["last_month_period"] == ""
    assert c["mixed"]["last_month"] == f"accounts cover different months: {A} Nov 2026, {B} Dec 2026"
    assert f"{A} Jan 2027, {B} Feb 2027" in c["mixed"]["forecast_next_month"]
    assert f"{A} Dec 2026, {B} Jan 2027" in c["mixed"]["month_to_date"]
    assert c["savings"] == 0 and [p["last_month"] for p in c["per_account"]] == [900.0, 150.0]
    assert [r["ShareOfLastMonth"] for r in by_service_rows(_combined(one, two))] == ["100.0%", "100.0%"]


def test_a_missing_forecast_is_not_filled_from_another_month():
    c = cost_summary(_combined(_account(A), _account(B, month="Dec 2026", forecast=False)))
    assert c["forecast_next_month"] is None and c["baseline"] is None and c["next_if_done"] is None
    assert f"{B} Feb 2027" in c["mixed"]["forecast_next_month"]


def test_different_currencies_are_not_added_up(tmp_path):
    hub = [{"Account": a, "Region": R1, "Action": "Delete", "ResourceType": "EbsVolume", "ResourceId": f"vol-{a}",
            "MonthlySavings": 5.0, "Currency": cur} for a, cur in ((A, "USD"), (B, "EUR"))]
    res = _combined(_account(A), _account(B, currency="EUR", lm=150.0), cost_optimization_hub=hub)
    c = cost_summary(res)
    assert all(c[k] is None for k in FIGURES) and c["savings"] is None and c["savings_commitments"] is None
    assert c["mixed"]["last_month"] == f"accounts are billed in different currencies: {A} USD, {B} EUR"
    assert "EUR, USD" in c["mixed"]["savings"] and c["last_month_period"] == "Nov 2026"
    paths = write_all(res, tmp_path, ["xlsx", "html", "csv", "json"], "T")
    wb = load_workbook(paths[0])
    dash = [[str(x.value) for x in r if x.value is not None] for r in wb["Cost Dashboard"].iter_rows()]
    text = "\n".join(" | ".join(r) for r in dash)
    assert f"{B}: last month | 150.00 EUR | Nov 2026" in text and f"{A}: last month | $900.00" in text
    assert "Not added up: accounts are billed in different currencies" in text
    assert "Delete | 5.00 EUR" in text and "Delete | $5.00" in text and "$1,050.00" not in text
    assert "No billing data" not in text
    page = paths[1].read_text(encoding="utf-8")
    assert "Not added up: accounts are billed in different currencies" in page and "$1,050" not in page


def test_briefing_says_why_there_is_no_combined_cost(tmp_path):
    res = _combined(_account(A), _account(B, month="Dec 2026"))
    wb = load_workbook(write_all(res, tmp_path, ["xlsx"], "T")[0])
    text = "\n".join(" | ".join(str(x.value) for x in r if x.value) for r in wb["Briefing"].iter_rows())
    assert "AWS cost last month | n/a | Not added up: accounts cover different months" in text.replace("|  |", "|")


def test_a_single_eur_account_is_not_shown_in_dollars(tmp_path):
    res = _combined(_account(A, currency="EUR"))
    page = write_all(res, tmp_path, ["html"], "T")[0].read_text(encoding="utf-8")
    assert "900.00 EUR" in page and "$900" not in page


# ---- exports of data that was not collected -------------------------------------------------------

INST = {"Account": A, "Region": R1, "InstanceId": "i-1", "Name": "web", "State": "running"}
PC = {"Account": A, "Region": R1, "InstanceId": "i-1", "PatchStatus": "Compliant", "MissingCount": 0}


def _export(res, view, tmp_path):
    ex.save_snapshot(res, tmp_path, ex.build_views(res))
    snap = ex.load_snapshot(ex.list_snapshots(tmp_path)[0])
    part, = ex.prepare(snap, [view], [])
    wb = load_workbook(ex.write_xlsx(snap, [part], tmp_path / "e.xlsx"))
    return snap, part, " ".join(str(c.value) for r in wb.active.iter_rows() for c in r if c.value)


def test_missing_patches_without_patch_details_is_not_none(tmp_path):
    res = _res({"ec2_instances": [INST], "patch_compliance": [PC]})
    snap, part, text = _export(res, "missing_patches", tmp_path)
    assert part.unread and part.absent == [COLLECTORS["patch_details"].title]
    assert "Not in this scan" in text and "Nothing of this type was found" not in text
    # a file saved before "read" was recorded: still not claimed as none
    del snap.meta["read"]
    assert ex.prepare(snap, ["missing_patches"], [])[0].unread
    res = _res({"ec2_instances": [INST], "patch_compliance": [PC]})
    assert "not read" in ex.list_text(tmp_path)


def test_missing_patches_that_failed_is_not_none(tmp_path):
    err = {"Account": A, "Collector": "patch_details", "Region": R1, "Severity": "error", "Code": "AccessDenied",
           "Message": "no"}
    res = _res({"ec2_instances": [INST], "patch_compliance": [PC], "patch_details": []}, errors=[err],
               read={"ec2_instances": {R1: "ok"}, "patch_compliance": {R1: "ok"}, "patch_details": {R1: "failed"}})
    _, part, text = _export(res, "missing_patches", tmp_path)
    assert part.unread and not part.absent and "Could not be read" in text


def test_missing_patches_read_and_empty_still_says_none(tmp_path):
    res = _res({"ec2_instances": [INST], "patch_compliance": [PC], "patch_details": []})
    snap, part, text = _export(res, "missing_patches", tmp_path)
    assert not part.unread and "Nothing of this type was found" in text
    del snap.meta["read"]
    assert not ex.prepare(snap, ["missing_patches"], [])[0].unread
    live = ex.from_result(res, ex.build_views(res))
    assert not ex.prepare(live, ["missing_patches"], [])[0].unread


def test_empty_findings_of_a_narrow_scan_are_not_none():
    res = _res({"ec2_instances": []})
    live = ex.from_result(res, ex.build_views(res, run_ops_checks(res)))
    assert ex.prepare(live, ["operations_checks"], [])[0].unread


# ---- FIPS wording ---------------------------------------------------------------------------------

def test_a_mixed_combine_says_mixed_everywhere(tmp_path):
    rows = {"ec2_instances": [INST, {**INST, "Account": B}]}
    res = _res(rows, accounts=(A, B), fips={A: True})
    res.fips = True
    ops = run_ops_checks(res)
    wb = Workbook()
    write_briefing(wb.active, res, ops, "", *_fonts())
    text = " ".join(str(c.value) for r in wb.active.iter_rows() for c in r if c.value)
    assert "FIPS endpoints mixed" in text
    page = write_html(res, tmp_path / "r.html", "", ops, sheets=[]).read_text(encoding="utf-8")
    assert "FIPS mixed" in page and '"fips":"mixed"' in page and "FIPS on" not in page


def _fonts():
    from openpyxl.styles import Font, PatternFill
    return Font, Font(bold=True), PatternFill("solid", fgColor="000000"), Font(underline="single", color="0000FF")


# ---- not offered / skipped ------------------------------------------------------------------------

def test_figures_of_a_service_not_offered_are_not_zero():
    res = _res({"ec2_instances": [INST], "disk_space": []},
               read={"ec2_instances": {R1: "ok"}, "disk_space": {R1: "na"}})
    assert figure_flags(res)["cov_disks_critical"] == 0
    assert sitrep_summary(res, run_ops_checks(res))["disks_critical"] is None


def test_a_fips_skip_is_said_on_its_check_and_leaves_the_counts_alone():
    """EC2 Image Builder has no FIPS endpoint in GovCloud: every scan there skips it."""
    res = _res({"ec2_instances": [INST], "imagebuilder": []}, partition="aws-us-gov",
               read={"ec2_instances": {R1: "ok"}, "imagebuilder": {R1: "skipped"}})
    _, checks = run_ops_checks(res)
    assert next(c for c in checks if c.check.startswith("Image Builder")).not_checked
    flags = figure_flags(res, [c for c in checks if set(c.sources) <= {"ec2_instances", "imagebuilder"}])
    assert "cov_high" not in flags
    res.coverage[A]["read"]["imagebuilder"] = {R1: "failed"}
    assert figure_flags(res, checks)["cov_high"] == 1


def test_a_skipped_service_is_not_no_resources(tmp_path):
    err = {"Account": A, "Collector": "cost_by_service", "Region": "global", "Severity": "info",
           "Code": "NoFipsEndpoint", "Message": "Cost Explorer has no FIPS endpoint"}
    res = _res({"vpcs": [], "cloudfront": []} if "cloudfront" in COLLECTORS else {"vpcs": []}, errors=[err])
    key = "cloudfront" if "cloudfront" in COLLECTORS else "vpcs"
    res.coverage[A]["read"][key] = {R1: "skipped"}
    assert "no resources found" not in _nothing_note(res, key)
    assert "FIPS" in cost_na_reason(res)
    wb = load_workbook(write_all(res, tmp_path, ["xlsx"], "T")[0])
    text = " ".join(str(c.value) for r in wb["Summary"].iter_rows() for c in r if c.value)
    assert f"Not checked (1): {COLLECTORS[key].title}" in text


# ---- the same instance ID in two Regions ----------------------------------------------------------

def test_instance_ids_are_joined_with_their_region():
    disks = [{**INST, "Region": R1, "Status": "OK"}, {**INST, "Region": R2, "Status": "No data"}]
    res = _res({"disk_space": disks}, regions=(R1, R2))
    d = disk_summary(res)
    assert (d["disk_instances_measured"], d["disk_instances_unread"]) == (1, 1)
    sw = [{**INST, "Region": r, "Software": "curl", "Version": "8"} for r in (R1, R2)]
    assert software_summary(_res({"software_inventory": sw}, regions=(R1, R2)))[0]["Instances"] == 2


def test_stopped_instance_volumes_and_owner_are_per_region():
    stopped = {**INST, "State": "stopped", "StoppedSince": "2026-01-01T00:00:00+00:00",
               "_delete_on_termination": ["vol-a", "vol-b"]}
    vols = [{"Account": A, "Region": r, "VolumeId": v, "SizeGiB": 100, "VolumeType": "gp3", "State": "in-use",
             "AttachedTo": "i-1"} for r, v in ((R1, "vol-a"), (R2, "vol-b"))]
    res = _res({"ec2_instances": [stopped], "ebs_volumes": vols}, regions=(R1, R2))
    row, = [r for r in savings_rows(res) if r["ResourceType"] == "EC2 Instance"]
    assert row["MonthlySavings"] == 8.0 and "1 volume(s)" in row["Current"]
    co = {"Account": A, "Region": R1, "ResourceType": "EC2 Instance", "ResourceId": "i-1", "Finding": "OVER",
          "Current": "m5.large", "Recommended": "m5.small", "MonthlySavings": 1.0}
    res = _res({"compute_optimizer": [co], "ec2_instances": [
        {**INST, "Region": R2, "_tags": {"aws:autoscaling:groupName": "g"}}]}, regions=(R1, R2))
    assert "stop-instances" in savings_rows(res)[0]["Fix"]


def test_another_cost_note_does_not_read_as_cost_explorer_not_enabled():
    def note(collector, code):
        return {"Account": A, "Collector": collector, "Region": "global", "Severity": "info", "Code": code,
                "Message": "m"}
    res = _res({}, errors=[note("cost_optimization_hub", "OutsideSelectedRegions")])
    assert cost_na_reason(res) == "no cost data was returned in this run"
    res = _res({}, errors=[note("cost_by_service", "AccessNotEnabled")])
    assert cost_na_reason(res) == "Cost Explorer is not enabled for this account"


def test_critical_count_without_patch_details_is_not_called_missing(tmp_path):
    pc = {**PC, "PatchStatus": "Non-compliant", "MissingCount": 1, "FailedCount": 0, "CriticalMissing": 3,
          "SecurityMissing": 0}
    res = _res({"ec2_instances": [INST], "patch_compliance": [pc]})
    wb = load_workbook(write_all(res, tmp_path, ["xlsx"], "T")[0])

    def text(sheet):
        return "\n".join(" | ".join(str(c.value) for c in r if c.value not in (None, "")) for r in wb[sheet].iter_rows())
    assert "Critical patches non-compliant | 3" in text("Patch Dashboard")
    assert "Critical patches missing" not in text("Patch Dashboard")
    assert "3 critical non-compliant" in text("Summary")
    assert "Critical patches missing | up to 3" in text("Briefing")
    detail = {"Account": A, "Region": R1, "InstanceId": "i-1", "State": "Missing", "Severity": "Critical",
              "Title": "k", "KBId": "k"}
    res = _res({"ec2_instances": [INST], "patch_compliance": [pc], "patch_details": [detail]})
    assert "upper_critical" not in sitrep_summary(res, run_ops_checks(res))
