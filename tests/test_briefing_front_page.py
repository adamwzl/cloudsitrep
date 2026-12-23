"""End of Support counts and missing-permission lines on the Briefing, dashboard, Scan Errors workbook and console."""
import datetime as dt

from openpyxl import load_workbook

from cloudsitrep.registry import select
from cloudsitrep.runner import ScanResult

ACCT = "123456789012"
REGION = "us-east-1"


def _res(rows, keys, errors=(), started=None):
    started = started or dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)
    return ScanResult(ACCT, "aws", f"arn:aws:iam::{ACCT}:user/jdoe", [REGION], started=started, finished=started,
                      rows=rows, errors=list(errors), collectors=select(keys))


def _inst(iid, os_name, support):
    return {"Account": ACCT, "Region": REGION, "InstanceId": iid, "Name": iid, "State": "running", "OS": os_name,
            "OSSupport": support, "InstanceType": "t3.small"}


def _err(collector, code="AccessDenied", msg="", severity="error", account=ACCT, region=REGION):
    return {"Account": account, "Collector": collector, "Region": region, "Severity": severity, "Code": code,
            "Message": msg}


def _text(wb, sheet="Briefing"):
    return "\n".join(str(c.value) for r in wb[sheet].iter_rows() for c in r if c.value)


def _write(res, tmp_path, name="out"):
    from cloudsitrep.output import write_all
    return write_all(res, tmp_path / name, ["xlsx"], "T")


def _eos_res(**kw):
    rows = {"ec2_instances": [_inst("i-old", "Windows Server 2012 R2", "End of support (2023-10-10)"),
                              _inst("i-soon", "Ubuntu 20.04", "Support ends 2027-03-01"),
                              _inst("i-new", "Windows Server 2022", "")]}
    return _res(rows, ["ec2_instances"], **kw)


def test_eos_counts_in_summary_briefing_and_bottom_line(tmp_path):
    from cloudsitrep.opschecks import run_ops_checks
    from cloudsitrep.summarysheets import sitrep_summary
    res = _eos_res()
    s = sitrep_summary(res, run_ops_checks(res))
    assert (s["eos_past"], s["eos_soon"]) == (1, 1)
    wb = load_workbook(_write(res, tmp_path)[0])
    text = _text(wb)
    assert "1 resource(s) are past end of support and 1 more reach it within 180 days" in text
    brief = {r[0]: r for r in wb["Briefing"].iter_rows(values_only=True) if r and r[0]}
    assert brief["Resources past end of support"][1] == 1
    assert brief["Resources whose support ends within 180 days"][1] == 1
    row = next(r for r in wb["Briefing"].iter_rows() if r[0].value == "Resources past end of support")
    assert row[0].hyperlink.location == "'End of Support'!A1"
    # the verdict sentences put end of support before the High findings
    assert text.index("past end of support and") < text.index("High finding")
    assert next(r for r in wb["Briefing"].iter_rows() if r[0].value == "Resources past end of support")[4].value == "Act"
    assert next(r for r in wb["Briefing"].iter_rows()
                if r[0].value == "Resources whose support ends within 180 days")[4].value == "Watch"


def test_no_eos_keys_without_lifecycle_sources_or_rows(tmp_path):
    from cloudsitrep.opschecks import run_ops_checks
    from cloudsitrep.summarysheets import sitrep_summary
    res = _res({"vpcs": []}, ["vpcs"])
    assert "eos_past" not in sitrep_summary(res, run_ops_checks(res))
    wb = load_workbook(_write(res, tmp_path)[0])
    assert "past end of support" not in _text(wb)
    empty = _res({"ec2_instances": []}, ["ec2_instances"])
    s = sitrep_summary(empty, run_ops_checks(empty))
    assert (s["eos_past"], s["eos_soon"]) == (0, 0)
    assert "resource(s) are past end of support" not in _text(load_workbook(_write(empty, tmp_path, "b")[0]))


def test_previous_run_without_the_new_keys_does_not_break(tmp_path):
    from cloudsitrep.history import apply_history
    from cloudsitrep.output import write_all
    hist = tmp_path / "hist"
    first = _res({"vpcs": []}, ["vpcs"])
    apply_history(first, hist)
    write_all(first, tmp_path / "a", ["xlsx"], "T")
    second = _eos_res(started=dt.datetime(2026, 12, 2, tzinfo=dt.timezone.utc))
    apply_history(second, hist)
    wb = load_workbook(write_all(second, tmp_path / "b", ["xlsx", "html"], "T")[0])
    brief = {r[0]: r for r in wb["Briefing"].iter_rows(values_only=True) if r and r[0]}
    assert brief["Resources past end of support"][1:4] == (1, None, None)
    # the next run compares against this one
    third = _eos_res(started=dt.datetime(2026, 12, 3, tzinfo=dt.timezone.utc))
    third.rows["ec2_instances"].append(_inst("i-old2", "Windows Server 2008", "End of support (2020-01-14)"))
    apply_history(third, hist)
    wb = load_workbook(write_all(third, tmp_path / "c", ["xlsx"], "T")[0])
    brief = {r[0]: r for r in wb["Briefing"].iter_rows(values_only=True) if r and r[0]}
    assert brief["Resources past end of support"][1:4] == (2, 1, "+1")


def test_missing_action_parsed_from_message():
    from cloudsitrep.permissions import missing_permissions
    msg = ("An error occurred (AccessDenied) when calling the DescribeVolumes operation: User: "
           f"arn:aws:sts::{ACCT}:assumed-role/R/s is not authorized to perform: ec2:DescribeVolumes on resource: *")
    res = _res({}, ["ebs_volumes"], [_err("ebs_volumes", msg=msg), _err("ebs_volumes", "UnauthorizedOperation",
                                                                         msg=msg, region="us-west-2")])
    (m,) = missing_permissions(res)
    assert m["Action"] == "ec2:DescribeVolumes" and m["Sheets"] == ["EBS Volumes"] and m["Accounts"] == [ACCT]


def test_fallback_to_operation_then_registered_actions():
    from cloudsitrep.permissions import missing_permissions
    op = "An error occurred (AccessDenied) when calling the ListFunctions operation: Access Denied"
    res = _res({}, ["lambda_functions", "ebs_snapshots"],
               [_err("lambda_functions", msg=op),
                _err("ebs_snapshots", "UnauthorizedOperation", msg="You are not authorized to perform this operation.")])
    got = {m["Action"]: m["Sheets"] for m in missing_permissions(res)}
    assert got["lambda:ListFunctions"] == ["Lambda Functions"] and "lambda:ListFunctionUrlConfigs" not in got
    assert "ec2:DescribeSnapshots" in got


def test_scp_and_other_denials_are_excluded():
    from cloudsitrep.permissions import missing_permissions, missing_summary
    scp = ("User: x is not authorized to perform: ec2:DescribeVolumes with an explicit deny in a service control "
           "policy")
    res = _res({}, ["ebs_volumes"],
               [_err("ebs_volumes", msg=scp), _err("ebs_volumes", "Throttling", msg="not authorized to perform: a:B"),
                _err("ebs_volumes", msg="not authorized to perform: ec2:X", severity="info"),
                _err("ebs_volumes", msg="no VPC endpoint policy allows the ec2:DescribeVolumes action")])
    assert missing_permissions(res) == [] and missing_summary(res) == ""


def test_briefing_line_and_scan_errors_table(tmp_path):
    from cloudsitrep.summarysheets import write_errors_xlsx
    msg = f"User: x is not authorized to perform: {{}} on resource: *"
    errs = [_err("ebs_volumes", msg=msg.format("ec2:DescribeVolumes")),
            _err("ebs_snapshots", msg=msg.format("ec2:DescribeSnapshots"), severity="partial"),
            _err("ebs_snapshots", msg=msg.format("ec2:DescribeSnapshots"), account="210987654321")]
    res = _res({"ebs_volumes": [{"Account": ACCT, "Region": REGION}]}, ["ebs_volumes", "ebs_snapshots"], errs)
    wb = load_workbook(_write(res, tmp_path)[0])
    text = _text(wb)
    assert ("The scan role is missing 2 read-only permission(s) in 2 account(s), so 2 sheet(s) are empty or "
            "incomplete: ec2:DescribeSnapshots, ec2:DescribeVolumes. Update the role from the policy files in "
            "policies/") in text
    err = load_workbook(write_errors_xlsx(res, tmp_path / "e.xlsx"))
    rows = [r for r in err["Scan Errors"].iter_rows(values_only=True)]
    i = next(i for i, r in enumerate(rows) if r[0] == "Action")
    assert rows[i][4:6] == ("Accounts", "Sheets")
    assert rows[i + 1][0] == "ec2:DescribeSnapshots" and rows[i + 1][5] == "EBS Snapshots (owned)"
    assert rows[i + 1][4] == f"{ACCT}, 210987654321"
    h = next(i for i, r in enumerate(rows) if r[0] == "Resource type")
    assert rows[h][:3] == ("Resource type", "Account", "Region")
    assert {r[1] for r in rows[h + 1:h + 4]} == {ACCT, "210987654321"}      # which account each error belongs to


def test_long_list_is_truncated_and_none_means_no_line(tmp_path):
    from cloudsitrep.permissions import missing_summary
    keys = ["ebs_volumes", "ebs_snapshots", "lambda_functions"]
    res = _res({}, keys, [_err(k, msg=f"is not authorized to perform: x:Act{i}{k.replace('_', '')}") for i in range(3) for k in keys])
    s = missing_summary(res)
    assert "missing 9 read-only permission(s)" in s and "(+3 more, listed in the Scan Errors workbook)" in s
    assert missing_summary(_res({}, keys)) == ""
    assert "scan role is missing" not in _text(load_workbook(_write(_res({"vpcs": []}, ["vpcs"]), tmp_path)[0]))


def test_console_line_and_dashboard(tmp_path):
    from cloudsitrep.htmlreport import dashboard_html
    from cloudsitrep.opschecks import run_ops_checks
    res = _eos_res(errors=[_err("ebs_volumes", msg="is not authorized to perform: ec2:DescribeVolumes")])
    res.collectors = select(["ec2_instances", "ebs_volumes"])
    html = dashboard_html(res, run_ops_checks(res), {"End of Support"})
    assert "resource(s) past end of support" in html and "ec2:DescribeVolumes" in html


def test_scan_with_a_denied_collector_reports_it_on_console_and_briefing(tmp_path, monkeypatch, capsys):
    import boto3
    from botocore.client import BaseClient
    from botocore.exceptions import ClientError
    from moto import mock_aws
    from cloudsitrep.runner import run_scan
    from cloudsitrep.session import AwsContext
    for k, v in {"AWS_ACCESS_KEY_ID": "t", "AWS_SECRET_ACCESS_KEY": "t", "AWS_DEFAULT_REGION": REGION}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("CLOUDSITREP_PROBE", "off")
    real = BaseClient._make_api_call

    def call(self, operation, params):
        if operation == "DescribeVolumes":
            raise ClientError({"Error": {"Code": "UnauthorizedOperation", "Message":
                               f"User: arn:aws:sts::{ACCT}:assumed-role/Scan/s is not authorized to perform: "
                               "ec2:DescribeVolumes because no identity-based policy allows it"}}, operation)
        return real(self, operation, params)
    with mock_aws():
        boto3.client("ec2", region_name=REGION).create_volume(AvailabilityZone=REGION + "a", Size=1)
        monkeypatch.setattr(BaseClient, "_make_api_call", call)
        res = run_scan(AwsContext(), select(["ebs_volumes", "vpcs"]), [REGION], quiet=False)
    assert "missing 1 read-only permission(s), so 1 sheet(s) are empty or incomplete: ec2:DescribeVolumes" \
        in capsys.readouterr().err
    assert "ec2:DescribeVolumes" in _text(load_workbook(_write(res, tmp_path)[0]))
