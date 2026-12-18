"""diagnostics: error codes and API names from the last scan, never account data."""
import datetime as dt

from cloudsitrep import __version__
from cloudsitrep.cli import main
from cloudsitrep.diagnostics import api_of, problem_lines, report
from cloudsitrep.export import save_snapshot
from cloudsitrep.registry import select
from cloudsitrep.runner import ScanResult

ACCT = "123456789012"
NOW = dt.datetime(2026, 12, 18, 3, 15, tzinfo=dt.timezone.utc)
SECRETS = [ACCT, "arn:aws-us-gov:iam::123456789012:role/Scanner", "i-0a05869a89f920181", "vol-0abc12345def",
           "10.20.30.40", "my-prod-db", "Scanner", "not authorized to perform"]

ERRORS = [
    {"Account": ACCT, "Collector": "pending_maintenance", "Region": "us-gov-west-1", "Severity": "partial",
     "Code": "InvalidParameterCombination",
     "Message": "elasticache:DescribeUpdateActions: An error occurred (InvalidParameterCombination) when calling "
                "the DescribeUpdateActions operation: Update action status needs a service update name."},
    {"Account": ACCT, "Collector": "pending_maintenance", "Region": "us-gov-east-1", "Severity": "partial",
     "Code": "InvalidParameterCombination", "Message": "elasticache:DescribeUpdateActions: same"},
    {"Account": ACCT, "Collector": "rds_instances", "Region": "us-gov-west-1", "Severity": "error",
     "Code": "AccessDenied",
     "Message": "An error occurred (AccessDenied) when calling the DescribeDBInstances operation: User: "
                "arn:aws-us-gov:iam::123456789012:role/Scanner is not authorized to perform rds:DescribeDBInstances "
                "on my-prod-db"},
    {"Account": ACCT, "Collector": "ssm_detail", "Region": "us-gov-west-1", "Severity": "partial",
     "Code": "ThrottlingException", "Message": "ssm:DescribeAssociation i-0a05869a89f920181: throttled at 10.20.30.40"},
    {"Account": ACCT, "Collector": "global_accelerators", "Region": "global", "Severity": "info",
     "Code": "EndpointConnectionError", "Message": "Could not connect to the endpoint URL vol-0abc12345def"},
]


def _doc(errors=ERRORS):
    return {"partition": "aws-us-gov", "regions": ["us-gov-west-1", "us-gov-east-1"], "status": "Partial",
            "started": NOW.isoformat(), "tool_version": "0.29.0", "errors": errors, "account": ACCT,
            "arn": "arn:aws-us-gov:iam::123456789012:role/Scanner", "account_name": "my-prod-db"}


def test_report_has_codes_and_apis_and_no_account_data():
    text = report(_doc())
    for s in SECRETS:
        assert s not in text, s
    assert "elasticache:DescribeUpdateActions" in text and "InvalidParameterCombination" in text
    assert "DescribeDBInstances" in text and "AccessDenied" in text
    assert "ssm:DescribeAssociation" in text and "ThrottlingException" in text
    assert "Partition:           aws-us-gov" in text and "Scan status:         Partial" in text
    assert "1 error, 3 partial, 1 not available" in text
    assert f"Tool version now:    {__version__}" in text and "Scan made by:        0.29.0" in text


def test_same_problem_in_several_regions_is_one_line_errors_first():
    lines = problem_lines(ERRORS)
    assert len(lines) == 4
    assert lines[0].startswith("ERROR") and lines[-1].startswith("INFO")
    ec = next(l for l in lines if "elasticache" in l)
    assert "us-gov-east-1, us-gov-west-1" in ec


def test_api_of_never_returns_message_text():
    assert api_of("ec2:DescribeInstances: boom") == "ec2:DescribeInstances"
    assert api_of("An error occurred (X) when calling the ListThings operation: secret") == "ListThings"
    assert api_of("something with no api in it: secret") == ""


def test_junk_in_fields_is_not_echoed():
    text = report(_doc([{"Collector": "x; rm -rf / 123456789012", "Region": "arn:aws:iam::123456789012:x",
                         "Severity": "error", "Code": "Bad code with spaces 123456789012", "Message": ""}]))
    assert "123456789012" not in text and "rm -rf" not in text
    assert "unknown" in text


def test_no_problems():
    assert "No problems" in report(_doc([]))


def test_cli_reads_the_newest_saved_scan(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("CLOUDSITREP_SNAPSHOTS", "10")
    res = ScanResult(ACCT, "aws-us-gov", "arn:aws-us-gov:iam::123456789012:role/Scanner", ["us-gov-west-1"],
                     started=NOW, finished=NOW, rows={}, collectors=select(["ec2_instances"]))
    res.errors.extend(ERRORS)
    assert save_snapshot(res, tmp_path, {"ec2_instances": [{"InstanceId": "i-0a05869a89f920181"}]}, "my-prod-db")
    assert main(["diagnostics", "-o", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert f"Scan made by:        {__version__}" in out and "elasticache:DescribeUpdateActions" in out
    for s in SECRETS:
        assert s not in out, s


def test_cli_without_saved_scan_exits_4(tmp_path, capsys):
    assert main(["diagnostics", "-o", str(tmp_path / "none")]) == 4
    assert "No saved scan data" in capsys.readouterr().err


def test_launcher_routes_every_command():
    """run.sh hands anything it doesn't route to `scan`, so a new command must be routed in launch.py
    (diagnostics once wasn't: `./run.sh diagnostics` became `scan ... diagnostics`)."""
    import ast
    import pathlib
    from cloudsitrep.cli import build_parser
    sub = next(a for a in build_parser()._actions if a.choices and "scan" in a.choices)
    tree = ast.parse((pathlib.Path(__file__).parent.parent / "launch.py").read_text(encoding="utf-8"))
    routed = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    assert set(sub.choices) - {"scan"} <= routed, set(sub.choices) - {"scan"} - routed
