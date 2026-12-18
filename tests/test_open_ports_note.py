"""The Open Ports (Inspector) sheet stays when empty and says why: Inspector or its EC2 scanning off in a Region."""
import datetime as dt

from openpyxl import load_workbook

from cloudsitrep.output import open_ports_note, write_all
from cloudsitrep.registry import select
from cloudsitrep.runner import ScanResult

ACCT = "123456789012"


def _res(errors=(), rows=None):
    t = dt.datetime(2026, 12, 18, tzinfo=dt.timezone.utc)
    return ScanResult(ACCT, "aws-us-gov", f"arn:aws-us-gov:iam::{ACCT}:user/jdoe", ["us-gov-west-1", "us-gov-east-1"],
                      started=t, finished=t, rows=rows if rows is not None else {"inspector_reachability": []},
                      errors=list(errors), collectors=select(["inspector_reachability"]))


def _info(code, region):
    return {"Account": ACCT, "Collector": "inspector_reachability", "Region": region, "Severity": "info",
            "Code": code, "Message": ""}


def test_ec2_scanning_off_is_explained_on_the_kept_sheet(tmp_path):
    res = _res([_info("InspectorEc2ScanningOff", "us-gov-west-1"), _info("InspectorOff", "us-gov-east-1")])
    note = open_ports_note(res)
    assert "Inspector EC2 scanning is off in us-gov-west-1" in note
    assert "Amazon Inspector is not activated in us-gov-east-1" in note and "OpenToWorld" in note
    wb = load_workbook(write_all(res, tmp_path / "o", ["xlsx"], "T")[0])
    sheet = next(n for n in wb.sheetnames if n.startswith("Open Ports"))
    text = " ".join(str(c.value) for r in wb[sheet].iter_rows() for c in r if c.value)
    assert "Inspector EC2 scanning is off in us-gov-west-1" in text


def test_scanning_on_and_nothing_found():
    assert open_ports_note(_res()) == ("(no open ports: Inspector EC2 scanning is on and found no port reachable "
                                       "from outside the VPC)")


def test_collector_notes_inspector_off():
    from cloudsitrep.collectors.patchops import inspector_reachability

    class _Insp:
        def batch_get_account_status(self, **kw):
            return {"accounts": [{"state": {"status": "DISABLED"}}]}

    class _Ctx:
        region, account, problems = "us-gov-east-1", ACCT, []

        def client(self, name):
            return _Insp()

        def note(self, code, message, severity="partial"):
            self.problems.append((code, severity))

    ctx = _Ctx()
    assert inspector_reachability(ctx) == [] and ctx.problems == [("InspectorOff", "info")]
