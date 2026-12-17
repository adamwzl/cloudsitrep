"""Every Operations Check carries a documentation link (CSR-015)."""
import ast
import pathlib
import re

from cloudsitrep.checkdocs import REFERENCES, reference_for
from cloudsitrep.opschecks import FINDING_COLUMNS, CheckResult, OpsFinding, check_rows, finding_rows

ROOT = pathlib.Path(__file__).resolve().parent.parent / "cloudsitrep"


def _check_names():
    """Every check name passed to check(...), with f-string thresholds filled by a sample number."""
    names = []
    for f in ("opschecks.py", "morechecks.py"):
        for n in ast.walk(ast.parse((ROOT / f).read_text(encoding="utf-8"))):
            if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "check" and n.args:
                a = n.args[0]
                if isinstance(a, ast.Constant):
                    names.append(a.value)
                elif isinstance(a, ast.JoinedStr):
                    names.append("".join(v.value if isinstance(v, ast.Constant) else "30" for v in a.values))
    # lifecycle checks are built from a table of (name, ...) tuples in morechecks
    text = (ROOT / "morechecks.py").read_text(encoding="utf-8")
    names += re.findall(r'^\s*\("([^"]+(?:end of (?:standard )?support|deprecated|retired|ending soon|Extended Support charges\)))",',
                        text, re.M)
    return names


def test_every_check_has_a_reference():
    names = _check_names()
    assert len(names) > 100
    missing = [n for n in names if not reference_for(n)]
    assert not missing, missing


def test_references_are_aws_docs_or_https():
    for _, url in REFERENCES:
        assert url.startswith("https://docs.aws.amazon.com/"), url
        assert " " not in url


def test_threshold_names_match():
    assert reference_for("Snapshot older than 365 days")
    assert reference_for("Patch scan older than 7 days")
    assert reference_for("WorkSpace not connected for 60+ days")
    assert reference_for("Not a real check") == ""


def test_reference_in_finding_and_check_rows():
    f = OpsFinding("111122223333", "Cost", "Low", "Unattached EBS volume", "EBS Volume", "vol-1", "", "us-east-1",
                   "d", "a")
    row = finding_rows([f])[0]
    assert FINDING_COLUMNS[-1] == "Reference"
    assert row["Reference"].endswith("ebs-deleting-volume.html")
    cr = check_rows([CheckResult("Unattached EBS volume", "Cost", checked=1, findings=1)])[0]
    assert cr["Reference"] == row["Reference"]


def test_new_fix_commands():
    from cloudsitrep.tickets import command_for
    cmd = command_for("Inspector: known-exploited CVE (CISA KEV) present", "AWS_EC2_INSTANCE", ["i-1"], "us-east-1")
    assert "AWS-RunPatchBaseline" in cmd and "Values=i-1" in cmd
    assert command_for("Inspector: known-exploited CVE (CISA KEV) present", "AWS_LAMBDA_FUNCTION",
                       ["arn:aws:lambda:us-east-1:1:function:f"], "us-east-1") == ""
    assert "enable-security-hub" in command_for("Security Hub not enabled in region", "Region", ["us-east-1"],
                                                "us-east-1")
    assert "--type ACCOUNT" in command_for("No IAM Access Analyzer in region", "Region", ["us-east-1"], "us-east-1")
