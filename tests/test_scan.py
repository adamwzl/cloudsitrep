import json
import os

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
    assert (paths[1] / "ec2_instances.csv").exists()
    assert json.loads(paths[2].read_text())["account"] == aws.account


@mock_aws
def test_cli_scan_subset(tmp_path, capsys):
    seed()
    rc = main(["scan", "-r", REGION, "-s", "core,iam_users", "-f", "xlsx", "-o", str(tmp_path), "-q"])
    assert rc == 0
    out = capsys.readouterr().out.strip()
    assert out.endswith(".xlsx") and os.path.exists(out)
    wb = load_workbook(out)
    assert "IAM Users" in wb.sheetnames and "KMS Customer-Managed Keys" not in wb.sheetnames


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


@mock_aws
def test_govcloud_partition_and_fips(monkeypatch):
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-gov-west-1")
    aws = AwsContext()
    # moto reports the partition from the region; FIPS should switch on automatically.
    assert aws.partition == "aws-us-gov"
    assert aws.fips is True
    assert aws.home_region == "us-gov-west-1"
    assert aws.client("ec2", "us-gov-west-1").meta.config.use_fips_endpoint is True
    assert not aws.client("route53", "us-gov-west-1").meta.config.use_fips_endpoint
    # Capture the real request host: S3 should go to the s3-fips endpoint.
    s3 = aws.client("s3", "us-gov-west-1")
    hosts = []
    s3.meta.events.register("before-send", lambda request, **_: hosts.append(request.url))
    s3.list_buckets()
    assert "s3-fips.us-gov-west-1" in hosts[0]
    assert set(aws.enabled_regions()) <= {"us-gov-west-1", "us-gov-east-1"}
