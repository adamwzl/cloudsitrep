"""No-cost scan: nothing AWS charges per request is sent (S3 bucket reads excepted), what is left out counts as
not read, and the menu states what it leaves out and what a full scan costs."""
from __future__ import annotations

import json
from datetime import datetime, timezone

import boto3
import botocore.endpoint
import pytest
from moto import mock_aws

from cloudsitrep import cli, cost_mode, menu, scandata
from cloudsitrep.coverage import was_read
from cloudsitrep.export import from_result
from cloudsitrep.opschecks import run_ops_checks
from cloudsitrep.registry import load_all
from cloudsitrep.resume import Checkpoint
from cloudsitrep.runner import merge_results, run_scan, scan_status
from cloudsitrep.session import AwsContext, RegionContext

REGION = "us-east-1"


@pytest.fixture
def cloud(monkeypatch):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "CLOUDSITREP_PROBE": "off",
                 "AWS_EC2_METADATA_DISABLED": "true", "AWS_DEFAULT_REGION": REGION}.items():
        monkeypatch.setenv(k, v)
    with mock_aws():
        boto3.client("s3", region_name=REGION).create_bucket(Bucket="example-bucket")
        boto3.client("sqs", region_name=REGION).create_queue(QueueName="q1")
        boto3.client("sns", region_name=REGION).create_topic(Name="t1")
        boto3.client("secretsmanager", region_name=REGION).create_secret(Name="s1", SecretString="x")
        boto3.client("kms", region_name=REGION).create_key()
        ec2 = boto3.client("ec2", region_name=REGION)
        ami = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
        ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1)
        yield


@pytest.fixture
def sent(monkeypatch):
    """Every request that reaches botocore's HTTP layer, as (service, operation)."""
    calls: list[tuple[str, str]] = []
    real = botocore.endpoint.Endpoint.make_request

    def make_request(self, operation_model, request_dict):
        calls.append((operation_model.service_model.service_name, operation_model.name))
        return real(self, operation_model, request_dict)

    monkeypatch.setattr(botocore.endpoint.Endpoint, "make_request", make_request)
    return calls


def priced(calls):
    return sorted({(s, o) for s, o in calls
                   if s in cost_mode.SKIPPED_SERVICES or (s == "s3" and o not in cost_mode.S3_ALLOWED)})


def run_all(aws):
    """Every collector's own code, including the ones a no-cost scan skips: the client hook has to hold."""
    for col in load_all().values():
        try:
            col.func(RegionContext(aws, REGION))
        except Exception:  # noqa: BLE001 - a refused or unsupported call ends the collector; only what was sent counts
            pass


def test_no_collector_gets_a_priced_request_out(cloud, sent):
    aws = AwsContext(region=REGION, no_cost=True)
    run_all(aws)
    assert priced(sent) == []
    assert ("s3", "GetBucketAcl") in sent and ("ec2", "DescribeInstances") in sent


def test_the_recorder_sees_priced_requests_in_a_full_scan(cloud, sent):
    run_all(AwsContext(region=REGION))
    assert {s for s, _ in priced(sent)} >= {"ce", "cloudwatch", "secretsmanager", "kms", "sqs", "sns"}


def test_every_operation_of_a_skipped_service_and_other_s3_calls_are_refused(cloud, sent):
    aws = AwsContext(region=REGION, no_cost=True)
    for service in cost_mode.SKIPPED_SERVICES:
        for name in aws.client(service, REGION).meta.service_model.operation_names:
            with pytest.raises(cost_mode.NoCostRefused):
                cost_mode.refuse_priced(aws.client(service, REGION).meta.service_model.operation_model(name))
    s3 = aws.client("s3", "us-west-2")                              # a client built for another Region too
    sent.clear()
    for call, kw in ((s3.list_objects_v2, {"Bucket": "example-bucket"}),
                     (s3.get_object, {"Bucket": "example-bucket", "Key": "k"}),
                     (aws.client("sqs", "eu-west-1").list_queues, {}),
                     (aws.client("cloudwatch", REGION).describe_alarms, {})):
        with pytest.raises(cost_mode.NoCostRefused):
            call(**kw)
    assert sent == []


def test_assumed_role_accounts_are_refused_too(cloud, sent):
    member = AwsContext(region=REGION, no_cost=True).assume("210987654321", "ReadOnly")
    assert member.no_cost
    with pytest.raises(cost_mode.NoCostRefused):
        member.client("secretsmanager", REGION).list_secrets()


def test_every_declared_action_is_classified_as_free_or_priced():
    known = set(cost_mode.PRICED_PREFIXES) | set(cost_mode.FREE_PREFIXES)
    assert not set(cost_mode.PRICED_PREFIXES) & set(cost_mode.FREE_PREFIXES)
    for col in load_all().values():
        prefixes = {a.split(":")[0] for a in col.actions}
        assert prefixes <= known, f"{col.key}: classify {prefixes - known} in cost_mode.py as free or priced"
        costs = prefixes & set(cost_mode.PRICED_PREFIXES)
        if costs - {"s3"}:
            assert col.key in cost_mode.LEFT_OUT, f"{col.key} calls a priced service: list it in cost_mode.py"
    assert set(cost_mode.LEFT_OUT) <= set(load_all())


def scan(no_cost, keys=("s3_buckets", "disk_space", "secrets", "kms_keys", "sqs_queues",
                        "cost_by_service")):    # moto has no service quotas
    cols = load_all()
    return run_scan(AwsContext(region=REGION, no_cost=no_cost), [cols[k] for k in keys], [REGION], quiet=True)


def test_left_out_is_not_read_never_ok_and_not_partial(cloud):
    res = scan(True)
    assert scan_status(res) == "Complete", res.errors
    assert "secrets" not in res.rows and [c.key for c in res.collectors] == ["s3_buckets"]
    account = res.account
    assert not was_read(res, ("secrets",), account, REGION) and not was_read(res, ("disk_space",), account, REGION)
    assert was_read(res, ("s3_buckets",), account, "global")
    checks = {c.check: c for c in run_ops_checks(res)[1]}
    assert "no-cost scan" in checks["Secret not rotated"].not_checked
    assert "no-cost scan" in checks["EC2 disk 90% or more full"].not_checked
    note = " ".join(cost_mode.note_lines(res))
    assert note.startswith("No-cost scan.") and "Secrets Manager" in note and "$0.0003" in note
    assert "cloudsitrep" not in note.lower() and "sitrep" not in note.lower()


def test_a_full_scan_says_nothing_about_cost(cloud):
    res = scan(False, ("s3_buckets", "secrets"))
    assert cost_mode.note_lines(res) == [] and "no_cost" not in res.coverage[res.account]


def test_quotas_keep_counted_ones_and_say_the_rest_was_not_read(cloud, monkeypatch):
    class Quotas:
        no_cost = True

        def client(self, service, region, fips=None):
            assert service == "service-quotas"
            return self

        def get_paginator(self, _):
            return self

        def can_paginate(self, _):
            return True

        def paginate(self, ServiceCode):
            return [{"Quotas": [{"ServiceCode": ServiceCode, "QuotaCode": "L-1216C47A", "Value": 64.0,
                                 "UsageMetric": {"MetricName": "ResourceCount"}}]
                     if ServiceCode == "ec2" else [{"ServiceCode": "vpc", "QuotaCode": "L-F678F1CE", "Value": 5.0}]}]

    ctx = RegionContext(Quotas(), REGION)
    rows = load_all()["service_quotas"].func(ctx)
    assert {r["UsageSource"] for r in rows} == {"Not checked (no-cost scan)", "counted from vpcs"}
    assert all(r["Usage"] is None for r in rows)
    assert ctx.problems[0]["Severity"] == "info" and ctx.problems[0]["truncated"]


def test_survives_scan_data_combine_and_export(cloud, tmp_path):
    a = scan(True)
    path = scandata.write(scandata.serialize(a), tmp_path / "a - Scan Data.json.gz")
    loaded = scandata.load(path)[0]
    assert cost_mode.by_account(loaded) == cost_mode.by_account(a) != {}
    full = scan(False)
    full.account = "210987654321"
    full.coverage = {"210987654321": full.coverage.popitem()[1]}
    both = merge_results([loaded, full])
    note = cost_mode.note_lines(both)[0]
    assert f"for account(s) {a.account}; the others were full scans" in note
    assert cost_mode.not_checked(both, ("secrets",)).endswith(a.account)
    snap = from_result(a, {"ec2_instances": []})
    assert "no-cost scan" in snap.describe() and "secrets" in snap.meta["unread"]


def test_a_no_cost_run_and_a_full_run_do_not_share_checkpoints(tmp_path):
    cols = list(load_all().values())[:2]
    args = (tmp_path, "123456789012", "aws", False, cols, [REGION])
    assert Checkpoint(*args).dir != Checkpoint(*args, no_cost=True).dir


def test_reports_say_no_cost(cloud, tmp_path):
    from openpyxl import load_workbook
    from cloudsitrep.output import write_all
    res = scan(True)
    paths = write_all(res, tmp_path, ["xlsx", "html", "json"])
    book = load_workbook(next(p for p in paths if p.suffix == ".xlsx" and "Errors" not in p.name))
    for sheet in ("Briefing", "Summary"):
        text = " ".join(str(c.value) for row in book[sheet].iter_rows() for c in row if c.value)
        assert "No-cost scan" in text and "$0.0003" in text
    assert "No-cost scan" in next(p for p in paths if p.suffix == ".html").read_text(encoding="utf-8")
    assert json.loads(next(p for p in paths if p.suffix == ".json").read_text(encoding="utf-8"))["no_cost"]


def test_command_line(capsys, tmp_path):
    assert cli.main(["export", "-s", "ec2_instances", "--no-cost", "-o", str(tmp_path)]) == 2
    assert "--scan" in capsys.readouterr().err
    assert cli.main(["scan", "-s", "secrets,kms_keys", "--no-cost", "-o", str(tmp_path)]) == 2
    assert "leaves out everything" in capsys.readouterr().err
    assert cli.main(["export", "-s", "secrets", "--scan", "--no-cost", "-o", str(tmp_path)]) == 2
    assert "leaves out everything" in capsys.readouterr().err
    assert cli.build_parser().parse_args(["scan"]).no_cost is False


def test_preflight_does_not_ask_for_endpoints_it_never_calls():
    from cloudsitrep.preflight import needed
    cols = cost_mode.runnable(load_all().values())
    services = {s for s, _ in needed(cols, [REGION], REGION, lambda s: set(), no_cost=True)}
    assert not services & set(cost_mode.SKIPPED_SERVICES) and "s3" in services


def test_estimate_follows_the_unit_prices_and_queries():
    keys = list(load_all())
    got = cost_mode.estimate(keys, "aws", 17, 100)
    assert got["Cost Explorer"] == pytest.approx(3 * 0.01)
    assert got["server metrics"] == pytest.approx(100 * (3 + 6) * 0.01 / 1000)
    assert got["quota metrics"] == pytest.approx(cost_mode.QUOTA_METRICS_PER_REGION * 17 * 0.01 / 1000)
    assert got["S3"] == pytest.approx(0.005 / 1000 + 100 * 7 * 0.0004 / 1000)
    assert [cost_mode.dollars(v) for v in (0.0019, 0.1234, 0)] == ["about $0.002", "about $0.12", "under $0.0001"]


@pytest.mark.parametrize("partition,has,hasnt", [("aws", ["Commercial", "forecast"],
                                                  ["GovCloud ("]),
                                                 ("aws-us-gov", ["GovCloud (2 Regions)"], ["Commercial", "forecast"]),
                                                 (None, ["Commercial", "GovCloud", "forecast"], [])])
def test_menu_text_fits_80_columns(capsys, monkeypatch, partition, has, hasnt):
    monkeypatch.setenv("COLUMNS", "80")
    load_all()
    menu.cost_screen(partition, ["all"], ["all"], None)
    out = capsys.readouterr().out
    assert max(map(len, out.splitlines())) <= 80
    assert all(x in out for x in has) and not any(x in out for x in hasnt)
    assert "GuardDuty" in out and "$0.0003" in out and "exactly" not in out


def test_menu_asks_back_works_and_the_answer_is_repeated(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("CLOUDSITREP_OUTPUT", str(tmp_path))
    for var in ("CLOUDSITREP_BOUNDARY", "CLOUDSITREP_MARKING", "CLOUDSITREP_FIPS"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(menu, "_partition", lambda s: "aws")
    monkeypatch.setattr(menu.boto3.Session, "available_profiles", property(lambda self: []))
    ran = []
    monkeypatch.setattr(cli, "do_scan", lambda *a, **k: ran.append(k) or 0)
    prompts: list[str] = []
    # full report; regions; name; FIPS; marking; back from the cost question; details again; no-cost; start
    answers = iter(["1", "1", "", "n", "1", "b", "", "n", "1", "1", "y"])
    monkeypatch.setattr("builtins.input", lambda p="": prompts.append(p) or next(answers))
    assert menu.run_menu() == 0
    out = capsys.readouterr().out
    assert ran[0]["no_cost"] is True and "Scan type:  NO COST" in out and "--no-cost" in out
    assert menu.load_settings()["no_cost"] is True
    answers = iter(["3", "y"])
    assert menu.run_menu() == 0 and ran[1]["no_cost"] is True
