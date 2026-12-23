"""0.36.2 scan-side fixes: idle servers with a missing metric, -r on global collectors, unread and skipped reads,
Region discovery, resumed scan ages, and the account-wide S3 block that was not read."""
import dataclasses
from datetime import datetime, timedelta, timezone

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from cloudsitrep import cli, cost_mode, runner
from cloudsitrep.collectors import cost, storage, zombie
from cloudsitrep.coverage import gaps, was_read
from cloudsitrep.registry import COLLECTORS, load_all, select
from cloudsitrep.runner import ScanResult, merge_results, run_scan, scan_status
from cloudsitrep.session import AwsContext, RegionContext

load_all()
A = "123456789012"
B = "210987654321"
REGION = "us-east-1"
NOW = datetime(2026, 12, 20, 12, tzinfo=timezone.utc)
DAYS = [NOW.date() - timedelta(days=n) for n in range(1, 31)]


@pytest.fixture(autouse=True)
def env(monkeypatch, tmp_path):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_SESSION_TOKEN": "testing",
                 "AWS_DEFAULT_REGION": REGION, "AWS_EC2_METADATA_DISABLED": "true", "CLOUDSITREP_PROBE": "off",
                 "CLOUDSITREP_OUTPUT_ROOT": str(tmp_path / "root"), "AWS_CONFIG_FILE": str(tmp_path / "no-config"),
                 "AWS_SHARED_CREDENTIALS_FILE": str(tmp_path / "no-credentials")}.items():
        monkeypatch.setenv(k, v)
    for k in ("AWS_PROFILE", "CLOUDSITREP_FIPS", "CLOUDSITREP_BOUNDARY", "CLOUDSITREP_RESUME"):
        monkeypatch.delenv(k, raising=False)


# ---- R-01 idle servers ------------------------------------------------------------------------------

def _series(cpu=1.0, netin=0, netout=0, drop=(), on=DAYS[:1], **high):
    """30 quiet days; `drop` metrics are missing and `high` ({prefix: value}) applies on the days `on`."""
    s = {p: {d: v for d in DAYS} for p, v in (("c", cpu), ("m", cpu), ("i", netin), ("o", netout))}
    for p, v in high.items():
        for d in on:
            s[p][d] = v
    for p in drop:
        for d in on:
            del s[p][d]
    return {**s, "r": {}, "w": {}}


def _judge(series):
    return zombie.judge({"InstanceId": "i-1", "LaunchTime": NOW - timedelta(days=90)}, series, NOW, REGION)


def test_a_quiet_server_is_still_red():
    assert _judge(_series())["Level"] == "Red"


@pytest.mark.parametrize("drop, high", [
    ("i", {"m": 90}), ("o", {"m": 90}), ("c", {"m": 90}),
    ("m", {"i": 50 * zombie.MB}), ("o", {"i": 50 * zombie.MB}),
    ("m", {"o": 50 * zombie.MB}), ("i", {"o": 50 * zombie.MB}),
    ("m", {"i": 3 * zombie.MB, "o": 3 * zombie.MB}),
])
def test_known_activity_rules_out_red_when_another_metric_is_missing(drop, high):
    row = _judge(_series(drop=(drop,), **high))
    assert row["Level"] == "Yellow" and row["LowDays14"] == 13     # the other days still count as low


def test_high_traffic_with_no_cpu_data_is_not_red():
    row = _judge(_series(netin=900 * zombie.MB, drop=("c", "m"), on=DAYS))
    assert row["Level"] == "" and row["Verdict"] == "Not enough data"


# ---- R-02 the selected Regions ------------------------------------------------------------------------

@pytest.mark.parametrize("regions, boundary, scope", [
    (["all"], None, None), (None, None, None), (["ALL", "eu-west-1"], None, None),
    (["eu-west-1"], None, {"eu-west-1"}),
    (["us"], None, "us"),
    (["all"], "us-east-1\neu-west-1\n", {"us-east-1", "eu-west-1"}),
    (["eu-west-1"], "us-east-1\neu-west-1\n", {"eu-west-1"}),
])
@mock_aws
def test_the_selection_is_the_scope(monkeypatch, tmp_path, regions, boundary, scope):
    seen = []

    def fake(ctx, collectors, scan_regions, **kw):
        seen.append((ctx.scope, scan_regions))
        raise SystemExit(0)
    monkeypatch.setattr(cli, "run_scan", fake)
    path = None
    if boundary:
        path = tmp_path / "boundary.txt"
        path.write_text(boundary, encoding="utf-8")
    with pytest.raises(SystemExit):
        cli._do_scan(None, regions, ["core"], ["json"], tmp_path / "out", boundary=path, use_history=False)
    got, scanned = seen[0]
    assert got == (set(scanned) if scope == "us" else scope)
    if scope == "us":
        assert got and all(r.startswith("us-") for r in got)


def _buckets():
    for name, region in (("in-east", REGION), ("in-west", "eu-west-1")):
        kw = {} if region == REGION else {"CreateBucketConfiguration": {"LocationConstraint": region}}
        boto3.client("s3", region_name=region).create_bucket(Bucket=name, **kw)


@mock_aws
def test_s3_keeps_to_the_selected_regions_and_its_coverage_says_so():
    _buckets()
    aws = AwsContext()
    aws.scope = {REGION}
    res = run_scan(aws, select(["s3_buckets"]), [REGION], quiet=True)
    assert [b["Bucket"] for b in res.rows["s3_buckets"]] == ["in-east"]
    assert "outside the selected Regions" in res.errors[0]["Message"] and scan_status(res) == "Complete"
    assert res.coverage[res.account]["read"]["s3_buckets"] == {REGION: "ok"}


@pytest.mark.parametrize("code, state", [("AccessDenied", "failed"), ("OptInRequired", "na")])
def test_a_failed_s3_task_under_a_scope_is_recorded_per_region(code, state):
    def boom(ctx):
        raise ClientError({"Error": {"Code": code, "Message": "no"}}, "ListBuckets")
    col = dataclasses.replace(COLLECTORS["s3_buckets"], func=boom)
    with mock_aws():
        aws = AwsContext()
        aws.scope = {REGION, "eu-west-1"}
        res = run_scan(aws, [col], [REGION], quiet=True)
    assert res.coverage[res.account]["read"]["s3_buckets"] == {"eu-west-1": state, REGION: state}


class _Hub:
    def get_paginator(self, name):
        class Pages:
            def paginate(self, **kw):
                return [{"items": [{"recommendationId": str(n), **({"region": r} if r is not None else {})}
                                   for n, r in enumerate((REGION, "eu-west-1", "global", None, ""))]}]
        return Pages()


@pytest.mark.parametrize("scope, kept", [(None, 5), ({REGION}, 4)])
def test_cost_optimization_hub_keeps_to_the_selected_regions(scope, kept):
    aws = type("Aws", (), {"account": A, "partition": "aws", "fips": False, "scope": scope,
                           "client": lambda self, *a, **k: _Hub()})()
    ctx = RegionContext(aws, REGION)
    assert len(cost.cost_optimization_hub(ctx)) == kept
    assert [(p["Severity"], p["Message"][:1]) for p in ctx.problems] == ([("info", "1")] if scope else [])


# ---- R-05 unread is never complete ----------------------------------------------------------------------

def _raising(code):
    def boom(ctx):
        raise ClientError({"Error": {"Code": code, "Message": "no"}}, "Describe")
    return boom


def _scan_with(monkeypatch, funcs, keys):
    cols = select(keys)
    real = runner._run_one
    monkeypatch.setattr(runner, "_run_one", lambda aws, col, region: (
        real(aws, type("C", (), {"func": staticmethod(funcs[col.key]), "is_global": col.is_global})(), region)
        if col.key in funcs else ([{"Region": region}], [])))
    with mock_aws():
        return run_scan(AwsContext(), cols, [REGION], quiet=True)


@pytest.mark.parametrize("code", ["UnrecognizedClientException", "InvalidAction", "UnknownOperationException"])
def test_a_suspect_failure_beside_successes_is_partial(monkeypatch, code):
    res = _scan_with(monkeypatch, {"vpcs": _raising(code)}, ["vpcs", "subnets"])
    assert [e["Severity"] for e in res.errors] == ["error"] and scan_status(res) == "Partial"
    res.errors[0]["Severity"] = "info"                # as a saved scan from an earlier version filed it
    assert scan_status(res) == "Partial"


@pytest.mark.parametrize("code", ["OptInRequired", "SubscriptionRequiredException", "UnsupportedOperation"])
def test_a_service_not_offered_stays_complete(monkeypatch, code):
    res = _scan_with(monkeypatch, {"vpcs": _raising(code)}, ["vpcs", "subnets"])
    assert [e["Severity"] for e in res.errors] == ["info"] and scan_status(res) == "Complete"


@pytest.mark.parametrize("answer, code", [([{"RegionName": REGION}, {"RegionName": "cn-north-1"}, {"RegionName": "xx-new-1"}], "UnknownRegion"),
                                          ([], "EmptyRegionList")])
def test_region_discovery_gaps_make_the_scan_partial(monkeypatch, answer, code):
    class Ec2:
        def describe_regions(self, **kw):
            return {"Regions": answer}
    with mock_aws():
        aws = AwsContext()
        with monkeypatch.context() as m:
            m.setattr(aws, "client", lambda *a, **k: Ec2())
            assert REGION in aws.enabled_regions()
        res = run_scan(aws, select(["vpcs"]), [REGION], quiet=True)
    assert [(e["Code"], e["Severity"]) for e in res.errors] == [(code, "partial")] and scan_status(res) == "Partial"


@pytest.mark.parametrize("code, state", [("NoFipsEndpoint", "skipped"), ("NotOffered", "na"),
                                         ("NotInPartition", "na")])
def test_a_read_left_alone_on_purpose(monkeypatch, code, state):
    def skip(ctx):
        ctx.note(code, "left alone", severity="info")
        return []
    res = _scan_with(monkeypatch, {"vpcs": skip}, ["vpcs", "subnets"])
    assert res.coverage[res.account]["read"]["vpcs"] == {REGION: state} and scan_status(res) == "Complete"
    assert bool(gaps(res, ("vpcs",))) == (state == "skipped")


def test_skipped_counts_when_a_region_is_closed():
    res = ScanResult(A, "aws", "", [REGION], started=NOW, collectors=select(["vpcs", "subnets"]),
                     errors=[{"Account": A, "Collector": "vpcs", "Region": REGION, "Severity": "error",
                              "Code": "NoNetworkRoute", "Message": ""}], rows={"vpcs": [], "subnets": []})
    res.coverage = {A: {"started": NOW, "fips": True,
                        "read": {"vpcs": {REGION: "failed"}, "subnets": {REGION: "skipped"}}}}
    assert runner.mark_no_route(res) == [REGION]


# ---- N-01 resumed scans, merged FIPS ----------------------------------------------------------------------

def test_a_resumed_scan_records_the_age_of_its_oldest_data():
    old = datetime.now(timezone.utc) - timedelta(days=2)

    class Checkpoint:
        def load(self):
            return {("vpcs", REGION): ([{"Region": REGION, "Account": A}], [], old)}

        def save(self, *a):
            pass
    with mock_aws():
        res = run_scan(AwsContext(), select(["vpcs"]), [REGION], quiet=True, checkpoint=Checkpoint())
    assert res.coverage[res.account]["oldest"] == old
    other = ScanResult(B, "aws", "", [REGION], started=NOW, fips=True)
    other.coverage = {B: {"started": NOW, "fips": True, "read": {"vpcs": {REGION: "ok"}}}}
    merged = merge_results([res, other])
    assert merged.coverage[res.account]["oldest"] == old and merged.fips
    assert [merged.coverage[a]["fips"] for a in (res.account, B)] == [False, True]


# ---- N-04 the account-wide S3 block that was not read ------------------------------------------------------

def _public_row():
    return {"Account": A, "Bucket": "b", "AclPublic": True, "PolicyIsPublic": True,
            "PublicAccessBlock": "not configured"}


@pytest.mark.parametrize("no_cost", [True, False])
def test_an_unread_account_block_is_said_on_the_row_and_in_the_no_cost_note(no_cost):
    class S3Control:
        def get_public_access_block(self, **kw):
            assert not no_cost, "s3control is never called in a no-cost scan"
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "GetPublicAccessBlock")
    aws = type("Aws", (), {"account": A, "partition": "aws", "no_cost": no_cost,
                           "client": lambda self, *a, **k: S3Control()})()
    row = _public_row()
    storage._mark_blocked(RegionContext(aws, REGION), [row])
    assert row["_block_unread"] and row["PublicAccessBlock"] == "not configured; account-wide: not read"
    res = ScanResult(A, "aws", "", [REGION], started=NOW, rows={"s3_buckets": [row]})
    res.coverage = {A: {"started": NOW, "fips": False, "read": {}, **({"no_cost": []} if no_cost else {})}}
    assert (cost_mode.S3_BLOCK_NOTE in cost_mode.note_lines(res)) == no_cost
    res.rows["s3_buckets"] = []
    assert cost_mode.S3_BLOCK_NOTE not in cost_mode.note_lines(res)


def test_the_menu_lists_the_unread_block_among_what_no_cost_leaves_out(capsys):
    from cloudsitrep import menu
    menu.cost_screen("aws", ["core"], ["us"], False)
    assert "Block Public" in capsys.readouterr().out


# ---- R-07 the same instance ID in two Regions ----------------------------------------------------------------

def test_disk_space_joins_by_region():
    from cloudsitrep.collectors.diskspace import join_ec2
    ec2 = [{"Account": A, "Region": r, "InstanceId": "i-1", "State": "running"} for r in (REGION, "eu-west-1")]
    disks = [{"Account": A, "Region": r, "InstanceId": "i-1", "Disk": "/", "UsedPct": pct}
             for r, pct in ((REGION, 95), ("eu-west-1", 10))]
    res = ScanResult(A, "aws", "", [REGION, "eu-west-1"], started=NOW,
                     rows={"ec2_instances": ec2, "disk_space": disks})
    join_ec2(res)
    assert [r["DiskUsedMaxPct"] for r in res.rows["ec2_instances"]] == [95, 10]
