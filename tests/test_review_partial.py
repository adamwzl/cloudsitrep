"""Outside review of 2026-12-22 (second): a partial scan is never mistaken for a clean one."""
import datetime as dt
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

from cloudsitrep import history
from cloudsitrep.collectors import cost, health, security, storage
from cloudsitrep.lifecycle import support_rows
from cloudsitrep.opschecks import PUBLIC_CHECK, check_rows, run_ops_checks
from cloudsitrep.registry import COLLECTORS, load_all, select
from cloudsitrep.runner import ScanResult, no_route_regions, policy_blocked_regions, run_scan, scan_status
from cloudsitrep.session import NoNetworkRoute, RegionContext

load_all()
A = "123456789012"
REGION, OTHER = "us-east-1", "eu-west-3"
NOW = dt.datetime(2026, 12, 22, 12, tzinfo=dt.timezone.utc)
BACKUP = "Resource not protected by AWS Backup"
PUBLIC = {"rds_instances": [], "s3_buckets": [], "lambda_functions": []}


def _res(rows, failed=(), partial=()):
    res = ScanResult(A, "aws", "", [REGION], started=NOW, finished=NOW, rows=rows,
                     collectors=[COLLECTORS[k] for k in rows])
    res.errors = [{"Account": A, "Collector": k, "Region": REGION, "Severity": "error", "Code": "AccessDenied",
                   "Message": "denied"} for k in failed]
    res.coverage = {A: {"started": NOW, "fips": False, "read": {
        k: {"global" if COLLECTORS[k].is_global else REGION: "failed" if k in failed else "partial" if k in partial
            else "ok"} for k in rows}}}
    return res


def _row(**kw):
    return {"Account": A, "Region": REGION, **kw}


def _status(res, check):
    return next(r["Status"] for r in check_rows(run_ops_checks(res)[1]) if r["Check"] == check)


def _found(res, check):
    return [f for f in run_ops_checks(res)[0] if f.check == check]


# ---- unread data closes nothing -----------------------------------------------------------------------

PUBLIC_ROWS = {
    "opensearch_domains": _row(DomainName="d", VpcId="(public)"),
    "eks_clusters": _row(ClusterName="c", PublicEndpoint=True, PublicAccessCidrs="0.0.0.0/0"),
    "load_balancers": _row(Name="lb", Type="application", Scheme="internet-facing", HTTPWithoutRedirect="80"),
}


@pytest.mark.parametrize("key", PUBLIC_ROWS)
@pytest.mark.parametrize("saved_by", ["this version", "0.36.0"])
def test_unread_source_does_not_resolve_a_public_endpoint(key, saved_by):
    first = _found(_res({**PUBLIC, key: [PUBLIC_ROWS[key]]}), PUBLIC_CHECK)
    assert [f.inputs for f in first] == [(key,)]
    f = first[0]
    inputs = list(f.inputs) if saved_by == "this version" else list(PUBLIC)
    saved = {"key": history.finding_key(f), "check": f.check, "severity": f.severity, "resource": f.resource,
             "region": f.region, "resource_type": f.resource_type, "account": A, "inputs": inputs}

    def second(**kw):
        res = _res({**PUBLIC, key: []}, **kw)
        res.extras["history"] = {"previous": {"findings": [saved], "status": {}, "summary": {}}}
        found, checks = run_ops_checks(res)
        return res, history.changes(res, found, [], {}, checks)
    res, out = second(failed=[key])
    assert len(out["not_rechecked"]) == 1 and not out["resolved"]
    assert _status(res, PUBLIC_CHECK).startswith("Partly checked")
    assert len(second()[1]["resolved"]) == 1           # read, and gone: fixed


def test_backup_check_says_when_its_resources_were_not_read():
    keys = ("ec2_instances", "rds_instances", "rds_clusters", "efs_filesystems", "dynamodb_tables")
    rows = {"backup_protected_resources": [], **{k: [] for k in keys}}
    for k in keys:
        assert _status(_res(dict(rows), failed=[k]), BACKUP).startswith("Partly checked"), k
    assert _status(_res(rows), BACKUP) == "Nothing to check"
    # the Backup list itself unread: nothing is called unprotected; not chosen: the check isn't listed
    lone = {"dynamodb_tables": [_row(TableName="t", _arn="arn:t")]}
    assert not _found(_res({"backup_protected_resources": [], **lone}, failed=["backup_protected_resources"]), BACKUP)
    assert not [c for c in run_ops_checks(_res(lone))[1] if c.check == BACKUP]


def test_rds_clusters_are_checked_for_backup():
    class Rds:
        def can_paginate(self, name):
            return True

        def get_paginator(self, name):
            class P:
                def paginate(self, **kw):
                    return [{"DBClusters": [{"DBClusterIdentifier": n, "DBClusterArn": f"arn:{n}"} for n in "ab"]}]
            return P()
    rows = COLLECTORS["rds_clusters"].func(_Ctx({"rds": Rds()}))
    rows = [_row(**r) for r in rows]
    res = _res({"backup_protected_resources": [_row(ResourceArn="arn:a")], "rds_clusters": rows})
    assert [f.resource for f in _found(res, BACKUP)] == ["b"]
    rows[1].pop("_arn")                                 # data saved by an older version
    assert not _found(res, BACKUP) and _status(res, BACKUP).startswith("Partly checked")


def test_a_list_cut_off_at_its_cap_marks_the_checks():
    name = "Inspector: known-exploited CVE (CISA KEV) present"
    assert _status(_res({"inspector": []}, partial=["inspector"]), name).startswith("Partly checked")
    assert not _status(_res({"inspector": []}), name).startswith("Partly checked")


# ---- full scans: every collector ----------------------------------------------------------------------

class _Aws:
    account, partition, arn, home_region, fips = A, "aws", "arn:aws:iam::123456789012:role/x", REGION, False

    def __init__(self, fail):
        self.fail = fail

    def service_regions(self, service):
        return {"us-west-2"} if service == "appstream" else set()        # one service isn't offered there

    def client(self, service, region=None, fips=None):
        aws = self

        class Client:
            meta = MagicMock()

            def can_paginate(self, name):
                return True

            def __getattr__(self, name):
                def call(*a, **k):
                    if name == "get_paginator":
                        return type("P", (), {"paginate": lambda s, **kw: aws.stop(region)})()
                    aws.stop(region)
                return call
        return Client()

    def stop(self, region):
        raise self.fail


def _denied(message, code="AccessDeniedException"):
    return ClientError({"Error": {"Code": code, "Message": message}}, "DescribeThings")


SCP = _denied("not authorized to perform: x:Y with an explicit deny in a service control policy")
NO_ROUTE = NoNetworkRoute(endpoint_url="https://x", reason="timed out", vpce="com.amazonaws.x", error="timed out")
REGIONAL = [c for c in select(["all"]) if not c.is_global]


@pytest.mark.parametrize("fail, listed", [(SCP, policy_blocked_regions), (NO_ROUTE, no_route_regions)])
def test_a_closed_region_is_recognized_in_a_full_scan(fail, listed):
    res = run_scan(_Aws(fail), REGIONAL, [OTHER], quiet=True)
    assert listed(res) == [OTHER]
    assert not [e for e in res.errors if e["Severity"] in ("error", "partial")]
    assert scan_status(res) == "Failed"                 # the only Region: nothing was read at all
    res.coverage[A]["read"]["vpcs"][REGION] = "ok"      # another Region was read
    assert scan_status(res) == "Complete"


def test_a_region_with_one_other_failure_is_not_called_closed():
    aws = _Aws(SCP)
    odd = COLLECTORS["vpcs"]

    def client(service, region=None, fips=None, real=aws.client):
        return real(service, region)
    aws.client = client
    res = run_scan(aws, REGIONAL, [OTHER], quiet=True)
    for e in res.errors:                                # undo, with one timeout among the denials
        e["Severity"] = "error"
    next(e for e in res.errors if e["Collector"] == odd.key)["Code"] = "Timeout"
    from cloudsitrep.runner import mark_policy_blocked
    assert mark_policy_blocked(res) == [] and scan_status(res) != "Complete"


@pytest.mark.parametrize("message", ["The security token included in the request is invalid.",
                                     "This service is not enabled"])
def test_a_refused_token_is_an_error(message):
    res = run_scan(_Aws(_denied(message, "UnrecognizedClientException")), select(["vpcs"]), [REGION], quiet=True)
    assert [e["Severity"] for e in res.errors] == ["error"]      # the code can mean bad keys either way
    res.rows["vpcs"] = [_row(VpcId="vpc-1")]            # something else was read
    assert scan_status(res) == "Partial"


# ---- the calls themselves -----------------------------------------------------------------------------

class _Ctx(RegionContext):
    def __init__(self, clients, no_cost=False):
        super().__init__(type("Aws", (), {"account": A, "partition": "aws", "fips": False, "no_cost": no_cost,
                                          "service_regions": lambda s, x: set()})(), "us-west-2")
        self.clients, self.asked = clients, []

    def client(self, service, region=None):
        self.asked.append((service, region))
        return self.clients[service]


class _S3Control:
    def __init__(self, answer):
        self.answer, self.calls = answer, []

    def get_public_access_block(self, **kw):
        self.calls.append(kw)
        if isinstance(self.answer, Exception):
            raise self.answer
        return {"PublicAccessBlockConfiguration": self.answer}


def _bucket(acl=False, policy=False, block="not configured"):
    return {"Account": A, "Region": "global", "Bucket": "b", "BucketRegion": REGION, "AclPublic": acl,
            "PolicyIsPublic": policy, "PublicAccessBlock": block}


NONE_SET = _denied("none", "NoSuchPublicAccessBlockConfiguration")


@pytest.mark.parametrize("bucket, account, public, calls", [
    (_bucket(acl=True, block="all blocked"), NONE_SET, None, 0),
    (_bucket(acl=True, block="BlockPublicPolicy OFF"), NONE_SET, None, 0),
    (_bucket(acl=True, block="IgnorePublicAcls OFF"), NONE_SET, "ACL", 1),
    (_bucket(acl=True), {"IgnorePublicAcls": True}, None, 1),
    (_bucket(acl=True), {"IgnorePublicAcls": False, "RestrictPublicBuckets": True}, "ACL", 1),
    (_bucket(policy=True, block="all blocked"), NONE_SET, None, 0),
    (_bucket(policy=True), {"RestrictPublicBuckets": True}, None, 1),
    (_bucket(policy=True, acl=True), {"IgnorePublicAcls": True}, "policy", 1),
    (_bucket(policy=True, acl=True), {"RestrictPublicBuckets": True}, "ACL", 1),
    (_bucket(acl=True), _denied("no"),                 # not readable: still reported, as unconfirmed
     "ACL (not confirmed: the account-wide Block Public Access setting was not read)", 1),
    (_bucket(), NONE_SET, None, 0),
])
def test_block_public_access_cancels_a_public_bucket(bucket, account, public, calls):
    control = _S3Control(account)
    ctx, row = _Ctx({"s3control": control}), dict(bucket)
    storage._mark_blocked(ctx, [row])
    assert control.calls == [{"AccountId": A}] * calls
    assert [f.detail for f in _found(_res({**PUBLIC, "s3_buckets": [row]}), PUBLIC_CHECK)] == (
        [f"Public by {public}"] if public else [])
    assert [p["Code"] for p in ctx.problems] == (["AccessDeniedException"] if "no" == str(
        getattr(account, "response", {}).get("Error", {}).get("Message")) else [])


def test_no_cost_scan_does_not_ask_for_the_account_setting():
    control = _S3Control(NONE_SET)
    ctx = _Ctx({"s3control": control}, no_cost=True)
    storage._mark_blocked(ctx, [_bucket(acl=True)])
    assert not control.calls and [(p["Code"], p["Severity"]) for p in ctx.problems] == [("NoCostSkipped", "info")]


def test_administrator_accounts_count_only_their_own_findings():
    sent = {}

    class Any:
        def can_paginate(self, name):
            return False

        def __getattr__(self, name):
            def call(**kw):
                sent[name] = kw
                return {"get_macie_session": {"status": "ENABLED"}, "list_detectors": {"DetectorIds": ["d"]},
                        "get_paginator": None}.get(name) or {}
            return call

    class Pages(Any):
        def get_paginator(self, name):
            return type("P", (), {"paginate": lambda s, **kw: [{"DetectorIds": ["d"]}]})()
    services = ("cloudtrail", "config", "guardduty", "inspector2", "macie2")
    ctx = _Ctx({s: Pages() for s in services})
    health.account_monitoring(ctx)
    security.macie(ctx)
    assert sent["get_findings_statistics"]["FindingCriteria"]["Criterion"]["accountId"] == {"Eq": [A]}
    assert sent["get_finding_statistics"]["findingCriteria"]["criterion"]["accountId"] == {"eq": [A]}


def test_cost_optimization_hub_is_asked_in_its_only_region():
    class Hub:
        def get_paginator(self, name):
            return type("P", (), {"paginate": lambda s, **kw: []})()
    ctx = _Ctx({"cost-optimization-hub": Hub()})
    assert cost.cost_optimization_hub(ctx) == [] and ctx.asked == [("cost-optimization-hub", "us-east-1")]


def test_eks_clusters_stay_listed_without_version_dates():
    name = "EKS version past or near end of standard support"
    res = _res({"eks_versions": [], "eks_clusters": [_row(ClusterName="c", Version="1.23")]})
    assert [(r["Resource"], r["Status"]) for r in support_rows(res)] == [("c", "Unknown")]
    assert _status(res, name).startswith("Partly checked")
    old = {"key": f"{A}|{name}|c|{REGION}", "check": name, "severity": "High", "resource": "c", "region": REGION,
           "resource_type": "EKS Cluster", "account": A, "inputs": ["eks_versions", "eks_clusters"]}
    res.extras["history"] = {"previous": {"findings": [old], "status": {}, "summary": {}}}
    out = history.changes(res, *[run_ops_checks(res)[0], [], {}, run_ops_checks(res)[1]])
    assert out["not_rechecked"] == [old] and not out["resolved"]
