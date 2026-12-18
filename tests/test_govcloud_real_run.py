"""Problems the first real GovCloud scan found (simulated AWS never showed them)."""
from types import SimpleNamespace

from cloudsitrep.collectors.compute import lambda_functions


class _Lambda:
    def __init__(self):
        self.url_calls = 0

    def get_paginator(self, op):
        me = self

        class _P:
            def paginate(self, **kw):
                if op == "list_functions":
                    return [{"Functions": [{"FunctionName": "fn-a", "Runtime": "python3.12"}]}]
                me.url_calls += 1
                return [{"FunctionUrlConfigs": [{"AuthType": "NONE"}]}]
        return _P()

    def can_paginate(self, op):
        return True


def _ctx(partition, lam):
    problems = []

    def try_call(what, func, *a, default=None, **k):
        return func(*a, **k)
    return SimpleNamespace(partition=partition, client=lambda svc, region=None: lam, try_call=try_call,
                           problems=problems, region="us-gov-west-1", account="123456789012",
                           note=lambda *a, **k: problems.append(a))


def _rows(out):
    return out[0] if isinstance(out, tuple) else out


def test_govcloud_lambda_skips_function_urls():
    lam = _Lambda()
    rows = _rows(lambda_functions(_ctx("aws-us-gov", lam)))
    assert lam.url_calls == 0
    assert rows[0]["FunctionUrlAuth"] == "Not offered in GovCloud"


def test_commercial_lambda_still_reads_function_urls():
    lam = _Lambda()
    rows = _rows(lambda_functions(_ctx("aws", lam)))
    assert lam.url_calls == 1
    assert rows[0]["FunctionUrlAuth"] == "NONE"


# ---- FIPS endpoints that don't exist in GovCloud (NoNetworkRoute "DNS name not found" on a real run)

import pytest
from moto import mock_aws

from cloudsitrep.collectors.lifecycle import savings_plans
from cloudsitrep.collectors.patchops import imagebuilder_pipelines
from cloudsitrep.collectors.security import macie
from cloudsitrep.session import AwsContext


def _note_ctx(partition, fips):
    notes = []

    def boom(*a, **k):
        raise AssertionError("no client should be made")
    return SimpleNamespace(partition=partition, fips=None, aws=SimpleNamespace(fips=fips), client=boom,
                           note=lambda code, msg, severity="partial": notes.append((code, severity, msg))), notes


@pytest.mark.parametrize("fn,code", [(macie, "NotOffered"), (savings_plans, "NotOffered"),
                                     (imagebuilder_pipelines, "NoFipsEndpoint")])
def test_govcloud_skips_services_with_no_endpoint_as_info(fn, code):
    ctx, notes = _note_ctx("aws-us-gov", True)
    assert fn(ctx) == []
    assert [(c, s) for c, s, _ in notes] == [(code, "info")]


def test_image_builder_runs_in_govcloud_without_fips():
    ctx, notes = _note_ctx("aws-us-gov", False)
    with pytest.raises(AssertionError, match="no client"):
        imagebuilder_pipelines(ctx)          # got as far as making the client
    assert notes == []


@mock_aws
def test_redshift_uses_its_documented_govcloud_fips_endpoint(monkeypatch):
    monkeypatch.setenv("CLOUDSITREP_PROBE", "off")
    aws = AwsContext()
    aws.partition, aws.fips = "aws-us-gov", True
    assert aws.client("redshift", "us-gov-west-1").meta.endpoint_url == "https://redshift-fips.us-gov-west-1.api.aws"
    assert aws.client("ec2", "us-gov-west-1").meta.endpoint_url == "https://ec2.us-gov-west-1.amazonaws.com"
    aws.partition = "aws"
    assert "api.aws" not in aws.client("redshift", "us-east-1").meta.endpoint_url
