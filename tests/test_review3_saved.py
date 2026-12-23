"""Saved values of the wrong kind are refused where they are read, not crashed on later (R-10)."""
import copy
import gzip
import json
from datetime import datetime, timedelta, timezone

import pytest

from cloudsitrep import resume, scandata
from cloudsitrep.registry import load_all, select
from cloudsitrep.runner import ScanResult

A, REGION = "123456789012", "us-east-1"
NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)


def _result(rows=None, **over):
    load_all()
    res = ScanResult(account=A, partition="aws", arn="", regions=[REGION], started=NOW, finished=NOW,
                     rows=rows or {}, collectors=select(["vpcs"]), accounts=[A],
                     coverage={A: {"started": NOW, "fips": False, "read": {"vpcs": {REGION: "ok"}}}})
    for k, v in over.items():
        setattr(res, k, v)
    return res


def _load(tmp_path, res):
    return scandata.load(scandata.write(scandata.serialize(res), tmp_path / "a - Scan Data.json.gz"))[0]


def _instance(**over):
    return {"Account": A, "Region": REGION, "InstanceId": "i-0abc", "Name": "web", **over}


@pytest.mark.parametrize("sheet, column, value", [
    ("ec2_instances", "Name", 5),
    ("ec2_instances", "Name", ["zz-secret"]),
    ("ec2_instances", "InstanceId", 5),
    ("ec2_instances", "State", {"zz": "secret"}),
    ("ec2_instances", "OS", True),
    ("patch_details", "Title", 7),
    ("patch_details", "KBId", 7),
    ("patch_details", "Severity", 3),
    ("patch_details", "DaysMissing", "zz-secret"),
    ("patch_compliance", "MissingCount", "many"),
    ("patch_compliance", "FailedCount", float("nan")),
    ("cost_by_service", "LastMonth", "zz-secret"),
    ("cost_by_service", "MonthToDate", [1]),
    ("cost_recommendations", "MonthlySavings", "zz-secret"),
    ("ebs_volumes", "SizeGiB", 10 ** 400),
])
def test_a_wrong_type_is_refused_naming_sheet_row_and_column(tmp_path, sheet, column, value):
    good = {"Account": A, "Region": REGION, "InstanceId": "i-0abc"}
    res = _result({sheet: [dict(good), {**good, column: value}]})
    with pytest.raises(scandata.ScanDataError) as err:
        _load(tmp_path, res)
    text = str(err.value)
    assert f"bad {column}" in text and f"row 2 of '{sheet}'" in text
    assert "secret" not in text and "many" not in text


def test_what_collectors_write_still_loads(tmp_path):
    rows = {"ec2_instances": [_instance(Name=None, LaunchTime=NOW, State="running"), _instance(Name="", OS=None)],
            "transit_gateways": [{"Account": A, "Region": REGION, "Name": "t", "Attachments": "<not readable>"}],
            "s3_buckets": [{"Account": A, "Region": "global", "Bucket": "b", "BucketRegion": "<AccessDenied>"}],
            "patch_compliance": [_instance(MissingCount=0, CriticalMissing="", SecurityMissing=None)],
            "cost_recommendations": [{"Account": A, "Region": "", "MonthlySavings": None, "RestartNeeded": True}],
            "cost_by_service": [{"Account": A, "Region": "global", "LastMonth": 1.5, "MonthToDate": -0.01}]}
    back = _load(tmp_path, _result(rows))
    assert back.rows["ec2_instances"][0]["Name"] == ""        # nothing, but safe to sort by
    assert back.rows["ec2_instances"][0]["LaunchTime"] == NOW


def test_a_row_without_its_instance_id_still_makes_the_reports_rows(tmp_path):
    from cloudsitrep.patching import status_rows
    back = _load(tmp_path, _result({"ec2_instances": [{"Account": A, "Region": REGION}],
                                    "patch_compliance": [{"Account": A, "Region": REGION, "InstanceId": None}]}))
    assert back.rows["ec2_instances"][0]["InstanceId"] == ""
    assert status_rows(back)


def test_error_code_and_message_must_be_text(tmp_path):
    error = {"Account": A, "Collector": "vpcs", "Region": REGION, "Severity": "error", "Code": "X", "Message": "m"}
    for key in ("Code", "Message"):
        with pytest.raises(scandata.ScanDataError, match="errors entry"):
            _load(tmp_path, _result(errors=[{**error, key: 5}]))


def test_skipped_state_and_oldest_round_trip(tmp_path):
    res = _result()
    res.coverage[A] = {"started": NOW, "oldest": NOW - timedelta(hours=8), "fips": True,
                       "read": {"vpcs": {REGION: "skipped"}}}
    back = _load(tmp_path, res)
    assert back.coverage == res.coverage


@pytest.mark.parametrize("oldest", ["yesterday", NOW.replace(tzinfo=None), NOW + timedelta(hours=1), None])
def test_a_bad_oldest_is_refused(tmp_path, oldest):
    res = _result()
    res.coverage[A]["oldest"] = oldest
    with pytest.raises(scandata.ScanDataError, match="oldest"):
        _load(tmp_path, res)


# ---- the checkpoint of an interrupted scan -----------------------------------------------------------

REGIONS = ["us-east-1", "us-east-2", "us-west-2"]
PROBLEM = {"Code": "AccessDenied", "Message": "no", "Severity": "partial", "truncated": True}


def _checkpoint(tmp_path):
    load_all()
    cp = resume.Checkpoint(tmp_path, A, "aws", False, select(["vpcs"]), REGIONS)
    for region in REGIONS:
        cp.save("vpcs", region, [{"Account": A, "Region": region, "Name": "n"}], [dict(PROBLEM)])
    return cp


@pytest.mark.parametrize("damage", [
    {"problems": [{}]},
    {"problems": [{"Message": "m"}]},
    {"problems": [{"Code": "X"}]},
    {"problems": [{"Code": 1, "Message": "m"}]},
    {"problems": [{"Code": "X", "Message": None}]},
    {"problems": [{**PROBLEM, "Severity": "bogus"}]},
    {"rows": [{"Name": 5}]},
    {"rows": [{"InstanceId": 5}]},
    {"rows": [{"MissingCount": "many"}]},
])
def test_one_damaged_task_of_three_is_dropped_alone(tmp_path, capsys, damage):
    cp = _checkpoint(tmp_path)
    path = cp.dir / cp._name("vpcs", "us-east-2")
    data = json.loads(gzip.decompress(path.read_bytes()))
    path.write_bytes(gzip.compress(json.dumps({**data, **copy.deepcopy(damage)}).encode()))
    done = cp.load()
    assert sorted(region for _, region in done) == ["us-east-1", "us-west-2"]
    assert "not resuming vpcs us-east-2" in capsys.readouterr().err


def test_every_severity_a_task_writes_resumes(tmp_path):
    cp = _checkpoint(tmp_path)
    notes = [{"Code": "X", "Message": "", "Severity": s} for s in ("error", "partial", "info")] + [dict(PROBLEM)]
    cp.save("vpcs", "us-east-1", [], notes)
    assert cp.load()[("vpcs", "us-east-1")][1] == notes
