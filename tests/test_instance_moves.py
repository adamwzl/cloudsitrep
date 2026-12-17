"""Previous-generation -> Nitro instance-move estimates in the cost section (GovCloud us-gov-west-1)."""
from datetime import datetime, timezone

from cloudsitrep.cost import instance_prices, savings_rows
from cloudsitrep.runner import ScanResult

GOV = "us-gov-west-1"


def _res(**rows):
    return ScanResult(account="123456789012", partition="aws-us-gov", arn="arn:aws-us-gov:iam::123456789012:user/x",
                      regions=[GOV], started=datetime.now(timezone.utc), rows=rows)


def _inst(itype="m4.large", platform="Linux/UNIX", region=GOV, state="running", iid="i-0abc"):
    return {"InstanceId": iid, "Name": "web", "State": state, "InstanceType": itype, "Platform": platform,
            "Account": "123456789012", "Region": region}


def _moves(res):
    return [r for r in savings_rows(res) if r["Action"] == "Upgrade generation"]


def test_m4_large_linux_moves_to_m5():
    (r,) = _moves(_res(ec2_instances=[_inst()]))
    assert r["MonthlySavings"] == round((0.126 - 0.121) * 730, 2)
    assert r["Effort"] == "Medium" and r["ResourceType"] == "EC2 Instance"
    assert "Vantage" in r["Basis"] and instance_prices()["as_of"] in r["Basis"]
    assert "modify-instance-attribute" in r["Fix"] and "m5.large" in r["Fix"]
    assert not r["DeleteCandidate"]


def test_t2_micro_windows_costs_more_so_no_row_but_linux_gets_one():
    assert _moves(_res(ec2_instances=[_inst("t2.micro", "Windows")])) == []
    (r,) = _moves(_res(ec2_instances=[_inst("t2.micro")]))
    assert "t3.micro" in r["Recommended"] and "unlimited" in r["Why"]


def test_no_row_for_other_region_stopped_or_sql_server():
    for inst in (_inst(region="us-east-1"), _inst(state="stopped"),
                 _inst(platform="Windows with SQL Server Standard")):
        assert _moves(_res(ec2_instances=[inst])) == []


def test_compute_optimizer_row_wins():
    co = {"ResourceId": "i-0abc", "ResourceType": "EC2 Instance", "Finding": "Overprovisioned",
          "MonthlySavings": 10.0, "Account": "123456789012", "Region": GOV}
    rows = savings_rows(_res(ec2_instances=[_inst()], compute_optimizer=[co]))
    assert [r["Source"] for r in rows] == ["Compute Optimizer"]


def test_existing_estimates_keep_low_effort_and_basis():
    vol = {"VolumeId": "vol-1", "State": "available", "SizeGiB": 10, "VolumeType": "gp2",
           "Account": "123456789012", "Region": "us-east-1"}
    (r,) = savings_rows(_res(ebs_volumes=[vol]))
    assert r["Effort"] == "Low" and r["Basis"] == "Estimate (list price)"


def test_moves_table_is_consistent():
    d = instance_prices()
    fams = {t.split(".")[0] for t in d["regions"][GOV]}
    for old, new in d["moves"].items():
        assert new in fams and old != new


def test_no_row_for_dedicated_spot_paravirtual_or_instance_store_and_ena_step_when_off():
    for extra in ({"_tenancy": "dedicated"}, {"_lifecycle": "spot"}, {"_virt": "paravirtual"},
                  {"_root": "instance-store"}):
        assert _moves(_res(ec2_instances=[{**_inst(), **extra}])) == [], extra
    (r,) = _moves(_res(ec2_instances=[{**_inst(), "_tenancy": "default", "_virt": "hvm", "_ena": False}]))
    assert "--ena-support" in r["Fix"]
    (r,) = _moves(_res(ec2_instances=[{**_inst(), "_ena": True}]))
    assert "--ena-support" not in r["Fix"]
