"""GovCloud monthly run-rate ESTIMATE (no Cost Explorer there), from the bundled govcloud_prices.json."""
import re
from datetime import datetime, timezone

from cloudsitrep.cost import HOURS_PER_MONTH, govcloud_estimate, govcloud_estimate_text, govcloud_prices
from cloudsitrep.runner import ScanResult

W, E = "us-gov-west-1", "us-gov-east-1"


def _res(partition="aws-us-gov", **rows):
    rows.setdefault("compute_optimizer", [])
    return ScanResult(account="123456789012", partition=partition, arn=f"arn:{partition}:iam::123456789012:user/x",
                      regions=[W], started=datetime.now(timezone.utc), rows=rows)


def _inst(itype="m5.large", platform="Linux/UNIX", region=W, state="running", **kw):
    return {"InstanceId": "i-0abc", "Name": "web", "State": state, "InstanceType": itype, "Platform": platform,
            "Account": "123456789012", "Region": region, **kw}


def test_table_loads_with_both_regions_and_sane_values():
    T = govcloud_prices()
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", T["as_of"]) and "Price List" in T["source"]
    for region in (W, E):
        r = T["regions"][region]
        assert 0.05 < r["instances"]["m5.large"]["linux"] < 0.5
        assert set(r["instances"]["m5.large"]) == {"linux", "windows", "rhel", "sles"}
        assert 0.03 < r["ebs_gb_month"]["gp3"] < 0.3
    assert T["regions"][E]["instances"]["t3.medium"]["linux"] == 0.0488


def test_estimate_math_ec2_and_ebs():
    T = govcloud_prices()["regions"][W]
    res = _res(ec2_instances=[_inst(), _inst("m5.large", "Windows"), _inst(state="stopped")],
               ebs_volumes=[{"VolumeId": "v-1", "SizeGiB": 100, "VolumeType": "gp3", "Region": W}])
    e = govcloud_estimate(res)
    ec2 = (T["instances"]["m5.large"]["linux"] + T["instances"]["m5.large"]["windows"]) * HOURS_PER_MONTH
    assert e["ec2"] == round(ec2, 2)
    assert e["ebs"] == round(100 * T["ebs_gb_month"]["gp3"], 2)
    assert e["total"] == round(ec2 + 100 * T["ebs_gb_month"]["gp3"], 2)
    assert (e["running"], e["priced"], e["unpriced_types"]) == (2, 2, [])


def test_coverage_and_unpriced_types_listed():
    res = _res(ec2_instances=[_inst(), _inst("zz9.huge"), _inst(platform="Windows with SQL Server Standard"),
                              _inst(_lifecycle="spot")])
    e = govcloud_estimate(res)
    assert (e["running"], e["priced"]) == (4, 1)
    assert e["unpriced_types"] == ["m5.large", "zz9.huge"]
    txt = govcloud_estimate_text(e)
    assert "estimate" in txt.lower() and "not your bill" in txt and "1 of 4" in txt and "zz9.huge" in txt


def test_commercial_partition_gets_nothing():
    assert govcloud_estimate(_res("aws", ec2_instances=[_inst()])) is None


def test_nothing_running_gives_none():
    assert govcloud_estimate(_res(ec2_instances=[_inst(state="stopped")])) is None


def test_cost_sheet_and_html_carry_the_label():
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill
    from cloudsitrep.costsheets import write_cost_dashboard
    res = _res(ec2_instances=[_inst()])
    sh = Workbook().active
    write_cost_dashboard(sh, res, Font, Font(bold=True), PatternFill("solid", fgColor="DDDDDD"), Font(underline="single"))
    text = " ".join(str(c.value) for row in sh.iter_rows() for c in row if c.value)
    assert "Estimated monthly run rate" in text and "not your bill" in text
    assert "cloudsitrep" not in text.lower() and "sitrep" not in text.lower()
    commercial = Workbook().active
    write_cost_dashboard(commercial, _res("aws", ec2_instances=[_inst()]), Font, Font(bold=True),
                         PatternFill("solid", fgColor="DDDDDD"), Font(underline="single"))
    assert "Estimated monthly run rate" not in " ".join(str(c.value) for row in commercial.iter_rows()
                                                       for c in row if c.value)


def test_html_dashboard_card_only_in_govcloud():
    from cloudsitrep.htmlreport import dashboard_html
    gov = dashboard_html(_res(ec2_instances=[_inst()]), ([], {}), {"Cost Dashboard"})
    assert "Estimated monthly run rate" in gov and "not your bill" in gov
    com = dashboard_html(_res("aws", ec2_instances=[_inst()]), ([], {}), {"Cost Dashboard"})
    assert "Estimated monthly run rate" not in com
