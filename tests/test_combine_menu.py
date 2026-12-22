"""Menu choice 8, Combine scans: find the accounts' scans in a folder, combine them, drill down."""
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import pytest
from openpyxl import load_workbook

from cloudsitrep import scandata
from cloudsitrep.cli import main
from cloudsitrep.export import shell_line
from cloudsitrep.registry import COLLECTORS, load_all
from cloudsitrep.runner import ScanResult

REGION = "us-east-1"
A, B, C = "123456789012", "210987654321", "345678901234"
INTERNAL = "FOR INTERNAL USE ONLY"


@pytest.fixture
def root(tmp_path, monkeypatch):
    for v in ("CLOUDSITREP_FIPS", "CLOUDSITREP_ORGANIZATION", "CLOUDSITREP_MARKING", "CLOUDSITREP_OUTPUT",
              "CLOUDSITREP_BOUNDARY", "AWS_PROFILE"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.delenv("CLOUDSITREP_SCANDATA", raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "no-config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-credentials"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("CLOUDSITREP_OUTPUT_ROOT", str(tmp_path / "root"))
    (tmp_path / "root").mkdir()
    return tmp_path / "root"


def _scan(account, states, day=15, partition="aws", marking=INTERNAL):
    load_all()
    when = datetime(2026, 12, day, 12, 0, tzinfo=timezone.utc)
    rows = [{"Account": account, "Region": REGION, "InstanceId": f"i-{account[:4]}{n}", "Name": f"{account[:4]}-{n}",
             "State": st} for n, st in enumerate(states)]
    return ScanResult(account, partition, f"arn:{partition}:iam::{account}:user/x", [REGION], started=when,
                      finished=when, rows={"ec2_instances": rows}, collectors=[COLLECTORS["ec2_instances"]],
                      marking=marking)


def _put(folder, res, name):
    """A report-shaped zip: only its Data folder."""
    path = folder / f"{name}.zip"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr(f"Data/{name}{scandata.SUFFIX}", scandata.serialize(res, name))
    return path


def _feed(monkeypatch, answers):
    it = iter(answers)
    seen = []
    monkeypatch.setattr("builtins.input", lambda p="": seen.append(p) or next(it))
    return seen


def _combined_zips(root, *skip):
    return [p for p in root.glob("*.zip") if p.name not in skip]


def test_default_picks_newest_scan_of_each_account(root, monkeypatch, capsys):
    _put(root, _scan(A, ["running"], day=1), "A old")
    _put(root, _scan(A, ["running", "stopped"], day=10), "A new")
    _put(root, _scan(B, ["stopped"], day=5), "B only")
    _feed(monkeypatch, ["8", "", "", "All accounts", "", "n"])
    assert main(["menu"]) == 0
    printed = capsys.readouterr().out
    assert "newest scan of each account (2 of 3)" in printed
    assert "A old.zip" in printed and "A new.zip" in printed          # all listed
    ready = printed.split("Ready to combine")[1]
    assert "A new.zip" in ready and "B only.zip" in ready and "A old.zip" not in ready
    assert 'combine' in ready and '-n \'All accounts\'' in ready or '-n "All accounts"' in ready
    made = _combined_zips(root, "A old.zip", "A new.zip", "B only.zip")
    assert len(made) == 1 and "sitrep" not in made[0].name.lower()
    assert str(made[0]) in printed


def test_zips_without_data_are_listed_not_pickable(root, monkeypatch, capsys):
    _put(root, _scan(A, ["running"]), "A")
    _put(root, _scan(B, ["running"]), "B")
    with zipfile.ZipFile(root / "Old.zip", "w") as z:
        z.writestr("Report.xlsx", b"x")
    _feed(monkeypatch, ["8", "", "b", "b", "q"])
    assert main(["menu"]) == 0
    printed = capsys.readouterr().out
    assert "Old.zip - no scan data - made before this version; scan again" in printed
    pick = printed.split("Which scans do you want to combine?")[1].split("Choose numbers")[0]
    assert "Old.zip" not in pick                                      # listed apart, not numbered


def test_fewer_than_two_usable_goes_back_to_main_menu(root, monkeypatch, capsys):
    _put(root, _scan(A, ["running"]), "A")
    with zipfile.ZipFile(root / "Old.zip", "w") as z:
        z.writestr("Report.xlsx", b"x")
    _feed(monkeypatch, ["8", "", "q"])
    assert main(["menu"]) == 0
    printed = capsys.readouterr().out
    assert "at least two are needed" in printed and "Old.zip" in printed
    assert printed.count("What do you want to do?") == 2             # back at the main menu
    assert _combined_zips(root, "A.zip", "Old.zip") == []


def test_other_folder_is_validated_and_used(root, monkeypatch, capsys, tmp_path):
    other = tmp_path / "scans"
    other.mkdir()
    _put(other, _scan(A, ["running"]), "A")
    _put(other, _scan(B, ["running"]), "B")
    _feed(monkeypatch, ["8", str(tmp_path / "missing"), str(other), "", "", "", "n"])
    assert main(["menu"]) == 0
    printed = capsys.readouterr().out
    assert "is not a folder" in printed
    assert len(list(root.glob("*.zip"))) == 1                         # written to the output folder


def test_same_account_twice_or_mixed_partitions_asked_again(root, monkeypatch, capsys):
    _put(root, _scan(A, ["running"], day=1), "A1")
    _put(root, _scan(A, ["running"], day=2), "A2")
    _put(root, _scan(B, ["running"]), "B")
    _put(root, _scan(C, ["running"], partition="aws-us-gov", marking="CUI"), "C gov")
    # default = A2, B, C gov -> mixed partitions; then 1,2 -> the same account twice; then 2,3 works
    _feed(monkeypatch, ["8", "", "", "1,2", "2,3", "", "", "n"])
    assert main(["menu"]) == 0
    printed = capsys.readouterr().out
    assert "can't combine aws and aws-us-gov scans" in printed
    assert f"account {A} is in both" in printed
    assert len(_combined_zips(root, "A1.zip", "A2.zip", "B.zip", "C gov.zip")) == 1


def test_differing_markings_are_asked(root, monkeypatch, capsys):
    _put(root, _scan(A, ["running"], marking=INTERNAL), "A")
    _put(root, _scan(B, ["running"], marking="COMPANY CONFIDENTIAL"), "B")
    _feed(monkeypatch, ["8", "", "", "2", "", "", "n"])           # marking list: 2 = the second, sorted
    assert main(["menu"]) == 0
    printed = capsys.readouterr().out
    assert "different handling markings" in printed
    assert shell_line(["--marking", "FOR INTERNAL USE ONLY"]).split(" ", 1)[1] in printed
    made = _combined_zips(root, "A.zip", "B.zip")[0]
    with zipfile.ZipFile(made) as z:
        data = [n for n in z.namelist() if n.endswith(scandata.SUFFIX)][0]
        res, _, _ = scandata.load(made)
    assert res.marking == INTERNAL and data


def test_back_at_pick_returns_to_folder_question(root, monkeypatch):
    _put(root, _scan(A, ["running"]), "A")
    _put(root, _scan(B, ["running"]), "B")
    prompts = _feed(monkeypatch, ["8", "", "b", "b", "q"])
    assert main(["menu"]) == 0
    assert sum(p.startswith("Folder with the scans") for p in prompts) == 2
    assert sum(p.startswith("Choose numbers") for p in prompts) == 1
    assert _combined_zips(root, "A.zip", "B.zip") == []


def test_cancel_at_confirm_writes_nothing(root, monkeypatch, capsys):
    _put(root, _scan(A, ["running"]), "A")
    _put(root, _scan(B, ["running"]), "B")
    _feed(monkeypatch, ["8", "", "", "", "n"])
    assert main(["menu"]) == 1
    assert "nothing was written" in capsys.readouterr().out
    assert _combined_zips(root, "A.zip", "B.zip") == []


def test_drill_down_covers_every_account(root, monkeypatch, capsys):
    _put(root, _scan(A, ["running", "stopped"]), "A")
    _put(root, _scan(B, ["stopped"]), "B")
    # combine (folder, pick, name, confirm), drill-down yes, then the export menu as in menu choice 6
    from cloudsitrep import export as ex
    answers = ["8", "", "", "", "", "", "1", ex.view_title("ec2_instances"), "3", "", "", ""]
    _feed(monkeypatch, answers)
    assert main(["menu"]) == 0
    printed = capsys.readouterr().out
    path = Path(printed.strip().splitlines()[-1])
    ws = load_workbook(path)["EC2 Instances"]
    rows = [[c.value for c in r] for r in ws.iter_rows()]
    hdr = next(i for i, r in enumerate(rows) if "InstanceId" in r)
    got = [dict(zip(rows[hdr], r)) for r in rows[hdr + 1:]]
    assert {r["Account"] for r in got} == {A, B} and {r["State"] for r in got} == {"stopped"}


def test_name_is_remembered(root, monkeypatch):
    _put(root, _scan(A, ["running"]), "A")
    _put(root, _scan(B, ["running"]), "B")
    _feed(monkeypatch, ["8", "", "", "Prod fleet", "", "n"])
    assert main(["menu"]) == 0
    from cloudsitrep.menu import load_settings
    assert load_settings()["combine_name"] == "Prod fleet"
