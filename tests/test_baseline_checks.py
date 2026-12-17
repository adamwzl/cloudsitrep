"""Patch baseline quality checks: a frozen cutoff date, an approval delay past the SLA, a baseline that approves nothing."""
import datetime as dt

from cloudsitrep.checkdocs import reference_for
from cloudsitrep.opschecks import run_ops_checks
from cloudsitrep.patching import PATCH_SLA_DAYS
from cloudsitrep.registry import select
from cloudsitrep.runner import ScanResult
from cloudsitrep.tickets import command_for

NOW = dt.datetime(2026, 12, 17, 15, 0, tzinfo=dt.timezone.utc)
ACCT, REGION = "123456789012", "us-east-1"
CUT = f"Patch baseline approval cutoff over {PATCH_SLA_DAYS} days old"
DELAY = f"Patch baseline delays approval over {PATCH_SLA_DAYS} days"
NONE = "Patch baseline approves no patches"


def _bl(bid, rules, default=False, groups="", approved=0, readable=True, os_="WINDOWS"):
    return {"Account": ACCT, "Region": REGION, "BaselineId": bid, "BaselineName": f"name-{bid}",
            "OperatingSystem": os_, "Owner": "Custom", "DefaultForOS": default, "PatchGroups": groups,
            "ApprovalRules": "x", "ApprovedPatches": approved, "RejectedPatches": 0,
            "_readable": readable, "_rules": rules}


def _rule(days=None, until="", text="CLASSIFICATION=SecurityUpdates"):
    return {"text": text, "days": days, "until": until}


def _run(baselines, compliance=()):
    rows = {"patch_baselines": list(baselines), "patch_compliance": list(compliance)}
    res = ScanResult(ACCT, "aws", f"arn:aws:iam::{ACCT}:user/x", [REGION], started=NOW, finished=NOW, rows=rows,
                     collectors=select(["patch_baselines", "patch_compliance"]))
    findings, results = run_ops_checks(res)
    return findings, {r.check: r for r in results}


def _by(findings, check):
    return sorted(f.resource for f in findings if f.check == check)


def test_frozen_cutoff_is_high_only_past_the_sla():
    old = (NOW.date() - dt.timedelta(days=PATCH_SLA_DAYS + 1)).isoformat()
    recent = (NOW.date() - dt.timedelta(days=PATCH_SLA_DAYS)).isoformat()
    findings, results = _run([_bl("pb-old", [_rule(until=old)], default=True),
                              _bl("pb-new", [_rule(until=recent)], groups="prod")])
    assert _by(findings, CUT) == ["pb-old"]
    f = next(f for f in findings if f.check == CUT)
    assert f.severity == "High" and old in f.detail and "approved patches only" in f.detail
    assert results[CUT].checked == 2


def test_long_delay_is_medium():
    findings, _ = _run([_bl("pb-slow", [_rule(days=PATCH_SLA_DAYS + 1)], default=True),
                        _bl("pb-ok", [_rule(days=PATCH_SLA_DAYS)], default=True),
                        _bl("pb-zero", [_rule(days=0)], default=True)])
    assert _by(findings, DELAY) == ["pb-slow"]
    assert next(f for f in findings if f.check == DELAY).severity == "Medium"


def test_baseline_with_no_rules_and_no_approved_patches_approves_nothing():
    findings, _ = _run([_bl("pb-empty", [], default=True),
                        _bl("pb-list", [], default=True, approved=3)])
    assert _by(findings, NONE) == ["pb-empty"]
    assert next(f for f in findings if f.check == NONE).severity == "High"


def test_only_baselines_in_use_are_judged():
    old = "2025-01-01"
    findings, results = _run(
        [_bl("pb-unused", [_rule(until=old)]),                       # not default, no group, no instance
         _bl("pb-by-instance", [_rule(until=old)]),
         _bl("pb-unreadable", [], default=True, readable=False)],   # GetPatchBaseline denied: no verdict
        compliance=[{"Account": ACCT, "Region": REGION, "InstanceId": "i-1", "BaselineId": "pb-by-instance"}])
    assert _by(findings, CUT) == ["pb-by-instance"]
    assert _by(findings, NONE) == []
    assert results[CUT].checked == 1


def test_bad_cutoff_text_and_bool_days_are_ignored():
    findings, _ = _run([_bl("pb-x", [_rule(until="not-a-date"), _rule(days=True)], default=True)])
    assert not [f for f in findings if f.check in (CUT, DELAY, NONE)]


def test_each_check_links_to_the_baseline_docs_and_has_no_cli_fix():
    for check in (CUT, DELAY, NONE):
        assert reference_for(check).endswith("patch-manager-predefined-and-custom-patch-baselines.html")
        assert command_for(check, "Patch Baseline", ["pb-1"], REGION) == ""
