"""Sitrep history: what changed since the last run, and how long each patch has been missing.

One small JSON snapshot per account set and partition is kept in the history folder (default
<output>/.cloudsitrep-history, owner-only permissions), plus a one-line-per-run trend file. Nothing
in it is secret: finding keys, instance patch status, missing-patch first-seen dates and counts.

Patch Manager doesn't report when a patch first went missing, so "days missing" counts from the
first sitrep that saw it missing. The first run therefore shows 0 days for everything.

Data that couldn't be read is never taken for a fix. Where a source collector errored (or wasn't
run) for an account and region, the previous findings and patch first-seen dates there are carried
forward unchanged and reported as "not re-checked", not "resolved", so a throttled or denied region
neither closes findings nor resets patch aging.
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import date, timezone
from pathlib import Path

from .runner import ScanResult

VERSION = 1


def _key(res: ScanResult) -> str:
    accounts = sorted(res.accounts or [res.account])
    ident = "-".join(accounts) if len(accounts) <= 3 else hashlib.sha256(",".join(accounts).encode()).hexdigest()[:16]
    return f"{res.partition}-{ident}"


def patch_key(row: dict) -> str:
    return f"{row.get('Account', '')}|{row.get('InstanceId', '')}|{row.get('Title', '')}|{row.get('KBId', '')}"


def finding_key(f) -> str:
    return f"{f.account}|{f.check}|{f.resource}|{f.region}"


def _unread_pairs(res: ScanResult, key: str) -> set[tuple[str, str]]:
    return {(str(e.get("Account", res.account)), str(e.get("Region", ""))) for e in res.errors
            if e.get("Collector") == key and e.get("Severity") != "info"}


def unread(res: ScanResult, sources, account: str, region: str) -> bool:
    """True when any source collector wasn't run, or errored for this account and region (a global
    error, or an account-wide one, covers every region)."""
    ran = {c.key for c in res.collectors}
    for key in sources:
        if key not in ran:
            return True
        for acct, reg in _unread_pairs(res, key):
            if acct == str(account) and reg in (str(region), "global", ""):
                return True
    for e in res.errors:   # the whole account couldn't be reached (assume-role failure)
        if e.get("Collector") == "account-access" and str(e.get("Account")) == str(account):
            return True
    return False


def apply_history(res: ScanResult, folder: Path) -> None:
    """Load the previous snapshot and stamp first-seen dates on missing patches."""
    path = folder / f"{_key(res)}.json"
    prev = None
    if path.is_file():
        try:
            prev = json.loads(path.read_text(encoding="utf-8"))
            if prev.get("version") != VERSION:
                prev = None
        except (OSError, ValueError):
            prev = None
    today = res.started.astimezone(timezone.utc).date()
    seen = (prev or {}).get("patch_first_seen", {})
    prev_region = (prev or {}).get("patch_region", {})
    first_seen, region_of = {}, {}
    for r in res.rows.get("patch_details", []):
        if r.get("State") in ("Missing", "Failed"):
            k = patch_key(r)
            first = seen.get(k) or today.isoformat()
            first_seen[k] = first
            region_of[k] = r.get("Region", "")
            r["FirstSeenMissing"] = first
            r["DaysMissing"] = (today - date.fromisoformat(first)).days
    # patches we couldn't re-read this run keep their first-seen date (aging must not restart)
    observed = {(str(r.get("Account", "")), r.get("InstanceId")) for r in res.rows.get("patch_details", [])}
    carried = {}
    for k, first in seen.items():
        if k in first_seen:
            continue
        acct, iid = k.split("|")[:2]
        region = prev_region.get(k)
        if region is not None:
            keep = unread(res, ("patch_details",), acct, region)
        else:   # snapshot from before regions were recorded: keep it if the instance wasn't read at all
            keep = (acct, iid) not in observed and (unread(res, ("patch_details",), acct, "global") or any(
                a == acct for a, _ in _unread_pairs(res, "patch_details")))
        if keep:
            carried[k] = first
            if region is not None:
                region_of[k] = region
    res.extras["history"] = {"path": str(path), "previous": prev, "first_seen": {**carried, **first_seen},
                             "patch_region": region_of, "carried_patches": len(carried)}


UNKNOWN_STATUS = "Unknown (patch data unreadable)"


def changes(res: ScanResult, findings, status_rows: list[dict], summary: dict, checks=()) -> dict | None:
    """Differences from the previous sitrep (None when there is no history).

    A previous finding that is gone is "resolved" only when its check's source data was read this
    run for that account and region; otherwise it is "not re-checked" and carried forward."""
    h = res.extras.get("history")
    if not h:
        return None
    prev = h["previous"]
    current = {finding_key(f): f for f in findings}
    out = {"previous_taken": (prev or {}).get("taken", ""), "first_run": prev is None,
           "summary_prev": (prev or {}).get("summary", {}), "summary_now": summary,
           "new": [], "resolved": [], "not_rechecked": [], "status": []}
    h["carried_findings"] = []
    if prev is None:
        return out
    sources = {c.check: c.sources for c in checks}
    before = {f["key"]: f for f in prev.get("findings", [])}
    out["new"] = [f for k, f in current.items() if k not in before]
    for k, f in before.items():
        if k in current:
            continue
        src = sources.get(f.get("check"))
        if src is None or unread(res, src, f.get("account", ""), f.get("region", "")):
            out["not_rechecked"].append(f)      # unknown check or unread data: not evidence of a fix
        else:
            out["resolved"].append(f)
    h["carried_findings"] = out["not_rechecked"]
    old_status = prev.get("status", {})
    h["carried_status"] = {}
    for r in status_rows:
        k = f"{r.get('Account', '')}|{r['InstanceId']}"
        was = old_status.get(k)
        if was and r["PatchStatus"] == UNKNOWN_STATUS:
            h["carried_status"][k] = was        # unread now: keep the last known status
            continue
        if was and was != r["PatchStatus"]:
            out["status"].append({"InstanceId": r["InstanceId"], "Name": r.get("Name", ""),
                                  "Account": r.get("Account", ""), "Region": r.get("Region", ""),
                                  "Was": was, "Now": r["PatchStatus"]})
    return out


def first_seen_of(res: ScanResult, f) -> str:
    """The date this finding was first reported (today for a new one)."""
    h = res.extras.get("history") or {}
    if "_prev_by_key" not in h:          # built once per run, not once per finding
        h["_prev_by_key"] = {x["key"]: x for x in (h.get("previous") or {}).get("findings", [])}
    p = h["_prev_by_key"].get(finding_key(f))
    taken = res.started.astimezone(timezone.utc).date().isoformat()
    if p:
        return p.get("first_seen") or str(p.get("taken", ""))[:10] or str((h.get("previous") or {}).get("taken", ""))[:10] or taken
    return taken


def save(res: ScanResult, findings, status_rows: list[dict], summary: dict) -> Path | None:
    h = res.extras.get("history")
    if not h:
        return None
    path = Path(h["path"])
    snap = {
        "version": VERSION,
        "taken": res.started.astimezone(timezone.utc).isoformat(timespec="seconds"),
        "accounts": sorted(res.accounts or [res.account]),
        "summary": summary,
        "findings": [{"key": finding_key(f), "severity": f.severity, "category": f.category, "check": f.check,
                      "resource": str(f.resource), "name": f.name, "account": f.account, "region": f.region,
                      "detail": f.detail, "first_seen": first_seen_of(res, f)} for f in findings]
        + [dict(f, carried=True) for f in h.get("carried_findings", [])],
        "status": {**{f"{r.get('Account', '')}|{r['InstanceId']}": r["PatchStatus"] for r in status_rows},
                   **h.get("carried_status", {})},
        "patch_first_seen": h["first_seen"],
        "patch_region": h.get("patch_region", {}),
    }
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(snap, fh, default=str)
    os.replace(tmp, path)
    trend = path.with_name(path.stem + "-trend.jsonl")
    fd = os.open(trend, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"taken": snap["taken"], **summary}, default=str) + "\n")
    return path


def trend(res: ScanResult, last: int = 6) -> list[dict]:
    """Summary lines of the previous runs (oldest first), for the briefing's trend line."""
    h = res.extras.get("history")
    if not h:
        return []
    path = Path(h["path"])
    trend_file = path.with_name(path.stem + "-trend.jsonl")
    try:
        lines = trend_file.read_text(encoding="utf-8").splitlines()[-last:]
        return [json.loads(x) for x in lines if x.strip()]
    except (OSError, ValueError):
        return []
