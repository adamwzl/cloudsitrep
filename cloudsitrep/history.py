"""Sitrep history: what changed since the last run, and how long each patch has been missing.

One small JSON snapshot per account set and partition is kept in the history folder (default
<output>/.cloudsitrep-history, owner-only permissions), plus a one-line-per-run trend file. Nothing
in it is secret: finding keys, instance patch status, missing-patch first-seen dates and counts.

Patch Manager doesn't report when a patch first went missing, so "days missing" counts from the
first sitrep that saw it missing. The first run therefore shows 0 days for everything.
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
    first_seen = {}
    for r in res.rows.get("patch_details", []):
        if r.get("State") in ("Missing", "Failed"):
            k = patch_key(r)
            first = seen.get(k) or today.isoformat()
            first_seen[k] = first
            r["FirstSeenMissing"] = first
            r["DaysMissing"] = (today - date.fromisoformat(first)).days
    res.extras["history"] = {"path": str(path), "previous": prev, "first_seen": first_seen}


def changes(res: ScanResult, findings, status_rows: list[dict], summary: dict) -> dict | None:
    """Differences from the previous sitrep (None when there is no history)."""
    h = res.extras.get("history")
    if not h:
        return None
    prev = h["previous"]
    current = {finding_key(f): f for f in findings}
    out = {"previous_taken": (prev or {}).get("taken", ""), "first_run": prev is None,
           "summary_prev": (prev or {}).get("summary", {}), "summary_now": summary,
           "new": [], "resolved": [], "status": []}
    if prev is None:
        return out
    before = {f["key"]: f for f in prev.get("findings", [])}
    out["new"] = [f for k, f in current.items() if k not in before]
    out["resolved"] = [f for k, f in before.items() if k not in current]
    old_status = prev.get("status", {})
    for r in status_rows:
        k = f"{r.get('Account', '')}|{r['InstanceId']}"
        was = old_status.get(k)
        if was and was != r["PatchStatus"]:
            out["status"].append({"InstanceId": r["InstanceId"], "Name": r.get("Name", ""),
                                  "Account": r.get("Account", ""), "Region": r.get("Region", ""),
                                  "Was": was, "Now": r["PatchStatus"]})
    return out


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
                      "detail": f.detail} for f in findings],
        "status": {f"{r.get('Account', '')}|{r['InstanceId']}": r["PatchStatus"] for r in status_rows},
        "patch_first_seen": h["first_seen"],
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
