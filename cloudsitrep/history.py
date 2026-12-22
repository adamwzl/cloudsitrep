"""Sitrep history: what changed since the last run, and how long each patch has been missing.

One small JSON snapshot per account set and partition is kept in the history folder (default
<output>/.cloudsitrep-history, owner-only permissions), plus a one-line-per-run trend file. Nothing
in it is secret: finding keys, instance patch status, missing-patch first-seen dates and counts.

Patch Manager doesn't report when a patch first went missing, so "days missing" counts from the
first sitrep that saw it missing. The first run therefore shows 0 days for everything.

Time to patch: a patch that was missing last run and is gone now counts as FIXED when its account and
region were read this run and its instance was read too (a terminated instance's patches are not fixes).
Days to fix = this run's date - the date the patch was first seen missing, so it counts from the first run
that saw the patch missing, not from when Patch Manager first flagged it. Fixed patches are kept for
FIXED_KEEP_DAYS (365) in the snapshot ("patch_fixed"), with their severity ("patch_meta"). The first run has
no fixes. Snapshots from before this feature have neither key: they read as an empty list.

Data that couldn't be read is never taken for a fix. Where a source collector errored (or wasn't
run) for an account and region, the previous findings and patch first-seen dates there are carried
forward unchanged and reported as "not re-checked", not "resolved", so a throttled or denied region
neither closes findings nor resets patch aging.

IP history: every IP address seen on an EC2 instance is kept for one year (IP_HISTORY_DAYS) with the
instance and the first and last date seen, so an address a vulnerability scanner reported can be traced to
the instance that held it, even after the address moved or the instance was terminated. AWS lists no past
addresses, so this is the only record. It starts with the first run that has it; an instance that couldn't
be read in a run keeps its entries as "Not re-checked".
"""
from __future__ import annotations

import hashlib
import json
import math
import os
from datetime import date, timedelta, timezone
from pathlib import Path

from .runner import ScanResult
from .util import file_part, inside, join, own_only

VERSION = 1
FIXED_KEEP_DAYS = 365      # fixed patches are kept this long for the time-to-patch figures
IP_HISTORY_DAYS = 365      # an IP address last seen longer ago than this is dropped from the IP history
CURRENT, NOT_CURRENT, GONE, NOT_RECHECKED = "Current", "Not current", "Instance gone", "Not re-checked"


def _key(res: ScanResult) -> str:
    accounts = sorted(res.accounts or [res.account])
    ident = "-".join(accounts) if len(accounts) <= 3 else hashlib.sha256(",".join(accounts).encode()).hexdigest()[:16]
    return file_part(f"{res.partition}-{ident}")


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


def ip_key(account, region, instance_id, ip) -> str:
    return f"{account}|{region}|{instance_id}|{ip}"


def merge_ip_history(res: ScanResult, previous: list, today: date) -> list:
    """The previous IP entries plus this run's: [{ip, type, instance_id, name, account, region, vpc_id,
    first_seen, last_seen, state, status}]. Entries not seen for IP_HISTORY_DAYS are dropped."""
    now = today.isoformat()
    merged: dict = {}
    for e in previous or []:
        if isinstance(e, dict) and all(e.get(k) for k in ("ip", "instance_id", "last_seen")):
            merged[ip_key(e.get("account", ""), e.get("region", ""), e["instance_id"], e["ip"])] = dict(e)
    rows = res.rows.get("ec2_instances", [])
    present = {f"{r.get('Account', '')}|{r.get('InstanceId', '')}" for r in rows}
    scanned = set(res.regions or [])
    seen = set()
    for r in rows:
        for x in r.get("_ips") or []:
            k = ip_key(r.get("Account", ""), r.get("Region", ""), r.get("InstanceId", ""), x["ip"])
            old = merged.get(k, {})
            merged[k] = {"ip": x["ip"], "type": x["type"], "instance_id": r.get("InstanceId", ""),
                         "name": r.get("Name") or "", "account": r.get("Account", ""), "region": r.get("Region", ""),
                         "vpc_id": r.get("VpcId") or "", "first_seen": old.get("first_seen") or now,
                         "last_seen": now, "state": r.get("State") or "", "status": CURRENT}
            seen.add(k)
    cutoff = (today - timedelta(days=IP_HISTORY_DAYS)).isoformat()
    for k in list(merged):
        e = merged[k]
        if k in seen:
            continue
        if str(e.get("last_seen", "")) < cutoff:
            del merged[k]
        elif (unread(res, ("ec2_instances",), e.get("account", ""), e.get("region", ""))
              or e.get("region") not in scanned):
            e["status"] = NOT_RECHECKED          # not read or not scanned: no evidence the address moved
        elif f"{e.get('account', '')}|{e['instance_id']}" not in present:
            e["status"] = GONE
        else:
            e["status"] = NOT_CURRENT
    return list(merged.values())


def last_known_ips(entries: list) -> dict:
    """(account, instance id) -> "ADDRESS (TYPE, last seen DATE)" for the addresses it no longer holds,
    most recently seen first."""
    by: dict = {}
    for e in entries:
        if e.get("status") != CURRENT:
            by.setdefault((str(e.get("account", "")), e["instance_id"]), []).append(e)
    return {k: join(f"{e['ip']} ({e.get('type', '')}, last seen {e['last_seen']})"
                    for e in sorted(v, key=lambda e: e["last_seen"], reverse=True)) for k, v in by.items()}


def _day(v, size=10) -> bool:
    try:
        date.fromisoformat(v[:size])
        return True
    except (TypeError, ValueError):
        return False


def _well_formed(prev) -> bool:
    """Is this the shape save() writes? A missing part or an empty value is fine (older releases wrote fewer, and
    one odd finding must not cost the whole history); a wrong type isn't."""
    def mapping(v):
        return isinstance(v, dict) and all(isinstance(x, (str, type(None))) for x in v.values())

    def texts(e, *need):
        return isinstance(e, dict) and all(isinstance(e.get(k), str) for k in need)
    if not isinstance(prev, dict):
        return False
    part = lambda key, kind: prev.get(key, kind())    # noqa: E731
    seen, findings, ips = part("patch_first_seen", dict), part("findings", list), part("ip_history", list)
    summary = part("summary", dict)
    return (mapping(seen) and all("|" in k and _day(v, None) for k, v in seen.items())
            and all(mapping(part(k, dict)) for k in ("patch_region", "patch_meta", "status"))
            and isinstance(part("taken", str), str)
            and isinstance(summary, dict)        # every figure but the status is compared as a number
            and all(k == "status" or v is None or isinstance(v, (int, float)) for k, v in summary.items())
            and isinstance(part("patch_fixed", list), list)
            and isinstance(findings, list)
            and all(texts(f, "key", "check", "severity") and all(isinstance(f.get(k), (str, type(None)))
                                                                 for k in ("resource", "region"))
                    and all(not f.get(k) or _day(f[k]) for k in ("first_seen", "taken")) for f in findings)
            and isinstance(ips, list)
            and all(isinstance(e, dict) and all(v is None or isinstance(v, str) for v in e.values()) for e in ips))


def apply_history(res: ScanResult, folder: Path) -> None:
    """Load the previous snapshot and stamp first-seen dates on missing patches."""
    path = inside(folder, folder / f"{_key(res)}.json")
    prev = None
    if path.is_file():
        try:
            prev = json.loads(path.read_text(encoding="utf-8"))
            if not _well_formed(prev) or prev.get("version") != VERSION:
                prev = None
        except (OSError, ValueError, RecursionError, MemoryError):
            prev = None
    today = res.started.astimezone(timezone.utc).date()
    seen = (prev or {}).get("patch_first_seen", {})
    prev_region = (prev or {}).get("patch_region", {})
    first_seen, region_of = {}, {}
    for r in res.rows.get("patch_details", []):
        if r.get("State") in ("Missing", "Failed"):
            k = patch_key(r)
            # a row from a saved scan (combine) already carries the date its own history found
            first = seen.get(k) or r.get("FirstSeenMissing") or today.isoformat()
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
    # severity of each patch still missing (for the time-to-patch buckets); carried patches keep theirs
    prev_meta = (prev or {}).get("patch_meta") or {}
    meta = {k: prev_meta[k] for k in carried if k in prev_meta}
    for r in res.rows.get("patch_details", []):
        if r.get("State") in ("Missing", "Failed"):
            meta[patch_key(r)] = str(r.get("Severity") or r.get("Classification") or "Unspecified")
    # fixed: missing last run, gone now, region read (not carried) and the same instance's patch list read this
    # run. Only patch_details counts as "read": patch_compliance also lists instances Systems Manager has lost,
    # whose patches would otherwise look fixed.
    read_now = observed
    cutoff = (today - timedelta(days=FIXED_KEEP_DAYS)).isoformat()
    fixed_list = [e for e in (prev or {}).get("patch_fixed") or []
                  if isinstance(e, dict) and str(e.get("fixed", "")) >= cutoff]
    for k, first in seen.items():
        if k in first_seen or k in carried:
            continue
        acct, iid = k.split("|")[:2]
        if (acct, iid) not in read_now:
            continue
        try:
            days = (today - date.fromisoformat(str(first)[:10])).days
        except ValueError:
            continue
        fixed_list.append({"key": k, "severity": str(prev_meta.get(k) or "Unspecified"), "first_seen": first,
                           "fixed": today.isoformat(), "days": max(0, days)})
    ips = merge_ip_history(res, (prev or {}).get("ip_history", []), today)
    known = last_known_ips(ips)
    for r in res.rows.get("ec2_instances", []):
        r["LastKnownIps"] = known.get((str(r.get("Account", "")), r.get("InstanceId", "")), "")
    res.extras["history"] = {"path": str(path), "previous": prev, "first_seen": {**carried, **first_seen},
                             "patch_region": region_of, "carried_patches": len(carried), "ip_history": ips,
                             "patch_meta": meta, "patch_fixed": fixed_list}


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
        "patch_meta": h.get("patch_meta", {}),
        "patch_fixed": h.get("patch_fixed", []),
        "ip_history": [{k: v for k, v in e.items() if k != "status"} for e in h.get("ip_history", [])],
    }
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    own_only(fd)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(snap, fh, default=str)
    os.replace(tmp, path)
    trend = path.with_name(path.stem + "-trend.jsonl")
    fd = os.open(trend, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    own_only(fd)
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
        out = [json.loads(x) for x in lines if x.strip()]
    except (OSError, ValueError, RecursionError, MemoryError):
        return []
    return [t for t in out if isinstance(t, dict) and isinstance(t.get("taken"), str)
            and isinstance(t.get("compliance_pct"), (int, float, type(None)))]


TTP_BUCKETS = ("Critical", "Important/High", "Medium/Moderate", "Low", "Unspecified")
_BUCKET_OF = {"critical": "Critical", "important": "Important/High", "high": "Important/High",
              "medium": "Medium/Moderate", "moderate": "Medium/Moderate", "low": "Low"}


def _percentile(values: list, pct: int):
    """Nearest-rank percentile (no interpolation); None for an empty list."""
    if not values:
        return None
    v = sorted(values)
    return v[max(1, math.ceil(pct / 100 * len(v))) - 1]


def _median(values: list):
    """Median (the mean of the two middle values for an even count, shown to one decimal)."""
    if not values:
        return None
    v = sorted(values)
    n = len(v)
    m = v[n // 2] if n % 2 else (v[n // 2 - 1] + v[n // 2]) / 2
    return int(m) if float(m).is_integer() else round(m, 1)


def time_to_patch(res: ScanResult, window_days: int = 90) -> dict:
    """How long patches stayed missing, for fixes whose fixed date is within the last `window_days`
    (this run's included): {"count", "median", "p90", "by_severity": {bucket: {count, median, p90}}}.
    Days count from the first run that saw the patch missing. Patch Manager severities are grouped as
    Critical; Important and High; Medium and Moderate; Low; anything else is Unspecified. Percentiles are
    nearest-rank. Without history (or without fixes) count is 0 and median/p90 are None."""
    h = res.extras.get("history") or {}
    today = res.started.astimezone(timezone.utc).date()
    cutoff = (today - timedelta(days=window_days)).isoformat()
    groups: dict = {b: [] for b in TTP_BUCKETS}
    every = []
    for e in h.get("patch_fixed") or []:
        if str(e.get("fixed", "")) < cutoff or not isinstance(e.get("days"), int):
            continue
        groups[_BUCKET_OF.get(str(e.get("severity", "")).strip().lower(), "Unspecified")].append(e["days"])
        every.append(e["days"])
    stat = lambda v: {"count": len(v), "median": _median(v), "p90": _percentile(v, 90)}   # noqa: E731
    return {**stat(every), "window_days": window_days, "by_severity": {b: stat(v) for b, v in groups.items()}}


GONE_STATE = "terminated or no longer listed"
IP_COLUMNS = ["IpAddress", "Type", "Status", "InstanceId", "Name", "State", "Account", "Region", "VpcId",
              "FirstSeen", "LastSeen"]


def _ip_sort_key(ip: str):
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
        return (0 if a.version == 4 else 1, int(a), ip)
    except ValueError:
        return (2, 0, ip)


def ip_history_rows(res: ScanResult) -> list:
    """Rows of the IP Address History sheet: one per address and instance, by address, newest first.
    From the run history when it is on; otherwise from the current EC2 instances alone."""
    h = res.extras.get("history") or {}
    if "ip_history" in h:
        entries = h["ip_history"]
    else:
        today = res.started.astimezone(timezone.utc).date().isoformat()
        entries = [{"ip": x["ip"], "type": x["type"], "instance_id": r.get("InstanceId", ""), "name": r.get("Name") or "",
                    "account": r.get("Account", ""), "region": r.get("Region", ""), "vpc_id": r.get("VpcId") or "",
                    "first_seen": today, "last_seen": today, "state": r.get("State") or "", "status": CURRENT}
                   for r in res.rows.get("ec2_instances", []) for x in r.get("_ips") or []]
    rows = [{"IpAddress": e["ip"], "Type": e.get("type", ""), "Status": e.get("status", CURRENT),
             "InstanceId": e["instance_id"], "Name": e.get("name", ""),
             "State": GONE_STATE if e.get("status") == GONE else e.get("state", ""),
             "Account": e.get("account", ""), "Region": e.get("region", ""), "VpcId": e.get("vpc_id", ""),
             "FirstSeen": e.get("first_seen", ""), "LastSeen": e.get("last_seen", "")} for e in entries]
    rows.sort(key=lambda r: r["LastSeen"], reverse=True)
    rows.sort(key=lambda r: _ip_sort_key(r["IpAddress"]))
    return rows
