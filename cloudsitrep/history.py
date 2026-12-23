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

Older input: a combine can include an account scanned before the scan its saved history came from
("taken_by_account"). The saved history is then the newer truth for that account: the older scan closes
nothing, changes no status and is not saved over it.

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
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from .coverage import of as coverage_of, observed_at, requested_accounts, scan_day, was_read
from .runner import ScanResult
from .util import file_part, inside, join, own_only

VERSION = 1
FIXED_KEEP_DAYS = 365      # fixed patches are kept this long for the time-to-patch figures
IP_HISTORY_DAYS = 365      # an IP address last seen longer ago than this is dropped from the IP history
CURRENT, NOT_CURRENT, GONE, NOT_RECHECKED = "Current", "Not current", "Instance gone", "Not re-checked"


def _key(res: ScanResult, accounts=None) -> str:
    # every account asked for, so one that can't be reached today doesn't start a new history
    accounts = sorted(accounts or requested_accounts(res))
    ident = "-".join(accounts) if len(accounts) <= 3 else hashlib.sha256(",".join(accounts).encode()).hexdigest()[:16]
    return file_part(f"{res.partition}-{ident}")


def patch_key(row: dict) -> str:
    # the Region goes at the end: keys saved before it was part of them are the same without it
    key = f"{row.get('Account', '')}|{row.get('InstanceId', '')}|{row.get('Title', '')}|{row.get('KBId', '')}"
    return f"{key}|{row['Region']}" if row.get("Region") else key


def status_key(row: dict) -> str:
    return f"{row.get('Account', '')}|{row.get('InstanceId', '')}|{row.get('Region', '')}"


def finding_key(f) -> str:
    return f"{f.account}|{f.check}|{f.resource}|{f.region}"


def _by_identity(entries: list) -> dict:
    """Saved findings by (key, resource type): two types can share a key. Snapshots from before the type was
    stored have "" there, which matches any type."""
    return {(x["key"], x.get("resource_type") or ""): x for x in entries}


def unread(res: ScanResult, sources, account: str, region: str) -> bool:
    """True unless every source collector was read in full for this account and region (coverage.py)."""
    return not was_read(res, sources, account, region)


def ip_key(account, region, instance_id, ip) -> str:
    return f"{account}|{region}|{instance_id}|{ip}"


def merge_ip_history(res: ScanResult, previous: list, today: date, stale=()) -> list:
    """The previous IP entries plus this run's: [{ip, type, instance_id, name, account, region, vpc_id,
    first_seen, last_seen, state, status}]. Entries not seen for IP_HISTORY_DAYS are dropped."""
    merged: dict = {}
    for e in previous or []:
        if isinstance(e, dict) and all(e.get(k) for k in ("ip", "instance_id", "last_seen")):
            merged[ip_key(e.get("account", ""), e.get("region", ""), e["instance_id"], e["ip"])] = dict(e)
    rows = res.rows.get("ec2_instances", [])
    present = {(str(r.get("Account", "")), r.get("Region", ""), r.get("InstanceId", "")) for r in rows}
    scanned = set(res.regions or [])
    seen = set()
    for r in rows:
        for x in r.get("_ips") or []:
            k = ip_key(r.get("Account", ""), r.get("Region", ""), r.get("InstanceId", ""), x["ip"])
            old = merged.get(k, {})
            now = scan_day(res, r.get("Account")).isoformat()
            seen.add(k)
            if old and str(r.get("Account", "")) in stale:     # the saved entry is newer than this scan
                merged[k] = {**old, "status": CURRENT}
                continue
            merged[k] = {"ip": x["ip"], "type": x["type"], "instance_id": r.get("InstanceId", ""),
                         "name": r.get("Name") or "", "account": r.get("Account", ""), "region": r.get("Region", ""),
                         "vpc_id": r.get("VpcId") or "", "first_seen": old.get("first_seen") or now,
                         "last_seen": now, "state": r.get("State") or "", "status": CURRENT}
    cutoff = (today - timedelta(days=IP_HISTORY_DAYS)).isoformat()
    for k in list(merged):
        e = merged[k]
        if k in seen:
            continue
        if str(e.get("last_seen", "")) < cutoff:
            del merged[k]
        elif (str(e.get("account", "")) in stale
              or unread(res, ("ec2_instances",), e.get("account", ""), e.get("region", ""))
              or e.get("region") not in scanned):
            e["status"] = NOT_RECHECKED          # not read, not scanned or older data: no evidence it moved
        elif (str(e.get("account", "")), e.get("region", ""), e["instance_id"]) not in present:
            e["status"] = GONE
        else:
            e["status"] = NOT_CURRENT
    return list(merged.values())


def last_known_ips(entries: list) -> dict:
    """(account, Region, instance id) -> "ADDRESS (TYPE, last seen DATE)" for the addresses it no longer holds,
    most recently seen first."""
    by: dict = {}
    for e in entries:
        if e.get("status") != CURRENT:
            by.setdefault((str(e.get("account", "")), e.get("region", ""), e["instance_id"]), []).append(e)
    return {k: join(f"{e['ip']} ({e.get('type', '')}, last seen {e['last_seen']})"
                    for e in sorted(v, key=lambda e: e["last_seen"], reverse=True)) for k, v in by.items()}


def _day(v, size=10) -> bool:
    try:
        date.fromisoformat(v[:size])
        return True
    except (TypeError, ValueError):
        return False


def _well_formed(prev) -> bool:
    """Is this the shape save() writes? Every release wrote "taken" and "findings", so a file without them is not a
    snapshot. Any other missing part or an empty value is fine (older releases wrote fewer, and one odd finding
    must not cost the whole history); a wrong type isn't."""
    def mapping(v):
        return isinstance(v, dict) and all(isinstance(x, (str, type(None))) for x in v.values())

    def texts(e, *need):
        return isinstance(e, dict) and all(isinstance(e.get(k), str) for k in need)
    if not isinstance(prev, dict) or not isinstance(prev.get("taken"), str) or "findings" not in prev:
        return False
    part = lambda key, kind: prev.get(key, kind())    # noqa: E731
    seen, findings, ips = part("patch_first_seen", dict), part("findings", list), part("ip_history", list)
    summary = part("summary", dict)
    return (mapping(seen) and all("|" in k and _day(v, None) for k, v in seen.items())
            and all(mapping(part(k, dict)) for k in ("patch_region", "patch_meta", "status"))
            and isinstance(part("accounts", list), list) and all(isinstance(a, str) for a in part("accounts", list))
            and mapping(part("taken_by_account", dict))
            and all(v is None or _day(v) for v in part("taken_by_account", dict).values())
            and isinstance(summary, dict)        # every figure but the status is compared as a number
            and all(k == "status" or v is None or isinstance(v, (int, float)) for k, v in summary.items())
            and isinstance(part("patch_fixed", list), list)
            and isinstance(findings, list)
            and all(texts(f, "key", "check", "severity") and all(isinstance(f.get(k), (str, type(None)))
                                                                 for k in ("resource", "region", "resource_type"))
                    and all(not f.get(k) or _day(f[k]) for k in ("first_seen", "taken")) for f in findings)
            and isinstance(ips, list)
            and all(isinstance(e, dict) and all(v is None or isinstance(v, str) for v in e.values()) for e in ips))


def _load(res: ScanResult, path: Path) -> tuple[dict | None, bool]:
    """(snapshot, safe to write over it). One that can't be used is set aside, never overwritten, and reported:
    it holds the only record of when each patch was first seen."""
    if not path.is_file():
        return None, True
    try:
        prev = json.loads(path.read_text(encoding="utf-8"))
        if _well_formed(prev) and prev.get("version") == VERSION:
            return prev, True
        why = "not in a shape this version reads"
    except (OSError, ValueError, RecursionError, MemoryError) as exc:
        why = f"unreadable ({type(exc).__name__})"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    aside, n = path.with_name(f"{path.stem}.damaged-{stamp}.json"), 2
    while aside.exists():
        aside, n = path.with_name(f"{path.stem}.damaged-{stamp}-{n}.json"), n + 1
    try:
        os.rename(path, aside)
        kept, safe = f"It was kept as {aside.name}", True
    except OSError:
        kept, safe = "It was left in place, and this run's history is not saved", False
    res.errors.append({"Account": str((res.accounts or [res.account])[0]), "Collector": "history",
                       "Region": "global", "Severity": "partial", "Code": "HistoryDamaged",
                       "Message": f"history file {path.name} is {why}, so changes and patch ages start over. {kept}."})
    return None, safe


def _stamp(value) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).replace(microsecond=0)


def _times(res: ScanResult, prev: dict | None) -> tuple[dict, list]:
    """(account -> when the history's data for it was taken, accounts this run scanned before that)."""
    saved = (prev or {}).get("taken_by_account")
    if saved is None:          # snapshots from before the per-account times
        saved = {a: prev.get("taken") for a in prev.get("accounts") or []} if prev else {}
    times = {str(a): t for a, t in saved.items() if _stamp(t)}
    stale = []
    cov = coverage_of(res)
    for account in requested_accounts(res):
        if not cov.get(account, {}).get("read"):
            continue                                  # not reached: the saved time stays
        now, then = observed_at(res, account).replace(microsecond=0), _stamp(times.get(account))
        if then and now < then:
            stale.append(account)
        else:
            times[account] = now.isoformat(timespec="seconds")
    return times, stale


def _with_regions(res: ScanResult, seen: dict, regions: dict, meta: dict) -> tuple[dict, dict, dict]:
    """The saved patch dates, Regions and severities under today's keys (see patch_key). A key saved before the
    Region was part of it gets its saved Region; with none saved, the Region of the one current instance it can be."""
    here: dict = {}
    for r in res.rows.get("patch_details", []) + res.rows.get("ec2_instances", []):
        here.setdefault((str(r.get("Account", "")), r.get("InstanceId")), set()).add(r.get("Region", ""))
    out_seen, out_regions, out_meta = {}, {}, {}
    for k, first in seen.items():
        region, new = regions.get(k), k
        if not (region and k.count("|") >= 4 and k.endswith(f"|{region}")):
            if region is None:
                found = here.get(tuple(k.split("|")[:2]), set())
                region = next(iter(found)) if len(found) == 1 else None
            if region:
                new = f"{k}|{region}"
        out_seen[new] = min(str(first), str(out_seen.get(new, first)))
        if region is not None:
            out_regions[new] = region
        if k in meta:
            out_meta[new] = meta[k]
    return out_seen, out_regions, out_meta


def _regions_on_record(res: ScanResult, prev: dict) -> dict:
    """(account, instance ID) -> the Regions anything saved or current places the instance in."""
    out: dict = {}

    def note(account, instance_id, region):
        if region:
            out.setdefault((str(account), str(instance_id)), set()).add(str(region))
    for k, region in (prev.get("patch_region") or {}).items():
        note(*k.split("|")[:2], region)
    for e in prev.get("ip_history") or []:
        note(e.get("account", ""), e.get("instance_id", ""), e.get("region"))
    for f in prev.get("findings") or []:
        note(f["key"].split("|")[0], f.get("resource"), f.get("region"))
    for r in res.rows.get("ec2_instances", []):
        note(r.get("Account", ""), r.get("InstanceId"), r.get("Region"))
    return out


def apply_history(res: ScanResult, folder: Path) -> None:
    """Load the previous snapshot and stamp first-seen dates on missing patches."""
    path = inside(folder, folder / f"{_key(res)}.json")
    old_path = inside(folder, folder / f"{_key(res, res.accounts or [res.account])}.json")
    old_trend = None
    if path.is_file() or old_path == path:
        prev, safe = _load(res, path)
    else:           # an account couldn't be reached and history was kept under the reachable ones: read it once
        prev, safe = _load(res, old_path)[0], True
        old_trend = str(old_path.with_name(old_path.stem + "-trend.jsonl"))
    today = res.started.astimezone(timezone.utc).date()
    times, stale = _times(res, prev)
    raw_seen = (prev or {}).get("patch_first_seen", {})
    raw_region = (prev or {}).get("patch_region", {})
    raw_meta = (prev or {}).get("patch_meta") or {}
    seen, prev_region, prev_meta = _with_regions(res, raw_seen, raw_region, raw_meta)
    first_seen, region_of = {}, {}
    for r in res.rows.get("patch_details", []):
        if r.get("State") in ("Missing", "Failed"):
            k = patch_key(r)
            # a row from a saved scan (combine) already carries the date its own history found
            day = scan_day(res, r.get("Account"))
            first = seen.get(k) or r.get("FirstSeenMissing") or day.isoformat()
            first_seen[k] = first
            region_of[k] = r.get("Region", "")
            r["FirstSeenMissing"] = first
            r["DaysMissing"] = max(0, (day - date.fromisoformat(first)).days)
    # patches we couldn't re-read this run keep their first-seen date (aging must not restart)
    observed = {(str(r.get("Account", "")), r.get("Region", ""), r.get("InstanceId"))
                for r in res.rows.get("patch_details", [])}
    observed_ids = {(account, iid) for account, _, iid in observed}
    on_record = _regions_on_record(res, prev or {})
    carried = {}
    for k, first in seen.items():
        if k in first_seen:
            continue
        acct, iid = k.split("|")[:2]
        region = prev_region.get(k)
        if region is not None:
            keep = unread(res, ("patch_details",), acct, region)
        else:   # snapshot from before regions were recorded: drop it only when this instance's patches were read,
            found = on_record.get((acct, iid))        # or every Region it is known in was
            keep = (acct, iid) not in observed_ids and (
                not found or any(unread(res, ("patch_details",), acct, x) for x in found))
        if keep:
            carried[k] = first
            if region is not None:
                region_of[k] = region
    # severity of each patch still missing (for the time-to-patch buckets); carried patches keep theirs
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
        region = prev_region.get(k)
        if acct in stale or not ((acct, region, iid) in read_now if region is not None else (acct, iid) in observed_ids):
            continue
        day = scan_day(res, acct)
        try:
            days = (day - date.fromisoformat(str(first)[:10])).days
        except ValueError:
            continue
        fixed_list.append({"key": k, "severity": str(prev_meta.get(k) or "Unspecified"), "first_seen": first,
                           "fixed": day.isoformat(), "days": max(0, days)})
    first_seen = {**carried, **first_seen}
    if stale:       # the saved patch dates of these accounts are newer than this scan: keep them exactly
        for new, old in ((first_seen, raw_seen), (region_of, raw_region), (meta, raw_meta)):
            for k in [k for k in new if k.split("|")[0] in stale]:
                del new[k]
            new.update({k: v for k, v in old.items() if k.split("|")[0] in stale})
    ips = merge_ip_history(res, (prev or {}).get("ip_history", []), today, stale)
    known = last_known_ips(ips)
    for r in res.rows.get("ec2_instances", []):
        r["LastKnownIps"] = known.get((str(r.get("Account", "")), r.get("Region", ""), r.get("InstanceId", "")), "")
    res.extras["history"] = {"path": str(path), "previous": prev, "save": safe, "old_trend": old_trend, "first_seen": first_seen,
                             "taken_by_account": times, "stale": stale,
                             "patch_region": region_of, "carried_patches": len(carried), "ip_history": ips,
                             "patch_meta": meta, "patch_fixed": fixed_list}
    for account in stale:
        res.errors.append({"Account": account, "Collector": "history", "Region": "global", "Severity": "info",
                           "Code": "OlderThanHistory",
                           "Message": "This scan is older than the saved history for the account, so it closed nothing "
                                      "and changed no saved status or patch date."})


UNKNOWN_STATUS = "Unknown (patch data unreadable)"


def changes(res: ScanResult, findings, status_rows: list[dict], summary: dict, checks=()) -> dict | None:
    """Differences from the previous sitrep (None when there is no history).

    A previous finding that is gone is "resolved" only when its check's source data was read this
    run for that account and region; otherwise it is "not re-checked" and carried forward. An account
    scanned before its saved history (apply_history's "stale") has nothing new, resolved or changed."""
    from .opschecks import PUBLIC_CHECK, PUBLIC_SOURCES
    h = res.extras.get("history")
    if not h:
        return None
    prev = h["previous"]
    current = {(finding_key(f), f.resource_type): f for f in findings}
    keys = {k for k, _ in current}
    out = {"previous_taken": (prev or {}).get("taken", ""), "first_run": prev is None,
           "summary_prev": (prev or {}).get("summary", {}), "summary_now": summary,
           "new": [], "resolved": [], "not_rechecked": [], "status": []}
    h["carried_findings"] = []
    if prev is None:
        return out
    # a check that couldn't run at all (a damaged reference table) is no evidence that anything was fixed;
    # data missing for one account or Region is judged per finding by unread()
    sources = {c.check: c.sources for c in checks
               if not c.not_checked or c.not_checked.startswith(("source data incomplete", "not read: left out"))}
    before = _by_identity(prev.get("findings", []))
    stale = set(h.get("stale") or ())
    out["new"] = [f for (k, t), f in current.items()
                  if (k, t) not in before and (k, "") not in before and f.account not in stale]
    for (k, t), f in before.items():
        if (k, t) in current or (not t and k in keys):
            continue
        src = sources.get(f.get("check"))
        own = f.get("inputs")               # what this finding in particular was built from
        if f.get("check") == PUBLIC_CHECK and t in PUBLIC_SOURCES:
            own = [PUBLIC_SOURCES[t]]       # up to 0.36.0 the saved inputs left out three of the collectors
        if src is not None and isinstance(own, list) and own and all(isinstance(s, str) for s in own):
            src = own
        if f.get("account") in stale or src is None or unread(res, src, f.get("account", ""), f.get("region", "")):
            out["not_rechecked"].append(f)      # unknown check or unread data: not evidence of a fix
        else:
            out["resolved"].append(f)
    h["carried_findings"] = out["not_rechecked"]
    old_status = _saved_status(res, prev, status_rows)
    for r in status_rows:
        k = status_key(r)
        was = old_status.get(k)
        if str(r.get("Account", "")) in stale:
            continue
        if was and was != r["PatchStatus"] and r["PatchStatus"] != UNKNOWN_STATUS:
            out["status"].append({"InstanceId": r["InstanceId"], "Name": r.get("Name", ""),
                                  "Account": r.get("Account", ""), "Region": r.get("Region", ""),
                                  "Was": was, "Now": r["PatchStatus"]})
    return out


def _saved_status(res: ScanResult, prev: dict, status_rows: list[dict]) -> dict:
    """The saved patch statuses under status_key. A key saved without a Region takes the Region of the one current
    row with that account and instance, else any Region the history places the instance in."""
    here: dict = {}
    for r in status_rows:
        here.setdefault((str(r.get("Account", "")), str(r["InstanceId"])), set()).add(str(r.get("Region", "")))
    on_record = _regions_on_record(res, prev)
    out, without = {}, []
    for k, v in (prev.get("status") or {}).items():
        parts = k.split("|")
        if len(parts) > 2 and parts[2]:
            out[k] = v
        else:
            without.append((parts[0], parts[1] if len(parts) > 1 else "", v))
    for account, iid, v in without:
        now = here.get((account, iid), set())
        if len(now) > 1:
            continue                    # can't tell which one it was: each is saved under its own key now
        for region in now or on_record.get((account, iid)) or {""}:
            out.setdefault(f"{account}|{iid}|{region}", v)
    return out


def _status_to_save(res: ScanResult, h: dict, status_rows: list[dict]) -> dict:
    """This run's statuses, plus each saved one that nothing read here disproves."""
    prev = h.get("previous") or {}
    stale = set(h.get("stale") or ())
    old = _saved_status(res, prev, status_rows)
    out = {}
    for r in status_rows:
        out[status_key(r)] = r["PatchStatus"]
        if r["PatchStatus"] == UNKNOWN_STATUS and status_key(r) in old:
            out[status_key(r)] = old[status_key(r)]         # unread now: keep the last known status
    for k, v in old.items():
        account, _, region = (k.split("|") + ["", ""])[:3]
        if k not in out and not (region and all(was_read(res, (c,), account, region)
                                                 for c in ("patch_compliance", "ec2_instances"))):
            out[k] = v
    if stale:                  # an older scan: the saved statuses stand
        out = {k: v for k, v in out.items() if k.split("|")[0] not in stale}
        out.update({k: v for k, v in (prev.get("status") or {}).items() if k.split("|")[0] in stale})
    return out


def first_seen_of(res: ScanResult, f) -> str:
    """The date this finding was first reported (today for a new one)."""
    h = res.extras.get("history") or {}
    if "_prev_by_key" not in h:          # built once per run, not once per finding
        h["_prev_by_key"] = _by_identity((h.get("previous") or {}).get("findings", []))
    by, k = h["_prev_by_key"], finding_key(f)
    p = by.get((k, f.resource_type)) or by.get((k, ""))
    taken = scan_day(res, f.account).isoformat()
    if p:
        return p.get("first_seen") or str(p.get("taken", ""))[:10] or str((h.get("previous") or {}).get("taken", ""))[:10] or taken
    return taken


def save(res: ScanResult, findings, status_rows: list[dict], summary: dict) -> Path | None:
    h = res.extras.get("history")
    if not h or not h.get("save", True):
        return None
    path = Path(h["path"])
    stale = set(h.get("stale") or ())          # for these accounts the saved findings are kept, not this run's
    kept = [f for f in h.get("carried_findings", []) if f.get("account") not in stale]
    older = [f for f in (h.get("previous") or {}).get("findings", []) if f.get("account") in stale]
    snap = {
        "version": VERSION,
        "taken": res.started.astimezone(timezone.utc).isoformat(timespec="seconds"),
        "accounts": sorted(res.accounts or [res.account]),
        "taken_by_account": h.get("taken_by_account", {}),
        "summary": summary,
        "findings": [{"key": finding_key(f), "resource_type": f.resource_type, "severity": f.severity,
                      "category": f.category, "check": f.check,
                      "resource": str(f.resource), "name": f.name, "account": f.account, "region": f.region,
                      "detail": f.detail, "first_seen": first_seen_of(res, f), "inputs": list(f.inputs)}
                     for f in findings if f.account not in stale]
        + [dict(f, carried=True) for f in kept] + older,
        "status": _status_to_save(res, h, status_rows),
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
    before = Path(h["old_trend"]) if h.get("old_trend") else None
    if before and before.is_file() and not trend.exists():      # carry the trend line over to the new name
        try:
            text = before.read_bytes()
            with os.fdopen(os.open(trend, os.O_WRONLY | os.O_CREAT, 0o600), "wb") as fh:
                fh.write(text)
        except OSError:
            pass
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
    if not trend_file.is_file() and h.get("old_trend"):
        trend_file = Path(h["old_trend"])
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
