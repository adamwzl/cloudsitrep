"""Which read-only IAM actions the scan role lacks, worked out from the access-denied errors of a scan."""
from __future__ import annotations

import re

from .runner import ScanResult, _DENY_CODES, _scp_denied

_ACTION = re.compile(r"perform:\s*([A-Za-z0-9-]+:[A-Za-z0-9*]+)")
_OPERATION = re.compile(r"when calling the (\w+) operation")
_LEADING = re.compile(r"([a-z0-9-]+:[A-Za-z0-9]+)\b")     # a note that starts with the action it was about
# API operations whose IAM action has another name
_ACTION_NAME = {"ListBuckets": "ListAllMyBuckets", "GetBucketEncryption": "GetEncryptionConfiguration",
                "GetPublicAccessBlock": "GetBucketPublicAccessBlock"}
# Denials that adding an action to the role cannot fix (the organization, a VPC endpoint or a boundary says no)
_NOT_ROLE = ("service control polic", "resource control polic", "vpc endpoint policy", "permissions boundary",
             "explicit deny")


def _fixable(e: dict) -> bool:
    msg = str(e.get("Message", "")).lower()
    return (e.get("Code") in _DENY_CODES and e.get("Severity") in ("error", "partial") and not _scp_denied(e)
            and not any(s in msg for s in _NOT_ROLE))


def _actions_of(e: dict, registered: tuple) -> list[str]:
    """The action AWS names in the message; else the registered action the note or the failed API call names;
    else the collector's only action. [] when the message does not say which of several was refused."""
    msg = str(e.get("Message", ""))
    m = _ACTION.search(msg)
    if m:
        return [m.group(1)]
    lead = _LEADING.match(msg)
    if lead and lead.group(1) in registered:
        return [lead.group(1)]
    op = _OPERATION.search(msg)
    if op:
        name = _ACTION_NAME.get(op.group(1), op.group(1))
        hit = [a for a in registered if a.split(":")[-1] == name]
        if hit:
            return hit
    return list(registered) if len(registered) == 1 else []


def unconfirmed_denials(res: ScanResult) -> list[dict]:
    """[{Sheet, Candidates, Accounts}]: access was denied but which action is not known, so nothing is reported
    as missing for it."""
    by_key = {c.key: c for c in res.collectors}
    found: dict[str, dict] = {}
    for e in res.errors:
        col = by_key.get(e.get("Collector"))
        if not col or not col.actions or not _fixable(e) or _actions_of(e, col.actions):
            continue
        d = found.setdefault(col.title, {"candidates": col.actions, "accounts": set()})
        if e.get("Account"):
            d["accounts"].add(str(e["Account"]))
    return [{"Sheet": s, "Candidates": list(d["candidates"]), "Accounts": sorted(d["accounts"])}
            for s, d in sorted(found.items())]


def missing_permissions(res: ScanResult) -> list[dict]:
    """[{Action, Sheets, Accounts, Empty}] sorted by action. Sheets are collector titles; Empty is the subset
    of them that read nothing (a whole collector failed) rather than only some detail calls."""
    by_key = {c.key: c for c in res.collectors}
    found: dict[str, dict] = {}
    for e in res.errors:
        if not _fixable(e):
            continue
        col = by_key.get(e.get("Collector"))
        for action in _actions_of(e, col.actions if col else ()):
            d = found.setdefault(action, {"sheets": set(), "empty": set(), "accounts": set()})
            if col:
                d["sheets"].add(col.title)
                if e.get("Severity") == "error":
                    d["empty"].add(col.title)
            if e.get("Account"):
                d["accounts"].add(str(e["Account"]))
    return [{"Action": a, "Sheets": sorted(d["sheets"]), "Empty": sorted(d["empty"]),
             "Accounts": sorted(d["accounts"])} for a, d in sorted(found.items())]


def missing_summary(res: ScanResult, show: int = 6) -> str:
    """One sentence for the Briefing and the console; empty when nothing is missing."""
    rows = missing_permissions(res)
    unsure = [r["Sheet"] for r in unconfirmed_denials(res)]
    more = (f"Access was denied on {len(unsure)} sheet(s) without AWS naming the action ({', '.join(unsure[:show])}"
            + (" ..." if len(unsure) > show else "") + "), so it may or may not be the scan role; see the Scan "
            "Errors workbook.") if unsure else ""
    if not rows:
        return more
    sheets = {s for r in rows for s in r["Sheets"]}
    names = [r["Action"] for r in rows]
    listed = ", ".join(names[:show]) + (f" (+{len(names) - show} more, listed in the Scan Errors workbook)"
                                        if len(names) > show else "")
    accts = {a for r in rows for a in r["Accounts"]}
    where = f" in {len(accts)} account(s)" if len(accts) > 1 else ""
    return (f"The scan role is missing {len(names)} read-only permission(s){where}, so {len(sheets)} sheet(s) are "
            f"empty or incomplete: {listed}. Update the role from the policy files in policies/ (or the "
            "member-role template) and run again.") + (" " + more if more else "")
