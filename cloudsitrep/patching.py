"""Patch Manager views built from the scan: per-instance status, fleet dashboard, missing patches.

Compliance follows AWS's patch compliance states: an instance is compliant only when nothing is
missing or failed, no rejected patch is installed, no installed patch waits for a reboot, and no
critical, security or other patch is reported non-compliant
(docs.aws.amazon.com/systems-manager/latest/userguide/patch-manager-compliance-states.html).
"Reboot pending" is shown as its own status but counts as non-compliant.

Nothing here calls AWS. Every EC2 instance appears in the per-instance view, so instances that
Patch Manager can't see (no SSM agent) are counted instead of silently missing from the numbers.
"""
from __future__ import annotations

import os
from collections import Counter, defaultdict

from .coverage import was_read
from .runner import ScanResult
from .util import days_since

# A scan older than this is "out of date" (override with CLOUDSITREP_PATCH_SCAN_DAYS).
SCAN_STALE_DAYS = int(os.environ.get("CLOUDSITREP_PATCH_SCAN_DAYS", "7"))
# A critical/security (or known-exploited) patch missing longer than this is overdue.
PATCH_SLA_DAYS = int(os.environ.get("CLOUDSITREP_PATCH_SLA_DAYS", "30"))

STATUSES = ("Non-compliant", "Reboot pending", "Compliant", "Never scanned", "Not managed (no SSM agent)",
            "Unknown (patch data unreadable)")
# statuses AWS reports as NON_COMPLIANT
NON_COMPLIANT = ("Non-compliant", "Reboot pending")


def _n(v) -> int:
    return v if isinstance(v, int) else 0


def noncompliance_reasons(p: dict) -> list[str]:
    """Why AWS would call this instance non-compliant, in plain words (empty = compliant)."""
    out = []
    for key, word in (("MissingCount", "missing"), ("FailedCount", "failed to install"),
                      ("InstalledRejected", "rejected patch installed"),
                      ("CriticalMissing", "critical non-compliant"), ("SecurityMissing", "security non-compliant"),
                      ("OtherNonCompliant", "other non-compliant")):
        if _n(p.get(key)):
            out.append(f"{p[key]} {word}")
    if _n(p.get("InstalledPendingReboot")):
        out.append(f"{p['InstalledPendingReboot']} installed, reboot pending")
    return out

UNKNOWN_PATCH = "Unknown (patch data unreadable)"


def urgent(d: dict) -> bool:
    """A patch detail that counts towards "overdue": known-exploited, critical/important/high or security."""
    return bool(d.get("KnownExploited") or str(d.get("Severity", "")).lower() in ("critical", "important", "high")
                or "secur" in str(d.get("Classification", "")).lower())


def ec2_scanned(res: ScanResult, account: str, region: str) -> bool:
    """Was the EC2 instance list read for this account and region?"""
    return was_read(res, ("ec2_instances",), account, region, partial=True)


def instance_key(res: ScanResult, row: dict) -> tuple[str, str, str]:
    """(account, Region, instance ID): the same ID can appear in two accounts or two Regions."""
    return str(row.get("Account") or res.account), str(row.get("Region") or ""), str(row.get("InstanceId"))


def urgent_absent(res: ScanResult, rows: list[dict]) -> dict[tuple, int | None]:
    """instance_key of each status row -> how many critical/security patches are Missing or Failed, or None when
    that can't be told. AWS's Critical/SecurityNonCompliantCount also count installed patches that wait for a reboot
    or are rejected (API_InstancePatchState), so those totals alone don't mean "missing"."""
    details = defaultdict(list)
    for d in res.rows.get("patch_details", []):
        details[instance_key(res, d)].append(d)
    out = {}
    for r in rows:
        key = instance_key(res, r)
        if r["MissingCount"] == 0 and r["FailedCount"] == 0:
            out[key] = 0
        elif key in details and was_read(res, ("patch_details",), key[0], key[1]):
            out[key] = sum(1 for d in details[key] if d.get("State") in ("Missing", "Failed") and urgent(d))
        else:
            out[key] = None
    return out


def gone_instances(res: ScanResult) -> set[tuple[str, str, str]]:
    """(account, Region, ID) of i- instances Patch Manager still lists although EC2, which was read, no longer has them."""
    have = {instance_key(res, i) for i in res.rows.get("ec2_instances", []) if i.get("State") != "terminated"}
    out = set()
    for row in res.rows.get("patch_compliance", []) + res.rows.get("patch_details", []):
        key = instance_key(res, row)
        if key[2].startswith("i-") and key not in have and ec2_scanned(res, key[0], key[1]):
            out.add(key)
    return out


_SEV_ORDER = {"critical": 0, "important": 1, "high": 2, "medium": 3, "moderate": 4, "low": 5}


def enrich(res: ScanResult) -> None:
    """Mark patch rows that fix a CISA known-exploited vulnerability (idempotent)."""
    from .kev import KevUnavailable, catalog, known_exploited, ransomware
    if res.rows.get("patch_details") or res.rows.get("inspector"):
        try:
            catalog()
        except KevUnavailable as exc:
            if not any(e.get("Collector") == "kev" for e in res.errors):
                res.errors.append({"Account": res.account, "Collector": "kev", "Region": "global",
                                   "Severity": "error", "Code": "KevUnavailable", "Message": str(exc)[:500]})
            for r in res.rows.get("patch_details", []):
                r.setdefault("KnownExploited", "")
                r.setdefault("Ransomware", "")
            return
    for r in res.rows.get("patch_details", []):
        if "KnownExploited" in r:
            continue
        hits = known_exploited(r.get("CVEs"))
        r["KnownExploited"] = ", ".join(hits)
        r["Ransomware"] = "Known" if hits and ransomware(hits) else ""


def _baseline_names(res: ScanResult) -> dict[str, str]:
    out = {}
    for b in res.rows.get("patch_baselines", []):
        bid = str(b.get("BaselineId", ""))
        out[bid.split("/")[-1]] = b.get("BaselineName", "")
    return out


def status_rows(res: ScanResult) -> list[dict]:
    """One row per EC2 instance (not terminated) plus SSM-managed non-EC2 servers (mi-). An i- instance whose
    EC2 list wasn't read has State "EC2 state unknown"."""
    R = res.rows
    pc = {instance_key(res, p): p for p in R.get("patch_compliance", [])}
    detail_counts = Counter(instance_key(res, p) for p in R.get("patch_details", []))
    kev_missing, oldest, available = Counter(), {}, set()
    for d in R.get("patch_details", []):
        key = instance_key(res, d)
        if d.get("State") == "Security update available":
            available.add(key)
        if d.get("State") in ("Missing", "Failed"):
            if d.get("KnownExploited"):
                kev_missing[key] += 1
            if isinstance(d.get("DaysMissing"), int):
                oldest[key] = max(oldest.get(key, 0), d["DaysMissing"])
    names = _baseline_names(res)
    ec2 = {instance_key(res, i): i for i in R.get("ec2_instances", []) if i.get("State") != "terminated"}
    gone = gone_instances(res)
    rows = []
    for key in list(ec2) + [k for k in pc if k not in ec2 and k not in gone]:
        iid = key[2]
        i, p = ec2.get(key, {}), pc.get(key)
        region = i.get("Region") or (p or {}).get("Region", "")
        reasons: list[str] = []
        if p:
            reasons = noncompliance_reasons(p)
            pend = _n(p.get("InstalledPendingReboot"))
            # critical/security/other non-compliant counts include patches waiting for a reboot
            reboot_only = (pend and key not in available
                           and not any(_n(p.get(k)) for k in ("MissingCount", "FailedCount", "InstalledRejected"))
                           and max(_n(p.get("CriticalMissing")), _n(p.get("SecurityMissing")))
                           + _n(p.get("OtherNonCompliant")) <= pend)
            if p.get("PatchStatus") == "Never scanned":
                status = "Never scanned"
            elif p.get("PatchStatus") == UNKNOWN_PATCH:
                status = UNKNOWN_PATCH
            elif reasons and not reboot_only:
                status = "Non-compliant"
            elif reasons:
                status = "Reboot pending"      # only a reboot is outstanding; AWS still says NON_COMPLIANT
            else:
                status = "Compliant"
        elif "patch_compliance" not in R or not was_read(res, ("patch_compliance",), i.get("Account"), region,
                                                        partial=True):     # no record is not "no agent"
            status = UNKNOWN_PATCH
        else:
            status = "Not managed (no SSM agent)"
        p = p or {}
        age = days_since(p.get("LastOperationEnd")) if p.get("LastOperationEnd") else None
        bid = str(p.get("BaselineId", ""))
        rows.append({
            "InstanceId": iid,
            "Name": i.get("Name") or p.get("InstanceName", ""),
            "Account": i.get("Account") or p.get("Account", ""),
            "Region": region,
            "State": i.get("State", "EC2 state unknown" if iid.startswith("i-") else "managed (non-EC2)"),
            "OS": i.get("OS") or p.get("Platform", ""),
            "PatchStatus": status,
            "Why": "; ".join(reasons),
            "CriticalMissing": p.get("CriticalMissing", ""),
            "SecurityMissing": p.get("SecurityMissing", ""),
            "MissingCount": p.get("MissingCount", ""),
            "FailedCount": p.get("FailedCount", ""),
            "RejectedInstalled": p.get("InstalledRejected", ""),
            "OtherNonCompliant": p.get("OtherNonCompliant", ""),
            "KnownExploitedMissing": kev_missing.get(key, 0) if detail_counts.get(key) else "",
            "OldestMissingDays": oldest.get(key, ""),
            "PendingReboot": p.get("InstalledPendingReboot", ""),
            "LastOperation": p.get("LastOperation", ""),
            "LastOperationDate": p.get("LastOperationEnd", ""),
            "ScanAgeDays": age if age is not None else "",
            "ScanCurrent": "" if age is None else age <= SCAN_STALE_DAYS,
            "Baseline": names.get(bid.split("/")[-1], bid),
            "PatchGroup": p.get("PatchGroup", ""),
            "SSMAgent": p.get("SSMAgent") or ("" if p else i.get("SSMAgent", "Not managed")),
            "AgentVersion": p.get("AgentVersion", ""),
            "RebootOption": p.get("RebootOption", ""),
            "PatchDetails": f"{detail_counts[key]} patches" if detail_counts.get(key) else "",
        })
    order = {s: n for n, s in enumerate(STATUSES)}
    rows.sort(key=lambda r: (order.get(r["PatchStatus"], 9), -(r["KnownExploitedMissing"] or 0),
                             -(r["CriticalMissing"] or 0)
                             if isinstance(r["CriticalMissing"], int) else 0, (r["Name"] or "~").lower(),
                             r["InstanceId"]))
    return rows


def missing_patch_rows(res: ScanResult) -> list[dict]:
    """Every missing or failed patch across the fleet, with the instances that need it."""
    groups: dict[tuple, dict] = {}
    gone = gone_instances(res)
    for p in res.rows.get("patch_details", []):
        who = instance_key(res, p)
        if p.get("State") not in ("Missing", "Failed") or who in gone:
            continue
        key = (p.get("Title", ""), p.get("KBId", ""))
        g = groups.setdefault(key, {"Title": key[0], "KBId": key[1], "Classification": p.get("Classification", ""),
                                    "Severity": p.get("Severity", ""), "CVEs": p.get("CVEs", ""),
                                    "KnownExploited": p.get("KnownExploited", ""), "Ransomware": p.get("Ransomware", ""),
                                    "_missing": set(), "_failed": set(), "_names": {}, "_days": 0})
        if isinstance(p.get("DaysMissing"), int):
            g["_days"] = max(g["_days"], p["DaysMissing"])
        (g["_failed"] if p.get("State") == "Failed" else g["_missing"]).add(who)
        g["_names"][who] = p.get("InstanceName") or p["InstanceId"]
    out = []
    for g in groups.values():
        ids = sorted(g["_missing"] | g["_failed"], key=lambda x: g["_names"][x].lower())
        shown = ", ".join(g["_names"][x] for x in ids[:30]) + (f" ... (+{len(ids) - 30})" if len(ids) > 30 else "")
        out.append({"Severity": g["Severity"], "KnownExploited": g["KnownExploited"], "Ransomware": g["Ransomware"],
                    "Classification": g["Classification"], "Title": g["Title"],
                    "KBId": g["KBId"], "Instances": len(ids), "Missing": len(g["_missing"]),
                    "Failed": len(g["_failed"]), "OldestDaysMissing": g["_days"], "CVEs": g["CVEs"],
                    "InstanceNames": shown})
    out.sort(key=lambda r: (not r["KnownExploited"], _SEV_ORDER.get(str(r["Severity"]).lower(), 9), -r["Instances"],
                            str(r["Title"]).lower()))
    return out


def dashboard(res: ScanResult) -> dict:
    """Numbers for the Patch Dashboard sheet."""
    rows = status_rows(res)
    in_scope = [r for r in rows if r["State"] in ("running", "managed (non-EC2)")]
    counts = Counter(r["PatchStatus"] for r in in_scope)
    scanned = sum(counts[s] for s in ("Non-compliant", "Reboot pending", "Compliant"))
    num = lambda v: v if isinstance(v, int) else 0  # noqa: E731

    absent = urgent_absent(res, in_scope)

    def missing(r, field):      # a non-compliant count is "missing" only when something is missing or failed
        if not (num(r["MissingCount"]) or num(r["FailedCount"])):
            return 0
        known = absent[instance_key(res, r)]        # and no more than the patches that really are, when known
        return num(r[field]) if known is None else min(num(r[field]), known)

    def breakdown(field):
        table = defaultdict(Counter)
        crit = Counter()
        for r in in_scope:
            k = r[field] or "(unknown)"
            table[k][r["PatchStatus"]] += 1
            crit[k] += missing(r, "CriticalMissing")
        return [{"Group": k, "Instances": sum(c.values()), "Compliant": c["Compliant"],
                 "Non-compliant": c["Non-compliant"] + c["Reboot pending"], "Never scanned": c["Never scanned"],
                 "Not managed": c["Not managed (no SSM agent)"], "Critical missing": crit[k],
                 "Compliance %": round(100 * c["Compliant"] /
                                       max(1, c["Compliant"] + c["Reboot pending"] + c["Non-compliant"]))}
                for k, c in sorted(table.items(), key=lambda kv: (-sum(kv[1].values()), kv[0]))]

    return {
        "in_scope": len(in_scope),
        "status": [(s, counts.get(s, 0)) for s in STATUSES],
        "compliance_pct": round(100 * counts["Compliant"] / scanned) if scanned else None,   # AWS's definition
        "scanned": scanned,
        "critical": sum(missing(r, "CriticalMissing") for r in in_scope),
        "security": sum(missing(r, "SecurityMissing") for r in in_scope),
        "missing": sum(num(r["MissingCount"]) for r in in_scope),
        "failed": sum(num(r["FailedCount"]) for r in in_scope),
        "reboot": sum(1 for r in in_scope if num(r["PendingReboot"])),
        "rejected": sum(1 for r in in_scope if num(r["RejectedInstalled"])),
        "stale": sum(1 for r in in_scope if r["ScanCurrent"] is False),
        "agent_offline": sum(1 for r in in_scope if r["SSMAgent"] in ("ConnectionLost", "Inactive")),
        "kev_patches": sum(1 for p in missing_patch_rows(res) if p["KnownExploited"]),
        "kev_instances": sum(1 for r in in_scope if num(r["KnownExploitedMissing"])),
        "overdue_instances": sum(1 for r in in_scope if num(r["OldestMissingDays"]) > PATCH_SLA_DAYS),
        "by_os": breakdown("OS"),
        "by_region": breakdown("Region"),
        "by_group": breakdown("PatchGroup"),
        "top_missing": missing_patch_rows(res)[:10],
        "schedules": [s for s in res.rows.get("patch_schedules", []) if s.get("Patching")],
        "has_details": "patch_details" in res.rows,
    }
