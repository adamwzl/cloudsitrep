"""Fix-first list: which instances to fix first, and why.

Joins what the scan already collected - missing patches that fix actively exploited CVEs (CISA KEV),
critical/security patches, how long they have been missing, a public IP, being behind an
internet-facing load balancer, security groups open to the internet, and IMDSv1 - into one score
per instance. Every point in the score is spelled out in the Why column, so the order can be
defended. Nothing here calls AWS.

Only instances with something to patch (or that Patch Manager can't see) are ranked: exposure on its
own is a Security finding, not a patching work order.
"""
from __future__ import annotations

from .runner import ScanResult

ADMIN_PORTS = {"22", "3389", "5985", "5986"}

# points: (what, score) - kept simple and published in the README so the ranking is auditable
POINTS = {
    "kev": 40,            # missing fix for an actively exploited CVE (per instance, +5 per extra KEV CVE up to +15)
    "ransomware": 10,     # ... and that CVE is used in ransomware campaigns
    "critical": 15,       # critical or security patch missing
    "overdue": 15,        # a critical/security/KEV patch missing longer than the patch SLA
    "missing": 5,         # other patches missing or failed
    "unmanaged": 10,      # Patch Manager can't see it (no SSM agent) - its patch state is unknown
    "public_ip": 15,      # has a public IP address
    "lb": 10,             # target of an internet-facing load balancer
    "open_admin": 20,     # security group allows the internet in on SSH/RDP/WinRM
    "open_any": 10,       # security group allows the internet in on another port
    "imdsv1": 5,          # instance metadata service v1 still allowed
}


def _covers_admin(ports: str) -> bool:
    """'22', 'all' or a range such as '0-65535' / '20-25' that includes SSH, RDP or WinRM."""
    if ports in ("all", "-1"):
        return True
    lo, _, hi = ports.partition("-")
    try:
        a, b = int(lo), int(hi or lo)
    except ValueError:
        return False
    return any(a <= int(p) <= b for p in ADMIN_PORTS)


def _n(v) -> int:
    return v if isinstance(v, int) else 0


def fix_first_rows(res: ScanResult) -> list[dict]:
    from .patching import PATCH_SLA_DAYS, status_rows
    R = res.rows
    if "patch_compliance" not in R:
        return []
    ec2 = {(str(i.get("Account")), i["InstanceId"]): i for i in R.get("ec2_instances", [])}
    kev_cves: dict[str, set] = {}
    ransom: set[str] = set()
    for d in R.get("patch_details", []):
        if d.get("State") in ("Missing", "Failed") and d.get("KnownExploited"):
            kev_cves.setdefault(d["InstanceId"], set()).update(c for c in str(d["KnownExploited"]).split(", ") if c)
            if d.get("Ransomware"):
                ransom.add(d["InstanceId"])
    world = {}
    for r in R.get("security_group_rules", []):
        if r.get("OpenToWorld"):
            world.setdefault(r["GroupId"], set()).add(str(r.get("Ports") or "all"))
    behind_lb = {}
    for lb in R.get("load_balancers", []):
        if lb.get("Scheme") == "internet-facing":
            for iid in lb.get("_instances") or []:
                behind_lb.setdefault(iid, []).append(lb.get("Name", ""))
    rows = []
    for st in status_rows(res):
        if st["State"] != "running":
            continue
        iid = st["InstanceId"]
        inst = ec2.get((str(st.get("Account")), iid), {})
        score, why = 0, []
        patch_issue = False
        kev = sorted(kev_cves.get(iid, ()))
        if kev:
            score += POINTS["kev"] + min(15, 5 * (len(kev) - 1))
            why.append(f"{len(kev)} known-exploited CVE{'s' if len(kev) > 1 else ''} unpatched "
                       f"({', '.join(kev[:3])}{' ...' if len(kev) > 3 else ''})")
            patch_issue = True
            if iid in ransom:
                score += POINTS["ransomware"]
                why.append("used in ransomware campaigns")
        crit = _n(st.get("CriticalMissing")) + _n(st.get("SecurityMissing"))
        if crit:
            score += POINTS["critical"]
            why.append(f"{crit} critical/security patches missing")
            patch_issue = True
        oldest = _n(st.get("OldestMissingDays"))
        if oldest > PATCH_SLA_DAYS and (kev or crit):
            score += POINTS["overdue"]
            why.append(f"oldest missing {oldest} days (SLA {PATCH_SLA_DAYS})")
        other = _n(st.get("MissingCount")) + _n(st.get("FailedCount"))
        if other and not crit and not kev:
            score += POINTS["missing"]
            why.append(f"{other} patches missing/failed")
            patch_issue = True
        if st["PatchStatus"].startswith("Not managed") or st["PatchStatus"] == "Never scanned":
            score += POINTS["unmanaged"]
            why.append("patch state unknown: " + st["PatchStatus"].lower())
            patch_issue = True
        if not patch_issue:
            continue
        exposure = []
        if inst.get("PublicIp"):
            score += POINTS["public_ip"]
            exposure.append(f"public IP {inst['PublicIp']}")
        if iid in behind_lb:
            score += POINTS["lb"]
            exposure.append(f"behind internet-facing LB {', '.join(behind_lb[iid][:2])}")
        open_ports = set()
        for g in str(inst.get("SecurityGroups") or "").replace(";", ",").split(","):
            open_ports |= world.get(g.strip(), set())
        if open_ports:
            admin = sorted(p for p in open_ports if _covers_admin(p))
            score += POINTS["open_admin"] if admin else POINTS["open_any"]
            exposure.append(f"open to the internet on {', '.join(sorted(open_ports)[:4])}")
        if inst and inst.get("IMDSv2Required") is False:
            score += POINTS["imdsv1"]
            exposure.append("IMDSv1 allowed")
        rows.append({
            "Rank": 0, "Score": score, "InstanceId": iid, "Name": st.get("Name", ""),
            "Account": st.get("Account", ""), "Region": st.get("Region", ""), "OS": st.get("OS", ""),
            "PatchStatus": st["PatchStatus"], "KnownExploitedCVEs": ", ".join(kev),
            "CriticalSecurityMissing": crit or "", "OldestMissingDays": oldest or "",
            "Exposure": "; ".join(exposure) or "none found",
            "Why": "; ".join(why + exposure),
        })
    rows.sort(key=lambda r: (-r["Score"], r["Name"].lower(), r["InstanceId"]))
    for n, r in enumerate(rows, 1):
        r["Rank"] = n
    return rows


def unranked_note(res: ScanResult) -> str:
    """Why some instances can't be ranked (patch data unreadable), or ''."""
    from .patching import status_rows
    if "patch_compliance" not in res.rows:
        return ""
    unknown = [r for r in status_rows(res) if r["State"] == "running" and r["PatchStatus"].startswith("Unknown")]
    if not unknown:
        return ""
    regions = sorted({r["Region"] for r in unknown})
    return (f"{len(unknown)} running instance(s) can't be ranked: patch data couldn't be read in "
            f"{', '.join(regions)} (see Scan Errors).")
