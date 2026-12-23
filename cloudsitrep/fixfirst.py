"""Fix-first list: which instances to fix first, and why.

Joins what the scan already collected - missing patches that fix actively exploited CVEs (CISA KEV),
critical/security patches, how long they have been missing, a public IP, being behind an
internet-facing load balancer, security groups open to the internet, and IMDSv1 - into one score
per instance. Every point in the score is spelled out in the Why column, so the order can be
defended. Nothing here calls AWS.

Only instances with something to patch (or that Patch Manager can't see) are ranked: exposure on its
own is a Security finding, not a patching work order. Resources that can't be patched any more because
their version is past (or near) end of support - WorkSpaces, EMR, SageMaker notebooks, Amazon MQ, MSK, RDS,
EKS and the rest of the End of Support register, everything except EC2 - are ranked too: end of support
counts as something to fix. EC2 instances keep the patch-only score above (their OS end of support is
listed on End of Support and in the Why column of the register, not scored twice).
"""
from __future__ import annotations

from .coverage import was_read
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
    "public_ip": 15,      # has a public IP address (also: an MQ broker, RDS instance or SageMaker notebook open to the internet)
    "lb": 10,             # target of an internet-facing load balancer
    "open_admin": 20,     # security group allows the internet in on SSH/RDP/WinRM
    "open_any": 10,       # security group allows the internet in on another port
    "imdsv1": 5,          # instance metadata service v1 still allowed
    "eos_past": 30,       # not an EC2 instance: past end of support - no more fixes (End of Support register)
    "eos_soon": 10,       # not an EC2 instance: end of support within 180 days, or retirement announced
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


# what the exposure signals of a server are read from
EXPOSURE_SOURCES = ("load_balancers", "security_group_rules", "ec2_instances")


def _not_checked(keys) -> str:
    return f"not fully checked ({', '.join(k.replace('_', ' ') for k in keys)} not read)" if keys else ""


def is_minimum(row: dict) -> bool:
    """A score that could be higher: some exposure signal wasn't read."""
    return "not fully checked (" in str(row.get("Exposure", ""))


def _eos_rows(res: ScanResult) -> list[dict]:
    """Non-EC2 resources past (or near) end of support, from the End of Support register."""
    from .lifecycle import DEPRECATED, PAST, SOON, support_rows
    R = res.rows
    pub = {}     # (type, account, region, id) -> what makes it reachable from the internet
    for kind, rk, idk, fld, ok, label in (
            ("MQ Broker", "mq_brokers", "BrokerName", "PubliclyAccessible", True, "broker has public endpoints"),
            ("RDS Instance", "rds_instances", "DBInstanceIdentifier", "PubliclyAccessible", True,
             "database is publicly accessible"),
            ("SageMaker Notebook", "sagemaker_notebooks", "NotebookName", "DirectInternetAccess", "Enabled",
             "direct internet access enabled")):
        for d in R.get(rk, []):
            if d.get(fld) == ok:
                pub[(kind, str(d.get("Account") or res.account), str(d.get("Region")), str(d.get(idk)))] = label
    rows = []
    for e in support_rows(res):
        if e["ResourceType"] == "EC2 Instance" or e["Status"] not in (PAST, SOON, DEPRECATED):
            continue
        past = e["Status"] == PAST
        score = POINTS["eos_past" if past else "eos_soon"]
        left = e.get("DaysLeft")
        head = f"{e['ResourceType']} {e['Version']}".strip()
        if past:
            why = [f"{head} is past end of support" + (f": {e['Note']}" if e.get("Note") else "")]
        elif e["Status"] == SOON and left is not None:
            why = [f"{head} end of support in {left} days" + (f": {e['Note']}" if e.get("Note") else "")]
        else:
            why = [f"{head} {e['Status'].lower()}" + (f": {e['Note']}" if e.get("Note") else "")]
        exposure = []
        label = pub.get((e["ResourceType"], str(e["Account"]), str(e["Region"]), str(e["Resource"])))
        if label:
            score += POINTS["public_ip"]
            exposure.append(label)
        unread = ""
        if e["ResourceType"] == "RDS Instance" and not was_read(res, ("rds_instances",), e["Account"], e["Region"]):
            unread = _not_checked(("rds_instances",))
            why.append(f"score is a minimum: exposure {unread}")
        rows.append({
            "Rank": 0, "Score": score, "InstanceId": e["Resource"], "ResourceType": e["ResourceType"],
            "Name": e["Name"], "Account": e["Account"], "Region": e["Region"], "OS": e["Version"],
            "PatchStatus": e["Status"], "KnownExploitedCVEs": "", "CriticalSecurityMissing": "",
            "OldestMissingDays": "", "Exposure": "; ".join(exposure + ([unread] if unread else [])) or "none found",
            "Why": "; ".join(why + exposure),
        })
    return rows


def fix_first_rows(res: ScanResult) -> list[dict]:
    rows = _patch_rows(res) + _eos_rows(res)
    rows.sort(key=lambda r: (-r["Score"], str(r["Name"]).lower(), str(r["InstanceId"])))
    for n, r in enumerate(rows, 1):
        r["Rank"] = n
    return rows


def _patch_rows(res: ScanResult) -> list[dict]:
    from .patching import PATCH_SLA_DAYS, instance_key, status_rows, urgent, urgent_absent
    R = res.rows
    if "patch_compliance" not in R:
        return []
    # everything is joined per account: the same ID can exist in two of them
    acct = lambda row: str(row.get("Account") or res.account)  # noqa: E731
    ec2 = {instance_key(res, i): i for i in R.get("ec2_instances", [])}
    kev_cves: dict[tuple, set] = {}
    ransom: set[tuple] = set()
    late: dict[tuple, int] = {}        # age of the oldest urgent missing patch, as in the Operations Checks
    for d in R.get("patch_details", []):
        if d.get("State") not in ("Missing", "Failed"):
            continue
        key = instance_key(res, d)
        if urgent(d):
            late[key] = max(late.get(key, 0), _n(d.get("DaysMissing")))
        if d.get("KnownExploited"):
            kev_cves.setdefault(key, set()).update(c for c in str(d["KnownExploited"]).split(", ") if c)
            if d.get("Ransomware"):
                ransom.add(key)
    world = {}
    for r in R.get("security_group_rules", []):
        if r.get("OpenToWorld"):
            icmp = str(r.get("Protocol")).lower().startswith("icmp") or str(r.get("Protocol")) in ("1", "58")
            world.setdefault((acct(r), r["GroupId"]), set()).add("icmp" if icmp else str(r.get("Ports") or "all"))
    behind_lb = {}
    for lb in R.get("load_balancers", []):
        if lb.get("Scheme") == "internet-facing":
            for iid in lb.get("_instances") or []:
                behind_lb.setdefault((acct(lb), str(lb.get("Region") or ""), iid), []).append(lb.get("Name", ""))
    rows = []
    patch_status = status_rows(res)
    not_there = urgent_absent(res, patch_status)
    for st in patch_status:
        if st["State"] not in ("running", "EC2 state unknown"):
            continue
        iid = st["InstanceId"]
        key = instance_key(res, st)
        inst = ec2.get(key, {})
        score, why = 0, []
        patch_issue = False
        kev = sorted(kev_cves.get(key, ()))
        if kev:
            score += POINTS["kev"] + min(15, 5 * (len(kev) - 1))
            why.append(f"{len(kev)} known-exploited CVE{'s' if len(kev) > 1 else ''} unpatched "
                       f"({', '.join(kev[:3])}{' ...' if len(kev) > 3 else ''})")
            patch_issue = True
            if key in ransom:
                score += POINTS["ransomware"]
                why.append("used in ransomware campaigns")
        crit = _n(st.get("CriticalMissing")) + _n(st.get("SecurityMissing"))
        other = _n(st.get("MissingCount")) + _n(st.get("FailedCount"))
        gone_urgent = not_there[key]          # None = only AWS's totals, which also count reboot-pending patches
        urgent_listed = ""
        if crit and st["PatchStatus"] == "Reboot pending":
            # nothing is missing there, so it is listed for the reboot but gets no critical points
            why.append(f"{crit} critical/security patches installed, reboot pending")
            patch_issue = True
        elif crit and not (other and gone_urgent == 0):
            score += POINTS["critical"]
            if not other:
                why.append(f"{crit} critical/security patches reported non-compliant")
            elif gone_urgent is None:
                why.append(f"{crit} critical/security patches non-compliant; {other} missing or failed")
                urgent_listed = "not known"
            else:
                why.append(f"{gone_urgent} critical/security patches missing")
                urgent_listed = gone_urgent
            patch_issue = True
        oldest = _n(st.get("OldestMissingDays"))
        if late.get(key, 0) > PATCH_SLA_DAYS:
            score += POINTS["overdue"]
            why.append(f"oldest critical/security patch missing {late[key]} days (SLA {PATCH_SLA_DAYS})")
            patch_issue = True
        if other and (not crit or gone_urgent == 0) and not kev:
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
        if key in behind_lb:
            score += POINTS["lb"]
            exposure.append(f"behind internet-facing LB {', '.join(behind_lb[key][:2])}")
        open_ports = set()
        for g in str(inst.get("SecurityGroups") or "").replace(";", ",").split(","):
            open_ports |= world.get((key[0], g.strip()), set())
        if open_ports:
            admin = sorted(p for p in open_ports if _covers_admin(p))
            score += POINTS["open_admin"] if admin else POINTS["open_any"]
            exposure.append(f"open to the internet on {', '.join(sorted(open_ports)[:4])}")
        if inst and inst.get("IMDSv2Required") is False:
            score += POINTS["imdsv1"]
            exposure.append("IMDSv1 allowed")
        unread = _not_checked([k for k in EXPOSURE_SOURCES
                               if not was_read(res, (k,), st.get("Account"), st.get("Region", ""))])
        rows.append({
            "Rank": 0, "Score": score, "InstanceId": iid, "ResourceType": "EC2 Instance", "Name": st.get("Name", ""),
            "Account": st.get("Account", ""), "Region": st.get("Region", ""), "OS": st.get("OS", ""),
            "PatchStatus": st["PatchStatus"], "KnownExploitedCVEs": ", ".join(kev),
            "CriticalSecurityMissing": urgent_listed, "OldestMissingDays": oldest or "",
            "Exposure": "; ".join(exposure + ([unread] if unread else [])) or "none found",
            "Why": "; ".join(why + exposure + ([f"score is a minimum: exposure {unread}"] if unread else [])),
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
