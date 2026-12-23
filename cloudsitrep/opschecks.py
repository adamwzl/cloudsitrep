"""Operations Checks: the day-to-day IT-operations findings an admin acts on.

Each check reads rows the scan already collected; nothing here calls AWS. A check runs only where
its source data was collected without errors. Elsewhere it is listed as "Not checked", so a missing
permission never reads as a clean bill of health.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, datetime

from . import cost_mode
from .coverage import extent, not_offered, of, scan_time, was_read
from .runner import ScanResult
from .util import days_since

STOPPED_DAYS = 30          # stopped instance still paying for its EBS volumes
SNAPSHOT_DAYS = 365        # snapshot older than a year
CERT_WARN_DAYS = 45        # certificate renewal window
SECRET_IDLE_DAYS = 90      # secret not read for 90 days
KEY_AGE_DAYS = 90          # IAM access key age
INACTIVE_DAYS = 90         # IAM credentials unused
BACKUP_STALE_DAYS = 2      # protected resource with no recovery point for over 2 days

# Previous-generation families: still running, but slower and dearer than the current generation.
PREVIOUS_GEN = {"t1", "t2", "m1", "m2", "m3", "m4", "c1", "c3", "c4", "r3", "r4", "i2", "d2", "g2", "g3",
                "p2", "x1", "cr1", "hs1", "cc2"}

SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}
CATEGORY_ORDER = ["Patching", "Lifecycle", "Reliability & backup", "Security", "Monitoring", "Cost", "Housekeeping"]


@dataclass
class OpsFinding:
    account: str
    category: str       # Patching / Lifecycle / Reliability & backup / Security / Monitoring / Cost / Housekeeping
    severity: str       # High / Medium / Low
    check: str
    resource_type: str
    resource: str
    name: str
    region: str
    detail: str
    action: str
    # stamped by tickets.enrich_findings
    finding_id: str = ""
    first_seen: str = ""
    due: str = ""
    due_basis: str = ""
    overdue: bool = False
    fix: str = ""
    replaced_by: str = ""   # "asg:<name>" / "eb:<name>": replaced from an image, so patch the image, not the instance
    inputs: tuple = ()      # collectors this finding was built from (history: all read before it counts as fixed)
    kev_due: str = ""       # earliest CISA due date over every known-exploited CVE, not only those in the detail


@dataclass
class CheckResult:
    check: str
    category: str
    checked: int = 0
    findings: int = 0
    not_checked: str = ""   # reason, when the source data is missing or failed somewhere
    sources: tuple = ()     # collectors the check reads (history uses them to tell "fixed" from "unread")


# "Publicly reachable data or endpoint": resource type -> the collector it comes from
PUBLIC_CHECK = "Publicly reachable data or endpoint"
PUBLIC_SOURCES = {"RDS Instance": "rds_instances", "S3 Bucket": "s3_buckets", "Lambda Function": "lambda_functions",
                  "OpenSearch Domain": "opensearch_domains", "EKS Cluster": "eks_clusters",
                  "Load Balancer": "load_balancers"}


def _failed(res: ScanResult, key: str) -> set[tuple[str, str]]:
    """(account, region) pairs where a collector's data couldn't be fully read."""
    return {(e.get("Account", res.account), e.get("Region", "")) for e in res.errors
            if e.get("Collector") == key and e.get("Severity") != "info"}


def _failed_regions(res: ScanResult, key: str) -> set[str]:
    return {r for _, r in _failed(res, key)}


def _ran(res: ScanResult, key: str) -> bool:
    return any(c.key == key for c in res.collectors)


def _age(v) -> int | None:
    if isinstance(v, datetime):
        return days_since(v)
    return days_since(str(v)) if v else None


def _admin_open(proto: str, ports: str) -> bool:
    """SSH or RDP open: "all", the single port, or (TCP or all protocols) a range that includes it."""
    if proto.startswith("icmp"):
        return False
    if ports in ("22", "3389", "all"):
        return True
    lo, _, hi = ports.partition("-")
    return proto in ("tcp", "6", "all") and lo.isdigit() and hi.isdigit() and any(
        int(lo) <= p <= int(hi) for p in (22, 3389))


def _unread_value(v) -> bool:
    """A setting the collector could not read: "<ErrorCode>"."""
    return str(v).startswith("<")


def _merge(findings: list[OpsFinding]) -> list[OpsFinding]:
    """One finding per (account, check, resource type, resource, Region). Two conditions on one resource would
    otherwise share one history entry and one ticket, and one of them would be lost."""
    groups: dict[tuple, list] = {}
    for f in findings:
        groups.setdefault((f.account, f.check, f.resource_type, str(f.resource), f.region), []).append(f)
    out = []
    for g in groups.values():
        g.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 9))
        first = g[0]
        if len(g) > 1:
            first.name = next((x.name for x in g if x.name), "")
            first.detail = "; ".join(dict.fromkeys(x.detail for x in g))
            first.action = " ".join(dict.fromkeys(x.action for x in g))
            first.kev_due = min((x.kev_due for x in g if x.kev_due), default="")
            first.inputs = tuple(dict.fromkeys(k for x in g for k in x.inputs))
        out.append(first)
    return out


def run_ops_checks(res: ScanResult) -> tuple[list[OpsFinding], list[CheckResult]]:
    R = res.rows
    findings: list[OpsFinding] = []
    summary: dict[str, CheckResult] = {}

    def left_out(key: str) -> bool:
        return any(key in a["read"] for a in of(res).values()) and extent(res, (key,)) == "none"

    def check(name: str, category: str, sources: tuple[str, ...]) -> CheckResult:
        cr = summary.setdefault(name, CheckResult(name, category, sources=tuple(sources)))
        missing = sources if not any(_ran(res, s) for s in sources) else ()
        failed = sorted({r for s in sources for r in _failed_regions(res, s)})
        no_cost = cost_mode.not_checked(res, sources)
        # a collector that was left out on purpose has no errors, only no read in the coverage record
        skipped = [s for s in sources if left_out(s)]
        # read, but cut off at a cap: a note, not an error
        cut = sorted({r for s in sources for a in of(res).values() for r, how in (a["read"].get(s) or {}).items()
                      if how == "partial"})
        if no_cost:
            cr.not_checked = no_cost
        elif missing:
            cr.not_checked = f"not scanned ({', '.join(missing)})"
        elif failed:
            cr.not_checked = f"source data incomplete in {', '.join(failed)}"
        elif not_offered(res, sources):
            cr.not_checked = "not offered by AWS in the Regions scanned"
        elif skipped:
            cr.not_checked = f"source data incomplete: {', '.join(skipped)} not read"
        elif cut:
            cr.not_checked = f"source data incomplete in {', '.join(cut)}: only part of the list was read"
        return cr

    gaps: dict[str, tuple[set, set]] = {}       # check -> (collectors, Regions) where it could not be judged

    def readable(cr: CheckResult, keys: tuple, acct, region) -> bool:
        """For a conclusion drawn from something being absent: every input must have been read in full for
        this account and Region, else the check is marked not checked there."""
        acct = acct or res.account
        if was_read(res, keys, acct, region):
            return True
        unread, regions = gaps.setdefault(cr.check, (set(), set()))
        unread.update(k for k in keys if not was_read(res, (k,), acct, region))
        regions.add(str(region))
        return False

    def add(cr: CheckResult, severity, rtype, rid, name, region, detail, action, acct=None, inputs=None, kev_due=""):
        findings.append(OpsFinding(acct or res.account, cr.category, severity, cr.check, rtype, rid, name or "",
                                   region or "", detail, action, inputs=tuple(inputs or cr.sources), kev_due=kev_due))

    instances = R.get("ec2_instances", [])
    running = [i for i in instances if i.get("State") == "running"]

    from .lifecycle import check_tables
    broken = check_tables(res)

    # ---- Lifecycle & patching ------------------------------------------------------------------
    cr = check("Operating system past or near end of support", "Lifecycle", ("ec2_instances",))
    if "os_support" in broken:
        cr.not_checked = "OS support table unreadable"
    for i in instances:
        cr.checked += 1
        sup = str(i.get("OSSupport") or "")
        if sup:
            near = sup.startswith("Support ends")
            add(cr, "Medium" if near else "High", "EC2 Instance", i["InstanceId"], i.get("Name"), i.get("Region"),
                f"{i.get('OS')}: {sup}",
                "Plan the upgrade or migration now." if near else
                "Upgrade or replace; buy extended support only as a stopgap.", acct=i.get("Account"))

    # ---- Patching (Patch Manager) ---------------------------------------------------------------
    from .patching import SCAN_STALE_DAYS, enrich, gone_instances, instance_key, status_rows, urgent, urgent_absent
    enrich(res)
    gone = gone_instances(res)
    pstat = [r for r in status_rows(res) if r["State"] in ("running", "managed (non-EC2)", "EC2 state unknown")] \
        if "patch_compliance" in R else []
    not_there = urgent_absent(res, pstat)    # None = only AWS's totals, which also count reboot-pending patches
    src = ("ec2_instances", "patch_compliance")

    cr = check("Running instance not managed by Systems Manager", "Patching", src)
    for r in pstat:
        cr.checked += 1
        if r["PatchStatus"] == "Not managed (no SSM agent)":
            add(cr, "High", "EC2 Instance", r["InstanceId"], r["Name"], r["Region"],
                "No SSM agent registered: Patch Manager can't scan or patch it",
                "Install/start the SSM agent and attach an instance profile with AmazonSSMManagedInstanceCore "
                "(or enable Default Host Management Configuration).", acct=r.get("Account"))

    cr = check("SSM agent offline", "Patching", src)
    for r in pstat:
        cr.checked += 1
        if r["SSMAgent"] in ("ConnectionLost", "Inactive"):
            add(cr, "Medium", "EC2 Instance", r["InstanceId"], r["Name"], r["Region"], f"SSM agent: {r['SSMAgent']}",
                "Check the agent service, the instance profile and the route to the SSM endpoints.", acct=r.get("Account"))

    cr = check("Never scanned by Patch Manager", "Patching", src)
    for r in pstat:
        cr.checked += 1
        if r["PatchStatus"] == "Never scanned":
            add(cr, "High", "EC2 Instance", r["InstanceId"], r["Name"], r["Region"], "Managed by SSM but never scanned",
                "Add it to a patch policy or a maintenance window that runs AWS-RunPatchBaseline.", acct=r.get("Account"))

    cr = check(f"Patch scan older than {SCAN_STALE_DAYS} days", "Patching", src)
    for r in pstat:
        cr.checked += 1
        if r["ScanCurrent"] is False:
            add(cr, "Medium", "EC2 Instance", r["InstanceId"], r["Name"], r["Region"],
                f"Last {r['LastOperation'] or 'operation'} {r['ScanAgeDays']} days ago",
                "Check its patch schedule and the last AWS-RunPatchBaseline command result.", acct=r.get("Account"))

    cr = check("Missing critical or security patches", "Patching", src)
    for r in pstat:
        cr.checked += 1
        crit, sec = r["CriticalMissing"] or 0, r["SecurityMissing"] or 0
        miss, failed = r["MissingCount"] or 0, r["FailedCount"] or 0
        # the critical/security counts also cover rejected and reboot-pending patches: "missing" needs one
        n = not_there[instance_key(res, r)]
        if isinstance(crit, int) and isinstance(sec, int) and (crit or sec) and (miss or failed) and n != 0:
            detail = f"{crit} critical, {sec} security non-compliant ({miss} missing, {failed} failed)"
            add(cr, "High", "EC2 Instance", r["InstanceId"], r["Name"], r["Region"],
                f"{n} critical/security patch(es) missing or failed; {detail}" if n else
                f"{detail}; Patch Details not read, so it can't be told whether the missing ones are critical or security",
                "Install now (Patch Manager Install, or Patch now in the console); see Patch Details.", acct=r.get("Account"))

    from .kev import due_date
    from .patching import PATCH_SLA_DAYS
    details = [d for d in R.get("patch_details", []) if d.get("State") in ("Missing", "Failed")
               and instance_key(res, d) not in gone]
    by_inst: dict = {}
    for d in details:
        by_inst.setdefault(instance_key(res, d), []).append(d)
    names = {instance_key(res, r): r for r in pstat}

    cr = check("Missing patch fixes a known-exploited CVE (CISA KEV)", "Patching", ("patch_details",))
    kev_err = next((e for e in res.errors if e.get("Collector") == "kev"), None)
    if kev_err:
        cr.not_checked = "CISA KEV catalog unreadable - " + str(kev_err.get("Message", ""))[:120]
    for (acct, region, iid), items in sorted(by_inst.items(), key=str):
        cr.checked += 1
        kev = sorted({c for d in items for c in str(d.get("KnownExploited", "")).split(", ") if c})
        if kev:
            r = names.get((acct, region, iid), {})
            ransom = any(d.get("Ransomware") for d in items)
            add(cr, "High", "EC2 Instance", iid, r.get("Name") or items[0].get("InstanceName"),
                items[0].get("Region"),
                f"{len(kev)} known-exploited CVE(s): {', '.join(kev[:6])}{' ...' if len(kev) > 6 else ''}"
                + (" - used in ransomware campaigns" if ransom else ""),
                "Patch first: these vulnerabilities are being exploited in the wild (see Missing Patches).",
                acct=acct, inputs=("patch_details", "kev"),
                kev_due=min(filter(None, map(due_date, kev)), default=""))

    cr = check(f"Critical or security patch missing over {PATCH_SLA_DAYS} days", "Patching", ("patch_details",))
    for (acct, region, iid), items in sorted(by_inst.items(), key=str):
        cr.checked += 1
        late = [d for d in items
                if isinstance(d.get("DaysMissing"), int) and d["DaysMissing"] > PATCH_SLA_DAYS and urgent(d)]
        if late:
            r = names.get((acct, region, iid), {})
            worst = max(d["DaysMissing"] for d in late)
            add(cr, "High", "EC2 Instance", iid, r.get("Name") or items[0].get("InstanceName"), items[0].get("Region"),
                f"{len(late)} patch(es) missing for up to {worst} days (first seen by these scans)",
                "Escalate: past the patching window. Install, or record an approved exception.", acct=acct)

    cr = check("Missing other patches", "Patching", src)
    for r in pstat:
        cr.checked += 1
        crit, sec, miss = r["CriticalMissing"] or 0, r["SecurityMissing"] or 0, r["MissingCount"] or 0
        if isinstance(miss, int) and miss and (not (crit or sec) or not_there[instance_key(res, r)] == 0):
            add(cr, "Medium", "EC2 Instance", r["InstanceId"], r["Name"], r["Region"], f"{miss} missing",
                "Install in the next patch window.", acct=r.get("Account"))

    cr = check("Failed patch installs", "Patching", src)
    for r in pstat:
        cr.checked += 1
        if isinstance(r["FailedCount"], int) and r["FailedCount"]:
            add(cr, "High", "EC2 Instance", r["InstanceId"], r["Name"], r["Region"], f"{r['FailedCount']} failed",
                "Check the AWS-RunPatchBaseline output in Run Command history, fix, and re-run Install.", acct=r.get("Account"))

    cr = check("Patched but reboot pending", "Patching", src)
    for r in pstat:
        cr.checked += 1
        if isinstance(r["PendingReboot"], int) and r["PendingReboot"]:
            add(cr, "Medium", "EC2 Instance", r["InstanceId"], r["Name"], r["Region"],
                f"{r['PendingReboot']} patches not active until reboot (RebootOption {r['RebootOption'] or '?'})",
                "Schedule a reboot.", acct=r.get("Account"))

    cr = check("Rejected patch installed", "Patching", src)
    for r in pstat:
        cr.checked += 1
        if isinstance(r.get("RejectedInstalled"), int) and r["RejectedInstalled"]:
            add(cr, "High", "EC2 Instance", r["InstanceId"], r["Name"], r["Region"],
                f"{r['RejectedInstalled']} patches your baseline rejects are installed",
                "Remove the rejected packages or update the baseline's rejected list if they are now approved.",
                acct=r.get("Account"))

    cr = check("Non-compliant patches not counted as missing", "Patching", src)
    for r in pstat:
        cr.checked += 1
        other = sum(r[k] for k in ("SecurityMissing", "CriticalMissing", "OtherNonCompliant")
                    if isinstance(r.get(k), int))
        if other and not (r["MissingCount"] or r["FailedCount"]) and r["PatchStatus"] != "Reboot pending":
            add(cr, "High" if r["CriticalMissing"] or r["SecurityMissing"] else "Medium", "EC2 Instance", r["InstanceId"], r["Name"], r["Region"],
                f"{other} patches reported non-compliant ({r.get('Why') or 'see Patch Compliance'})",
                "Patch Manager reports these as non-compliant (for example available security updates). "
                "Run AWS-RunPatchBaseline Install, or adjust the baseline.", acct=r.get("Account"))

    if "patch_schedules" in R and "ec2_instances" in R and "patch_compliance" in R:
        from .schedule import coverage_rows
        cov = coverage_rows(res)
        cr = check("Missing patches and no schedule installs them", "Patching",
                   ("patch_schedules", "patch_compliance", "ec2_instances"))
        for r in cov:
            if r["State"] != "running":
                continue
            # a gap is real evidence; "no gap" counts only where every input was read
            if not r["Gap"] and not readable(cr, cr.sources, r.get("Account"), r["Region"]):
                continue
            cr.checked += 1
            if r["Gap"]:
                add(cr, "High", "EC2 Instance", r["InstanceId"], r["Name"], r["Region"],
                    f"{r['MissingCount']} missing; coverage: {r['Coverage']}"
                    + (f" ({r['Schedules']})" if r["Schedules"] else ""),
                    "Target the instance with a patching maintenance window or patch policy whose Operation is "
                    "Install (by tag or patch group), or run AWS-RunPatchBaseline Install once now.",
                    acct=r.get("Account"))
        cr = check("Instance has no patching schedule", "Patching", ("patch_schedules", "ec2_instances"))
        for r in cov:
            if r["State"] != "running" or not readable(cr, cr.sources, r.get("Account"), r["Region"]):
                continue
            cr.checked += 1
            if r["Coverage"] in ("Not scheduled", "Schedule disabled") and not r["Gap"]:
                add(cr, "Medium", "EC2 Instance", r["InstanceId"], r["Name"], r["Region"],
                    f"coverage: {r['Coverage']}; no maintenance window or association patches it",
                    "Add it to a patching schedule so patches that appear later are scanned and installed.",
                    acct=r.get("Account"))

    cr = check("Auto Scaling launches from a stale or deprecated image", "Patching", ("image_age",))
    for r in R.get("image_age", []):
        if r.get("Source") not in ("Auto Scaling group", "Launch template"):
            continue
        cr.checked += 1
        if r.get("Status") in ("Deprecated", "Stale"):
            asg_row = r["Source"] == "Auto Scaling group"
            add(cr, "High" if r["Status"] == "Deprecated" and asg_row else "Medium", r["Source"], r["Name"],
                r.get("Template", ""), r.get("Region"),
                f"{r['ImageId']} ({r.get('ImageName') or 'no name'}): {r.get('Note')}",
                "Build or pick a current patched AMI, publish a new launch template version, and run an instance "
                "refresh so replacements don't come back unpatched.", acct=r.get("Account"))
    cr = check("Running instances on a deprecated image", "Patching", ("image_age",))
    for r in R.get("image_age", []):
        if r.get("Source") != "Running instances":
            continue
        cr.checked += 1
        if r.get("Status") == "Deprecated":
            add(cr, "Low", "AMI", r["ImageId"], r.get("ImageName", ""), r.get("Region"),
                f"{r.get('Instances')} instance(s) ({r['Name']}) run an image AWS deprecated on "
                f"{str(r.get('DeprecationTime'))[:10]}", "Plan replacements from a supported image; you can't "
                "relaunch these from the same AMI forever.", acct=r.get("Account"))

    cr = check("SSM agent out of date", "Patching", ("patch_compliance",))
    for p in R.get("patch_compliance", []):
        if instance_key(res, p) in gone:
            continue
        cr.checked += 1
        if p.get("AgentLatest") is False:
            add(cr, "Low", "EC2 Instance", p.get("InstanceId"), p.get("InstanceName"), p.get("Region"),
                f"Agent {p.get('AgentVersion')} is not the latest", "Turn on SSM agent auto-update (Quick Setup).", acct=p.get("Account"))

    cr = check("Region with managed instances but no patch schedule", "Patching", ("patch_compliance", "patch_schedules"))
    from .schedule import is_schedule
    sched = {(s.get("Account") or res.account, s.get("Region")) for s in R.get("patch_schedules", [])
             if s.get("Patching") and s.get("Enabled")
             and is_schedule(s, scan_time(res, s.get("Account")))}       # as of that account's own scan
    managed = [p for p in R.get("patch_compliance", []) if instance_key(res, p) not in gone]
    for acct, region in sorted({(p.get("Account") or res.account, p.get("Region")) for p in managed}, key=str):
        if (acct, region) not in sched and not readable(cr, cr.sources, acct, region):
            continue
        cr.checked += 1
        if (acct, region) not in sched:
            n = sum((p.get("Account") or res.account, p.get("Region")) == (acct, region) for p in managed)
            add(cr, "High", "Region", region, "", region,
                f"{n} managed instances, but no enabled maintenance window or association runs a patching document",
                "Create a patch policy (Quick Setup > Patch Manager) or a maintenance window with AWS-RunPatchBaseline.",
                acct=acct)

    cr = check("Patching maintenance window disabled or without targets", "Patching", ("patch_schedules",))
    for w in R.get("patch_schedules", []):
        if w.get("Type") != "Maintenance window" or not w.get("Patching"):
            continue
        cr.checked += 1
        if not w.get("Enabled") or w.get("Targets") == "(none)":
            add(cr, "Medium", "Maintenance Window", w.get("Name"), "", w.get("Region"),
                "Disabled" if not w.get("Enabled") else "No registered targets",
                "Enable it, or register targets (tags or instance IDs).", acct=w.get("Account"))

    # Patch baselines in use: compliance is measured against the patches a baseline approves, so a baseline that
    # approves too little makes instances look compliant. Only baselines that are a default, mapped to a patch
    # group, or named by an instance's patch state are judged.
    in_use = {(p.get("Account"), p.get("Region"), p.get("BaselineId")) for p in R.get("patch_compliance", [])
              if p.get("BaselineId")}
    used = [b for b in R.get("patch_baselines", []) if b.get("_readable") and (
        b.get("DefaultForOS") or b.get("PatchGroups")
        or (b.get("Account"), b.get("Region"), b.get("BaselineId")) in in_use)]
    today = res.started.date()
    cr_cut = check(f"Patch baseline approval cutoff over {PATCH_SLA_DAYS} days old", "Patching", ("patch_baselines",))
    cr_delay = check(f"Patch baseline delays approval over {PATCH_SLA_DAYS} days", "Patching", ("patch_baselines",))
    cr_none = check("Patch baseline approves no patches", "Patching", ("patch_baselines",))
    for b in used:
        cr_cut.checked += 1
        cr_delay.checked += 1
        cr_none.checked += 1
        where = (f"{b.get('OperatingSystem')}, "
                 + ("default baseline" if b.get("DefaultForOS") else f"patch groups {b.get('PatchGroups')}"
                    if b.get("PatchGroups") else "used by instances"))
        rules = b.get("_rules") or []
        if not rules and not b.get("ApprovedPatches"):
            add(cr_none, "High", "Patch Baseline", b.get("BaselineId"), b.get("BaselineName"), b.get("Region"),
                f"{where}: no approval rules and no approved patches, so instances using it are measured against "
                "nothing and report compliant",
                "Add approval rules for security and critical updates (or use the AWS predefined baseline).",
                acct=b.get("Account"))
            continue
        for r in rules:
            try:
                cut = date.fromisoformat(str(r.get("until"))[:10]) if r.get("until") else None
            except ValueError:
                cut = None
            if cut and (today - cut).days > PATCH_SLA_DAYS:
                add(cr_cut, "High", "Patch Baseline", b.get("BaselineId"), b.get("BaselineName"), b.get("Region"),
                    f"{where}: rule '{r.get('text')}' approves only patches released on or before {cut} "
                    f"({(today - cut).days} days ago). Newer patches are not installed automatically, and "
                    "compliance is measured against approved patches only",
                    "Move the cutoff date forward every patch cycle, or switch the rule to an auto-approval delay "
                    f"of {PATCH_SLA_DAYS} days or less.", acct=b.get("Account"))
            days = r.get("days")
            if isinstance(days, int) and not isinstance(days, bool) and days > PATCH_SLA_DAYS:
                add(cr_delay, "Medium", "Patch Baseline", b.get("BaselineId"), b.get("BaselineName"), b.get("Region"),
                    f"{where}: rule '{r.get('text')}' approves patches {days} days after release, longer than the "
                    f"{PATCH_SLA_DAYS}-day patch SLA, so a patch can't be installed within it",
                    f"Shorten the auto-approval delay to {PATCH_SLA_DAYS} days or less (test rings can use "
                    "separate baselines).", acct=b.get("Account"))

    cr = check("Previous-generation instance type", "Housekeeping", ("ec2_instances",))
    for i in instances:
        cr.checked += 1
        family = str(i.get("InstanceType") or "").split(".")[0]
        if family in PREVIOUS_GEN:
            add(cr, "Low", "EC2 Instance", i["InstanceId"], i.get("Name"), i.get("Region"),
                f"{i.get('InstanceType')} ({i.get('State')})",
                "Move to the current generation (e.g. t3/m7i/c7i/r7i) at the next maintenance window.", acct=i.get("Account"))

    cr = check("Auto Scaling group uses a launch configuration", "Housekeeping", ("autoscaling_groups",))
    for g in R.get("autoscaling_groups", []):
        cr.checked += 1
        if g.get("UsesLaunchConfiguration"):
            add(cr, "Low", "Auto Scaling Group", g["AutoScalingGroupName"], "", g.get("Region"),
                f"Launch configuration {g.get('LaunchTemplate')}",
                "Migrate to a launch template; launch configurations get no new instance types or features.", acct=g.get("Account"))

    # ---- Reliability & backup ------------------------------------------------------------------
    cr = check("RDS automated backups off", "Reliability & backup", ("rds_instances",))
    for d in R.get("rds_instances", []):
        if d.get("ClusterIdentifier"):
            continue   # Aurora members follow the cluster setting
        cr.checked += 1
        if d.get("BackupRetentionDays") == 0:
            add(cr, "High", "RDS Instance", d.get("DBInstanceIdentifier"), "", d.get("Region"),
                "Backup retention is 0 days", "Set a backup retention period (7-35 days).", acct=d.get("Account"))

    cr = check("Database without deletion protection", "Reliability & backup", ("rds_instances", "rds_clusters"))
    for d in R.get("rds_instances", []):
        if d.get("ClusterIdentifier"):
            continue
        cr.checked += 1
        if d.get("DeletionProtection") is False:
            add(cr, "Low", "RDS Instance", d.get("DBInstanceIdentifier"), "", d.get("Region"),
                "DeletionProtection is off", "Turn on deletion protection for production databases.", acct=d.get("Account"))
    for c in R.get("rds_clusters", []):
        cr.checked += 1
        if c.get("DeletionProtection") is False:
            add(cr, "Low", "RDS Cluster", c.get("DBClusterIdentifier"), "", c.get("Region"),
                "DeletionProtection is off", "Turn on deletion protection for production databases.", acct=c.get("Account"))

    cr = check("DynamoDB point-in-time recovery off", "Reliability & backup", ("dynamodb_tables",))
    for t in R.get("dynamodb_tables", []):
        cr.checked += 1
        if t.get("PointInTimeRecovery") is False:
            add(cr, "Medium", "DynamoDB Table", t.get("TableName"), "", t.get("Region"),
                "PITR disabled", "Enable point-in-time recovery.", acct=t.get("Account"))

    # Not protected by AWS Backup: compared by ARN, only in regions where the Backup list was read.
    backup = "backup_protected_resources"
    listed = _ran(res, backup) and not left_out(backup) and not cost_mode.not_checked(res, (backup,))
    own_of = {"EC2 Instance": "ec2_instances", "RDS Instance": "rds_instances", "RDS Cluster": "rds_clusters",
              "EFS File System": "efs_filesystems", "DynamoDB Table": "dynamodb_tables"}
    cr = check("Resource not protected by AWS Backup", "Reliability & backup",
               (backup, *(k for k in own_of.values() if listed and _ran(res, k))))
    if listed:                                  # left out: an empty list protects nothing
        bad = _failed(res, "backup_protected_resources")
        protected = {r.get("ResourceArn") for r in R.get("backup_protected_resources", [])}
        p = res.partition
        cands = []
        for i in running:
            cands.append(("EC2 Instance", i["InstanceId"], i.get("Name"), i.get("Region"), i.get("Account"),
                          f"arn:{p}:ec2:{i.get('Region')}:{i.get('Account')}:instance/{i['InstanceId']}"))
        for d in R.get("rds_instances", []):
            if not d.get("ClusterIdentifier"):
                cands.append(("RDS Instance", d.get("DBInstanceIdentifier"), "", d.get("Region"), d.get("Account"),
                              d.get("_arn")))
        for c in R.get("rds_clusters", []):
            cands.append(("RDS Cluster", c.get("DBClusterIdentifier"), "", c.get("Region"), c.get("Account"),
                          c.get("_arn")))
        for f in R.get("efs_filesystems", []):
            cands.append(("EFS File System", f.get("FileSystemId"), f.get("Name"), f.get("Region"), f.get("Account"),
                          f.get("_arn")))
        for t in R.get("dynamodb_tables", []):
            cands.append(("DynamoDB Table", t.get("TableName"), "", t.get("Region"), t.get("Account"), t.get("_arn")))
        for rtype, rid, name, region, acct, arn in cands:
            acct = acct or res.account
            own = own_of[rtype]
            if (acct, region) in bad:
                continue
            if not arn:                         # saved by an older version: can't be compared
                unread, regions = gaps.setdefault(cr.check, (set(), set()))
                unread.add(own)
                regions.add(str(region))
                continue
            cr.checked += 1
            if arn not in protected:
                add(cr, "Medium", rtype, rid, name, region, "No AWS Backup recovery point",
                    "Add it to a backup plan (tag-based selection is easiest), or record why it needs none.",
                    acct=acct, inputs=("backup_protected_resources", own))

    cr = check("AWS Backup recovery point is stale", "Reliability & backup", ("backup_protected_resources",))
    for r in R.get("backup_protected_resources", []):
        cr.checked += 1
        d = r.get("DaysSinceBackup")
        if isinstance(d, int) and d > BACKUP_STALE_DAYS:
            add(cr, "Medium", r.get("ResourceType"), r.get("ResourceArn"), r.get("ResourceName"), r.get("Region"),
                f"Last backup {d} days ago", "Check the backup job history and the plan's schedule.", acct=r.get("Account"))

    cr = check("Load balancer with no healthy targets", "Housekeeping", ("load_balancers",))
    for lb in R.get("load_balancers", []):
        if lb.get("Type") not in (None, "", "application", "network", "gateway"):
            continue
        cr.checked += 1
        tgs, healthy = lb.get("TargetGroups"), str(lb.get("HealthyTargets") or "")
        m = re.match(r"(\d+)/(\d+)$", healthy)
        if tgs == 0:
            add(cr, "Medium", "Load Balancer", lb.get("Name"), "", lb.get("Region"), "No target groups",
                "Delete it if unused (it is still billed), or attach targets.", acct=lb.get("Account"))
        elif m and int(m.group(1)) == 0:
            add(cr, "High", "Load Balancer", lb.get("Name"), "", lb.get("Region"),
                f"0 healthy of {m.group(2)} targets", "Check target health checks and the instances behind it.", acct=lb.get("Account"))

    cr = check("Auto Scaling group with unhealthy or missing instances", "Housekeeping", ("autoscaling_groups",))
    for g in R.get("autoscaling_groups", []):
        cr.checked += 1
        if (g.get("Unhealthy") or 0) or (g.get("InService") or 0) < (g.get("Desired") or 0):
            add(cr, "Medium", "Auto Scaling Group", g["AutoScalingGroupName"], "", g.get("Region"),
                f"{g.get('InService')} in service of {g.get('Desired')} desired, {g.get('Unhealthy')} unhealthy",
                "Check the group's activity history for launch failures.", acct=g.get("Account"))

    cr = check("Certificate expired or expiring soon", "Reliability & backup", ("acm_certificates",))
    for c in R.get("acm_certificates", []):
        cr.checked += 1
        days = c.get("DaysToExpiry")
        if isinstance(days, int) and days <= CERT_WARN_DAYS and c.get("Status") in ("ISSUED", "EXPIRED"):
            imported = c.get("Type") == "IMPORTED" or c.get("RenewalEligibility") == "INELIGIBLE"
            add(cr, "High" if days <= 14 or imported else "Medium", "ACM Certificate", c.get("DomainName"), "",
                c.get("Region"), f"{'Expired' if days < 0 else f'Expires in {days} days'} "
                                 f"({c.get('Type')}, in use: {c.get('InUse')})",
                "Imported certificates never auto-renew: re-import a new one." if imported else
                "Check that DNS/email validation still works so ACM can renew it.", acct=c.get("Account"))

    # ---- Monitoring ----------------------------------------------------------------------------
    cr = check("CloudWatch alarm in ALARM state", "Housekeeping", ("cloudwatch_alarms",))
    for a in R.get("cloudwatch_alarms", []):
        cr.checked += 1
        if a.get("State") == "ALARM":
            add(cr, "Medium", "CloudWatch Alarm", a.get("AlarmName"), "", a.get("Region"),
                f"In ALARM since {str(a.get('Since'))[:16]} ({a.get('Metric')} {a.get('Dimensions')})",
                "Investigate, or fix the threshold if it is noise.", acct=a.get("Account"))

    cr = check("CloudWatch alarm with no actions", "Housekeeping", ("cloudwatch_alarms",))
    for a in R.get("cloudwatch_alarms", []):
        cr.checked += 1
        if not a.get("ActionsEnabled") or not a.get("AlarmActions"):
            add(cr, "Low", "CloudWatch Alarm", a.get("AlarmName"), "", a.get("Region"),
                "Nobody is notified when it fires", "Add an SNS action, or delete the alarm.", acct=a.get("Account"))

    # ---- Cost ----------------------------------------------------------------------------------
    cr = check("Unattached EBS volume", "Cost", ("ebs_volumes",))
    for v in R.get("ebs_volumes", []):
        cr.checked += 1
        if v.get("State") == "available":
            add(cr, "Low", "EBS Volume", v.get("VolumeId"), v.get("Name"), v.get("Region"),
                f"{v.get('SizeGiB')} GiB {v.get('VolumeType')}, created {str(v.get('CreateTime'))[:10]}",
                "Snapshot it if needed, then delete.", acct=v.get("Account"))

    cr = check("gp2 volume (gp3 is cheaper)", "Cost", ("ebs_volumes",))
    for v in R.get("ebs_volumes", []):
        cr.checked += 1
        if v.get("VolumeType") == "gp2":
            add(cr, "Low", "EBS Volume", v.get("VolumeId"), v.get("Name"), v.get("Region"),
                f"{v.get('SizeGiB')} GiB gp2", "Modify to gp3 (online, no downtime); about 20% cheaper per GiB.", acct=v.get("Account"))

    cr = check(f"Snapshot older than {SNAPSHOT_DAYS} days", "Cost", ("ebs_snapshots",))
    for s in R.get("ebs_snapshots", []):
        cr.checked += 1
        age = _age(s.get("StartTime"))
        if age is not None and age > SNAPSHOT_DAYS:
            add(cr, "Low", "EBS Snapshot", s.get("SnapshotId"), s.get("Name"), s.get("Region"),
                f"{age} days old, {s.get('SizeGiB')} GiB - {s.get('Description') or ''}".strip(" -"),
                "Delete if no retention rule needs it, or move to the archive tier.", acct=s.get("Account"))

    cr = check("Elastic IP not attached", "Cost", ("elastic_ips",))
    for e in R.get("elastic_ips", []):
        cr.checked += 1
        if not e.get("Associated"):
            add(cr, "Low", "Elastic IP", e.get("PublicIp"), e.get("Name"), e.get("Region"),
                "Allocated but not associated (billed hourly)", "Release it if it is not reserved for a reason.", acct=e.get("Account"))

    cr = check(f"Instance stopped more than {STOPPED_DAYS} days", "Cost", ("ec2_instances",))
    for i in instances:
        if i.get("State") != "stopped":
            continue
        cr.checked += 1
        age = _age(i.get("StoppedSince"))
        if age is not None and age > STOPPED_DAYS:
            add(cr, "Low", "EC2 Instance", i["InstanceId"], i.get("Name"), i.get("Region"),
                f"Stopped since {i.get('StoppedSince')} ({age} days); its EBS volumes are still billed",
                "Create an AMI and terminate it, or document why it is kept.", acct=i.get("Account"))

    # ---- Housekeeping --------------------------------------------------------------------------
    cr = check("Secret not rotated", "Security", ("secrets",))
    for s in R.get("secrets", []):
        cr.checked += 1
        if not s.get("RotationEnabled"):
            add(cr, "Low", "Secret", s.get("Name"), "", s.get("Region"), "Automatic rotation is off",
                "Turn on rotation, or record the manual rotation procedure.", acct=s.get("Account"))

    cr = check(f"Secret not read for {SECRET_IDLE_DAYS} days", "Housekeeping", ("secrets",))
    for s in R.get("secrets", []):
        cr.checked += 1
        d = s.get("DaysSinceAccess")
        if isinstance(d, int) and d > SECRET_IDLE_DAYS:
            add(cr, "Low", "Secret", s.get("Name"), "", s.get("Region"), f"Last read {d} days ago",
                "Confirm it is still needed; delete it if not (it costs per secret per month).", acct=s.get("Account"))

    cr = check("ECR repository without scan on push", "Security", ("ecr_repositories",))
    for r in R.get("ecr_repositories", []):
        cr.checked += 1
        if r.get("ScanOnPush") is False:
            add(cr, "Low", "ECR Repository", r.get("RepositoryName"), "", r.get("Region"),
                "Images are not scanned when pushed", "Turn on scan on push, or registry-level enhanced scanning.", acct=r.get("Account"))

    cr = check("SQS queue without a dead-letter queue", "Housekeeping", ("sqs_queues",))
    # dead-letter queues are the ones some queue's redrive policy points at, whatever they are called
    targets = {q.get("_redrive_target") for q in R.get("sqs_queues", [])} - {None, ""}
    for q in R.get("sqs_queues", []):
        if q.get("DeadLetterQueue") is None or q.get("_arn") in targets:     # None: policy not read
            continue
        cr.checked += 1
        if q.get("DeadLetterQueue") is False:
            add(cr, "Low", "SQS Queue", q.get("QueueName"), "", q.get("Region"),
                "Messages that keep failing are retried until they expire",
                "Add a redrive policy to a dead-letter queue.", acct=q.get("Account"))

    # ---- Security ------------------------------------------------------------------------------
    cr = check("Security group open to the internet", "Security", ("security_group_rules",))
    for r in R.get("security_group_rules", []):
        cr.checked += 1
        ports = str(r.get("Ports"))
        if r.get("OpenToWorld") in (True, "True", "true") and ports not in ("80", "443"):
            add(cr, "High" if _admin_open(str(r.get("Protocol")).lower(), ports) else "Medium", "Security Group", r.get("GroupId"),
                r.get("GroupName"), r.get("Region"), f"Inbound {r.get('Protocol')}/{ports} from {r.get('Source')}",
                "Limit the source to known ranges; use Session Manager instead of open SSH/RDP.", acct=r.get("Account"))

    cr = check(PUBLIC_CHECK, "Security", tuple(PUBLIC_SOURCES.values()))

    def add_public(severity, rtype, rid, region, detail, action, acct):
        add(cr, severity, rtype, rid, "", region, detail, action, acct=acct, inputs=(PUBLIC_SOURCES[rtype],))
    for d in R.get("rds_instances", []):
        cr.checked += 1
        if d.get("PubliclyAccessible") is True:
            add_public("High", "RDS Instance", d.get("DBInstanceIdentifier"), d.get("Region"),
                       "Database is publicly accessible", "Set PubliclyAccessible to false.", d.get("Account"))
    for b in R.get("s3_buckets", []):
        # Block Public Access on the bucket or the account can cancel a public policy or ACL
        by_policy = b.get("PolicyIsPublic") is True and not b.get("_policy_restricted")
        public = by_policy or (b.get("AclPublic") is True and not b.get("_acl_ignored"))
        if not public and (_unread_value(b.get("PolicyIsPublic")) or _unread_value(b.get("AclPublic"))):
            continue                                    # not checked (the scan errors say why)
        cr.checked += 1
        if public:
            # the account-wide block wasn't read, so it may cancel this: still listed, so history keeps it open
            unsure = bool(b.get("_block_unread"))
            add_public("Medium" if unsure else "High", "S3 Bucket", b.get("Bucket"), b.get("BucketRegion"),
                       f"Public by {'policy' if by_policy else 'ACL'}"
                       + (" (not confirmed: the account-wide Block Public Access setting was not read)"
                          if unsure else ""),
                       "Remove public access unless the bucket is meant to be public; turn on Block Public Access.",
                       b.get("Account"))
    for fn in R.get("lambda_functions", []):
        cr.checked += 1
        if "NONE" in str(fn.get("FunctionUrlAuth", "")).split(", "):
            add_public("Medium", "Lambda Function", fn.get("FunctionName"), fn.get("Region"),
                       "Function URL with AuthType NONE", "Use AuthType AWS_IAM or put authentication in front.",
                       fn.get("Account"))
    for o in R.get("opensearch_domains", []):
        cr.checked += 1
        if o.get("VpcId") == "(public)":
            add_public("Medium", "OpenSearch Domain", o.get("DomainName"), o.get("Region"),
                       "Public endpoint (not in a VPC)", "Move the domain into a VPC.", o.get("Account"))
    for e in R.get("eks_clusters", []):
        cr.checked += 1
        if e.get("PublicEndpoint") in (True, "True") and "0.0.0.0/0" in str(e.get("PublicAccessCidrs")):
            add_public("Medium", "EKS Cluster", e.get("ClusterName"), e.get("Region"),
                       "API endpoint open to 0.0.0.0/0", "Use a private endpoint or restrict the CIDRs.", e.get("Account"))
    for lb in R.get("load_balancers", []):
        plain = str(lb.get("HTTPWithoutRedirect") or "")
        if lb.get("Scheme") == "internet-facing" and plain and not plain.startswith("<"):
            add_public("Medium", "Load Balancer", lb.get("Name"), lb.get("Region"),
                       f"Plain HTTP on port {plain} with no redirect to HTTPS", "Redirect HTTP to HTTPS.", lb.get("Account"))

    cr = check("Instance allows IMDSv1", "Security", ("ec2_instances",))
    for i in instances:
        cr.checked += 1
        if i.get("IMDSv2Required") is False:
            add(cr, "Low", "EC2 Instance", i["InstanceId"], i.get("Name"), i.get("Region"),
                "IMDSv2 not required", "Set HttpTokens=required (check the app supports IMDSv2 first).", acct=i.get("Account"))

    cr = check("IAM user with console access and no MFA", "Security", ("iam_users",))
    # "<...>": the user's credential data wasn't read (see Scan Errors), so it isn't counted as checked
    read_users = [u for u in R.get("iam_users", []) if not str(u.get("ConsoleAccess", "")).startswith("<")]
    for u in read_users:
        cr.checked += 1
        if u.get("ConsoleAccess") in (True, "true") and u.get("MFAEnabled") is False:
            priv = u.get("Privileged") is True
            add(cr, "High" if priv else "Medium", "IAM User", u.get("UserName"), "", "global",
                "Administrator without MFA" if priv else "Console password without MFA", "Require MFA.", acct=u.get("Account"))

    cr = check("Old or unused IAM credentials", "Security", ("iam_users",))
    for u in read_users:
        cr.checked += 1
        age = u.get("OldestActiveKeyAgeDays")
        if isinstance(age, int) and age > KEY_AGE_DAYS:
            add(cr, "Medium", "IAM User", u.get("UserName"), "", "global", f"Active access key {age} days old",
                "Rotate the key, or replace it with a role.", acct=u.get("Account"))
        last = [d for d in (days_since(u.get(k)) for k in ("PasswordLastUsed", "AccessKey1LastUsed",
                                                            "AccessKey2LastUsed")) if d is not None]
        idle = min(last) if last else days_since(u.get("CreateDate"))
        if idle is not None and idle > INACTIVE_DAYS and (u.get("ConsoleAccess") in (True, "true")
                                                          or (u.get("ActiveAccessKeys") or 0) > 0):
            add(cr, "Medium", "IAM User", u.get("UserName"), "", "global",
                f"Credentials active but unused for {idle} days", "Disable the password and keys.", acct=u.get("Account"))

    cr = check("Root account risk", "Security", ("iam_account_settings",))
    by_acct: dict = {}
    for r in R.get("iam_account_settings", []):
        by_acct.setdefault(r.get("Account", res.account), {})[r.get("Setting")] = r.get("Value")
    for acct, settings in sorted(by_acct.items(), key=str):
        cr.checked += 1
        if str(settings.get("Summary.AccountMFAEnabled")) == "0":
            add(cr, "High", "AWS Account", acct, "", "global", "Root user has no MFA", "Enable MFA on root.", acct=acct)
        if str(settings.get("Summary.AccountAccessKeysPresent")) == "1":
            add(cr, "High", "AWS Account", acct, "", "global", "Root user has access keys", "Delete the root access keys.", acct=acct)

    cr = check("Unencrypted storage", "Security", ("ebs_volumes", "rds_instances", "s3_buckets"))
    for v in R.get("ebs_volumes", []):
        cr.checked += 1
        if v.get("Encrypted") is False:
            add(cr, "Low", "EBS Volume", v.get("VolumeId"), v.get("Name"), v.get("Region"), "Not encrypted",
                "Turn on EBS encryption by default; migrate the data at the next rebuild.", acct=v.get("Account"))
    for d in R.get("rds_instances", []):
        cr.checked += 1
        if d.get("StorageEncrypted") is False:
            add(cr, "Medium", "RDS Instance", d.get("DBInstanceIdentifier"), "", d.get("Region"), "Not encrypted",
                "Restore from an encrypted snapshot copy.", acct=d.get("Account"))
    for b in R.get("s3_buckets", []):
        if _unread_value(b.get("DefaultEncryption")):
            continue
        cr.checked += 1
        if str(b.get("DefaultEncryption")) == "none":
            add(cr, "Low", "S3 Bucket", b.get("Bucket"), "", b.get("BucketRegion"), "No default encryption",
                "Set default encryption.", acct=b.get("Account"))

    from .morechecks import mark_replaced, run_more
    run_more(res, check, add, R, instances, readable)
    findings = _merge(findings)
    mark_replaced(findings, instances, res.account)
    for cr in summary.values():
        cr.findings = sum(f.check == cr.check for f in findings)
        if cr.check in gaps and not cr.not_checked:
            unread, regions = gaps[cr.check]
            # "source data incomplete": history then judges each finding by its own account and Region
            cr.not_checked = (f"source data incomplete: {', '.join(sorted(unread))} not read in "
                              f"{', '.join(sorted(regions))}")

    # Checks whose source collector was not part of this scan at all are not listed.
    results = [c for c in summary.values() if not c.not_checked.startswith("not scanned")]
    # Within a severity and category: known-exploited first, then overdue, then checks in the order defined
    rank = {name: i for i, name in enumerate(summary)}
    rank["Missing patch fixes a known-exploited CVE (CISA KEV)"] = -2
    for name in summary:
        if name.startswith("Critical or security patch missing over"):
            rank[name] = -1
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), CATEGORY_ORDER.index(f.category)
                                 if f.category in CATEGORY_ORDER else 9, rank.get(f.check, 99), f.region,
                                 str(f.resource)))
    return findings, results


NOT_COVERED = (
    "Not covered by these checks: utilisation and right-sizing (needs CloudWatch metrics over time), "
    "Savings Plans/Reserved Instance utilisation, costs in dollars, application-level health, "
    "backup restore testing, and resources in services this report does not cover."
)


FINDING_COLUMNS = ("Severity", "Category", "Check", "Resource type", "Resource", "Name", "Account", "Region",
                   "Detail", "Suggested action", "Due", "Fix command", "Finding ID", "First seen", "Reference")


def finding_rows(findings: list[OpsFinding]) -> list[dict]:
    from .checkdocs import reference_for
    return [dict(zip(FINDING_COLUMNS, (f.severity, f.category, f.check, f.resource_type, f.resource, f.name,
                                       f.account, f.region, f.detail, f.action,
                                       (f.due + " (overdue)") if f.overdue else f.due, f.fix, f.finding_id,
                                       f.first_seen, reference_for(f.check)))) for f in findings]


def check_rows(results: list[CheckResult]) -> list[dict]:
    from .checkdocs import reference_for
    order = CATEGORY_ORDER
    out = []
    for c in sorted(results, key=lambda c: (order.index(c.category) if c.category in order else 9, c.check)):
        status = (f"Partly checked - {c.not_checked}" if c.not_checked else
                  "Nothing to check" if not c.checked else "OK" if not c.findings else "Action needed")
        out.append({"Category": c.category, "Check": c.check, "Checked": c.checked, "Findings": c.findings,
                    "Status": status, "Reference": reference_for(c.check)})
    return out
