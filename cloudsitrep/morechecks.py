"""Operations Checks added in 0.12: lifecycle, patch run results, Inspector, health and events,
hybrid connectivity, pending maintenance, capacity, account monitoring and housekeeping.

Same rules as opschecks.py: nothing here calls AWS; a check only judges data that was read, and is
"Partly checked" where its source data failed somewhere. Thresholds are the constants below.
"""
from __future__ import annotations

import ipaddress
from datetime import date, datetime, timezone


PENDING_MAINT_DAYS = 30      # RDS pending maintenance applied automatically within this many days
QUOTA_WARN_PCT = 80          # service quota usage worth raising
QUOTA_HIGH_PCT = 95
SUBNET_FREE_PCT = 10         # subnet with fewer free addresses than this share (or fewer than SUBNET_FREE_MIN)
SUBNET_FREE_MIN = 16
RESERVATION_DAYS = 60        # reservation or Savings Plan ending within this many days
LOG_GB = 1                   # never-expiring log groups at least this large
WINDOW_IDLE_OK = ("SUCCESS",)
INSPECTOR_IGNORE = {"EC2_INSTANCE_STOPPED", "EXCLUDED_BY_TAG", "RESOURCE_TERMINATED", "PENDING_INITIAL_SCAN",
                    "UNSUPPORTED_OS"}


RISKY_PORTS = (22, 3389, 1433, 1521, 3306, 5432, 5985, 5986, 6379, 9200, 27017)   # remote admin and databases


def _in_range(ports, p: int) -> bool:
    """True when `p` is inside a "22" / "1024-65535" port string."""
    try:
        lo, _, hi = str(ports).partition("-")
        return int(lo) <= p <= int(hi or lo)
    except ValueError:
        return False


def _when(v):
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00")) if v else None
    except ValueError:
        return None


def _days_until(v, now) -> int | None:
    t = _when(v)
    return None if t is None else (t - now).days


def replaced_by(i: dict) -> str:
    """'asg:<name>' / 'eb:<name>' when an Auto Scaling group or Beanstalk environment owns the instance:
    it is replaced from an image, so in-place patches are lost at the next replacement."""
    tags = i.get("_tags") or {}
    if tags.get("elasticbeanstalk:environment-name"):
        return "eb:" + tags["elasticbeanstalk:environment-name"]
    if tags.get("aws:autoscaling:groupName"):
        return "asg:" + tags["aws:autoscaling:groupName"]
    return ""


def run_more(res, check, add, R, instances) -> None:
    now = res.started if res.started.tzinfo else res.started.replace(tzinfo=timezone.utc)
    today: date = now.date()
    acct_of = lambda r: r.get("Account") or res.account  # noqa: E731

    # ---- Lifecycle: the End of Support register ----------------------------------------------------
    from .lifecycle import DEPRECATED, EXTENDED, PAST, SOON, support_rows
    sup = support_rows(res, today)
    plans = (
        ("Lambda runtime deprecated or ending soon", "Lambda Function", ("lambda_functions",),
         "Move the function to a supported runtime ({0}); test, then update the runtime setting."),
        ("Database engine past standard support (Extended Support charges)", "RDS", ("rds_engine_lifecycle",),
         "Upgrade the major version (a blue/green deployment keeps downtime short); until then RDS Extended "
         "Support is billed per vCPU-hour."),
        ("EKS version past or near end of standard support", "EKS Cluster", ("eks_versions", "eks_clusters"),
         "Upgrade the control plane one minor version at a time, then the node groups and add-ons."),
        ("Elastic Beanstalk platform branch deprecated or retired", "Beanstalk Environment",
         ("beanstalk_environments",),
         "Move the environment to a supported platform branch (clone, test, swap CNAMEs)."),
        ("ElastiCache engine past or near end of standard support", "ElastiCache Cluster", ("elasticache_clusters",),
         "Upgrade to Valkey or Redis OSS 7 (a supported major version); Extended Support adds a premium."),
        ("OpenSearch version past or near end of standard support", "OpenSearch Domain", ("opensearch_domains",),
         "Upgrade the domain (in-place upgrade, one major version at a time) to a supported version."),
    )
    for name, prefix, sources, action in plans:
        cr = check(name, "Lifecycle", sources)
        for r in sup:
            if not r["ResourceType"].startswith(prefix):
                continue
            cr.checked += 1
            if r["Status"] in (PAST, EXTENDED, SOON, DEPRECATED):
                sev = "High" if r["Status"] in (PAST, EXTENDED) else "Medium"
                when = f" (ends {r['StandardSupportEnds']})" if r["Status"] == SOON and r["StandardSupportEnds"] else ""
                add(cr, sev, r["ResourceType"], r["Resource"], r["Name"], r["Region"],
                    f"{r['Version']}: {r['Status']}{when}. {r['Note']}",
                    action.format("see the End of Support sheet"), acct=r["Account"])

    # ---- Patching: did it actually run? ----------------------------------------------------------------
    from .collectors.patchops import FAILED
    inst_by = {(acct_of(i), i.get("InstanceId")): i for i in instances}
    running = {k for k, i in inst_by.items() if i.get("State") == "running"}
    # A failure counts while it is newer than the instance's last successful operation (Patch Manager's
    # compliance data is written by successful scans and installs only).
    last_ok = {(p.get("Account") or res.account, p.get("InstanceId")): _when(p.get("LastOperationEnd"))
               for p in R.get("patch_compliance", [])}
    cr = check("Last patch run failed", "Patching", ("patch_runs",))
    for r in R.get("patch_runs", []):
        if not r.get("LastFailure"):
            continue
        key = (acct_of(r), r.get("InstanceId"))
        if inst_by and key not in running and not str(r.get("InstanceId", "")).startswith("mi-"):
            continue
        cr.checked += 1
        failed_at, ok_at = _when(r.get("LastFailure")), last_ok.get(key)
        if ok_at and failed_at and ok_at >= failed_at:
            continue                                  # a later scan or install succeeded
        i = inst_by.get(key, {})
        add(cr, "High", "EC2 Instance", r["InstanceId"], i.get("Name") or r.get("InstanceName"), r.get("Region"),
            f"AWS-RunPatchBaseline {r.get('LastFailureOperation') or ''} {r.get('LastFailureStatus')} on "
            f"{str(r.get('LastFailure'))[:16]}" + (f": {r['LastFailureDetail']}" if r.get("LastFailureDetail") else "")
            + f"; last successful Patch Manager operation: {str(ok_at)[:16] if ok_at else 'none recorded'}"
            + f" ({r.get('Failed30d')} failed run(s) in 30 days)",
            f"Read the output (aws ssm get-command-invocation --command-id {r.get('LastFailureCommandId')} "
            f"--instance-id {r['InstanceId']}), fix the cause (disk space, repository access, agent), re-run.",
            acct=acct_of(r))
    cr = check("State Manager association failing", "Patching", ("patch_runs",))
    for r in R.get("patch_runs", []):
        if not r.get("AssociationStatus"):
            continue
        cr.checked += 1
        if r["AssociationStatus"] == "NON_COMPLIANT":
            i = inst_by.get((acct_of(r), r.get("InstanceId")), {})
            add(cr, "Medium", "EC2 Instance", r["InstanceId"], i.get("Name") or r.get("InstanceName"), r.get("Region"),
                f"{r.get('AssociationsFailing') or 'Some'} State Manager association(s) failing "
                f"(last run {str(r.get('AssociationLastRun'))[:16]})",
                "Systems Manager > State Manager: open the association's execution history for this instance "
                "(patch policies run as associations).", acct=acct_of(r))

    patching_windows = {(s.get("Account") or res.account, s.get("Region"), s.get("WindowId") or s.get("Id"))
                        for s in R.get("patch_schedules", []) if s.get("Patching") and s.get("Type") == "Maintenance window"}
    know_patching = "patch_schedules" in R
    cr = check("Maintenance window's last run failed", "Patching", ("maintenance_window_runs",))
    cr2 = check("Enabled maintenance window hasn't run in 35 days", "Patching", ("maintenance_window_runs",))
    for w in R.get("maintenance_window_runs", []):
        patches = (acct_of(w), w.get("Region"), w.get("WindowId")) in patching_windows
        if know_patching and patching_windows and not patches:
            continue                              # judge the windows that patch, when we know which they are
        cr.checked += 1
        label = "Patching maintenance window" if patches else "Maintenance window"
        if w.get("LastRunStatus") in ("FAILED", "TIMED_OUT"):
            add(cr, "High", label, w.get("WindowId"), w.get("Name"), w.get("Region"),
                f"Last run {w['LastRunStatus']} on {str(w.get('LastRunStart'))[:16]}"
                + (f": {w['LastRunDetail']}" if w.get("LastRunDetail") else "")
                + f"; last success {str(w.get('LastSuccess'))[:10] if w.get('LastSuccess') else 'none in 35 days'}",
                f"aws ssm describe-maintenance-window-execution-tasks --window-execution-id "
                f"{w.get('LastRunExecutionId')}: see which task failed on which instances, fix, and re-run.",
                acct=acct_of(w))
        if w.get("Enabled") and not w.get("Runs35d") and "rate(" not in str(w.get("Schedule", "")) \
                and "at(" not in str(w.get("Schedule", "")):
            cr2.checked += 1
            add(cr2, "Medium", label, w.get("WindowId"), w.get("Name"), w.get("Region"),
                f"No runs in 35 days (schedule {w.get('Schedule') or '?'}, next {w.get('NextRun') or '?'})",
                "Check the schedule, time zone, start/end dates and cutoff; a window that never opens patches nothing.",
                acct=acct_of(w))

    cr = check("Elastic Beanstalk environment without managed platform updates", "Patching",
               ("beanstalk_environments",))
    for e in R.get("beanstalk_environments", []):
        if e.get("ManagedUpdates") is None:
            continue
        cr.checked += 1
        if e["ManagedUpdates"] is False:
            add(cr, "Medium", "Beanstalk Environment", e.get("EnvironmentName"), e.get("Application"), e.get("Region"),
                "Managed platform updates are off: OS and platform patches arrive only when someone deploys a new "
                "platform version", "Turn on managed platform updates (weekly window, minor or patch level).",
                acct=acct_of(e))

    # ---- Patching: Amazon Inspector ------------------------------------------------------------------
    from .kev import known_exploited, ransomware
    from .patching import status_rows
    pstatus = {(r.get("Account") or res.account, r["InstanceId"]): r for r in status_rows(res)} \
        if "patch_compliance" in R else {}
    insp = R.get("inspector", [])
    cr = check("Inspector finds critical/high CVEs that Patch Manager calls compliant", "Patching",
               ("inspector", "patch_compliance"))
    for r in insp:
        if r.get("ResourceType") != "EC2 Instance":
            continue
        p = pstatus.get((acct_of(r), r.get("ResourceId")))
        if not p:
            continue
        cr.checked += 1
        n = (r.get("Critical") or 0) + (r.get("High") or 0)
        if n and r.get("FixAvailable") and p.get("PatchStatus") == "Compliant":
            add(cr, "High", "EC2 Instance", r["ResourceId"], p.get("Name"), r.get("Region"),
                f"Inspector: {r.get('Critical') or 0} critical, {r.get('High') or 0} high ({r.get('FixAvailable')} "
                f"with a fix); Patch Manager: Compliant. CVEs: {r.get('CriticalHighCVEs', '')[:300]}",
                "The patch baseline doesn't approve these fixes (classification, severity or auto-approval delay "
                "filters, or packages outside the OS repositories). Widen the baseline or patch the application "
                "packages; see the Inspector Findings sheet.", acct=acct_of(r))
    cr = check("Inspector: known-exploited CVE (CISA KEV) present", "Patching", ("inspector",))
    for r in insp:
        cr.checked += 1
        kev = known_exploited(" ".join(r.get("_cve_list") or []) or r.get("CriticalHighCVEs", ""))
        if kev:
            add(cr, "High", r["ResourceType"], r["ResourceId"], "", r.get("Region"),
                f"{len(kev)} known-exploited CVE(s) found by Inspector: {', '.join(kev[:6])}"
                + (" ..." if len(kev) > 6 else "") + (" - used in ransomware campaigns" if ransomware(kev) else ""),
                "Patch first (CISA KEV due dates apply); for Lambda and container images rebuild with fixed packages.",
                acct=acct_of(r))
    cr = check("Lambda function or container image with critical vulnerabilities", "Patching", ("inspector",))
    for r in insp:
        if r.get("ResourceType") == "EC2 Instance":
            continue
        cr.checked += 1
        if r.get("Critical"):
            add(cr, "Medium", r["ResourceType"], r["ResourceId"], "", r.get("Region"),
                f"Inspector: {r['Critical']} critical, {r.get('High') or 0} high vulnerabilities",
                "Update the dependencies and redeploy (rebuild the image from a patched base image).", acct=acct_of(r))
    cr = check("Running instance not scanned by Inspector", "Patching", ("inspector", "ec2_instances"))
    covered = {(acct_of(r), r.get("Region"), r.get("ResourceId")): r for r in insp if r.get("ResourceType") == "EC2 Instance"}
    insp_regions = {(acct_of(r), r.get("Region")) for r in insp}
    for i in instances:
        if i.get("State") != "running" or (acct_of(i), i.get("Region")) not in insp_regions:
            continue
        cr.checked += 1
        c = covered.get((acct_of(i), i.get("Region"), i.get("InstanceId")))
        reason = (c or {}).get("ScanReason", "")
        if c is None or ((c.get("ScanStatus") == "INACTIVE") and reason not in INSPECTOR_IGNORE):
            add(cr, "Low", "EC2 Instance", i.get("InstanceId"), i.get("Name"), i.get("Region"),
                f"Inspector: {reason or 'not covered'}",
                "Inspector scans through the SSM agent (or agentless): make the instance SSM-managed, or check "
                "the reason on Inspector > Account management > Instances.", acct=acct_of(i))

    # ---- Security: ports Inspector finds reachable from the Internet ------------------------------------
    cr = check("Instance ports reachable from the Internet (Inspector)", "Security", ("inspector_reachability",))
    by_inst: dict[tuple, list[dict]] = {}
    for r in R.get("inspector_reachability", []):
        if r.get("ReachableFrom") == "Internet":
            by_inst.setdefault((acct_of(r), r.get("Region"), r.get("InstanceId")), []).append(r)
    cr.checked += len(by_inst)
    for (acct, region, iid), rs in sorted(by_inst.items(), key=lambda kv: str(kv[0])):
        hot = sorted({p for r in rs for p in RISKY_PORTS if _in_range(r.get("Ports"), p)})
        lst = sorted({f"{r.get('Protocol')}/{r.get('Ports')}" for r in rs})
        add(cr, "High" if hot else "Medium", "EC2 Instance", iid, inst_by.get((acct, iid), {}).get("Name"), region,
            f"Reachable from the Internet through AWS networking (not the host firewall): {', '.join(lst[:12])}"
            + (" ..." if len(lst) > 12 else "") + (f"; sensitive ports: {', '.join(map(str, hot))}" if hot else ""),
            "Narrow the security group (and NACL) to known source ranges, or remove the rule; for SSH/RDP use Session "
            f"Manager. Example: aws ec2 revoke-security-group-ingress --group-id <sg-id> --protocol tcp --port {hot[0] if hot else '<port>'} "
            f"--cidr 0.0.0.0/0 --region {region} (find the group: aws ec2 describe-instances --instance-ids {iid} "
            "--query 'Reservations[].Instances[].SecurityGroups').", acct=acct)

    # ---- Reliability: EC2 health and events ------------------------------------------------------------
    cr = check("EC2 scheduled event (retirement, reboot, maintenance)", "Reliability & backup", ("ec2_health",))
    cr2 = check("EC2 status check failing", "Reliability & backup", ("ec2_health",))
    for h in R.get("ec2_health", []):
        cr.checked += 1
        cr2.checked += 1
        i = inst_by.get((acct_of(h), h.get("InstanceId")), {})
        if h.get("NextEvent"):
            hard = h["NextEvent"] in ("instance-retirement", "instance-stop")
            add(cr, "High" if hard else "Medium", "EC2 Instance", h["InstanceId"], i.get("Name"), h.get("Region"),
                f"{h['NextEvent']} from {str(h.get('NextEventStart'))[:16]}: {h.get('NextEventDescription', '')}",
                "Stop and start the instance yourself in a maintenance window before the event (it moves to new "
                "hardware); for a reboot event, reboot it when it suits you." if hard or "system" in h["NextEvent"]
                else "Reboot the instance in a maintenance window before the event date.", acct=acct_of(h))
        bad = [part for part, k in (("system", "SystemStatus"), ("instance", "InstanceStatus"), ("EBS", "EbsStatus"))
               if h.get(k) == "impaired"]
        if bad:
            add(cr2, "High", "EC2 Instance", h["InstanceId"], i.get("Name"), h.get("Region"),
                f"{' and '.join(bad)} status check failing since {str(h.get('ImpairedSince'))[:16]}",
                "System check: stop/start to move hosts. Instance check: look at the console output and "
                "screenshot (OS, network or disk problem). Add a CloudWatch alarm with auto-recover.", acct=acct_of(h))

    cr = check("Elastic Beanstalk environment unhealthy", "Reliability & backup", ("beanstalk_environments",))
    for e in R.get("beanstalk_environments", []):
        cr.checked += 1
        if e.get("Health") in ("Red", "Yellow"):
            add(cr, "High" if e["Health"] == "Red" else "Medium", "Beanstalk Environment", e.get("EnvironmentName"),
                e.get("Application"), e.get("Region"), f"Health {e['Health']} ({e.get('HealthStatus') or '?'})",
                "Open the environment's Health page and recent events.", acct=acct_of(e))

    # ---- Reliability: hybrid connectivity --------------------------------------------------------------
    cr = check("VPN tunnel down", "Reliability & backup", ("vpn_connections",))
    for v in R.get("vpn_connections", []):
        if v.get("State") != "available":
            continue
        cr.checked += 1
        up, total = v.get("TunnelsUp") or 0, v.get("Tunnels") or 0
        if total and up < total:
            add(cr, "High" if up == 0 else "Medium", "VPN Connection", v["VpnConnectionId"], v.get("Name"),
                v.get("Region"), f"{up} of {total} tunnels up ({v.get('TunnelDetail')})" +
                ("" if up else ": the connection is down") + ("" if up == 0 else ": no redundancy"),
                "Check the customer gateway device's tunnel configuration and logs (IKE/IPsec, BGP).", acct=acct_of(v))
    cr = check("Direct Connect connection or virtual interface down", "Reliability & backup", ("direct_connect",))
    for d in R.get("direct_connect", []):
        cr.checked += 1
        if d.get("State") == "down":
            add(cr, "High", "Direct Connect " + ("connection" if d.get("Kind") == "Connection" else "virtual interface"),
                d.get("Id"), d.get("Name"), d.get("Region"), f"State down at {d.get('Location') or '?'}",
                "Check the cross-connect and router with your provider; for a VIF, check BGP.", acct=acct_of(d))

    # ---- Reliability: pending maintenance --------------------------------------------------------------
    cr = check("Pending database maintenance", "Reliability & backup", ("pending_maintenance",))
    for p in R.get("pending_maintenance", []):
        cr.checked += 1
        due = _days_until(p.get("AppliesBy"), now)
        if p.get("Service") == "RDS":
            sev = "Medium" if due is not None and due <= PENDING_MAINT_DAYS else "Low"
            when = f"; applied automatically in {due} days ({str(p.get('AppliesBy'))[:10]})" if due is not None else ""
        else:
            sev = "High" if p.get("Severity") in ("critical",) else "Medium" if p.get("Severity") == "important" else "Low"
            when = f"; apply by {str(p.get('AppliesBy'))[:10]}" if p.get("AppliesBy") else ""
        act = (f"Apply it in your own window before AWS does: aws rds apply-pending-maintenance-action "
               f"--resource-identifier {p.get('_arn')} --apply-action {p.get('Action')} --opt-in-type next-maintenance"
               if p.get("Service") == "RDS" and p.get("_arn") else
               "Apply the service update in a quiet period (ElastiCache > Service updates), before its apply-by date.")
        add(cr, sev, f"{p.get('Service')} resource", p.get("Resource"), "", p.get("Region"),
            f"{p.get('Action')}: {p.get('Description') or ''} ({p.get('Status')}){when}", act, acct=acct_of(p))
    cr = check("OpenSearch service software update available", "Reliability & backup", ("opensearch_domains",))
    for d in R.get("opensearch_domains", []):
        cr.checked += 1
        if d.get("SoftwareUpdate") == "available":
            due = _days_until(d.get("SoftwareAutoUpdateDate"), now)
            add(cr, "Medium" if due is not None and due <= 30 else "Low", "OpenSearch Domain", d.get("DomainName"),
                "", d.get("Region"), f"Update to {d.get('SoftwareNewVersion') or 'a newer service software version'}"
                + (f"; applied automatically on {str(d.get('SoftwareAutoUpdateDate'))[:10]}" if due is not None else ""),
                "Start the update in a quiet period (blue/green deployment).", acct=acct_of(d))

    cr = check("KMS key scheduled for deletion", "Reliability & backup", ("kms_keys",))
    for k in R.get("kms_keys", []):
        cr.checked += 1
        if k.get("State") == "PendingDeletion":
            add(cr, "High", "KMS Key", k.get("KeyId"), k.get("Aliases"), k.get("Region"),
                f"Deleted on {str(k.get('DeletionDate'))[:10]}: anything still encrypted with it becomes unreadable",
                "Confirm nothing uses it (CloudTrail Decrypt events); if in doubt, cancel the deletion.", acct=acct_of(k))

    # ---- Reliability: capacity ---------------------------------------------------------------------
    counts: dict[tuple, int] = {}
    for key in ("vpcs", "network_interfaces", "elastic_ips"):
        for r in R.get(key, []):
            counts[(key, acct_of(r), r.get("Region"))] = counts.get((key, acct_of(r), r.get("Region")), 0) + 1
    cr = check("Service quota nearly used", "Reliability & backup", ("service_quotas",))
    for q in R.get("service_quotas", []):
        used, value = q.get("Usage"), q.get("Value")
        if q.get("_counted"):
            if q["_counted"] not in R:
                continue
            used = counts.get((q["_counted"], acct_of(q), q.get("Region")), 0)
            q["Usage"], q["UsagePct"] = used, round(100 * used / value, 1) if value else None
        if used is None or not value:
            continue
        cr.checked += 1
        pct = 100 * used / value
        if pct >= QUOTA_WARN_PCT:
            add(cr, "High" if pct >= QUOTA_HIGH_PCT else "Medium", "Service Quota", q.get("QuotaCode"),
                q.get("QuotaName"), q.get("Region"), f"{used:g} of {value:g} used ({pct:.0f}%)",
                "Request an increase (Service Quotas console) before a launch or scale-out fails"
                + ("" if q.get("Adjustable") is not False else "; this quota isn't adjustable: clean up instead") + ".",
                acct=acct_of(q))
    cr = check("Subnet running out of IP addresses", "Reliability & backup", ("subnets",))
    for s in R.get("subnets", []):
        free = s.get("AvailableIps")
        try:
            size = ipaddress.ip_network(str(s.get("CidrBlock")), strict=False).num_addresses - 5
        except ValueError:
            continue
        if not isinstance(free, int) or size <= 0:
            continue
        cr.checked += 1
        if free == 0 or (free < SUBNET_FREE_MIN or 100 * free / size < SUBNET_FREE_PCT):
            add(cr, "High" if free == 0 else "Medium", "Subnet", s.get("SubnetId"), s.get("Name"), s.get("Region"),
                f"{free} of {size} addresses free ({s.get('CidrBlock')}, {s.get('AvailabilityZone')})",
                "Add a subnet (or a secondary VPC CIDR) and spread new launches; release unused ENIs and IPs.",
                acct=acct_of(s))

    # ---- Monitoring: is anyone watching? --------------------------------------------------------------
    cr = check("CloudTrail not logging in region", "Monitoring", ("account_monitoring",))
    cr2 = check("AWS Config not recording", "Monitoring", ("account_monitoring",))
    cr3 = check("GuardDuty off or holding high-severity findings", "Monitoring", ("account_monitoring",))
    for m in R.get("account_monitoring", []):
        reg = m.get("Region")
        cr.checked += 1
        if m.get("CloudTrailLogging") is False:
            add(cr, "High", "Region", reg, "", reg, "No CloudTrail trail is logging this region",
                "Create (or restart) a multi-region trail - organization trail where possible.", acct=acct_of(m))
        if m.get("ConfigRecording") is not None:
            cr2.checked += 1
            if m["ConfigRecording"] is False:
                add(cr2, "Low", "Region", reg, "", reg, f"Config recorder: {m.get('ConfigLastStatus')}",
                    "Turn on AWS Config recording (it is the change history you will want after an incident).",
                    acct=acct_of(m))
        if m.get("GuardDuty") and m["GuardDuty"] != "Not offered in this region":
            cr3.checked += 1
            if m["GuardDuty"] != "ENABLED":
                add(cr3, "Medium", "Region", reg, "", reg, f"GuardDuty: {m['GuardDuty']}",
                    "Enable GuardDuty (organization-wide from the delegated administrator).", acct=acct_of(m))
            elif m.get("GuardDutyHighFindings"):
                add(cr3, "High", "Region", reg, "", reg,
                    f"{m['GuardDutyHighFindings']} high-severity GuardDuty finding(s) not archived",
                    "Triage them now (GuardDuty > Findings, severity High).", acct=acct_of(m))
    cr = check("VPC without flow logs", "Monitoring", ("vpcs",))
    for v in R.get("vpcs", []):
        cr.checked += 1
        if v.get("FlowLogsEnabled") is False:
            add(cr, "Low", "VPC", v.get("VpcId"), v.get("Name"), v.get("Region"), "No flow logs",
                "Turn on VPC flow logs (to S3 is cheapest); you can't investigate traffic you didn't record.",
                acct=acct_of(v))

    # ---- Cost and housekeeping ---------------------------------------------------------------------
    cr = check(f"Reservation or Savings Plan ends within {RESERVATION_DAYS} days", "Cost",
               ("reservations", "savings_plans"))
    for r in R.get("reservations", []) + R.get("savings_plans", []):
        cr.checked += 1
        left = _days_until(r.get("End"), now)
        if left is not None and 0 <= left <= RESERVATION_DAYS:
            add(cr, "Medium", r.get("Kind"), r.get("Id"), r.get("Type"), r.get("Region"),
                f"Ends {str(r.get('End'))[:10]} ({left} days): {r.get('Detail') or ''}",
                "Renew or replace it (Cost Explorer > Reservations / Savings Plans recommendations), or costs "
                "return to On-Demand rates.", acct=acct_of(r))
    cr = check(f"Log group never expires ({LOG_GB} GB or more)", "Cost", ("log_groups",))
    for g in R.get("log_groups", []):
        cr.checked += 1
        if g.get("RetentionDays") == "Never expire" and (g.get("StoredGB") or 0) >= LOG_GB:
            add(cr, "Low", "Log Group", g.get("LogGroupName"), "", g.get("Region"),
                f"{g.get('StoredGB')} GB kept forever", "Set a retention period that matches your records policy.",
                acct=acct_of(g))
    cr = check("Unattached network interface", "Housekeeping", ("network_interfaces",))
    for n in R.get("network_interfaces", []):
        cr.checked += 1
        if n.get("Status") == "available" and not n.get("RequesterManaged") and n.get("InterfaceType") in ("interface", ""):
            add(cr, "Low", "Network Interface", n.get("NetworkInterfaceId"), n.get("Description"), n.get("Region"),
                f"Not attached ({n.get('SubnetId')}, {n.get('PrivateIp')})",
                "Delete it if nothing re-attaches it (it holds a subnet IP address).", acct=acct_of(n))
    if "network_interfaces" in R and "security_group_rules" in R:
        cr = check("Security group not used", "Housekeeping", ("security_group_rules", "network_interfaces"))
        used = {(acct_of(n), n.get("Region"), g) for n in R["network_interfaces"]
                for g in str(n.get("SecurityGroups") or "").split(", ") if g}
        referenced = {(acct_of(r), r.get("Region"), r.get("Source")) for r in R["security_group_rules"]
                      if str(r.get("Source", "")).startswith("sg-")}
        groups = {}
        for r in R["security_group_rules"]:
            groups.setdefault((acct_of(r), r.get("Region"), r.get("GroupId")), r)
        for key, r in sorted(groups.items(), key=str):
            if r.get("GroupName") == "default":
                continue
            cr.checked += 1
            if key not in used and key not in referenced:
                add(cr, "Low", "Security Group", r.get("GroupId"), r.get("GroupName"), r.get("Region"),
                    "No network interface uses it and no rule references it",
                    "Check launch templates and IaC before deleting it.", acct=key[0])


def mark_replaced(findings, instances, account) -> None:
    """Patch findings on instances that an Auto Scaling group or Beanstalk environment replaces get
    the right action: fix the image/platform, because in-place patches are lost at replacement."""
    owner = {(i.get("Account") or account, i.get("InstanceId")): replaced_by(i) for i in instances}
    for f in findings:
        if f.category != "Patching" or f.resource_type != "EC2 Instance":
            continue
        rb = owner.get((f.account, f.resource), "")
        if not rb:
            continue
        f.replaced_by = rb
        kind, _, name = rb.partition(":")
        if kind == "asg":
            f.action = (f"Replaced by Auto Scaling group {name}: patching in place doesn't survive replacement. "
                        "Publish a patched AMI in its launch template and run an instance refresh. ") + f.action
        else:
            f.action = (f"Part of Elastic Beanstalk environment {name}: patch it by applying the latest platform "
                        "version (managed platform updates). ") + f.action
