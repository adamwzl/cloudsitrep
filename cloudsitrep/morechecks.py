"""Operations Checks added in 0.12: lifecycle, patch run results, Inspector, health and events,
hybrid connectivity, pending maintenance, capacity, account monitoring and housekeeping.

Same rules as opschecks.py: nothing here calls AWS; a check only judges data that was read, and is
"Partly checked" where its source data failed somewhere. Thresholds are the constants below.
"""
from __future__ import annotations

import ipaddress
from datetime import date, datetime, timezone
from .coverage import was_read
from .tickets import q_text as _q


PENDING_MAINT_DAYS = 30      # RDS pending maintenance applied automatically within this many days
QUOTA_WARN_PCT = 80          # service quota usage worth raising
QUOTA_HIGH_PCT = 95
SUBNET_FREE_PCT = 10         # subnet with fewer free addresses than this share (or fewer than SUBNET_FREE_MIN)
SUBNET_FREE_MIN = 16
RESERVATION_DAYS = 60        # reservation or Savings Plan ending within this many days
LOG_GB = 1                   # never-expiring log groups at least this large
WINDOW_IDLE_OK = ("SUCCESS",)
WORKSPACE_IDLE_DAYS = 60     # WorkSpace nobody has connected to for this long is paid for and unused
IMAGE_PIPELINE_DAYS = 30     # Image Builder pipeline with no successful build for this long
WORKSPACE_BAD = ("ERROR", "UNHEALTHY", "IMPAIRED")
EMR_IDLE_DAYS = 7            # a cluster up this long without auto-termination is probably forgotten
NOTEBOOK_IDLE_DAYS = 30      # SageMaker notebook InService this long without a stop, start or change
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


def _port_rules(R, acct_of, acct, region, inst: dict, hot: list) -> str:
    """What to say about the rules that open the first sensitive port: a revoke command only for a rule that is
    exactly that port, otherwise the rule in words (revoking a wider rule would cut more than the finding)."""
    if not hot:
        return ""
    mine = {g for g in str(inst.get("SecurityGroups") or "").split(", ") if g}
    out = []
    for r in R.get("security_group_rules", []):
        if (acct_of(r), r.get("Region")) != (acct, region) or r.get("GroupId") not in mine \
                or r.get("Direction") != "Inbound" or r.get("Source") not in ("0.0.0.0/0", "::/0"):
            continue
        proto, ports = str(r.get("Protocol")), str(r.get("Ports"))
        if proto == "tcp" and ports == str(hot[0]) and r.get("Source") == "0.0.0.0/0":
            out.append(f"Example: aws ec2 revoke-security-group-ingress --group-id {_q(str(r['GroupId']))} "
                       f"--protocol tcp --port {hot[0]} --cidr 0.0.0.0/0 --region {_q(str(region))}")
        elif proto == "all" or (proto == "tcp" and _in_range(ports, hot[0])):
            what = "all traffic" if proto == "all" else f"tcp ports {ports}"
            out.append(f"Security group {_q(str(r['GroupId']))} allows {what} from {r['Source']}, which covers more than "
                       f"port {hot[0]}: replace that rule with narrower ones")
    return "".join(f"{line}. " for line in dict.fromkeys(out))


def run_more(res, check, add, R, instances, readable) -> None:
    now = res.started if res.started.tzinfo else res.started.replace(tzinfo=timezone.utc)
    today: date = now.date()
    acct_of = lambda r: r.get("Account") or res.account  # noqa: E731

    # ---- Lifecycle: the End of Support register ----------------------------------------------------
    from .lifecycle import DEPRECATED, EXTENDED, PAST, SOON, UNKNOWN, check_tables, support_rows
    sup = support_rows(res, today)
    plans = (
        ("WorkSpace operating system past or near end of support", "WorkSpace", ("workspaces",),
         "Rebuild the WorkSpace on a bundle with a supported operating system, or move the user to a new one."),
        ("Amazon MQ engine version past end of support", "MQ Broker", ("mq_brokers",),
         "Upgrade the broker's engine version (Amazon MQ > broker > Edit) in a maintenance window; Amazon MQ upgrades "
         "brokers on an unsupported version automatically within 45 days of the end-of-support date."),
        ("MSK Kafka version deprecated", "MSK Cluster", ("msk_clusters",),
         "Upgrade the cluster to a recommended Apache Kafka version (in-place rolling update); MSK auto-upgrades "
         "clusters after a version's end of support date, with no notice."),
        ("SageMaker notebook platform past end of support", "SageMaker Notebook", ("sagemaker_notebooks",),
         "Stop the notebook, change its platform identifier to notebook-al2023-v1 (UpdateNotebookInstance), start it, "
         "and check lifecycle scripts (yum becomes dnf); EBS data is kept."),
        ("EMR release past or near end of support", "EMR Cluster", ("emr_clusters",),
         "EMR can't upgrade a running cluster: launch a replacement on a current release, test, and cut over."),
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
        for table, key in (("lambda_runtimes", "lambda_functions"), ("engine_support", "elasticache_clusters"),
                           ("engine_support", "opensearch_domains")):
            if key in sources and table in check_tables(res):
                cr.not_checked = f"{table}.csv unreadable"
        for r in sup:
            if not r["ResourceType"].startswith(prefix):
                continue
            if r["Status"] == UNKNOWN and "eks_versions" in sources:     # no dates to judge it by
                cr.not_checked = cr.not_checked or "EKS returned no version support dates"
                continue
            cr.checked += 1
            if r["Status"] in (PAST, EXTENDED, SOON, DEPRECATED):
                sev = "High" if r["Status"] in (PAST, EXTENDED) else "Medium"
                when = f" (ends {r['StandardSupportEnds']})" if r["Status"] == SOON and r["StandardSupportEnds"] else ""
                # an RDS row needs the database list as well as the support dates
                own = {"RDS Cluster": "rds_clusters", "RDS Instance": "rds_instances"}.get(r["ResourceType"])
                add(cr, sev, r["ResourceType"], r["Resource"], r["Name"], r["Region"],
                    f"{r['Version']}: {r['Status']}{when}. {r['Note']}",
                    action.format("see the End of Support sheet"), acct=r["Account"],
                    inputs=(*sources, own) if own else None)

    # ---- Patching: did it actually run? ----------------------------------------------------------------
    from .collectors.patchops import FAILED
    def at(row, key="InstanceId"):          # the same ID can exist in two accounts or two Regions
        return acct_of(row), row.get("Region") or "", row.get(key)
    inst_by = {at(i): i for i in instances}
    running = {k for k, i in inst_by.items() if i.get("State") == "running"}
    # A failure counts while it is newer than the instance's last successful operation (Patch Manager's
    # compliance data is written by successful scans and installs only).
    last_ok = {at(p): _when(p.get("LastOperationEnd"))
               for p in R.get("patch_compliance", [])}
    cr = check("Last patch run failed", "Patching", ("patch_runs",))
    for r in R.get("patch_runs", []):
        if not r.get("LastFailure"):
            continue
        key = at(r)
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
            f"Read the output (aws ssm get-command-invocation --command-id {_q(str(r.get('LastFailureCommandId')))} "
            f"--instance-id {_q(str(r['InstanceId']))} --region {_q(str(r.get('Region')))}), fix the cause (disk space, repository access, agent), re-run.",
            acct=acct_of(r))
    cr = check("State Manager association failing", "Patching", ("patch_runs",))
    for r in R.get("patch_runs", []):
        if not r.get("AssociationStatus"):
            continue
        cr.checked += 1
        if r["AssociationStatus"] == "NON_COMPLIANT":
            i = inst_by.get(at(r), {})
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
                f"{_q(str(w.get('LastRunExecutionId')))} --region {_q(str(w.get('Region')))}: see which task failed on which instances, fix, and re-run.",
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
    from .kev import KevUnavailable, catalog, due_date, known_exploited, ransomware
    from .patching import status_rows
    pstatus = {at(r): r for r in status_rows(res)} \
        if "patch_compliance" in R else {}
    insp = R.get("inspector", [])
    cr = check("Inspector finds critical/high CVEs that Patch Manager calls compliant", "Patching",
               ("inspector", "patch_compliance"))
    for r in insp:
        if r.get("ResourceType") != "EC2 Instance":
            continue
        p = pstatus.get(at(r, "ResourceId"))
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
    try:
        catalog()
    except KevUnavailable as exc:
        cr.not_checked = "CISA KEV catalog unreadable - " + str(exc)[:120]
    for r in [] if cr.not_checked.startswith("CISA KEV") else insp:
        cr.checked += 1
        kev = known_exploited(" ".join(r.get("_cve_list") or []) or r.get("CriticalHighCVEs", ""))
        if kev:
            add(cr, "High", r["ResourceType"], r["ResourceId"], "", r.get("Region"),
                f"{len(kev)} known-exploited CVE(s) found by Inspector: {', '.join(kev[:6])}"
                + (" ..." if len(kev) > 6 else "") + (" - used in ransomware campaigns" if ransomware(kev) else ""),
                "Patch first (CISA KEV due dates apply); for Lambda and container images rebuild with fixed packages.",
                acct=acct_of(r), inputs=("inspector", "kev"),
                kev_due=min(filter(None, map(due_date, kev)), default=""))
    cr = check("Lambda function or container image with critical vulnerabilities", "Patching", ("inspector",))
    for r in insp:
        if r.get("ResourceType") == "EC2 Instance":
            continue
        cr.checked += 1
        if r.get("Critical"):
            add(cr, "Medium", r["ResourceType"], r["ResourceId"], "", r.get("Region"),
                f"Inspector: {r['Critical']} critical, {r.get('High') or 0} high vulnerabilities",
                "Update the dependencies and redeploy (rebuild the image from a patched base image).", acct=acct_of(r))
    cr = check("Running instance not scanned by Inspector", "Security", ("inspector", "ec2_instances"))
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
        how = _port_rules(R, acct_of, acct, region, inst_by.get((acct, region or "", iid), {}), hot)
        add(cr, "High" if hot else "Medium", "EC2 Instance", iid, inst_by.get((acct, region or "", iid), {}).get("Name"), region,
            f"Reachable from the Internet through AWS networking (not the host firewall): {', '.join(lst[:12])}"
            + (" ..." if len(lst) > 12 else "") + (f"; sensitive ports: {', '.join(map(str, hot))}" if hot else ""),
            "Narrow the security group (and NACL) to known source ranges, or remove the rule; for SSH/RDP use Session "
            f"Manager. {how}(List the groups: aws ec2 describe-instances --instance-ids {_q(str(iid))} "
            f"--query 'Reservations[].Instances[].SecurityGroups' --region {_q(str(region))}).", acct=acct)

    # ---- Reliability: EC2 health and events ------------------------------------------------------------
    cr = check("EC2 scheduled event (retirement, reboot, maintenance)", "Housekeeping", ("ec2_health",))
    cr2 = check("EC2 status check failing", "Housekeeping", ("ec2_health",))
    for h in R.get("ec2_health", []):
        cr.checked += 1
        cr2.checked += 1
        i = inst_by.get(at(h), {})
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

    cr = check("Elastic Beanstalk environment unhealthy", "Housekeeping", ("beanstalk_environments",))
    for e in R.get("beanstalk_environments", []):
        cr.checked += 1
        if e.get("Health") in ("Red", "Yellow"):
            add(cr, "High" if e["Health"] == "Red" else "Medium", "Beanstalk Environment", e.get("EnvironmentName"),
                e.get("Application"), e.get("Region"), f"Health {e['Health']} ({e.get('HealthStatus') or '?'})",
                "Open the environment's Health page and recent events.", acct=acct_of(e))

    # ---- Reliability: hybrid connectivity --------------------------------------------------------------
    cr = check("VPN tunnel down", "Housekeeping", ("vpn_connections",))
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
    cr = check("Direct Connect connection or virtual interface down", "Housekeeping", ("direct_connect",))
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
               f"--resource-identifier {_q(str(p.get('_arn')))} --apply-action {_q(str(p.get('Action')))} --opt-in-type next-maintenance "
               f"--region {_q(str(p.get('Region')))}"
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
    cr = check("Service quota nearly used", "Housekeeping", ("service_quotas",))
    for q in R.get("service_quotas", []):
        used, value = q.get("Usage"), q.get("Value")
        counted = q.get("_counted")
        inputs = ("service_quotas",)
        if counted:
            if counted in R and was_read(res, (counted,), acct_of(q), q.get("Region")):
                used = counts.get((counted, acct_of(q), q.get("Region")), 0)
                q["Usage"], q["UsagePct"] = used, round(100 * used / value, 1) if value else None
                inputs = ("service_quotas", counted)
            elif not str(q.get("UsageSource", "")).startswith("CloudWatch"):    # a measured value stays
                used = q["Usage"] = q["UsagePct"] = None
                q["UsageSource"] = f"not checked: {counted} not read"
                readable(cr, (counted,), acct_of(q), q.get("Region"))
        if used is None or not value:
            continue
        cr.checked += 1
        pct = 100 * used / value
        if pct >= QUOTA_WARN_PCT:
            add(cr, "High" if pct >= QUOTA_HIGH_PCT else "Medium", "Service Quota", q.get("QuotaCode"),
                q.get("QuotaName"), q.get("Region"), f"{used:g} of {value:g} used ({pct:.0f}%)",
                "Request an increase (Service Quotas console) before a launch or scale-out fails"
                + ("" if q.get("Adjustable") is not False else "; this quota isn't adjustable: clean up instead") + ".",
                acct=acct_of(q), inputs=inputs)
    cr = check("Subnet running out of IP addresses", "Housekeeping", ("subnets",))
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
        cr.checked += m.get("CloudTrailLogging") is not None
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
    if "security_group_rules" in R:
        cr = check("Security group not used", "Housekeeping", ("security_group_rules", "network_interfaces"))
        used = {(acct_of(n), n.get("Region"), g) for n in R.get("network_interfaces", [])
                for g in str(n.get("SecurityGroups") or "").split(", ") if g}
        referenced = {(acct_of(r), r.get("Region"), r.get("Source")) for r in R["security_group_rules"]
                      if str(r.get("Source", "")).startswith("sg-")}
        groups = {}
        for r in R["security_group_rules"]:
            groups.setdefault((acct_of(r), r.get("Region"), r.get("GroupId")), r)
        for key, r in sorted(groups.items(), key=str):
            if r.get("GroupName") == "default" or not readable(cr, cr.sources, key[0], key[1]):
                continue
            cr.checked += 1
            if key not in used and key not in referenced:
                add(cr, "Low", "Security Group", r.get("GroupId"), r.get("GroupName"), r.get("Region"),
                    "No network interface uses it and no rule references it",
                    "Check launch templates and IaC before deleting it.", acct=key[0])

    _end_user_checks(res, check, add, R, now, acct_of)
    _zombie_check(check, add, R, now, acct_of)
    _disk_space_check(check, add, R, acct_of)
    _data_service_checks(check, add, R, acct_of)
    _security_service_checks(check, add, R, acct_of, readable)
    _network_extra_checks(check, add, R, acct_of)


ZOMBIE_CHECKS = {   # level -> (check name, severity, action); each instance is listed once, at its worst level
    "Red": ("EC2 instance idle for 30 days (zombie)", "Medium",
            "Check with the owner that nothing needs it, then stop it (a stopped instance costs only its storage) or "
            "create an AMI and terminate it. To keep it, tag it ZombieIgnore=true."),
    "Yellow": ("EC2 instance with low utilization (zombie)", "Low",
               "Often idle: check with the owner whether it can be downsized, stopped outside working hours (an "
               "Instance Scheduler or Auto Scaling schedule) or stopped. To keep it as it is, tag it ZombieIgnore=true."),
}


def _zombie_check(check, add, R, now, acct_of) -> None:
    """Two levels (zombie_instances): Red = idle every day for 30 days; Yellow = Trusted Advisor's low-utilization
    rule, low CPU and network on 4+ of the last 14 days."""
    from .collectors.zombie import RED_DAYS, ZOMBIE_LOW_DAYS, aged_running
    rows = R.get("zombie_instances", [])
    ec2 = R.get("ec2_instances", [])
    for level, (name, severity, action) in ZOMBIE_CHECKS.items():
        cr = check(name, "Cost", ("zombie_instances",))
        # "checked" = running instances old enough for this level (the collector lists only those needing attention)
        aged = aged_running(ec2, now, RED_DAYS if level == "Red" else ZOMBIE_LOW_DAYS)
        cr.checked = max(aged, len(rows) if level == "Yellow" else sum(r.get("Level") == "Red" for r in rows))
        for z in rows:
            if z.get("Verdict") != "Zombie" or z.get("Level") != level:
                continue
            who = f" Owner tag: {z['Owner']}." if z.get("Owner") else ""
            cost = f" About ${z['EstMonthlyCost']:,.2f}/month at list price." if z.get("EstMonthlyCost") not in ("", None) else ""
            add(cr, severity, "EC2 Instance", z["InstanceId"], z.get("Name"), z.get("Region"),
                f"{z['Why']} Running {z['DaysRunning']} days.{who}{cost}", action, acct=acct_of(z))


def _disk_space_check(check, add, R, acct_of) -> None:
    """Critical disks (disk_space): 90% or more used, from the CloudWatch agent. Warning rows stay on the sheet."""
    rows = R.get("disk_space", [])
    cr = check("EC2 disk 90% or more full", "Housekeeping", ("disk_space",))
    cr.checked = sum(1 for r in rows if r.get("UsedPct") not in ("", None))
    for r in rows:
        if r.get("Status") != "Critical":
            continue
        add(cr, "Medium", "EC2 Instance", r["InstanceId"], r.get("Name"), r.get("Region"),
            f"{r['Why']} Disk: {r.get('Disk') or '?'}.",
            "Free space or grow the volume (EBS volumes can be enlarged online, then extend the file system in the "
            "OS) before the disk fills and the server stops working.", acct=acct_of(r))


def _end_user_checks(res, check, add, R, now, acct_of) -> None:
    """WorkSpaces, AppStream, FSx, Directory Service and Image Builder (collected in 0.17)."""
    from .collectors.operations import AMI_MAX_DAYS
    from .opschecks import _age

    cr = check(f"WorkSpace not connected for {WORKSPACE_IDLE_DAYS}+ days", "Cost", ("workspaces",))
    cr2 = check("WorkSpace in an error or unhealthy state", "Housekeeping", ("workspaces",))
    cr3 = check("WorkSpace volume not encrypted", "Security", ("workspaces",))
    for w in R.get("workspaces", []):
        cr.checked += 1
        cr2.checked += 1
        cr3.checked += 1
        wid, who = w.get("WorkspaceId"), w.get("UserName")
        days = _age(w.get("LastUserConnection"))
        if days is not None and days >= WORKSPACE_IDLE_DAYS and w.get("State") not in ("TERMINATING", "TERMINATED"):
            mode = w.get("RunningMode")
            add(cr, "Low", "WorkSpace", wid, who, w.get("Region"),
                f"Last user connection {days} days ago ({w.get('State')}, {mode or 'running mode unknown'})",
                "Ask the user whether it is still needed; if not, terminate it. If it is, AUTO_STOP "
                "(hourly billing) costs far less than ALWAYS_ON for a desktop that is rarely used.",
                acct=acct_of(w))
        if str(w.get("State")) in WORKSPACE_BAD:
            add(cr2, "Medium", "WorkSpace", wid, who, w.get("Region"),
                f"State {w.get('State')}" + (f": {w.get('ErrorCode')} {w.get('ErrorMessage')}".rstrip()
                                             if w.get("ErrorCode") else ""),
                "Reboot it; if it stays unhealthy, rebuild or restore it from the last snapshot, or open an "
                "AWS Support case (WorkSpaces > select the WorkSpace > Actions).", acct=acct_of(w))
        off = [n for n, k in (("root", "RootVolumeEncrypted"), ("user", "UserVolumeEncrypted")) if w.get(k) is False]
        if off:
            add(cr3, "Medium", "WorkSpace", wid, who, w.get("Region"), f"{' and '.join(off)} volume not encrypted",
                "Volumes can't be encrypted in place: create a new WorkSpace from an encrypted bundle (KMS key) "
                "and migrate the user, or rebuild this one with encryption on.", acct=acct_of(w))

    cr = check(f"AppStream image older than {AMI_MAX_DAYS} days", "Patching", ("appstream",))
    for a in R.get("appstream", []):
        cr.checked += 1
        age = a.get("ImageAgeDays")
        if isinstance(age, int) and age > AMI_MAX_DAYS:
            add(cr, "Low" if a.get("Kind") == "Image builder" else "Medium", f"AppStream {a.get('Kind')}",
                a.get("Name"), a.get("ImageName"), a.get("Region"),
                f"Image {a.get('ImageName') or '?'} ({a.get('Platform') or 'platform unknown'}) is based on an image "
                f"released {age} days ago: new streaming instances start that far behind on OS patches",
                "Build a new image from the latest AppStream base image (or turn on Managed Image Updates), "
                "then update the fleet to it.", acct=acct_of(a))

    cr = check("FSx automatic backups off", "Reliability & backup", ("fsx",))
    for f in R.get("fsx", []):
        cr.checked += 1
        if f.get("BackupRetentionDays") == 0 and f.get("Lifecycle") not in ("CREATING", "DELETING"):
            add(cr, "High", "FSx File System", f.get("FileSystemId"), f.get("Name"), f.get("Region"),
                f"{f.get('Type')} file system with automatic backups off (retention 0 days)",
                "Set a backup retention (7-35 days is typical) and a daily backup window; also check AWS Backup "
                "covers it if you manage backups there.", acct=acct_of(f))

    cr = check("Directory Service directory not Active", "Housekeeping", ("ds",))
    for d in R.get("ds", []):
        cr.checked += 1
        if d.get("Stage") in ("Impaired", "Inoperable", "Failed", "RestoreFailed"):
            add(cr, "High", "Directory", d.get("DirectoryId"), d.get("Name"), d.get("Region"),
                f"{d.get('Type')} is {d.get('Stage')}" + (f": {d.get('StageReason')}" if d.get("StageReason") else ""),
                "Open the directory in the console for the cause (a domain controller down, a security group or "
                "subnet change); restore from a snapshot only if AWS Support advises it.", acct=acct_of(d))

    cr = check("Image Builder pipeline disabled or not building", "Patching", ("imagebuilder",))
    for p in R.get("imagebuilder", []):
        cr.checked += 1
        name, region = p.get("PipelineName"), p.get("Region")
        if p.get("Status") == "DISABLED":
            add(cr, "Medium", "Image Builder Pipeline", name, name, region,
                f"Pipeline is DISABLED (last run {str(p.get('LastRun') or 'never')[:10]}, "
                f"{p.get('ConsecutiveFailures') or 0} consecutive failures)",
                "Find why it was disabled (Image Builder disables a pipeline after repeated scheduled failures), "
                "fix the build, then enable it so the golden image keeps being rebuilt.", acct=acct_of(p))
        elif p.get("_builds_read") is not False:
            days = p.get("LastSuccessDays")
            created = _age(p.get("Created"))
            if days == "" and created is not None and created <= IMAGE_PIPELINE_DAYS:
                continue                              # too new to have had a run
            if days == "" or (isinstance(days, int) and days > IMAGE_PIPELINE_DAYS):
                add(cr, "Medium", "Image Builder Pipeline", name, name, region,
                    "No successful build yet" if days == "" else f"Last successful build {days} days ago "
                    f"(schedule: {p.get('Schedule')}; latest build {p.get('LatestBuildStatus') or 'none'})",
                    "Check the latest build's failure in Image Builder > Images, or add a schedule; images that "
                    "aren't rebuilt fall behind on OS patches.", acct=acct_of(p))


def _data_service_checks(check, add, R, acct_of) -> None:
    """Amazon MQ, MSK, EMR, SageMaker notebook instances and Redshift (collected in 0.17)."""
    cr = check("Amazon MQ broker publicly accessible", "Security", ("mq_brokers",))
    cr2 = check("Amazon MQ broker auto minor version upgrade off", "Patching", ("mq_brokers",))
    for b in R.get("mq_brokers", []):
        cr.checked += 1
        cr2.checked += 1
        n, region = b.get("BrokerName"), b.get("Region")
        if b.get("PubliclyAccessible") is True:
            add(cr, "High", "MQ Broker", n, n, region, f"{b.get('Engine')} broker has public endpoints (PubliclyAccessible)",
                "Recreate the broker with public access off (it can't be changed in place) and reach it through the VPC; "
                "until then restrict its security group to known addresses.", acct=acct_of(b))
        if b.get("AutoMinorVersionUpgrade") is False:
            add(cr2, "Low", "MQ Broker", n, n, region, f"Auto minor version upgrade is off on {b.get('Engine')} {b.get('EngineVersion')}",
                "Turn on auto minor version upgrades (Edit broker) so patch releases are applied in the maintenance window.",
                acct=acct_of(b))

    cr = check("MSK cluster without encryption in transit", "Security", ("msk_clusters",))
    for c in R.get("msk_clusters", []):
        if c.get("Type") != "PROVISIONED":
            continue                                    # serverless clusters always use TLS
        cr.checked += 1
        cb, inc = c.get("ClientBrokerEncryption"), c.get("InClusterEncryption")
        if cb in ("PLAINTEXT", "TLS_PLAINTEXT") or inc is False:
            what = [x for x in (f"client-broker {cb}" if cb != "TLS" else "", "in-cluster traffic unencrypted" if inc is False else "") if x]
            add(cr, "Medium", "MSK Cluster", c.get("ClusterName"), c.get("ClusterName"), c.get("Region"),
                "Encryption in transit: " + ", ".join(what),
                "Set client-broker encryption to TLS (UpdateSecurity; clients move to the TLS listener first). "
                "In-cluster encryption can only be set when the cluster is created.", acct=acct_of(c))

    cr = check(f"EMR cluster running {EMR_IDLE_DAYS}+ days without auto-termination", "Cost", ("emr_clusters",))
    for e in R.get("emr_clusters", []):
        cr.checked += 1
        days = e.get("DaysRunning")
        if (e.get("State") in ("RUNNING", "WAITING") and isinstance(days, int) and days >= EMR_IDLE_DAYS
                and not e.get("AutoTerminate") and e.get("IdleTimeoutSeconds") in ("none", "n/a (release)")):
            add(cr, "Low", "EMR Cluster", e.get("ClusterId"), e.get("Name"), e.get("Region"),
                f"{e.get('State')} for {days} days on {e.get('ReleaseLabel')}, {e.get('Instances') or '?'} instance(s), "
                + ("no auto-termination policy" if e.get("IdleTimeoutSeconds") == "none"
                   else "its release has no auto-termination policy"),
                "If it is not a permanent cluster, add an auto-termination idle timeout (aws emr put-auto-termination-policy "
                f"--cluster-id {_q(str(e.get('ClusterId')))} --auto-termination-policy IdleTimeout=3600 "
                f"--region {_q(str(e.get('Region')))}) or terminate it; releases before 5.30 or "
                "6.0.x have to be terminated by hand.", acct=acct_of(e))

    cr = check("SageMaker notebook has direct internet access", "Security", ("sagemaker_notebooks",))
    cr2 = check(f"SageMaker notebook InService for {NOTEBOOK_IDLE_DAYS}+ days", "Cost", ("sagemaker_notebooks",))
    for n in R.get("sagemaker_notebooks", []):
        cr.checked += 1
        cr2.checked += 1
        name, region = n.get("NotebookName"), n.get("Region")
        if n.get("DirectInternetAccess") == "Enabled":
            add(cr, "Medium", "SageMaker Notebook", name, name, region,
                f"Direct internet access is enabled ({n.get('State')}, root access {n.get('RootAccess') or 'unknown'})",
                "Recreate the notebook in a VPC subnet with direct internet access disabled and reach AWS services "
                "through VPC endpoints or a NAT gateway.", acct=acct_of(n))
        days = n.get("DaysSinceModified")
        if n.get("State") == "InService" and isinstance(days, int) and days >= NOTEBOOK_IDLE_DAYS:
            add(cr2, "Low", "SageMaker Notebook", name, name, region,
                f"InService with no stop, start or change for {days} days ({n.get('InstanceType')})",
                "Stop it when not in use (a stopped notebook costs only its storage), or add an idle-shutdown "
                "lifecycle configuration.", acct=acct_of(n))

    cr = check("Redshift cluster not encrypted", "Security", ("redshift_clusters",))
    cr2 = check("Redshift cluster publicly accessible", "Security", ("redshift_clusters",))
    cr3 = check("Redshift automated snapshots off", "Reliability & backup", ("redshift_clusters",))
    cr4 = check("Redshift cluster on DC1 node type (previous generation)", "Housekeeping", ("redshift_clusters",))
    for c in R.get("redshift_clusters", []):
        for x in (cr, cr2, cr3, cr4):
            x.checked += 1
        cid, region = c.get("ClusterIdentifier"), c.get("Region")
        modify = f"aws redshift modify-cluster --cluster-identifier {_q(str(cid))} --region {_q(str(region))}"
        if c.get("Encrypted") is False:
            add(cr, "High", "Redshift Cluster", cid, cid, region, "Cluster encryption at rest is off",
                f"Turn on encryption with a KMS key ({modify} --encrypted); Redshift migrates the data in the background.",
                acct=acct_of(c))
        if c.get("PubliclyAccessible") is True:
            add(cr2, "High", "Redshift Cluster", cid, cid, region, "Cluster has a public endpoint (PubliclyAccessible)",
                f"{modify} --no-publicly-accessible, and keep the security group closed to 0.0.0.0/0.", acct=acct_of(c))
        if c.get("SnapshotRetentionDays") == 0:
            add(cr3, "High", "Redshift Cluster", cid, cid, region, "Automated snapshot retention is 0 days",
                f"{modify} --automated-snapshot-retention-period 7 (or more days) so the cluster can be restored.",
                acct=acct_of(c))
        if str(c.get("NodeType") or "").startswith("dc1."):
            add(cr4, "Medium", "Redshift Cluster", cid, cid, region,
                f"Node type {c.get('NodeType')} is first-generation (DC2 is its same-price successor)",
                "Resize to dc2 or, better, RA3 (elastic or classic resize); exchange DC1 reserved nodes for DC2 "
                "(accept-reserved-node-exchange).", acct=acct_of(c))


def _count(row, key) -> str:
    """'300+' for a capped count, else the number."""
    return f"{row.get(key)}{'+' if row.get('FindingsCapped') and row.get(key) else ''}"


def _security_service_checks(check, add, R, acct_of, readable) -> None:
    """Security Hub, IAM Access Analyzer, Macie, WAF and Network Firewall (collected in 0.18)."""
    cr = check("Security Hub not enabled in region", "Monitoring", ("securityhub",))
    cr2 = check("Security Hub enabled with no standards", "Monitoring", ("securityhub",))
    cr3 = check("Security Hub critical or high findings open", "Security", ("securityhub",))
    for h in R.get("securityhub", []):
        reg = h.get("Region")
        cr.checked += 1
        if h.get("Enabled") is False:
            add(cr, "Medium", "Region", reg, "", reg, "Security Hub is not enabled",
                "Enable Security Hub (organization-wide from the delegated administrator) with the AWS Foundational "
                "Security Best Practices standard.", acct=acct_of(h))
            continue
        if h.get("StandardsActive") == 0:
            add(cr2, "Low", "Region", reg, "", reg, "Security Hub is on but no standard is enabled, so no controls run",
                "Enable a standard (AWS Foundational Security Best Practices is the usual start).", acct=acct_of(h))
        if isinstance(h.get("StandardsActive"), int):
            cr2.checked += 1
        crit, high = h.get("CriticalFindings"), h.get("HighFindings")
        if isinstance(crit, int) and isinstance(high, int):
            cr3.checked += 1
            if crit or high:
                add(cr3, "High", "Region", reg, "", reg,
                    f"{_count(h, 'CriticalFindings')} critical and {_count(h, 'HighFindings')} high finding(s) active "
                    "and not resolved or suppressed",
                    "Work through them in Security Hub (Findings: Record state ACTIVE, Workflow NEW or NOTIFIED, "
                    "Severity CRITICAL or HIGH); fix the resource or set the workflow status once handled.",
                    acct=acct_of(h))

    cr = check("No IAM Access Analyzer in region", "Security", ("access_analyzer",))
    cr2 = check("IAM Access Analyzer has active external-access findings", "Security", ("access_analyzer",))
    for a in R.get("access_analyzer", []):
        reg = a.get("Region")
        if a.get("Status") == "No analyzer":
            cr.checked += 1
            add(cr, "Low", "Region", reg, "", reg, "No active external-access (account or organization) analyzer",
                "Create an external-access analyzer (free) so public and cross-account sharing of buckets, roles, keys and "
                "queues is reported; an organization analyzer in the delegated administrator account also covers this "
                "account.", acct=acct_of(a))
        elif a.get("ExternalAccess"):
            cr.checked += 1
            if isinstance(a.get("ActiveFindings"), int):
                cr2.checked += 1
                if a["ActiveFindings"]:
                    add(cr2, "High", "Analyzer", a.get("AnalyzerName"), a.get("AnalyzerName"), reg,
                        f"{_count(a, 'ActiveFindings')} active external-access finding(s)"
                        + (f" ({a['ActiveByResourceType']})" if a.get("ActiveByResourceType") else ""),
                        "Review each finding (IAM > Access Analyzer): remove the unintended access, or archive it "
                        "(or add an archive rule) when the sharing is intended.", acct=acct_of(a))

    cr = check("Macie not enabled where S3 buckets exist", "Security", ("macie", "s3_buckets"))
    cr2 = check("Macie high-severity findings open", "Security", ("macie",))
    buckets = {(acct_of(b), b.get("BucketRegion")) for b in R.get("s3_buckets", [])}
    for m in R.get("macie", []):
        reg = m.get("Region")
        if m.get("Status") in ("Not enabled", "PAUSED"):
            if (acct_of(m), reg) not in buckets:
                continue
            cr.checked += 1
            add(cr, "Low", "Region", reg, "", reg, f"Macie: {m.get('Status')}, and this region has S3 buckets",
                "Turn on Macie (a 30-day free trial shows the cost) or accept the risk that sensitive data in S3 is "
                "not being looked for.", acct=acct_of(m))
        else:
            cr.checked += 1
        if isinstance(m.get("HighFindings"), int):
            cr2.checked += 1
            if m["HighFindings"]:
                add(cr2, "High", "Region", reg, "", reg, f"{m['HighFindings']} high-severity Macie finding(s) not suppressed",
                    "Review them in Macie (Findings, severity High): fix the bucket policy or ACL, or remove / "
                    "protect the sensitive data.", acct=acct_of(m))

    cr = check("Public-facing load balancer or API without a WAF web ACL", "Security",
               ("load_balancers", "api_gateways", "waf_web_acls"))
    protected, unread = {}, set()
    for w in R.get("waf_web_acls", []):
        key = (acct_of(w), w.get("Region"))
        if w.get("Scope") != "REGIONAL":
            continue
        if not w.get("_resources_read"):
            unread.add(key)
        protected.setdefault(key, set()).update(w.get("_resources", []))
    for lb in R.get("load_balancers", []):
        key = (acct_of(lb), lb.get("Region"))
        if lb.get("Type") != "application" or lb.get("Scheme") != "internet-facing":
            continue
        inputs = ("load_balancers", "waf_web_acls")
        if not readable(cr, inputs, *key) or key in unread:
            continue
        cr.checked += 1
        if lb.get("_arn") not in protected.get(key, ()):
            add(cr, "Medium", "Load Balancer", lb.get("Name"), lb.get("Name"), lb.get("Region"),
                "Internet-facing ALB with no AWS WAF web ACL associated",
                "Associate a web ACL (WAF & Shield > Web ACLs > Associated AWS resources) with the AWS managed core rule "
                "set; skip it only when CloudFront with WAF is the only way in.", acct=key[0], inputs=inputs)
    for g in R.get("api_gateways", []):
        key = (acct_of(g), g.get("Region"))
        if g.get("Type") != "REST" or "PRIVATE" in str(g.get("Endpoint")):
            continue      # HTTP and WebSocket APIs can't have a web ACL; private APIs aren't on the internet
        inputs = ("api_gateways", "waf_web_acls")
        if not readable(cr, inputs, *key) or key in unread:
            continue
        cr.checked += 1
        if not any(f"/restapis/{g.get('ApiId')}/" in arn for arn in protected.get(key, ())):
            add(cr, "Medium", "API Gateway", g.get("ApiId"), g.get("Name"), g.get("Region"),
                f"{g.get('Endpoint') or 'REST'} API with no stage behind a WAF web ACL",
                "Associate a web ACL with each stage (WAF & Shield > Web ACLs), or put CloudFront with WAF in front.",
                acct=key[0], inputs=inputs)

    cr = check("Network Firewall without delete protection", "Reliability & backup", ("network_firewalls",))
    for f in R.get("network_firewalls", []):
        if f.get("DeleteProtection") is None:
            continue
        cr.checked += 1
        if f["DeleteProtection"] is False:
            add(cr, "Low", "Network Firewall", f.get("FirewallName"), f.get("FirewallName"), f.get("Region"),
                f"Delete protection is off (VPC {f.get('VpcId')})",
                f"aws network-firewall update-firewall-delete-protection --firewall-name {_q(str(f.get('FirewallName')))} "
                f"--delete-protection --region {_q(str(f.get('Region')))}",
                acct=acct_of(f))


def _network_extra_checks(check, add, R, acct_of) -> None:
    """Client VPN, Route 53 Resolver, Transfer Family and Global Accelerator (collected in 0.18)."""
    cr = check("Client VPN endpoint without connection logging", "Monitoring", ("client_vpn_endpoints",))
    for e in R.get("client_vpn_endpoints", []):
        if e.get("Status") in ("deleting", "deleted"):
            continue
        cr.checked += 1
        if e.get("ConnectionLogging") is False:
            add(cr, "Medium", "Client VPN Endpoint", e.get("ClientVpnEndpointId"), e.get("Name") or e.get("Description"),
                e.get("Region"), "Connection logging is off, so there is no record of who connected, from where and when",
                "Create a CloudWatch Logs log group and turn on connection logging for the endpoint (Modify Client VPN "
                "endpoint > connection logging).", acct=acct_of(e))

    cr = check("Route 53 Resolver endpoint with fewer than 2 IP addresses", "Housekeeping", ("resolver_endpoints",))
    for e in R.get("resolver_endpoints", []):
        if e.get("Status") in ("DELETING",):
            continue
        n = e.get("IpAddressCount")
        if not isinstance(n, int):
            continue
        cr.checked += 1
        if n < 2:
            add(cr, "Medium", "Resolver Endpoint", e.get("ResolverEndpointId"), e.get("Name"), e.get("Region"),
                f"{e.get('Direction')} endpoint has {n} IP address: one subnet or network interface failure stops "
                "DNS forwarding",
                "Add a second IP address in a subnet in another Availability Zone (Route 53 requires at least two "
                "when an endpoint is created).", acct=acct_of(e))

    cr = check("Transfer Family server using plaintext FTP", "Security", ("transfer_servers",))
    cr2 = check("Transfer Family server with a public endpoint", "Security", ("transfer_servers",))
    cr3 = check("Transfer Family server without logging", "Monitoring", ("transfer_servers",))
    for t in R.get("transfer_servers", []):
        sid, name, region = t.get("ServerId"), t.get("Name"), t.get("Region")
        if not t.get("_known") or t.get("State") in ("OFFLINE", "STOPPING"):
            continue
        cr.checked += 1
        cr2.checked += 1
        cr3.checked += 1
        if "FTP" in (t.get("_protocols") or []):
            add(cr, "High", "Transfer Family Server", sid, name, region,
                "FTP is enabled: credentials and files cross the network unencrypted",
                "Move clients to SFTP or FTPS, then remove FTP from the server's protocols (Edit server > Protocols).",
                acct=acct_of(t))
        if t.get("EndpointType") == "PUBLIC":
            add(cr2, "Low", "Transfer Family Server", sid, name, region,
                "Server has a PUBLIC endpoint (reachable from the internet; no security group applies)",
                "Informational: if clients are inside a VPC or on a known network, switch to a VPC endpoint, which "
                "adds security groups and optionally keeps the server off the internet.", acct=acct_of(t))
        if not t.get("Logging"):
            add(cr3, "Low", "Transfer Family Server", sid, name, region,
                "No logging role and no structured log destination: user activity is not written to CloudWatch Logs",
                "Set a logging role or a structured log group (Edit server > Configure additional details).",
                acct=acct_of(t))

    cr = check("Global Accelerator flow logs disabled", "Monitoring", ("global_accelerators",))
    for a in R.get("global_accelerators", []):
        if a.get("FlowLogs") == "":
            continue                                  # attributes not readable
        cr.checked += 1
        if a["FlowLogs"] is False:
            add(cr, "Low", "Global Accelerator", a.get("Name"), a.get("Name"), "global",
                f"Flow logs are off on {str(a.get('Type')).lower()} accelerator {a.get('Name')}",
                "Turn on flow logs (Edit accelerator > flow logs) to an S3 bucket to see the client traffic it carries.",
                acct=acct_of(a))

def mark_replaced(findings, instances, account) -> None:
    """Patch findings on instances that an Auto Scaling group or Beanstalk environment replaces get
    the right action: fix the image/platform, because in-place patches are lost at replacement."""
    owner = {(i.get("Account") or account, i.get("Region") or "", i.get("InstanceId")): replaced_by(i)
             for i in instances}
    for f in findings:
        if f.category != "Patching" or f.resource_type != "EC2 Instance":
            continue
        rb = owner.get((f.account, f.region, f.resource), owner.get((f.account, "", f.resource), ""))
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
