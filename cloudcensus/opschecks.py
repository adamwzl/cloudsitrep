"""Operations Checks: the day-to-day IT-operations findings an admin acts on.

Each check reads rows the scan already collected; nothing here calls AWS. A check runs only where
its source data was collected without errors. Elsewhere it is listed as "Not checked", so a missing
permission never reads as a clean bill of health.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime

from .runner import ScanResult
from .util import days_since

STOPPED_DAYS = 30          # stopped instance still paying for its EBS volumes
SNAPSHOT_DAYS = 365        # snapshot older than a year
CERT_WARN_DAYS = 45        # certificate renewal window
SECRET_IDLE_DAYS = 90      # secret not read for 90 days
BACKUP_STALE_DAYS = 2      # protected resource with no recovery point for over 2 days

# Previous-generation families: still running, but slower and dearer than the current generation.
PREVIOUS_GEN = {"t1", "t2", "m1", "m2", "m3", "m4", "c1", "c3", "c4", "r3", "r4", "i2", "d2", "g2", "g3",
                "p2", "x1", "cr1", "hs1", "cc2"}

SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}


@dataclass
class OpsFinding:
    category: str       # Lifecycle & patching / Reliability & backup / Cost / Monitoring / Housekeeping
    severity: str       # High / Medium / Low
    check: str
    resource_type: str
    resource: str
    name: str
    region: str
    detail: str
    action: str


@dataclass
class CheckResult:
    check: str
    category: str
    checked: int = 0
    findings: int = 0
    not_checked: str = ""   # reason, when the source data is missing or failed somewhere


def _failed_regions(res: ScanResult, key: str) -> set[str]:
    return {e.get("Region", "") for e in res.errors
            if e.get("Collector") == key and e.get("Severity") != "info"}


def _ran(res: ScanResult, key: str) -> bool:
    return any(c.key == key for c in res.collectors)


def _age(v) -> int | None:
    if isinstance(v, datetime):
        return days_since(v)
    return days_since(str(v)) if v else None


def run_ops_checks(res: ScanResult) -> tuple[list[OpsFinding], list[CheckResult]]:
    R = res.rows
    findings: list[OpsFinding] = []
    summary: dict[str, CheckResult] = {}

    def check(name: str, category: str, sources: tuple[str, ...]) -> CheckResult:
        cr = summary.setdefault(name, CheckResult(name, category))
        missing = [s for s in sources if not _ran(res, s)]
        failed = sorted({r for s in sources for r in _failed_regions(res, s)})
        if missing:
            cr.not_checked = f"not scanned ({', '.join(missing)})"
        elif failed:
            cr.not_checked = f"source data incomplete in {', '.join(failed)}"
        return cr

    def add(cr: CheckResult, severity, rtype, rid, name, region, detail, action):
        cr.findings += 1
        findings.append(OpsFinding(cr.category, severity, cr.check, rtype, rid, name or "", region or "",
                                   detail, action))

    instances = R.get("ec2_instances", [])
    running = [i for i in instances if i.get("State") == "running"]

    # ---- Lifecycle & patching ------------------------------------------------------------------
    cr = check("Operating system past or near end of support", "Lifecycle & patching", ("ec2_instances",))
    for i in instances:
        cr.checked += 1
        sup = str(i.get("OSSupport") or "")
        if sup:
            near = sup.startswith("Support ends")
            add(cr, "Medium" if near else "High", "EC2 Instance", i["InstanceId"], i.get("Name"), i.get("Region"),
                f"{i.get('OS')}: {sup}",
                "Plan the upgrade or migration now." if near else
                "Upgrade or replace; buy extended support only as a stopgap.")

    cr = check("Running instance not managed by Systems Manager", "Lifecycle & patching", ("ec2_instances",))
    for i in running:
        cr.checked += 1
        agent = str(i.get("SSMAgent") or "")
        if agent in ("Not managed", "ConnectionLost", "Inactive"):
            add(cr, "Medium", "EC2 Instance", i["InstanceId"], i.get("Name"), i.get("Region"),
                f"SSM agent: {agent}",
                "Install/start the SSM agent and attach an instance profile with AmazonSSMManagedInstanceCore, "
                "so it can be patched and inventoried.")

    cr = check("Instance missing patches or with failed patches", "Lifecycle & patching", ("patch_compliance",))
    for p in R.get("patch_compliance", []):
        cr.checked += 1
        missing, failed = p.get("MissingCount") or 0, p.get("FailedCount") or 0
        if isinstance(missing, int) and isinstance(failed, int) and (missing or failed):
            crit = p.get("CriticalNonCompliant") or 0
            add(cr, "High" if failed or (isinstance(crit, int) and crit) else "Medium", "EC2 Instance",
                p.get("InstanceId"), p.get("InstanceName"), p.get("Region"),
                f"{missing} missing, {failed} failed" + (f", {crit} critical" if crit else ""),
                "Run Patch Manager Install (or a maintenance window); see the security workbook for the patch list.")

    cr = check("Instance pending reboot after patching", "Lifecycle & patching", ("patch_compliance",))
    for p in R.get("patch_compliance", []):
        pending = p.get("InstalledPendingReboot") or 0
        cr.checked += 1
        if isinstance(pending, int) and pending:
            add(cr, "Medium", "EC2 Instance", p.get("InstanceId"), p.get("InstanceName"), p.get("Region"),
                f"{pending} patches installed but not active until reboot", "Schedule a reboot.")

    cr = check("Previous-generation instance type", "Lifecycle & patching", ("ec2_instances",))
    for i in instances:
        cr.checked += 1
        family = str(i.get("InstanceType") or "").split(".")[0]
        if family in PREVIOUS_GEN:
            add(cr, "Low", "EC2 Instance", i["InstanceId"], i.get("Name"), i.get("Region"),
                f"{i.get('InstanceType')} ({i.get('State')})",
                "Move to the current generation (e.g. t3/m7i/c7i/r7i) at the next maintenance window.")

    cr = check("Auto Scaling group uses a launch configuration", "Lifecycle & patching", ("autoscaling_groups",))
    for g in R.get("autoscaling_groups", []):
        cr.checked += 1
        if g.get("UsesLaunchConfiguration"):
            add(cr, "Low", "Auto Scaling Group", g["AutoScalingGroupName"], "", g.get("Region"),
                f"Launch configuration {g.get('LaunchTemplate')}",
                "Migrate to a launch template; launch configurations get no new instance types or features.")

    # ---- Reliability & backup ------------------------------------------------------------------
    cr = check("RDS automated backups off", "Reliability & backup", ("rds_instances",))
    for d in R.get("rds_instances", []):
        if d.get("ClusterIdentifier"):
            continue   # Aurora members follow the cluster setting
        cr.checked += 1
        if d.get("BackupRetentionDays") == 0:
            add(cr, "High", "RDS Instance", d.get("DBInstanceIdentifier"), "", d.get("Region"),
                "Backup retention is 0 days", "Set a backup retention period (7-35 days).")

    cr = check("Database without deletion protection", "Reliability & backup", ("rds_instances", "rds_clusters"))
    for d in R.get("rds_instances", []):
        if d.get("ClusterIdentifier"):
            continue
        cr.checked += 1
        if d.get("DeletionProtection") is False:
            add(cr, "Low", "RDS Instance", d.get("DBInstanceIdentifier"), "", d.get("Region"),
                "DeletionProtection is off", "Turn on deletion protection for production databases.")
    for c in R.get("rds_clusters", []):
        cr.checked += 1
        if c.get("DeletionProtection") is False:
            add(cr, "Low", "RDS Cluster", c.get("DBClusterIdentifier"), "", c.get("Region"),
                "DeletionProtection is off", "Turn on deletion protection for production databases.")

    cr = check("DynamoDB point-in-time recovery off", "Reliability & backup", ("dynamodb_tables",))
    for t in R.get("dynamodb_tables", []):
        cr.checked += 1
        if t.get("PointInTimeRecovery") is False:
            add(cr, "Medium", "DynamoDB Table", t.get("TableName"), "", t.get("Region"),
                "PITR disabled", "Enable point-in-time recovery.")

    # Not protected by AWS Backup: compared by ARN, only in regions where the Backup list was read.
    cr = check("Resource not protected by AWS Backup", "Reliability & backup", ("backup_protected_resources",))
    if not cr.not_checked or cr.not_checked.startswith("source data incomplete"):
        bad = _failed_regions(res, "backup_protected_resources")
        protected = {r.get("ResourceArn") for r in R.get("backup_protected_resources", [])}
        p, a = res.partition, res.account
        cands = []
        for i in running:
            cands.append(("EC2 Instance", i["InstanceId"], i.get("Name"), i.get("Region"),
                          f"arn:{p}:ec2:{i.get('Region')}:{a}:instance/{i['InstanceId']}"))
        for d in R.get("rds_instances", []):
            if not d.get("ClusterIdentifier"):
                cands.append(("RDS Instance", d.get("DBInstanceIdentifier"), "", d.get("Region"), d.get("_arn")))
        for c in R.get("rds_clusters", []):
            cands.append(("RDS Cluster", c.get("DBClusterIdentifier"), "", c.get("Region"), c.get("_arn")))
        for f in R.get("efs_filesystems", []):
            cands.append(("EFS File System", f.get("FileSystemId"), f.get("Name"), f.get("Region"), f.get("_arn")))
        for t in R.get("dynamodb_tables", []):
            cands.append(("DynamoDB Table", t.get("TableName"), "", t.get("Region"), t.get("_arn")))
        for rtype, rid, name, region, arn in cands:
            if region in bad or not arn:
                continue
            cr.checked += 1
            if arn not in protected:
                add(cr, "Medium", rtype, rid, name, region, "No AWS Backup recovery point",
                    "Add it to a backup plan (tag-based selection is easiest), or record why it needs none.")

    cr = check("AWS Backup recovery point is stale", "Reliability & backup", ("backup_protected_resources",))
    for r in R.get("backup_protected_resources", []):
        cr.checked += 1
        d = r.get("DaysSinceBackup")
        if isinstance(d, int) and d > BACKUP_STALE_DAYS:
            add(cr, "Medium", r.get("ResourceType"), r.get("ResourceArn"), r.get("ResourceName"), r.get("Region"),
                f"Last backup {d} days ago", "Check the backup job history and the plan's schedule.")

    cr = check("Load balancer with no healthy targets", "Reliability & backup", ("load_balancers",))
    for lb in R.get("load_balancers", []):
        if lb.get("Type") not in (None, "", "application", "network", "gateway"):
            continue
        cr.checked += 1
        tgs, healthy = lb.get("TargetGroups"), str(lb.get("HealthyTargets") or "")
        m = re.match(r"(\d+)/(\d+)$", healthy)
        if tgs == 0:
            add(cr, "Medium", "Load Balancer", lb.get("Name"), "", lb.get("Region"), "No target groups",
                "Delete it if unused (it is still billed), or attach targets.")
        elif m and int(m.group(1)) == 0:
            add(cr, "High", "Load Balancer", lb.get("Name"), "", lb.get("Region"),
                f"0 healthy of {m.group(2)} targets", "Check target health checks and the instances behind it.")

    cr = check("Auto Scaling group with unhealthy or missing instances", "Reliability & backup", ("autoscaling_groups",))
    for g in R.get("autoscaling_groups", []):
        cr.checked += 1
        if (g.get("Unhealthy") or 0) or (g.get("InService") or 0) < (g.get("Desired") or 0):
            add(cr, "Medium", "Auto Scaling Group", g["AutoScalingGroupName"], "", g.get("Region"),
                f"{g.get('InService')} in service of {g.get('Desired')} desired, {g.get('Unhealthy')} unhealthy",
                "Check the group's activity history for launch failures.")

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
                "Check that DNS/email validation still works so ACM can renew it.")

    # ---- Monitoring ----------------------------------------------------------------------------
    cr = check("CloudWatch alarm in ALARM state", "Monitoring", ("cloudwatch_alarms",))
    for a in R.get("cloudwatch_alarms", []):
        cr.checked += 1
        if a.get("State") == "ALARM":
            add(cr, "Medium", "CloudWatch Alarm", a.get("AlarmName"), "", a.get("Region"),
                f"In ALARM since {str(a.get('Since'))[:16]} ({a.get('Metric')} {a.get('Dimensions')})",
                "Investigate, or fix the threshold if it is noise.")

    cr = check("CloudWatch alarm with no actions", "Monitoring", ("cloudwatch_alarms",))
    for a in R.get("cloudwatch_alarms", []):
        cr.checked += 1
        if not a.get("ActionsEnabled") or not a.get("AlarmActions"):
            add(cr, "Low", "CloudWatch Alarm", a.get("AlarmName"), "", a.get("Region"),
                "Nobody is notified when it fires", "Add an SNS action, or delete the alarm.")

    # ---- Cost ----------------------------------------------------------------------------------
    cr = check("Unattached EBS volume", "Cost", ("ebs_volumes",))
    for v in R.get("ebs_volumes", []):
        cr.checked += 1
        if v.get("State") == "available":
            add(cr, "Low", "EBS Volume", v.get("VolumeId"), v.get("Name"), v.get("Region"),
                f"{v.get('SizeGiB')} GiB {v.get('VolumeType')}, created {str(v.get('CreateTime'))[:10]}",
                "Snapshot it if needed, then delete.")

    cr = check("gp2 volume (gp3 is cheaper)", "Cost", ("ebs_volumes",))
    for v in R.get("ebs_volumes", []):
        cr.checked += 1
        if v.get("VolumeType") == "gp2":
            add(cr, "Low", "EBS Volume", v.get("VolumeId"), v.get("Name"), v.get("Region"),
                f"{v.get('SizeGiB')} GiB gp2", "Modify to gp3 (online, no downtime); about 20% cheaper per GiB.")

    cr = check(f"Snapshot older than {SNAPSHOT_DAYS} days", "Cost", ("ebs_snapshots",))
    for s in R.get("ebs_snapshots", []):
        cr.checked += 1
        age = _age(s.get("StartTime"))
        if age is not None and age > SNAPSHOT_DAYS:
            add(cr, "Low", "EBS Snapshot", s.get("SnapshotId"), s.get("Name"), s.get("Region"),
                f"{age} days old, {s.get('SizeGiB')} GiB - {s.get('Description') or ''}".strip(" -"),
                "Delete if no retention rule needs it, or move to the archive tier.")

    cr = check("Elastic IP not attached", "Cost", ("elastic_ips",))
    for e in R.get("elastic_ips", []):
        cr.checked += 1
        if not e.get("Associated"):
            add(cr, "Low", "Elastic IP", e.get("PublicIp"), e.get("Name"), e.get("Region"),
                "Allocated but not associated (billed hourly)", "Release it if it is not reserved for a reason.")

    cr = check(f"Instance stopped more than {STOPPED_DAYS} days", "Cost", ("ec2_instances",))
    for i in instances:
        if i.get("State") != "stopped":
            continue
        cr.checked += 1
        age = _age(i.get("StoppedSince"))
        if age is not None and age > STOPPED_DAYS:
            add(cr, "Low", "EC2 Instance", i["InstanceId"], i.get("Name"), i.get("Region"),
                f"Stopped since {i.get('StoppedSince')} ({age} days); its EBS volumes are still billed",
                "Create an AMI and terminate it, or document why it is kept.")

    # ---- Housekeeping --------------------------------------------------------------------------
    cr = check("Secret not rotated", "Housekeeping", ("secrets",))
    for s in R.get("secrets", []):
        cr.checked += 1
        if not s.get("RotationEnabled"):
            add(cr, "Low", "Secret", s.get("Name"), "", s.get("Region"), "Automatic rotation is off",
                "Turn on rotation, or record the manual rotation procedure.")

    cr = check(f"Secret not read for {SECRET_IDLE_DAYS} days", "Housekeeping", ("secrets",))
    for s in R.get("secrets", []):
        cr.checked += 1
        d = s.get("DaysSinceAccess")
        if isinstance(d, int) and d > SECRET_IDLE_DAYS:
            add(cr, "Low", "Secret", s.get("Name"), "", s.get("Region"), f"Last read {d} days ago",
                "Confirm it is still needed; delete it if not (it costs per secret per month).")

    cr = check("ECR repository without scan on push", "Housekeeping", ("ecr_repositories",))
    for r in R.get("ecr_repositories", []):
        cr.checked += 1
        if r.get("ScanOnPush") is False:
            add(cr, "Low", "ECR Repository", r.get("RepositoryName"), "", r.get("Region"),
                "Images are not scanned when pushed", "Turn on scan on push, or registry-level enhanced scanning.")

    cr = check("SQS queue without a dead-letter queue", "Housekeeping", ("sqs_queues",))
    dlq_names = set()
    for q in R.get("sqs_queues", []):
        n = str(q.get("QueueName", "")).lower()
        if "dlq" in n or "dead" in n:
            dlq_names.add(q.get("QueueName"))
    for q in R.get("sqs_queues", []):
        if q.get("QueueName") in dlq_names:
            continue
        cr.checked += 1
        if q.get("DeadLetterQueue") is False:
            add(cr, "Low", "SQS Queue", q.get("QueueName"), "", q.get("Region"),
                "Messages that keep failing are retried until they expire",
                "Add a redrive policy to a dead-letter queue.")

    # Checks whose source collector was not part of this scan at all are not listed.
    results = [c for c in summary.values() if not c.not_checked.startswith("not scanned")]
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.category, f.check, f.region, str(f.resource)))
    return findings, results


NOT_COVERED = (
    "Not covered by these checks: utilisation and right-sizing (needs CloudWatch metrics over time), "
    "Savings Plans/Reserved Instance coverage, costs in dollars, application-level health, "
    "backup restore testing, and resources in services CloudCensus does not inventory."
)


FINDING_COLUMNS = ("Severity", "Category", "Check", "Resource type", "Resource", "Name", "Region", "Detail",
                   "Suggested action")


def finding_rows(findings: list[OpsFinding]) -> list[dict]:
    return [dict(zip(FINDING_COLUMNS, (f.severity, f.category, f.check, f.resource_type, f.resource, f.name,
                                       f.region, f.detail, f.action))) for f in findings]


def check_rows(results: list[CheckResult]) -> list[dict]:
    order = ["Lifecycle & patching", "Reliability & backup", "Monitoring", "Cost", "Housekeeping"]
    out = []
    for c in sorted(results, key=lambda c: (order.index(c.category) if c.category in order else 9, c.check)):
        status = (f"Partly checked - {c.not_checked}" if c.not_checked else
                  "Nothing to check" if not c.checked else "OK" if not c.findings else "Action needed")
        out.append({"Category": c.category, "Check": c.check, "Checked": c.checked, "Findings": c.findings,
                    "Status": status})
    return out
