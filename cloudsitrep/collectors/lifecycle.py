"""Lifecycle: support dates AWS publishes through its APIs, and Elastic Beanstalk environments.

- rds_engine_lifecycle: end of standard / extended support per RDS and Aurora major engine version
  (rds:DescribeDBMajorEngineVersions). Past standard support, RDS Extended Support charges apply.
- eks_versions: end of standard / extended support per Kubernetes version (eks:DescribeClusterVersions).
  Past standard support, EKS extended support pricing applies.
- beanstalk_environments: health, platform branch lifecycle (Supported / Deprecated / Retired) and
  whether managed platform updates are on. Beanstalk instances are replaced, not patched in place.

Lambda runtimes, ElastiCache and OpenSearch have no lifecycle API; their dates are bundled in
cloudsitrep/data/lambda_runtimes.csv and engine_support.csv (each row cites the AWS page).
"""
from __future__ import annotations

from datetime import timedelta

from ..registry import collector
from ..util import join, paginate

ENGINES = ("mysql", "postgres", "mariadb", "aurora-mysql", "aurora-postgresql")


@collector("rds_engine_lifecycle", "RDS Engine Support Dates", "core", "rds", is_global=True,
           actions=["rds:DescribeDBMajorEngineVersions"])
def rds_engine_lifecycle(ctx):
    rows = []
    for engine in ENGINES:
        for v in ctx.try_call(f"rds:DescribeDBMajorEngineVersions {engine}", lambda: list(paginate(
                ctx.client("rds"), "describe_db_major_engine_versions", "DBMajorEngineVersions", Engine=engine)),
                default=[]):
            life = {x.get("LifecycleSupportName"): x for x in v.get("SupportedEngineLifecycles", [])}
            std = life.get("open-source-rds-standard-support") or {}
            ext = life.get("open-source-rds-extended-support") or {}
            rows.append({"Engine": v.get("Engine"), "MajorVersion": v.get("MajorEngineVersion"),
                         "StandardSupportEnds": std.get("LifecycleSupportEndDate"),
                         "ExtendedSupportEnds": ext.get("LifecycleSupportEndDate")})
    return rows


@collector("eks_versions", "EKS Version Support Dates", "stack", "eks", is_global=True,
           actions=["eks:DescribeClusterVersions"])
def eks_versions(ctx):
    return [{
        "KubernetesVersion": v.get("clusterVersion"), "Status": v.get("versionStatus") or v.get("status"),
        "StandardSupportEnds": v.get("endOfStandardSupportDate"),
        "ExtendedSupportEnds": v.get("endOfExtendedSupportDate"), "Released": v.get("releaseDate"),
    } for v in paginate(ctx.client("eks"), "describe_cluster_versions", "clusterVersions", includeAll=True)]


def _option(settings: list, namespace: str, name: str):
    return next((o.get("Value") for o in settings if o.get("Namespace") == namespace and o.get("OptionName") == name),
                None)


@collector("beanstalk_environments", "Elastic Beanstalk Environments", "stack", "elasticbeanstalk",
           actions=["elasticbeanstalk:DescribeEnvironments", "elasticbeanstalk:DescribePlatformVersion",
                    "elasticbeanstalk:DescribeConfigurationSettings",
                    "elasticbeanstalk:DescribeEnvironmentManagedActions"])
def beanstalk_environments(ctx):
    eb = ctx.client("elasticbeanstalk")
    platforms: dict[str, dict] = {}
    rows = []
    for e in paginate(eb, "describe_environments", "Environments", IncludeDeleted=False):
        if e.get("Status") in ("Terminated", "Terminating"):
            continue
        arn = e.get("PlatformArn", "")
        if arn and arn not in platforms:
            platforms[arn] = ctx.try_call(f"elasticbeanstalk:DescribePlatformVersion {arn.split('/')[-2:]}",
                                          lambda: eb.describe_platform_version(PlatformArn=arn)
                                          .get("PlatformDescription", {}), default={}) or {}
        p = platforms.get(arn, {})
        cfg = ctx.try_call(f"elasticbeanstalk:DescribeConfigurationSettings {e['EnvironmentName']}",
                           lambda: eb.describe_configuration_settings(
                               ApplicationName=e["ApplicationName"], EnvironmentName=e["EnvironmentName"])
                           .get("ConfigurationSettings", []), default=None)
        opts = (cfg or [{}])[0].get("OptionSettings", []) if cfg else []
        managed = _option(opts, "aws:elasticbeanstalk:managedactions", "ManagedActionsEnabled")
        acts = ctx.try_call(f"elasticbeanstalk:DescribeEnvironmentManagedActions {e['EnvironmentName']}",
                            lambda: eb.describe_environment_managed_actions(EnvironmentId=e["EnvironmentId"])
                            .get("ManagedActions", []), default=[]) or []
        nxt = min((a for a in acts if a.get("WindowStartTime")), key=lambda a: a["WindowStartTime"], default={})
        rows.append({
            "EnvironmentName": e["EnvironmentName"], "Application": e.get("ApplicationName"),
            "EnvironmentId": e.get("EnvironmentId"), "Status": e.get("Status"),
            "Health": e.get("Health"), "HealthStatus": e.get("HealthStatus", ""),
            "Tier": (e.get("Tier") or {}).get("Name", ""),
            "Platform": e.get("SolutionStackName") or p.get("SolutionStackName", ""),
            "PlatformVersion": p.get("PlatformVersion", ""), "PlatformBranch": p.get("PlatformBranchName", ""),
            "BranchLifecycle": p.get("PlatformBranchLifecycleState", ""),
            "PlatformLifecycle": p.get("PlatformLifecycleState", "") or "",
            "OperatingSystem": join(x for x in (p.get("OperatingSystemName"), p.get("OperatingSystemVersion")) if x),
            "ManagedUpdates": None if cfg is None else str(managed).lower() == "true",
            "UpdateLevel": _option(opts, "aws:elasticbeanstalk:managedactions:platformupdate", "UpdateLevel") or "",
            "PreferredStartTime": _option(opts, "aws:elasticbeanstalk:managedactions", "PreferredStartTime") or "",
            "NextManagedAction": f"{nxt.get('ActionType', '')} {nxt.get('Status', '')}".strip() if nxt else "",
            "NextManagedActionStart": nxt.get("WindowStartTime"),
            "CNAME": e.get("CNAME", ""), "Updated": e.get("DateUpdated"),
            "_arn": e.get("EnvironmentArn", ""), "_platform_arn": arn,
        })
    return rows


@collector("reservations", "Reserved Instances", "cost", "ec2",
           actions=["ec2:DescribeReservedInstances", "rds:DescribeReservedDBInstances"])
def reservations(ctx):
    """Active EC2 and RDS reservations and when they end (costs rise to On-Demand after that)."""
    rows = []
    for r in ctx.client("ec2").describe_reserved_instances(
            Filters=[{"Name": "state", "Values": ["active"]}]).get("ReservedInstances", []):
        rows.append({"Kind": "EC2 Reserved Instance", "Id": r["ReservedInstancesId"],
                     "Type": r.get("InstanceType"), "Count": r.get("InstanceCount"),
                     "Detail": join(x for x in (r.get("ProductDescription"), r.get("OfferingClass"),
                                                r.get("OfferingType"), r.get("Scope")) if x),
                     "Start": r.get("Start"), "End": r.get("End"), "State": r.get("State")})
    for r in ctx.try_call("rds:DescribeReservedDBInstances", lambda: list(paginate(
            ctx.client("rds"), "describe_reserved_db_instances", "ReservedDBInstances")), default=[]):
        if r.get("State") != "active":
            continue
        start = r.get("StartTime")
        end = start + timedelta(seconds=r.get("Duration") or 0) if start else None
        rows.append({"Kind": "RDS Reserved Instance", "Id": r.get("ReservedDBInstanceId"),
                     "Type": r.get("DBInstanceClass"), "Count": r.get("DBInstanceCount"),
                     "Detail": join(x for x in (r.get("ProductDescription"), r.get("OfferingType"),
                                                "Multi-AZ" if r.get("MultiAZ") else "") if x),
                     "Start": start, "End": end, "State": r.get("State")})
    return rows


@collector("savings_plans", "Savings Plans", "cost", "savingsplans", is_global=True,
           actions=["savingsplans:DescribeSavingsPlans"])
def savings_plans(ctx):
    from ..session import not_in_govcloud_note
    if not_in_govcloud_note(ctx, "Savings Plans"):
        return []
    sp = ctx.client("savingsplans")
    rows, token = [], None
    while True:
        resp = sp.describe_savings_plans(states=["active", "queued"], **({"nextToken": token} if token else {}))
        for p in resp.get("savingsPlans", []):
            rows.append({"Kind": f"Savings Plan ({p.get('savingsPlanType', '')})", "Id": p.get("savingsPlanId"),
                         "Type": p.get("ec2InstanceFamily") or p.get("savingsPlanType"),
                         "Commitment": f"{p.get('commitment', '')} {p.get('currency', '')}/hour".strip(),
                         "Detail": join(x for x in (p.get("paymentOption"), p.get("region")) if x),
                         "Start": p.get("start"), "End": p.get("end"), "State": p.get("state"),
                         "_arn": p.get("savingsPlanArn", "")})
        token = resp.get("nextToken")
        if not token:
            return rows
