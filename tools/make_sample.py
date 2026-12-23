#!/usr/bin/env python3
"""Build the sample report: a full scan of a made-up AWS account, produced entirely offline.

    python tools/make_sample.py OUTDIR        (writes OUTDIR/sample-report.xlsx and OUTDIR/sample-report.html)

Nothing here talks to AWS. moto (the AWS simulator behind the tests) plays one fictional account, 123456789012,
in two regions; a few answers moto cannot give (Systems Manager inventory and patch results, CloudWatch agent disk
metrics, CloudWatch CPU and network history, Cost Explorer) are supplied by the fakes below. All names are generic
(web-01, reports-legacy, example-logs-...), all IP addresses are private (10.x) or documentation ranges.

Needs the dev extra: pip install -e .[dev]
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import sys
import tempfile
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))     # run from a checkout without installing

FAKE = "testing"             # the value moto expects for every credential field
ACCOUNT = "123456789012"
REGIONS = ["us-east-1", "us-west-2"]
ORGANIZATION = "Example Organization"
MARKING = "SAMPLE DATA - FICTIONAL ORGANIZATION, NOT A REAL AWS ACCOUNT"
GIB = 1024 ** 3
MB = 1024 * 1024

# --------------------------------------------------------------------------------------------------------
# The made-up estate
# --------------------------------------------------------------------------------------------------------
# os: key into OS_INFO.  sg: security group key.  pub: gets a public IP.  age: days since launch.
INSTANCES = [
    dict(name="web-01", region="us-east-1", type="t3.medium", os="al2023", sg="web", pub=True, owner="platform-team",
         env="production", group="web", root=30, extra=None, age=212, managed=True),
    dict(name="web-02", region="us-east-1", type="t3.medium", os="al2023", sg="web", pub=True, owner="platform-team",
         env="production", group="web", root=30, extra=None, age=212, managed=True),
    dict(name="app-01", region="us-east-1", type="m5.large", os="ubuntu", sg="internal", pub=False,
         owner="platform-team", env="production", group="web", root=40, extra=None, age=148, managed=True),
    dict(name="fileserver-01", region="us-east-1", type="m5.xlarge", os="win2022", sg="internal", pub=False,
         owner="it-operations", env="production", group="windows", root=100, extra=500, age=305, managed=True),
    dict(name="reports-legacy", region="us-east-1", type="m4.large", os="win2012r2", sg="internal", pub=False,
         owner="analytics", env="production", group="windows", root=80, extra=None, age=1150, managed=True),
    dict(name="build-agent", region="us-east-1", type="c5.xlarge", os="ubuntu", sg="internal", pub=False,
         owner="engineering", env="development", group="web", root=60, extra=None, age=121, managed=True),
    dict(name="bastion", region="us-east-1", type="t3.micro", os="al2023", sg="bastion", pub=True,
         owner="it-operations", env="production", group="", root=10, extra=None, age=420, managed=False),
    dict(name="dr-web-01", region="us-west-2", type="t3.medium", os="al2023", sg="web", pub=False,
         owner="platform-team", env="dr", group="web", root=30, extra=None, age=95, managed=True),
    dict(name="test-sandbox", region="us-west-2", type="t3.small", os="ubuntu", sg="internal", pub=False,
         owner="engineering", env="development", group="", root=20, extra=None, age=63, managed=False,
         stopped=True),
]

# ami name, root device, platform (SSM PlatformType), SSM PlatformName / PlatformVersion
OS_INFO = {
    "al2023": dict(ami="al2023-ami-2023.6.20250115.0-kernel-6.1-x86_64", root="/dev/xvda", windows=False,
                   pname="Amazon Linux", pver="2023"),
    "ubuntu": dict(ami="ubuntu/images/hvm-ssd/ubuntu-jammy-22.04-amd64-server-20250115", root="/dev/sda1",
                   windows=False, pname="Ubuntu", pver="22.04"),
    "win2022": dict(ami="Windows_Server-2022-English-Full-Base-2025.01.15", root="/dev/sda1", windows=True,
                    pname="Microsoft Windows Server 2022 Datacenter", pver="10.0.20348"),
    "win2012r2": dict(ami="Windows_Server-2012-R2_RTM-English-64Bit-Base-2023.10.11", root="/dev/sda1", windows=True,
                      pname="Microsoft Windows Server 2012 R2 Standard", pver="6.3.9600"),
}

# Systems Manager: Patch Manager's latest result per instance (days_ago = when it last ran).
PATCH_STATES = {
    "web-01": dict(op="Install", days_ago=2, installed=318, missing=0, failed=0, pending=0, crit=0, sec=0, other=0),
    "web-02": dict(op="Scan", days_ago=3, installed=304, missing=3, failed=0, pending=0, crit=1, sec=2, other=0),
    "app-01": dict(op="Scan", days_ago=3, installed=561, missing=2, failed=0, pending=0, crit=0, sec=2, other=0),
    "fileserver-01": dict(op="Install", days_ago=9, installed=287, missing=3, failed=1, pending=0, crit=1, sec=1,
                          other=1),
    "reports-legacy": dict(op="Scan", days_ago=74, installed=412, missing=4, failed=1, pending=1, crit=2, sec=2,
                           other=0),
    "build-agent": dict(op="Scan", days_ago=5, installed=590, missing=1, failed=0, pending=0, crit=0, sec=0, other=1),
    "dr-web-01": dict(op="Install", days_ago=2, installed=301, missing=0, failed=0, pending=0, crit=0, sec=0, other=0),
}
# (state, title, KB id, classification, severity, CVEs). One CVE (Zerologon, CVE-2020-1472) is on the bundled CISA
# Known Exploited Vulnerabilities list, so the report shows a KEV figure; the others are not.
PATCHES = {
    "web-01": [
        ("INSTALLED", "kernel-6.1.119-129.201.amzn2023", "ALAS2023-2024-815", "Security", "Important", ""),
        ("INSTALLED", "openssl-3.0.8-1.amzn2023.0.18", "ALAS2023-2024-772", "Security", "Moderate", "CVE-2024-0727"),
    ],
    "web-02": [
        ("MISSING", "openssh-9.6p1-1.amzn2023.0.4", "ALAS2023-2024-639", "Security", "Critical", "CVE-2024-6387"),
        ("MISSING", "openssl-3.0.8-1.amzn2023.0.18", "ALAS2023-2024-772", "Security", "Important", "CVE-2024-0727"),
        ("MISSING", "curl-8.3.0-1.amzn2023.0.2", "ALAS2023-2023-413", "Security", "Important", "CVE-2023-38545"),
    ],
    "app-01": [
        ("MISSING", "openssh-server 1:8.9p1-3ubuntu0.10", "USN-6859-1", "Security", "Important", "CVE-2024-6387"),
        ("MISSING", "linux-image-5.15.0-119-generic", "USN-6892-1", "Security", "Important", "CVE-2024-26925"),
        ("INSTALLED", "libc6 2.35-0ubuntu3.8", "USN-6804-1", "Security", "Moderate", ""),
    ],
    "fileserver-01": [
        ("MISSING", "2024-08 Cumulative Update for Microsoft server operating system, version 21H2 for x64-based "
                    "Systems (KB5041160)", "KB5041160", "SecurityUpdates", "Critical", "CVE-2024-38063"),
        ("MISSING", "Security Intelligence Update for Microsoft Defender Antivirus (KB2267602)", "KB2267602",
         "DefinitionUpdates", "Important", ""),
        ("MISSING", "Windows Malicious Software Removal Tool x64 (KB890830)", "KB890830", "UpdateRollups",
         "Unspecified", ""),
        ("FAILED", "Update for Microsoft Defender Antivirus antimalware platform (KB4052623)", "KB4052623",
         "Updates", "Moderate", ""),
        ("INSTALLED", "2024-06 Cumulative Update for Microsoft server operating system, version 21H2 for x64-based "
                      "Systems (KB5039227)", "KB5039227", "SecurityUpdates", "Critical", ""),
    ],
    "reports-legacy": [
        ("MISSING", "2020-08 Security Monthly Quality Rollup for Windows Server 2012 R2 for x64-based Systems "
                    "(KB4571703)", "KB4571703", "SecurityUpdates", "Critical", "CVE-2020-1472"),
        ("MISSING", "2023-10 Security Monthly Quality Rollup for Windows Server 2012 R2 for x64-based Systems "
                    "(KB5031407)", "KB5031407", "SecurityUpdates", "Critical", "CVE-2023-36434"),
        ("MISSING", "2024-01 Security Monthly Quality Rollup for Windows Server 2012 R2 for x64-based Systems "
                    "(KB5034169)", "KB5034169", "SecurityUpdates", "Important", "CVE-2024-20674"),
        ("MISSING", "2024-03 Security Monthly Quality Rollup for Windows Server 2012 R2 for x64-based Systems "
                    "(KB5035855)", "KB5035855", "SecurityUpdates", "Important", "CVE-2024-21407"),
        ("FAILED", "Update for Universal C Runtime in Windows (KB2999226)", "KB2999226", "Updates", "Moderate", ""),
        ("INSTALLED_PENDING_REBOOT", "Update for Windows Server 2012 R2 (KB3138615)", "KB3138615", "Updates",
         "Unspecified", ""),
    ],
    "build-agent": [
        ("MISSING", "docker-ce 5:26.1.4-1~ubuntu.22.04~jammy", "USN-6931-1", "Updates", "Low", ""),
    ],
    "dr-web-01": [
        ("INSTALLED", "kernel-6.1.119-129.201.amzn2023", "ALAS2023-2024-815", "Security", "Important", ""),
    ],
}
# CloudWatch agent disks: (disk, used %, size GiB or None). A size means the agent sends disk_free/disk_total
# (Linux) or Free Megabytes (Windows); None means percentage only, so the report estimates GiB from the EBS volume.
DISKS = {
    "web-01": [("/", 52.0, 30), ("/var/log", 61.0, 20)],
    "web-02": [("/", 84.0, 30)],
    "app-01": [("/", 38.0, 40)],
    "fileserver-01": [("C:", 62.0, 100), ("D:", 94.0, None)],
}
# CloudWatch CPU / network history for the zombie check: (average CPU %, peak CPU %, network MB per day in + out)
USAGE = {"build-agent": (1.1, 2.4, 0.7), "reports-legacy": (6.0, 35.0, 4.0)}
USAGE_BUSY = (31.0, 78.0, 420.0)
LAUNCH_AGE = {i["name"]: i["age"] for i in INSTANCES}
PUBLIC_IPS = ["203.0.113.10", "203.0.113.11", "198.51.100.20", "192.0.2.30"]

# Cost Explorer: last month's cost by service (USD); this month so far is scaled by days elapsed.
COSTS = [("Amazon Elastic Compute Cloud - Compute", 2184.31), ("Amazon Relational Database Service", 612.40),
         ("EC2 - Other", 311.52), ("Amazon Simple Storage Service", 143.87), ("AmazonCloudWatch", 58.10),
         ("AWS Key Management Service", 12.40), ("AWS Config", 9.85)]

# Calls moto does not implement: answered with "nothing there" so the scan finishes Complete.
MOTO_GAPS = {
    "ListCommandInvocations": {"CommandInvocations": []},
    "DescribePendingMaintenanceActions": {"PendingMaintenanceActions": []},
    "DescribeUpdateActions": {"UpdateActions": []},
    "DescribeVirtualInterfaces": {"virtualInterfaces": []},
    "DescribeConnections": {"connections": []},
    "DescribeDBMajorEngineVersions": {"DBMajorEngineVersions": []},
    "DescribeClusterVersions": {"clusterVersions": []},
    "ListServiceQuotas": {"Quotas": []},
    "DescribeReservedInstances": {"ReservedInstances": []},
    "DescribeReservedDBInstances": {"ReservedDBInstances": []},
    "DescribeSavingsPlans": {"savingsPlans": []},
    "ListResourceComplianceSummaries": {"ResourceComplianceSummaryItems": []},
    "ListImagePipelines": {"imagePipelineList": []},
    "ListImagePipelineImages": {"imageSummaryList": []},
    "DescribeBrokerEngineTypes": {"BrokerEngineTypes": []},
    "ListKafkaVersions": {"KafkaVersions": []},
    "GetAutoTerminationPolicy": {},
    "GetEnabledStandards": {"StandardsSubscriptions": []},
    "ListAnalyzers": {"analyzers": []},
    "GetFindingStatistics": {"countsByGroup": []},
    "ListClassificationJobs": {"items": []},
    "ListResourcesForWebACL": {"ResourceArns": []},
    "ListFirewalls": {"Firewalls": []},
    "ListDistributionsByWebACLId": {"DistributionList": {"Items": [], "Quantity": 0}},
    "DescribeClientVpnEndpoints": {"ClientVpnEndpoints": []},
    "ListAccelerators": {"Accelerators": []},
    "ListCustomRoutingAccelerators": {"Accelerators": []},
    "DescribeFleets": {"Fleets": []},
    "DescribeImageBuilders": {"ImageBuilders": []},
    "GetAutoScalingGroupRecommendations": {"autoScalingGroupRecommendations": []},
    "GetEBSVolumeRecommendations": {"volumeRecommendations": []},
    "GetLambdaFunctionRecommendations": {"lambdaFunctionRecommendations": []},
    "GetIdleRecommendations": {"idleRecommendations": []},
    "ListProtectedResources": {"Results": []},
    "ListAssociations": {"Associations": []},
    "DescribePatchGroups": {"Mappings": []},
}


class World:
    """What the fakes need to know about the seeded account: instance ids by region and name."""

    def __init__(self):
        self.ids: dict = {r: {} for r in REGIONS}          # region -> {name: instance id}
        self.by_id: dict = {}                              # instance id -> spec
        self.mw_params: dict = {}                          # maintenance window id -> task invocation parameters
        self.ipmap: dict = {}                              # invented public IP -> documentation address
        self.window_names: dict = {}                       # maintenance window id -> name
        self.baselines: dict = {}                          # "linux" / "windows" -> baseline id
        self.now = datetime.now(timezone.utc)

    def spec(self, region, name):
        return next(i for i in INSTANCES if i["name"] == name and i["region"] == region)


# --------------------------------------------------------------------------------------------------------
# Fake answers
# --------------------------------------------------------------------------------------------------------
def _instance_information(world, region, params):
    out = []
    for name, iid in sorted(world.ids[region].items()):
        spec = world.by_id[iid]
        if not spec["managed"] or spec.get("stopped"):
            continue
        osi = OS_INFO[spec["os"]]
        out.append({"InstanceId": iid, "PingStatus": "Online", "LastPingDateTime": world.now - timedelta(minutes=1),
                    "AgentVersion": "3.3.1611.0", "IsLatestVersion": spec["name"] != "reports-legacy",
                    "PlatformType": "Windows" if osi["windows"] else "Linux", "PlatformName": osi["pname"],
                    "PlatformVersion": osi["pver"], "ResourceType": "EC2Instance", "ComputerName": name,
                    "IPAddress": spec.get("ip", ""), "AssociationStatus": "Success",
                    "RegistrationDate": world.now - timedelta(days=spec["age"]),
                    "LastSuccessfulAssociationExecutionDate": world.now - timedelta(hours=6)})
    return {"InstanceInformationList": out}


def _patch_states(world, region, params):
    wanted = set(params.get("InstanceIds") or [])
    out = []
    for name, iid in world.ids[region].items():
        st = PATCH_STATES.get(name)
        if not st or iid not in wanted:
            continue
        spec = world.by_id[iid]
        end = world.now - timedelta(days=st["days_ago"])
        out.append({"InstanceId": iid, "PatchGroup": spec["group"] or "default", "BaselineId": "pb-0a1b2c3d4e5f60718",
                    "SnapshotId": "00000000-0000-4000-8000-000000000001", "Operation": st["op"],
                    "OperationStartTime": end - timedelta(minutes=9), "OperationEndTime": end,
                    "InstalledCount": st["installed"], "MissingCount": st["missing"], "FailedCount": st["failed"],
                    "InstalledOtherCount": 0, "InstalledPendingRebootCount": st["pending"],
                    "InstalledRejectedCount": 0, "NotApplicableCount": 1200,
                    "CriticalNonCompliantCount": st["crit"], "SecurityNonCompliantCount": st["sec"],
                    "OtherNonCompliantCount": st["other"], "RebootOption": "RebootIfNeeded"})
    return {"InstancePatchStates": out}


def _instance_patches(world, region, params):
    iid = params["InstanceId"]
    name = next((n for n, i in world.ids[region].items() if i == iid), "")
    out = []
    for state, title, kb, cls, sev, cves in PATCHES.get(name, []):
        patch = {"Title": title, "KBId": kb, "Classification": cls, "Severity": sev, "State": state, "CVEIds": cves}
        if state.startswith("INSTALLED"):
            patch["InstalledTime"] = world.now - timedelta(days=40)
        out.append(patch)
    return {"Patches": out}


def _list_metrics(world, region, params):
    """The CloudWatch agent's disk metrics (namespace CWAgent) for the instances in this region."""
    want, out = params.get("MetricName"), []
    for name, iid in world.ids[region].items():
        for disk, _used, size in DISKS.get(name, []):
            if world.spec(region, name)["os"].startswith("win"):
                names = ["LogicalDisk % Free Space"] + (["LogicalDisk Free Megabytes"] if size else [])
                dims = [("InstanceId", iid), ("instance", disk), ("objectname", "LogicalDisk")]
            else:
                names = ["disk_used_percent"] + (["disk_free", "disk_total"] if size else [])
                dims = [("InstanceId", iid), ("path", disk), ("device", "nvme0n1p1"), ("fstype", "xfs")]
            if want in names:
                out.append({"Namespace": params.get("Namespace", "CWAgent"), "MetricName": want,
                            "Dimensions": [{"Name": k, "Value": v} for k, v in dims]})
    return {"Metrics": out}


def _disk_value(world, dims, metric):
    iid, disk = dims.get("InstanceId"), dims.get("path") or dims.get("instance")
    name = next((n for r in REGIONS for n, i in world.ids[r].items() if i == iid), None)
    for d, used, size in DISKS.get(name, []):
        if d != disk:
            continue
        if metric == "disk_used_percent":
            return used
        if metric == "disk_total":
            return size * GIB
        if metric == "disk_free":
            return size * GIB * (100 - used) / 100
        if metric == "LogicalDisk % Free Space":
            return 100 - used
        if metric == "LogicalDisk Free Megabytes":
            return size * 1024 * (100 - used) / 100
    return None


def _metric_data(world, region, params):
    """GetMetricData: the agent's latest disk figures (CWAgent), or a daily CPU / network history (AWS/EC2)."""
    results = []
    for q in params["MetricDataQueries"]:
        metric = q["MetricStat"]["Metric"]
        dims = {d["Name"]: d["Value"] for d in metric.get("Dimensions", [])}
        if metric["Namespace"] == "AWS/EC2":
            results.append(_usage_series(world, region, q, metric["MetricName"], dims.get("InstanceId"), params))
            continue
        value = _disk_value(world, dims, metric["MetricName"])
        results.append({"Id": q["Id"], "Label": metric["MetricName"], "StatusCode": "Complete",
                        "Values": [] if value is None else [float(value)],
                        "Timestamps": [] if value is None else [world.now - timedelta(minutes=3)]})
    return {"MetricDataResults": results, "Messages": []}


def _usage_series(world, region, query, metric, iid, params):
    name = next((n for n, i in world.ids[region].items() if i == iid), "")
    avg, peak, net_mb = USAGE.get(name, USAGE_BUSY)
    start, end = params["StartTime"], params["EndTime"]
    days = max(int((end - start).total_seconds() // 86400), 0)
    stamps = [start + timedelta(days=n) for n in range(days)]
    stamps.sort(reverse=True)
    wobble = [((n * 7) % 5) / 10.0 for n in range(days)]          # fixed, so every run gives the same report
    if metric == "CPUUtilization":
        base = peak if query["MetricStat"]["Stat"] == "Maximum" else avg
        values = [round(base * (1 + w / 5), 2) for w in wobble]
    elif metric in ("NetworkIn", "NetworkOut"):
        values = [net_mb / 2 * MB * (1 + w / 5) for w in wobble]
    else:
        values = []                       # no EBS read/write metrics for this instance type: shown as n/a
        stamps = []
    return {"Id": query["Id"], "Label": metric, "StatusCode": "Complete", "Values": values, "Timestamps": stamps}


def _cost_and_usage(world, params):
    start = datetime.fromisoformat(params["TimePeriod"]["Start"])
    end = datetime.fromisoformat(params["TimePeriod"]["End"])
    days_in = (end - start).days
    scale = 1.0 if days_in >= 28 else max(days_in, 1) / 30.0
    groups = [{"Keys": [svc], "Metrics": {"UnblendedCost": {"Amount": f"{amount * scale:.2f}", "Unit": "USD"}}}
              for svc, amount in COSTS]
    return {"ResultsByTime": [{"TimePeriod": params["TimePeriod"], "Total": {}, "Groups": groups, "Estimated": False}],
            "DimensionValueAttributes": []}


def _cost_forecast(world, params):
    """One entry per calendar month of the period, like Cost Explorer's MONTHLY forecast."""
    start = datetime.fromisoformat(params["TimePeriod"]["Start"])
    end = datetime.fromisoformat(params["TimePeriod"]["End"])
    months, total = [], 0.0
    while start < end:
        stop = min((start.replace(day=1) + timedelta(days=32)).replace(day=1), end)
        mean = sum(a for _s, a in COSTS) * (stop - start).days / 30.0
        months.append({"TimePeriod": {"Start": start.date().isoformat(), "End": stop.date().isoformat()},
                       "MeanValue": f"{mean:.2f}", "PredictionIntervalLowerBound": f"{mean * 0.93:.2f}",
                       "PredictionIntervalUpperBound": f"{mean * 1.08:.2f}"})
        total += mean
        start = stop
    return {"Total": {"Amount": f"{total:.2f}", "Unit": "USD"}, "ForecastResultsByTime": months}


def _compute_optimizer(world, region, params):
    """Right-sizing: two over-provisioned instances in us-east-1."""
    if region != "us-east-1":
        return {"instanceRecommendations": []}
    recs = []
    for name, now_type, better, saving in (("web-01", "t3.medium", "t3.small", 15.18),
                                           ("app-01", "m5.large", "m5.medium", 21.60)):
        iid = world.ids[region][name]
        recs.append({"instanceArn": f"arn:aws:ec2:{region}:{ACCOUNT}:instance/{iid}", "instanceName": name,
                     "finding": "OVER_PROVISIONED", "currentInstanceType": now_type,
                     "recommendationOptions": [{"instanceType": better, "rank": 1, "performanceRisk": 1.0,
                                                "savingsOpportunity": {
                                                    "savingsOpportunityPercentage": 25.0,
                                                    "estimatedMonthlySavings": {"currency": "USD",
                                                                                "value": saving}}}]})
    return {"instanceRecommendations": recs}


def _cost_hub(world, params):
    return {"items": [
        {"recommendationId": "rec-0001", "accountId": ACCOUNT, "region": "us-east-1", "resourceId": "vol-0a1b2c3d4e5f6a7b8",
         "currentResourceType": "EbsVolume", "actionType": "Delete", "currentResourceSummary": "gp2 100 GiB",
         "recommendedResourceSummary": "", "estimatedMonthlyCost": 10.0, "estimatedMonthlySavings": 10.0,
         "estimatedSavingsPercentage": 100.0, "currencyCode": "USD", "implementationEffort": "VeryLow",
         "restartNeeded": False, "rollbackPossible": True, "source": "ComputeOptimizer"},
        {"recommendationId": "rec-0002", "accountId": ACCOUNT, "region": "us-east-1", "resourceId": "orders-db",
         "currentResourceType": "RdsDbInstance", "actionType": "Rightsize", "currentResourceSummary": "db.t3.medium",
         "recommendedResourceSummary": "db.t3.small", "estimatedMonthlyCost": 58.4, "estimatedMonthlySavings": 29.2,
         "estimatedSavingsPercentage": 50.0, "currencyCode": "USD", "implementationEffort": "Medium",
         "restartNeeded": True, "rollbackPossible": True, "source": "ComputeOptimizer"}]}


def _window_executions(world, region, params):
    now = world.now
    failed = "windows" in world.window_names.get(params["WindowId"], "")
    runs = []
    for wk in (1, 2, 3, 4):
        start = now - timedelta(days=7 * wk - 1)
        bad = failed and wk <= 2
        runs.append({"WindowId": params["WindowId"], "WindowExecutionId": f"{wk:08d}-aaaa-4bbb-8ccc-000000000000",
                     "Status": "FAILED" if bad else "SUCCESS",
                     "StatusDetails": "One or more tasks in the maintenance window did not complete" if bad else "",
                     "StartTime": start, "EndTime": start + timedelta(minutes=48)})
    return {"WindowExecutions": runs}


def _get_patch_baseline(world, region, params):
    windows = "windows" in params["BaselineId"] or params["BaselineId"] == world.baselines.get("windows")
    return {"BaselineId": params["BaselineId"], "Name": "example-baseline",
            "OperatingSystem": "WINDOWS" if windows else "AMAZON_LINUX_2023",
            "ApprovalRules": {"PatchRules": [{"PatchFilterGroup": {"PatchFilters": [
                {"Key": "CLASSIFICATION", "Values": ["SecurityUpdates", "CriticalUpdates"] if windows
                 else ["Security", "Bugfix"]}]}, "ApproveAfterDays": 7, "ComplianceLevel": "CRITICAL"}]},
            "ApprovedPatches": [], "RejectedPatches": []}


APPS = {"linux": [("nginx", "1.24.0", "Example Packages"), ("openssl", "3.0.8", "Example Packages"),
                  ("amazon-cloudwatch-agent", "1.300032.2", "Example Packages"), ("python3", "3.9.16", "Example Packages")],
        "windows": [("Microsoft Edge", "131.0.2903.51", "Microsoft Corporation"),
                    ("Amazon SSM Agent", "3.3.1611.0", "Amazon Web Services"),
                    ("7-Zip 19.00", "19.00", "Igor Pavlov")]}


def _inventory_entries(world, region, params):
    name = next((n for n, i in world.ids[region].items() if i == params["InstanceId"]), "")
    kind = "windows" if OS_INFO[world.spec(region, name)["os"]]["windows"] else "linux"
    entries = [{"Name": n, "Version": v, "Publisher": pub, "Architecture": "x86_64", "ApplicationType": "Application"}
               for n, v, pub in APPS[kind]]
    return {"TypeName": params["TypeName"], "InstanceId": params["InstanceId"], "SchemaVersion": "1.1",
            "CaptureTime": world.now.strftime("%Y-%m-%dT%H:%M:%SZ"), "Entries": entries}


_PUBLIC_IP = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")


def _documentation_ip(world, ip: str) -> str:
    """moto invents public addresses from real ranges: map each to a documentation address, the same way every time."""
    if ip.startswith(("10.", "192.168.", "169.254.", "0.", "203.0.113.", "198.51.100.", "192.0.2.")) or \
            (ip.startswith("172.") and 16 <= int(ip.split(".")[1]) <= 31):
        return ip
    if ip not in world.ipmap:
        world.ipmap[ip] = PUBLIC_IPS[len(world.ipmap) % len(PUBLIC_IPS)] if len(world.ipmap) < len(PUBLIC_IPS) \
            else f"198.51.100.{100 + len(world.ipmap)}"
    return world.ipmap[ip]


def _scrub(world, obj):
    """Replace invented public IPs (and the DNS names built from them) anywhere in an EC2 response."""
    if isinstance(obj, dict):
        return {k: _scrub(world, v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_scrub(world, v) for v in obj]
    if isinstance(obj, str):
        def dotted(m):
            return _documentation_ip(world, m.group(0))
        out = _PUBLIC_IP.sub(dotted, obj).replace("AIDAIT2UOQQY3AUEMOTO", "AIDAEXAMPLEUSERID001")
        if out.startswith("ec2-"):                       # ec2-54-1-2-3.compute-1.amazonaws.com
            m = re.match(r"ec2-(\d+)-(\d+)-(\d+)-(\d+)\.", out)
            if m:
                ip = _documentation_ip(world, ".".join(m.groups()))
                out = "ec2-" + ip.replace(".", "-") + out[m.end() - 1:]
        return out
    return obj


def _describe_instances_fixup(world, resp):
    """moto stamps every instance 'now': give each its real age and platform."""
    for res in resp.get("Reservations", []):
        for i in res.get("Instances", []):
            name = next((t["Value"] for t in i.get("Tags", []) if t["Key"] == "Name"), "")
            spec = next((s for s in INSTANCES if s["name"] == name), None)
            if spec is None:
                continue
            i["LaunchTime"] = world.now - timedelta(days=spec["age"], hours=3)
            if OS_INFO[spec["os"]]["windows"]:
                i["Platform"], i["PlatformDetails"] = "windows", "Windows"
            else:
                i["PlatformDetails"] = "Linux/UNIX"
    return resp


@contextlib.contextmanager
def fakes(world):
    """While active, answer the calls moto cannot, and fix up what it returns, for every boto3 client."""
    from botocore.client import BaseClient
    from moto.core.models import botocore_stubber
    real = BaseClient._make_api_call
    by_region = {"DescribeInstanceInformation": _instance_information, "DescribeInstancePatchStates": _patch_states,
                 "DescribeInstancePatches": _instance_patches, "ListMetrics": _list_metrics,
                 "GetMetricData": _metric_data, "GetEC2InstanceRecommendations": _compute_optimizer,
                 "DescribeMaintenanceWindowExecutions": _window_executions, "GetPatchBaseline": _get_patch_baseline,
                 "ListInventoryEntries": _inventory_entries}
    plain = {"GetCostAndUsage": _cost_and_usage, "GetCostForecast": _cost_forecast, "ListRecommendations": _cost_hub}

    def call(self, operation, params):
        if not botocore_stubber.enabled:
            return real(self, operation, params)
        region = self.meta.region_name
        if operation in by_region and self.meta.service_model.service_name in (
                "ssm", "cloudwatch", "compute-optimizer"):
            return by_region[operation](world, region, params)
        if operation in plain and self.meta.service_model.service_name in (
                "ce", "cost-optimization-hub"):
            return plain[operation](world, params)
        if operation == "GetMaintenanceWindowTask":       # not in moto: echo the task, with its parameters
            tasks = real(self, "DescribeMaintenanceWindowTasks", {"WindowId": params["WindowId"]})["Tasks"]
            task = next(t for t in tasks if t["WindowTaskId"] == params["WindowTaskId"])
            return {"WindowId": params["WindowId"], "WindowTaskId": params["WindowTaskId"],
                    "TaskInvocationParameters": world.mw_params.get(params["WindowId"], {}),
                    "Targets": task.get("Targets", [])}
        if operation in MOTO_GAPS:
            return MOTO_GAPS[operation]
        resp = real(self, operation, params)
        if self.meta.service_model.service_name == "ec2" and operation.startswith("Describe"):
            resp = _scrub(world, resp)
        if operation == "DescribeInstances":
            resp = _describe_instances_fixup(world, resp)
        elif operation == "GetCallerIdentity":
            resp["Arn"] = f"arn:aws:iam::{ACCOUNT}:user/report-reader"
        elif operation == "ListAccessKeys":
            for k in resp.get("AccessKeyMetadata", []):
                k["CreateDate"] = world.now - timedelta(days=412)
        return resp

    BaseClient._make_api_call = call
    try:
        yield
    finally:
        BaseClient._make_api_call = real


# --------------------------------------------------------------------------------------------------------
# Seeding the account through moto
# --------------------------------------------------------------------------------------------------------
def _tags(**kv):
    return [{"Key": k, "Value": v} for k, v in kv.items()]


def seed(world):
    import boto3
    iam = boto3.client("iam")
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                                  "Principal": {"Service": "ec2.amazonaws.com"}}]})
    iam.create_role(RoleName="app-ec2-role", AssumeRolePolicyDocument=trust)
    iam.create_instance_profile(InstanceProfileName="app-ec2-profile")
    iam.add_role_to_instance_profile(InstanceProfileName="app-ec2-profile", RoleName="app-ec2-role")
    iam.create_user(UserName="svc-backup")
    iam.create_access_key(UserName="svc-backup")
    iam.create_user(UserName="ci-deploy")
    iam.create_access_key(UserName="ci-deploy")
    iam.create_user(UserName="analyst-01")
    iam.create_policy(PolicyName="legacy-allow-all", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))
    iam.attach_user_policy(UserName="ci-deploy", PolicyArn=f"arn:aws:iam::{ACCOUNT}:policy/legacy-allow-all")

    for n, region in enumerate(REGIONS):
        ec2 = boto3.client("ec2", region_name=region)
        vpc = ec2.create_vpc(CidrBlock=f"10.{n}.0.0/16")["Vpc"]["VpcId"]
        ec2.create_tags(Resources=[vpc], Tags=_tags(Name="example-vpc"))
        subnets = {"pub": ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.{n}.1.0/24",
                                            AvailabilityZone=region + "a")["Subnet"]["SubnetId"],
                   "priv": ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.{n}.2.0/24",
                                             AvailabilityZone=region + "a")["Subnet"]["SubnetId"],
                   "db": ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.{n}.3.0/24",
                                           AvailabilityZone=region + "b")["Subnet"]["SubnetId"]}
        sgs = {}
        for key, desc, rules in (
                ("web", "Web tier", [(443, "0.0.0.0/0"), (80, "0.0.0.0/0")]),
                ("bastion", "Bastion host", [(22, "0.0.0.0/0")]),
                ("internal", "Internal servers", [(22, f"10.{n}.0.0/16"), (3389, f"10.{n}.0.0/16")]),
                ("db", "Database", [(5432, f"10.{n}.0.0/16")])):
            gid = ec2.create_security_group(GroupName=f"{key}-sg", Description=desc, VpcId=vpc)["GroupId"]
            ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=[
                {"IpProtocol": "tcp", "FromPort": p, "ToPort": p, "IpRanges": [{"CidrIp": c, "Description": desc}]}
                for p, c in rules])
            sgs[key] = gid
        amis = {}
        for key, osi in OS_INFO.items():
            amis[key] = ec2.register_image(
                Name=osi["ami"], Architecture="x86_64", RootDeviceName=osi["root"], VirtualizationType="hvm",
                BlockDeviceMappings=[{"DeviceName": osi["root"], "Ebs": {"VolumeSize": 30, "VolumeType": "gp3"}}],
            )["ImageId"]
        for spec in (s for s in INSTANCES if s["region"] == region):
            osi = OS_INFO[spec["os"]]
            maps = [{"DeviceName": osi["root"], "Ebs": {"VolumeSize": spec["root"], "VolumeType": "gp3",
                                                         "DeleteOnTermination": True}}]
            if spec["extra"]:
                maps.append({"DeviceName": "/dev/sdf",
                             "Ebs": {"VolumeSize": spec["extra"], "VolumeType": "gp3", "DeleteOnTermination": True}})
            tags = _tags(Name=spec["name"], Owner=spec["owner"], Environment=spec["env"])
            if spec["group"]:
                tags += _tags(PatchGroup=spec["group"])
            iid = ec2.run_instances(
                ImageId=amis[spec["os"]], MinCount=1, MaxCount=1, InstanceType=spec["type"],
                BlockDeviceMappings=maps, IamInstanceProfile={"Name": "app-ec2-profile"},
                NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnets["pub" if spec["pub"] else "priv"],
                                    "Groups": [sgs[spec["sg"]]], "AssociatePublicIpAddress": spec["pub"]}],
                MetadataOptions={"HttpTokens": "optional" if spec["name"] in ("reports-legacy", "bastion")
                                 else "required"},
                TagSpecifications=[{"ResourceType": "instance", "Tags": tags}])["Instances"][0]["InstanceId"]
            world.ids[region][spec["name"]] = iid
            world.by_id[iid] = spec
            if spec.get("stopped"):
                ec2.stop_instances(InstanceIds=[iid])
        if region == "us-east-1":
            ec2.create_volume(AvailabilityZone="us-east-1a", Size=100, VolumeType="gp2", TagSpecifications=[
                {"ResourceType": "volume", "Tags": _tags(Name="old-reports-data", Owner="analytics")}])
            ec2.allocate_address(Domain="vpc")
        # one RDS PostgreSQL database
        if region == "us-east-1":
            rds = boto3.client("rds", region_name=region)
            rds.create_db_subnet_group(DBSubnetGroupName="example-db", DBSubnetGroupDescription="Example",
                                       SubnetIds=[subnets["priv"], subnets["db"]])
            rds.create_db_instance(
                DBInstanceIdentifier="orders-db", DBInstanceClass="db.t3.medium", Engine="postgres",
                EngineVersion="14.10", MasterUsername="dbadmin", MasterUserPassword="example-only-not-real-1",
                AllocatedStorage=100, StorageType="gp3", MultiAZ=False, PubliclyAccessible=False,
                StorageEncrypted=False, BackupRetentionPeriod=1, DBSubnetGroupName="example-db",
                VpcSecurityGroupIds=[sgs["db"]], Tags=_tags(Owner="platform-team", Environment="production"))
            _seed_ssm(world, boto3.client("ssm", region_name=region))

    s3 = boto3.client("s3", region_name="us-east-1")
    for bucket in ("example-logs-123456789012", "example-backups-123456789012", "example-web-assets-123456789012"):
        s3.create_bucket(Bucket=bucket)
    s3.put_bucket_versioning(Bucket="example-backups-123456789012", VersioningConfiguration={"Status": "Enabled"})

    # the instance ids exist now: the fakes can map names to ids
    for region in REGIONS:
        ec2 = boto3.client("ec2", region_name=region)
        for res in ec2.describe_instances()["Reservations"]:
            for i in res["Instances"]:
                name = next(t["Value"] for t in i["Tags"] if t["Key"] == "Name")
                world.by_id[i["InstanceId"]]["ip"] = i.get("PrivateIpAddress", "")
                world.ids[region][name] = i["InstanceId"]
        ec2.describe_addresses()          # fixes the documentation address each invented public IP is shown as


def _seed_ssm(world, ssm):
    """Patch baselines and two maintenance windows (Linux on Sunday nights, Windows monthly)."""
    world.baselines["linux"] = ssm.create_patch_baseline(
        Name="example-linux-baseline", OperatingSystem="AMAZON_LINUX_2023",
        ApprovalRules={"PatchRules": [{"PatchFilterGroup": {"PatchFilters": [
            {"Key": "CLASSIFICATION", "Values": ["Security", "Bugfix"]}]},
            "ApproveAfterDays": 7, "ComplianceLevel": "CRITICAL"}]})["BaselineId"]
    world.baselines["windows"] = ssm.create_patch_baseline(
        Name="example-windows-baseline", OperatingSystem="WINDOWS",
        ApprovalRules={"PatchRules": [{"PatchFilterGroup": {"PatchFilters": [
            {"Key": "CLASSIFICATION", "Values": ["SecurityUpdates", "CriticalUpdates"]}]},
            "ApproveAfterDays": 7, "ComplianceLevel": "CRITICAL"}]})["BaselineId"]
    for name, schedule, group in (("patch-linux-sunday", "cron(0 2 ? * SUN *)", "web"),
                                  ("patch-windows-monthly", "cron(0 3 ? * SAT#2 *)", "windows")):
        wid = ssm.create_maintenance_window(Name=name, Schedule=schedule, Duration=3, Cutoff=1,
                                            AllowUnassociatedTargets=False)["WindowId"]
        tid = ssm.register_target_with_maintenance_window(
            WindowId=wid, ResourceType="INSTANCE",
            Targets=[{"Key": "tag:PatchGroup", "Values": [group]}])["WindowTargetId"]
        params = {"RunCommand": {"Parameters": {"Operation": ["Install"], "RebootOption": ["RebootIfNeeded"]}}}
        world.mw_params[wid] = params
        world.window_names[wid] = name
        ssm.register_task_with_maintenance_window(
            WindowId=wid, Targets=[{"Key": "WindowTargetIds", "Values": [tid]}], TaskArn="AWS-RunPatchBaseline",
            TaskType="RUN_COMMAND", TaskInvocationParameters=params, MaxConcurrency="1", MaxErrors="1")


# --------------------------------------------------------------------------------------------------------
# Safe environment, then the scan
# --------------------------------------------------------------------------------------------------------
def safe_environment(workdir: Path) -> None:
    """Make real AWS credentials, profiles and the user's own cloudsitrep settings unreachable."""
    for key in list(os.environ):
        if key.startswith(("CLOUDSITREP_", "AWS_", "MOTO_")):
            del os.environ[key]
    os.environ.update({
        "AWS_ACCESS_KEY_ID": FAKE, "AWS_SECRET_ACCESS_KEY": FAKE, "AWS_SESSION_TOKEN": FAKE,
        "AWS_DEFAULT_REGION": "us-east-1", "AWS_EC2_METADATA_DISABLED": "true",
        "AWS_CONFIG_FILE": str(workdir / "no-such-config"),
        "AWS_SHARED_CREDENTIALS_FILE": str(workdir / "no-such-credentials"),
        "MOTO_EC2_LOAD_DEFAULT_AMIS": "false",     # only the sample's own images (no placeholder snapshots)
        "CLOUDSITREP_PROBE": "off", "CLOUDSITREP_OUTPUT_ROOT": str(workdir / "root"),
        "CLOUDSITREP_RESULT_FILE": str(workdir / "result.txt"), "CLOUDSITREP_RUN_LOG": str(workdir / "run.log"),
    })


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1 or args[0] in ("-h", "--help"):
        print(__doc__)
        return 0 if args and args[0] in ("-h", "--help") else 2
    outdir = Path(args[0]).resolve()
    try:
        import moto      # noqa: F401
        from moto import mock_aws
    except ImportError:
        print("make_sample.py needs the dev extra: pip install -e .[dev]", file=sys.stderr)
        return 1
    saved = dict(os.environ)
    try:
        with tempfile.TemporaryDirectory(prefix="sample-") as tmp:
            work = Path(tmp)
            safe_environment(work)
            outdir.mkdir(parents=True, exist_ok=True)
            return _build(work, outdir, mock_aws)
    finally:
        os.environ.clear()
        os.environ.update(saved)


def _build(work: Path, outdir: Path, mock_aws) -> int:
    import boto3
    from cloudsitrep.cli import main as scan
    world = World()
    with mock_aws(), fakes(world):
        who = boto3.client("sts").get_caller_identity()["Account"]
        if who != ACCOUNT:                                  # moto answers; a real account would not be this one
            print(f"Refusing to run: the account is {who}, not the simulated {ACCOUNT}.", file=sys.stderr)
            return 1
        seed(world)
        rc = scan(["scan", "-r", ",".join(REGIONS), "-n", ORGANIZATION, "--organization", ORGANIZATION,
                   "--marking", MARKING, "-f", "xlsx,html", "-o", str(work / "out"), "--no-history", "-q"])
    if rc not in (0, 3):                                    # 3 = Partial: some calls were not answered
        print(f"The scan ended with exit code {rc}.", file=sys.stderr)
        return rc
    print("Scan status: " + ("Complete" if rc == 0 else "Partial (see the Scan Errors sheet)"))
    zpath = Path((work / "result.txt").read_text(encoding="utf-8").strip())
    with zipfile.ZipFile(zpath) as z:
        for ext, target in ((".xlsx", "sample-report.xlsx"), (".html", "sample-report.html")):
            member = next(n for n in z.namelist() if n.startswith("Report/") and n.endswith(ext))
            (outdir / target).write_bytes(z.read(member))
            print(outdir / target)
    return 0


if __name__ == "__main__":
    sys.exit(main())
