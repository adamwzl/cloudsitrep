"""The workbook's sections (tab groups and colours), the one-line sheet notes, and which collector rows count as resources."""
from __future__ import annotations

import os

from .coverage import SUSPECT


# Workbook sections: tabs are ordered and coloured by section so related sheets sit together.
# (name, tab colour, report sheets that lead the section, collector keys in reading order)
SECTIONS = [
    ("Overview", "1F3864", ["Briefing", "Summary", "Fix First", "Operations Checks", "Fix Commands", "Changes"], []),
    ("Systems Manager", "00A3A3", [], ["ssm_managed_nodes", "__SSM Not Managed"]),
    ("Patching", "7030A0", ["Patch Dashboard"],
     ["patch_compliance", "__Missing Patches", "__Patch Coverage", "patch_runs", "maintenance_window_runs",
      "patch_details", "patch_baselines", "patch_schedules", "pending_maintenance", "image_age", "imagebuilder"]),
    ("Lifecycle", "C00000", [], ["__End of Support", "rds_engine_lifecycle", "eks_versions"]),
    ("Security & compliance", "8B1A4A", ["POA&M"],
     ["inspector", "inspector_reachability", "securityhub", "access_analyzer", "macie", "account_monitoring"]),
    ("Cost", "806000", ["Cost Dashboard", "Savings Recommendations", "Delete Candidates"],
     ["cost_by_service", "cost_forecast", "cost_optimization_hub", "compute_optimizer", "zombie_instances", "reservations",
      "savings_plans"]),
    ("Compute", "2E75B6", ["OS Summary", "Software Summary"],
     ["ec2_instances", "__IP Address History", "ec2_health", "disk_space", "software_inventory", "autoscaling_groups", "beanstalk_environments",
      "lambda_functions", "ecs_clusters", "ecr_repositories", "eks_clusters", "workspaces", "appstream",
      "emr_clusters", "sagemaker_notebooks"]),
    ("Network", "00B0F0", ["Network Diagram"],
     ["vpcs", "subnets", "route_tables", "internet_gateways", "vpc_peering", "security_group_rules", "load_balancers", "nat_gateways", "vpc_endpoints",
      "transit_gateways", "vpn_connections", "direct_connect", "elastic_ips", "network_interfaces",
      "route53_zones", "cloudfront_distributions", "api_gateways", "acm_certificates", "waf_web_acls",
      "network_firewalls", "client_vpn_endpoints", "resolver_endpoints", "resolver_rules", "global_accelerators"]),
    ("Storage & backup", "548235", [],
     ["ebs_volumes", "ebs_snapshots", "s3_buckets", "efs_filesystems", "fsx", "transfer_servers", "backup_plans",
      "backup_protected_resources"]),
    ("Databases & messaging", "C55A11", [],
     ["rds_instances", "rds_clusters", "dynamodb_tables", "elasticache_clusters",
      "opensearch_domains", "redshift_clusters", "mq_brokers", "msk_clusters", "sqs_queues", "sns_topics"]),
    ("Identity & secrets", "BF8F00", [],
     ["iam_users", "iam_roles", "iam_policies", "iam_account_settings", "ds", "secrets", "kms_keys"]),
    ("Monitoring", "7F7F7F", [], ["cloudwatch_alarms", "log_groups", "service_quotas"]),
]


SECTION_NOTES = {
    "Overview": "Start here: the verdict, the key figures with a status, what needs doing and what changed.",
    "Systems Manager": "Which servers SSM manages and which it doesn't (and why). Patch Manager only sees managed servers.",
    "Patching": "Patch Manager status: who is compliant, what is missing, how patching is set up, whether it "
                "ran, pending database maintenance, and how old the images are.",
    "Lifecycle": "Everything past or near end of support: operating systems, runtimes, engines and platforms.",
    "Security & compliance": "Vulnerabilities and exposure (Amazon Inspector CVEs, reachable ports) and the security "
                             "services: Security Hub, Access Analyzer, Macie, CloudTrail, Config and GuardDuty.",
    "Cost": "What the account costs, what to right-size or delete, and next month if every recommendation is done.",
    "Compute": "What is running: instances, operating systems, installed software, containers and functions.",
    "Network": "How it is connected and exposed: VPCs, firewall rules, load balancers, DNS and certificates.",
    "Storage & backup": "Where data lives and whether it is backed up.",
    "Databases & messaging": "Databases, caches, search domains, queues and topics.",
    "Identity & secrets": "Who and what can sign in or act: users, roles, policies, secrets (metadata only).",
    "Monitoring": "Is anyone watching: CloudWatch alarms, log groups and service quota headroom.",
    "Other": "Sheets that don't belong to a section above.",
}
# One line per sheet for the Summary's sheet guide (collector key, or report sheet name)
SHEET_NOTES = {
    "Network Diagram": "Picture of the VPCs, subnets (public / private by route table) and what runs in them, per region.",
    "Briefing": "One page: verdict, key figures by theme with a status against the last run, top actions.",
    "Summary": "What was scanned, how complete it is, what is there, and how to read the report (status rules, terms, this guide).",
    "Fix First": "Instances to fix first, ranked: exploited CVEs x internet exposure x patch age, with why.",
    "Fix Commands": "Ready-to-run AWS CLI fixes per check, batched per account and region (never run automatically).",
    "POA&M": "Every open finding as a plan-of-action item: first detected, scheduled completion, status, remediation and fix.",
    "Operations Checks": "Every finding: severity, resource, suggested action, due date, fix command and finding ID.",
    "Changes": "What changed since the last run: new and resolved findings, patch status changes.",
    "ssm_managed_nodes": "Servers registered with SSM, problems first: health, last check-in, agent version.",
    "SSM Not Managed": "EC2 instances SSM doesn't know about, with the likely cause and the fix.",
    "Patch Dashboard": "Fleet patch picture: compliance %, known-exploited and overdue patches, by OS.",
    "patch_compliance": "Patch status per instance: missing, failed, reboot pending, last scan.",
    "Missing Patches": "Every missing patch, known-exploited (CISA KEV) first, with days missing.",
    "patch_details": "Each instance's patches, grouped per instance (+/- to expand).",
    "patch_baselines": "Patch baselines in use: approval rules, default per OS, patch groups.",
    "patch_schedules": "When patching runs: maintenance windows and State Manager associations.",
    "patch_runs": "Did patching run: failed AWS-RunPatchBaseline runs per instance (30 days) and association status.",
    "maintenance_window_runs": "Each maintenance window's runs in the last 35 days: last result and last success.",
    "inspector": "Amazon Inspector per instance, function and repository: scan status, critical/high CVEs.",
    "inspector_reachability": "Ports Inspector finds reachable on instances through AWS networking (security groups, "
                              "NACLs, routes, gateways) - not the host firewall.",
    "End of Support": "Everything past, in paid extended, or within 180 days of end of support - worst first.",
    "rds_engine_lifecycle": "RDS and Aurora major versions: end of standard and Extended Support (from AWS).",
    "eks_versions": "Kubernetes versions on EKS: end of standard and extended support (from AWS).",
    "ec2_health": "Running instances: status checks and scheduled events (retirement, reboots).",
    "disk_space": "Used and free space per disk, from the CloudWatch agent: 80% used is a warning, 90% is critical. "
                  "Instances without the agent are listed as No agent data. FreeGiB and TotalGiB are measured "
                  "when the agent sends them; otherwise they are an ESTIMATE from the EBS volume size (see GiBSource).",
    "beanstalk_environments": "Elastic Beanstalk: health, platform branch lifecycle, managed platform updates.",
    "vpn_connections": "Site-to-Site VPN connections and how many tunnels are up.",
    "direct_connect": "Direct Connect connections and virtual interfaces, and their state.",
    "network_interfaces": "Every network interface (ENI): what it is attached to, security groups.",
    "pending_maintenance": "RDS pending maintenance and ElastiCache service updates not yet applied.",
    "kms_keys": "Customer-managed KMS keys: state, aliases, scheduled deletion.",
    "account_monitoring": "Per region: CloudTrail logging, Config recording, GuardDuty and Inspector status.",
    "log_groups": "CloudWatch log groups: retention and stored size.",
    "service_quotas": "EC2/VPC quotas: limit, peak usage (CloudWatch) or count, and % used.",
    "reservations": "Active EC2 and RDS Reserved Instances and when they end.",
    "savings_plans": "Active Savings Plans and when they end.",
    "imagebuilder": "EC2 Image Builder pipelines: enabled or not, schedule, last run and last successful build "
                    "(are golden AMIs rebuilt?).",
    "workspaces": "WorkSpaces desktops: user, state, operating system, bundle, running mode, volume encryption, "
                  "last user connection.",
    "appstream": "AppStream 2.0 fleets and image builders: state, platform, instance type, age of the image behind them.",
    "ds": "Directory Service directories (Microsoft AD, AD Connector, Simple AD): stage, VPC, DNS, domain controllers.",
    "fsx": "FSx file systems (Windows, ONTAP, OpenZFS, Lustre): capacity, throughput, backup retention, encryption.",
    "mq_brokers": "Amazon MQ brokers: engine and version (and whether Amazon MQ still offers it), auto minor upgrades, "
                  "public access, instance type, maintenance window.",
    "msk_clusters": "MSK clusters (provisioned and serverless): Kafka version and its ACTIVE / DEPRECATED status, brokers, "
                    "instance type, encryption in transit.",
    "emr_clusters": "EMR clusters that are starting, running or waiting: release, applications, instances, "
                    "auto-termination idle timeout and days running.",
    "sagemaker_notebooks": "SageMaker notebook instances: status, platform identifier (AL1 / AL2 are past end of support), "
                           "direct internet access, root access, days since last change.",
    "redshift_clusters": "Redshift provisioned clusters: node type, version, maintenance track, encryption, public access, "
                         "automated snapshot retention.",
    "securityhub": "Per region: is Security Hub on, its standards, and open critical / high findings (counted up to 300).",
    "access_analyzer": "IAM Access Analyzer per region: analyzers, status and active findings; a row says when a region has "
                       "no external-access analyzer.",
    "macie": "Per region: is Macie on, how it publishes findings and its open (not suppressed) findings by severity.",
    "waf_web_acls": "AWS WAF web ACLs (regional, and CloudFront from us-east-1): default action, rules, managed rule "
                    "groups and what each one protects.",
    "network_firewalls": "AWS Network Firewall: VPC, subnets, policy, status, endpoint sync and delete / change protection.",
    "client_vpn_endpoints": "Client VPN endpoints: status, client CIDR, VPC and subnets, authentication, split tunnel, "
                            "connection logging, server certificate.",
    "resolver_endpoints": "Route 53 Resolver inbound and outbound endpoints: VPC, status, IP addresses and subnets.",
    "resolver_rules": "Route 53 Resolver forwarding rules (not the built-in system rules): domain, target IPs, endpoint, "
                      "sharing and the VPCs each is associated with.",
    "transfer_servers": "Transfer Family servers: protocols, endpoint type and VPC, identity provider, security policy, "
                        "logging and user count.",
    "global_accelerators": "Global Accelerator accelerators (commercial partition): static IPs, flow logs, listeners and "
                           "endpoint regions.",
    "image_age": "Patching at the source: age and deprecation of the AMI behind each Auto Scaling group and template.",
    "IP Address History": "Every IP address seen on an EC2 instance, current and past (one year), to find which instance held an IP on a given day.",
    "Patch Coverage": "Per instance: which schedule patches it, next scan and install, reboot - and gaps.",
    "Cost Dashboard": "Last month, this month so far, AWS's forecast, savings found, next month if all are done.",
    "Savings Recommendations": "Every way to cut cost, one per resource, biggest first: AWS's estimates, then this report's own.",
    "Delete Candidates": "What to delete or release, with the saving and the command (snapshot first where it matters).",
    "cost_by_service": "Cost per AWS service: last full month and this month so far.",
    "cost_forecast": "AWS's cost forecast for the rest of this month and next month (80% range).",
    "cost_optimization_hub": "Cost Optimization Hub's recommendations exactly as AWS reports them.",
    "compute_optimizer": "Compute Optimizer's right-sizing and idle findings exactly as AWS reports them.",
    "zombie_instances": "Red: idle every day for 30 days (peak CPU under 5%, network under 5 MB a day; needs 25 days "
                        "of data). Yellow: low use on 4 or more of the last 14 days (daily average CPU 10% or less and "
                        "5 MB or less of network that day: AWS Trusted Advisor's rule). From CloudWatch. "
                        "Launch time restarts on stop/start. Tag ZombieIgnore=true to exempt.",
    "OS Summary": "Instance count per operating system and version.",
    "Software Summary": "Installed software across the fleet, with instance counts.",
    "ec2_instances": "Every EC2 instance: state, type, OS, disk space (from the CloudWatch agent), IPs, profile, tags.",
    "software_inventory": "Software installed on each instance, grouped per instance (+/- to expand).",
    "autoscaling_groups": "Auto Scaling groups: size, launch template, health checks.",
    "lambda_functions": "Lambda functions: runtime (and deprecated runtimes), memory, last change.",
    "ecs_clusters": "ECS clusters, services and tasks.",
    "ecr_repositories": "Container image repositories: scanning and tag immutability.",
    "eks_clusters": "EKS clusters: Kubernetes version and endpoint access.",
    "vpcs": "VPCs and their CIDR ranges.",
    "route_tables": "Route tables: associated subnets and routes (decides public / private in the network diagram).",
    "internet_gateways": "Internet gateways and the VPC each is attached to.",
    "vpc_peering": "VPC peering connections: both sides, accounts, regions and status.",
    "subnets": "Subnets: zone, CIDR, free IP addresses, public IP on launch.",
    "security_group_rules": "Every security group rule, one per line: who can reach what.",
    "load_balancers": "Load balancers: type, scheme, listeners.",
    "nat_gateways": "NAT gateways and their public IPs.",
    "vpc_endpoints": "VPC endpoints (private paths to AWS services).",
    "transit_gateways": "Transit gateways and attachments.",
    "elastic_ips": "Elastic IPs and what they are attached to (unattached ones cost money).",
    "route53_zones": "Route 53 hosted zones.",
    "cloudfront_distributions": "CloudFront distributions.",
    "api_gateways": "API Gateway REST and HTTP APIs.",
    "acm_certificates": "Certificates and when they expire.",
    "ebs_volumes": "EBS volumes: size, type, encryption, attached or not.",
    "ebs_snapshots": "Snapshots this account owns, with age.",
    "s3_buckets": "S3 buckets: region, encryption, public access block, versioning.",
    "efs_filesystems": "EFS file systems.",
    "backup_plans": "AWS Backup plans and rules.",
    "backup_protected_resources": "Resources AWS Backup protects, with the last backup time.",
    "rds_instances": "RDS DB instances: engine version, Multi-AZ, backups, encryption.",
    "rds_clusters": "Aurora / RDS clusters.",
    "dynamodb_tables": "DynamoDB tables.",
    "elasticache_clusters": "ElastiCache clusters.",
    "opensearch_domains": "OpenSearch domains: version, encryption, access.",
    "sqs_queues": "SQS queues.",
    "sns_topics": "SNS topics.",
    "iam_users": "IAM users: console access, MFA, key age, last used.",
    "iam_roles": "IAM roles and when they were last used.",
    "iam_policies": "Customer-managed IAM policies.",
    "iam_account_settings": "Password policy and account-level IAM settings.",
    "secrets": "Secrets Manager secrets (names and rotation only, never values).",
    "cloudwatch_alarms": "CloudWatch alarms and their current state.",
}


SECTION_OF = {k: name for name, _, _, keys in SECTIONS for k in keys}
LIFECYCLE_SOURCES = ("ec2_instances", "lambda_functions", "rds_engine_lifecycle", "eks_versions",
                     "beanstalk_environments", "elasticache_clusters", "opensearch_domains", "workspaces", "mq_brokers",
                     "msk_clusters", "emr_clusters", "sagemaker_notebooks")


def _has_lifecycle(res) -> bool:
    return any(k in res.rows for k in LIFECYCLE_SOURCES)
_KEY_ORDER = [k for _, _, _, keys in SECTIONS for k in keys if not k.startswith("__")]


def section_of(key: str) -> str:
    return SECTION_OF.get(key, "Other")


NOT_RESOURCES = ("software_inventory", "patch_compliance", "patch_details", "ssm_managed_nodes", "cost_by_service",
                 "cost_forecast", "cost_optimization_hub", "compute_optimizer", "zombie_instances",
                 "disk_space")  # rows about instances


# Sections whose sheets stay even when empty: patching comes first, and "no missing patches" or "nothing past
# end of support" is itself the answer a reader is looking for
ALWAYS_SECTIONS = ("Systems Manager", "Patching", "Lifecycle")
# single sheets that stay too, for the same reason: "no zombie instances" is the answer, not a missing sheet.
# Open Ports stays so it can say WHY it is empty (Inspector or its EC2 scanning off in a Region).
ALWAYS_KEYS = ("zombie_instances", "inspector_reachability")


def keep_empty_sheets() -> bool:
    """CLOUDSITREP_KEEP_EMPTY_SHEETS=1 keeps a sheet for every collector, even with nothing found."""
    return os.environ.get("CLOUDSITREP_KEEP_EMPTY_SHEETS", "").strip().lower() in ("1", "true", "yes", "on")


def empty_collectors(res) -> list:
    """Collectors with no rows and no problem reading them (not enabled / not in region counts as nothing
    found): they get no sheet, only a line on the Summary. One that failed or was denied keeps its sheet."""
    if keep_empty_sheets():
        return []
    problem = {e.get("Collector") for e in res.errors if e.get("Severity") != "info" or e.get("Code") in SUSPECT}
    from .cost_mode import keys_left_out      # part of the accounts not read: not "nothing found"
    return [c for c in res.collectors
            if section_of(c.key) not in ALWAYS_SECTIONS and c.key not in ALWAYS_KEYS and not res.rows.get(c.key)
            and c.key not in problem and not keys_left_out(res, c.key)]
