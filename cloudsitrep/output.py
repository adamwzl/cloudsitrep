"""Write scan results as an Excel workbook, CSV files, or JSON."""
from __future__ import annotations

import os

import csv
import json
import re
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from .runner import ScanResult

FORMATS = ("xlsx", "html", "csv", "json")


def _cell(v: Any) -> Any:
    """Normalise a value for tabular output."""
    if isinstance(v, datetime):
        return v.astimezone(timezone.utc).replace(tzinfo=None) if v.tzinfo else v
    if isinstance(v, (list, tuple, set)):
        return ", ".join(str(x) for x in v)
    if isinstance(v, dict):
        return json.dumps(v, default=str)
    if v is None:
        return ""
    return v


# Characters that make Excel/LibreOffice treat a CSV cell as a formula (OWASP "CSV injection").
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe(v: Any) -> Any:
    """Neutralise text that a spreadsheet would execute, e.g. a tag value of =HYPERLINK(...)."""
    v = _cell(v)
    if isinstance(v, str) and v.startswith(_FORMULA_PREFIXES):
        return "'" + v
    return v


def _neutralise_formulas(wb) -> None:
    """CloudSitrep never writes formulas, so any cell openpyxl parsed as one came from AWS data
    (a tag, name or description starting with '='). Store it as plain text instead."""
    for ws in wb.worksheets:
        for row in ws.iter_rows():
            for c in row:
                if c.data_type == "f":
                    c.data_type = "s"


def _columns(rows: list[dict]) -> list[str]:
    cols: list[str] = []
    for r in rows:
        for k in r:
            if k not in cols and not k.startswith("_"):  # "_" keys are internal (raw tags, ARNs)
                cols.append(k)
    return cols


def _summary_rows(res: ScanResult) -> list[tuple[str, str, int]]:
    return [(col.title, col.group, len(res.rows.get(col.key, []))) for col in res.collectors]


def os_summary(res: ScanResult) -> list[dict]:
    """Instance counts per operating system (from the ec2_instances rows)."""
    counts: dict[tuple[str, str], dict] = {}
    for r in res.rows.get("ec2_instances", []):
        key = (r.get("OS") or "Unknown", r.get("OSSupport", ""))
        c = counts.setdefault(key, {"OS": key[0], "OSSupport": key[1], "Running": 0, "Stopped": 0,
                                    "Other": 0, "Total": 0, "ViaSSM": 0})
        state = r.get("State")
        c["Running" if state == "running" else "Stopped" if state == "stopped" else "Other"] += 1
        c["Total"] += 1
        c["ViaSSM"] += r.get("OSSource") == "SSM agent"
    return sorted(counts.values(), key=lambda c: (-c["Total"], c["OS"]))


def report_title(res: ScanResult, account_name: str = "") -> str:
    """e.g. "PROD-GOV - AWS Sitrep - Dec 2026" (friendly name omitted if not given)."""
    month = res.started.strftime("%b %Y")
    name = account_name.strip()
    return f"{name} - AWS Sitrep - {month}" if name else f"AWS Sitrep - {month}"


def _status_text(res: ScanResult) -> str:
    from .runner import scan_status
    from .runner import policy_blocked_regions, no_route_regions
    st = scan_status(res)
    text = st if st == "Complete" else f"{st} - some data could not be read (see the Scan Errors workbook)"
    blocked = policy_blocked_regions(res)
    if blocked:
        text += f"; {len(blocked)} region(s) denied by organization policy (SCP), not scanned: {', '.join(blocked)}"
    unrouted = no_route_regions(res)
    if unrouted:
        text += (f"; {len(unrouted)} region(s) with no network route (no internet and no VPC endpoints), "
                 f"not scanned: {', '.join(unrouted)}")
    return text


def caller_name(arn: str) -> str:
    """Person/role behind the credentials: user/jdoe -> jdoe, assumed-role/Role/jdoe -> jdoe."""
    tail = arn.split(":", 5)[-1] if arn else ""
    if tail == "root":
        return "root"
    parts = tail.split("/")
    return parts[-1] if len(parts) > 1 else tail


def safe_filename(text: str) -> str:
    """Keep letters, digits, spaces and . _ - so the name survives every OS and download path."""
    cleaned = re.sub(r"[^\w .\-]", "", text, flags=re.UNICODE)
    return re.sub(r"\s+", " ", cleaned).strip(" .-") or "AWS Sitrep"


def base_name(res: ScanResult, account_name: str = "") -> str:
    return safe_filename(report_title(res, account_name))


def _unique(path: Path) -> Path:
    """Don't overwrite an earlier report from the same month: add " (2)", " (3)", ..."""
    if not path.exists():
        return path
    n = 2
    while True:
        cand = path.with_name(f"{path.stem} ({n}){path.suffix}")
        if not cand.exists():
            return cand
        n += 1


def _app_xml() -> str:
    """Extended properties naming the real producing application (never a false one)."""
    from . import __version__
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" '
            'xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">'
            f"<Application>CloudSitrep {__version__}</Application><DocSecurity>0</DocSecurity>"
            "<ScaleCrop>false</ScaleCrop><LinksUpToDate>false</LinksUpToDate><SharedDoc>false</SharedDoc>"
            "<HyperlinksChanged>false</HyperlinksChanged></Properties>")


def _rewrite_app_props(path: Path) -> None:
    import zipfile
    tmp = path.with_suffix(".tmp")
    with zipfile.ZipFile(path) as src, zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as dst:
        for item in src.infolist():
            data = _app_xml().encode() if item.filename == "docProps/app.xml" else src.read(item.filename)
            dst.writestr(item, data)
    tmp.replace(path)


# Workbook sections: tabs are ordered and coloured by section so related sheets sit together.
# (name, tab colour, report sheets that lead the section, collector keys in reading order)
SECTIONS = [
    ("Overview", "1F3864", ["Briefing", "Summary", "Fix First", "Operations Checks", "Fix Commands", "Changes"], []),
    ("Systems Manager", "00A3A3", [], ["ssm_managed_nodes", "__SSM Not Managed"]),
    ("Patching", "7030A0", ["Patch Dashboard"],
     ["patch_compliance", "__Missing Patches", "__Patch Coverage", "patch_runs", "maintenance_window_runs",
      "inspector", "patch_details", "patch_baselines", "patch_schedules", "image_age"]),
    ("Lifecycle", "C00000", [], ["__End of Support", "rds_engine_lifecycle", "eks_versions"]),
    ("Cost", "806000", ["Cost Dashboard", "Savings Recommendations", "Delete Candidates"],
     ["cost_by_service", "cost_forecast", "cost_optimization_hub", "compute_optimizer", "reservations",
      "savings_plans"]),
    ("Compute", "2E75B6", ["OS Summary", "Software Summary"],
     ["ec2_instances", "ec2_health", "software_inventory", "autoscaling_groups", "beanstalk_environments",
      "lambda_functions", "ecs_clusters", "ecr_repositories", "eks_clusters"]),
    ("Network", "00B0F0", [],
     ["vpcs", "subnets", "security_group_rules", "load_balancers", "nat_gateways", "vpc_endpoints",
      "transit_gateways", "vpn_connections", "direct_connect", "elastic_ips", "network_interfaces",
      "route53_zones", "cloudfront_distributions", "api_gateways", "acm_certificates"]),
    ("Storage & backup", "548235", [],
     ["ebs_volumes", "ebs_snapshots", "s3_buckets", "efs_filesystems", "backup_plans", "backup_protected_resources"]),
    ("Databases & messaging", "C55A11", [],
     ["rds_instances", "rds_clusters", "pending_maintenance", "dynamodb_tables", "elasticache_clusters",
      "opensearch_domains", "sqs_queues", "sns_topics"]),
    ("Identity & secrets", "BF8F00", [],
     ["iam_users", "iam_roles", "iam_policies", "iam_account_settings", "secrets", "kms_keys"]),
    ("Monitoring", "7F7F7F", [], ["account_monitoring", "cloudwatch_alarms", "log_groups", "service_quotas"]),
]
# Data sheets: row 1 is the navigation bar, row 2 the column headers
DATA_HEADER_ROW = 2

SECTION_NOTES = {
    "Overview": "Start here: the bottom line, key figures, what needs doing and what changed.",
    "Systems Manager": "Which servers SSM manages and which it doesn't (and why). Patch Manager only sees managed servers.",
    "Patching": "Patch Manager status: who is compliant, what is missing, how patching is set up, whether it "
                "ran, and what Amazon Inspector finds.",
    "Lifecycle": "Everything past or near end of support: operating systems, runtimes, engines and platforms.",
    "Cost": "What the account costs, what to right-size or delete, and next month if every recommendation is done.",
    "Compute": "What is running: instances, operating systems, installed software, containers and functions.",
    "Network": "How it is connected and exposed: VPCs, firewall rules, load balancers, DNS and certificates.",
    "Storage & backup": "Where data lives and whether it is backed up.",
    "Databases & messaging": "Databases, caches, search domains, queues and topics.",
    "Identity & secrets": "Who and what can sign in or act: users, roles, policies, secrets (metadata only).",
    "Monitoring": "Is anyone watching: CloudTrail, Config, GuardDuty, Inspector, alarms, logs and quota headroom.",
    "Other": "Sheets that don't belong to a section above.",
}
# One line per sheet for the Briefing's workbook guide (collector key, or report sheet name)
SHEET_NOTES = {
    "Briefing": "One-page sitrep: bottom line, key figures against the last run, top actions, this guide.",
    "Summary": "Run details and resource counts per service, region and account.",
    "Fix First": "Instances to fix first, ranked: exploited CVEs x internet exposure x patch age, with why.",
    "Fix Commands": "Ready-to-run AWS CLI fixes per check, batched per account and region (never run by CloudSitrep).",
    "Operations Checks": "Every finding: severity, resource, suggested action, due date, fix command and finding ID.",
    "Changes": "What changed since the last sitrep: new and resolved findings, patch status changes.",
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
    "End of Support": "Everything past, in paid extended, or within 180 days of end of support - worst first.",
    "rds_engine_lifecycle": "RDS and Aurora major versions: end of standard and Extended Support (from AWS).",
    "eks_versions": "Kubernetes versions on EKS: end of standard and extended support (from AWS).",
    "ec2_health": "Running instances: status checks and scheduled events (retirement, reboots).",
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
    "image_age": "Patching at the source: age and deprecation of the AMI behind each Auto Scaling group and template.",
    "Patch Coverage": "Per instance: which schedule patches it, next scan and install, reboot - and gaps.",
    "Cost Dashboard": "Last month, this month so far, AWS's forecast, savings found, next month if all are done.",
    "Savings Recommendations": "Every way to cut cost, one per resource, biggest first: AWS's estimates, then CloudSitrep's.",
    "Delete Candidates": "What to delete or release, with the saving and the command (snapshot first where it matters).",
    "cost_by_service": "Cost per AWS service: last full month and this month so far.",
    "cost_forecast": "AWS's cost forecast for the rest of this month and next month (80% range).",
    "cost_optimization_hub": "Cost Optimization Hub's recommendations exactly as AWS reports them.",
    "compute_optimizer": "Compute Optimizer's right-sizing and idle findings exactly as AWS reports them.",
    "OS Summary": "Instance count per operating system and version.",
    "Software Summary": "Installed software across the fleet, with instance counts.",
    "ec2_instances": "Every EC2 instance: state, type, OS, IPs, profile, tags.",
    "software_inventory": "Software installed on each instance, grouped per instance (+/- to expand).",
    "autoscaling_groups": "Auto Scaling groups: size, launch template, health checks.",
    "lambda_functions": "Lambda functions: runtime (and deprecated runtimes), memory, last change.",
    "ecs_clusters": "ECS clusters, services and tasks.",
    "ecr_repositories": "Container image repositories: scanning and tag immutability.",
    "eks_clusters": "EKS clusters: Kubernetes version and endpoint access.",
    "vpcs": "VPCs and their CIDR ranges.",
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
                     "beanstalk_environments", "elasticache_clusters", "opensearch_domains")


def _has_lifecycle(res) -> bool:
    return any(k in res.rows for k in LIFECYCLE_SOURCES)
_KEY_ORDER = [k for _, _, _, keys in SECTIONS for k in keys if not k.startswith("__")]


def section_of(key: str) -> str:
    return SECTION_OF.get(key, "Other")


def banner(ws, res: ScanResult) -> None:
    """On-screen handling banner as the first row(s) of a sheet (the print header carries it too)."""
    from openpyxl.styles import Alignment, Font, PatternFill
    if not res.marking:
        return
    ws.append((res.marking,))
    cell = ws.cell(row=ws.max_row, column=1)
    cell.font = Font(name="Calibri", size=12, bold=True, color="FFFFFF")
    colour = "502B85" if res.marking == "CUI" else "C00000"
    cell.alignment = Alignment(horizontal="left")
    for c in range(1, 9):
        ws.cell(row=ws.max_row, column=c).fill = PatternFill("solid", fgColor=colour)
    if res.designation:
        ws.append((res.designation,))
        ws.cell(row=ws.max_row, column=1).font = Font(name="Calibri", size=10, bold=True)


def write_xlsx(res: ScanResult, path: Path, account_name: str = "", ops=None, capture: dict | None = None) -> Path:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, PatternFill
    from openpyxl.styles import Font as _Font

    def Font(**kw):  # noqa: N802 - always pin the workbook font so styled cells match
        kw.setdefault("name", "Calibri")
        kw.setdefault("size", 11)
        return _Font(**kw)
    from openpyxl.utils import get_column_letter

    wb = Workbook()
    head_font = Font(bold=True, color="FFFFFF")
    head_fill = PatternFill("solid", fgColor="1F3B57")

    def style_header(ws, ncols):
        for c in range(1, ncols + 1):
            cell = ws.cell(row=DATA_HEADER_ROW, column=c)
            cell.font, cell.fill = head_font, head_fill
            cell.alignment = Alignment(vertical="center")
        ws.freeze_panes = f"A{DATA_HEADER_ROW + 1}"   # navigation bar and header stay in view

    def start_table(ws, cols):
        ws.append(())          # row 1: navigation bar (filled in once every sheet exists)
        ws.append(cols)        # row 2: column headers

    def filter_all(ws):
        ws.auto_filter.ref = f"A{DATA_HEADER_ROW}:{get_column_letter(ws.max_column)}{ws.max_row}"

    def autosize(ws, rows, cols):
        for i, name in enumerate(cols, 1):
            width = max([len(str(name))] + [min(len(str(_cell(r.get(name, "")))), 60) for r in rows[:500]])
            ws.column_dimensions[get_column_letter(i)].width = max(10, width + 2)

    # Summary
    ws = wb.active
    ws.title = "Summary"
    left = Alignment(horizontal="left")
    link_font = Font(color="0563C1", underline="single")
    grey = Font(color="999999")

    def ts(dt):
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if dt else ""

    def table_header(cols):
        ws.append(cols)
        for c in range(1, len(cols) + 1):
            cell = ws.cell(row=ws.max_row, column=c)
            cell.font, cell.fill = head_font, head_fill

    # Installed packages are attributes of instances, not resources: keep them out of the totals
    total = sum(len(v) for k, v in res.rows.items() if k not in NOT_RESOURCES)
    banner(ws, res)
    ws.append((report_title(res, account_name),))
    ws.cell(row=ws.max_row, column=1).font = Font(bold=True, size=14)
    ws.append(())
    meta = [
        ("Account", res.account + (f" ({account_name})" if account_name else "")),
        ("Partition", res.partition),
        ("Regions scanned", f"{len(res.regions)} (breakdown below)"),
        ("Scope", f"Authorization boundary file {res.boundary}" if res.boundary
         else "Regions chosen at scan time (no boundary file)"),
        ("API endpoints", "FIPS" if res.fips else "Standard (non-FIPS)"),
        ("Date (UTC)", ts(res.started)),
    ]
    if resumed_text(res):
        meta.append(("Resumed data", resumed_text(res)))
    meta += [
        ("Total resources", total),
        ("Scan status", _status_text(res)),
    ]
    for label, value in meta:
        ws.append((label, value))
        ws.cell(row=ws.max_row, column=1).font = Font(bold=True)
        ws.cell(row=ws.max_row, column=2).alignment = left
    os_link_row = sw_link_row = ops_link_row = None
    if ops is not None:
        findings, results = ops
        n_high = sum(f.severity == "High" for f in findings)
        partly = sum(bool(c.not_checked) for c in results)
        ws.append(("Operations checks", f"{len(findings)} findings ({n_high} high) from {len(results)} checks"
                   + (f", {partly} partly checked" if partly else "") + " ->"))
        ws.cell(row=ws.max_row, column=1).font = Font(bold=True)
        ops_link_row = ws.max_row
    ssm_link_row = None
    if "ssm_managed_nodes" in res.rows:
        from .ssm import coverage
        c = coverage(res)
        ws.append(("Systems Manager", f"{c['managed']} managed ({c['offline']} offline); {c['not_managed']} EC2 "
                   f"instances not managed ({c['running_not_managed']} running)"
                   + (f"; {c['unknown']} unknown" if c["unknown"] else "") + " ->"))
        ws.cell(row=ws.max_row, column=1).font = Font(bold=True)
        ssm_link_row = ws.max_row
    patch_link_row = None
    if "patch_compliance" in res.rows:
        from .patching import dashboard as _dash
        d = _dash(res)
        pct = "n/a" if d["compliance_pct"] is None else f"{d['compliance_pct']}%"
        ws.append(("Patching", f"{pct} of scanned instances compliant; {d['critical']} critical missing; "
                   f"{dict(d['status'])['Not managed (no SSM agent)']} not managed ->"))
        ws.cell(row=ws.max_row, column=1).font = Font(bold=True)
        patch_link_row = ws.max_row
    if res.rows.get("ec2_instances"):
        ws.append(("Operating systems", "OS Summary ->"))
        ws.cell(row=ws.max_row, column=1).font = Font(bold=True)
        os_link_row = ws.max_row
    if "software_inventory" in res.rows:
        running = [r for r in res.rows.get("ec2_instances", []) if r.get("State") == "running"]
        with_sw = {r["InstanceId"] for r in res.rows["software_inventory"]}
        covered = sum(r["InstanceId"] in with_sw for r in running)
        ws.append(("Installed software", f"{covered} of {len(running)} running instances inventoried"))
        ws.cell(row=ws.max_row, column=1).font = Font(bold=True)
        ws.cell(row=ws.max_row, column=2).alignment = left
        if res.rows["software_inventory"]:
            ws.append(("", "Software Summary ->"))
            sw_link_row = ws.max_row
    ws.append(())

    used_titles = {"Summary", "Operations Checks", "Patch Dashboard", "Missing Patches", "OS Summary",
                   "Software Summary", "SSM Not Managed", "Briefing", "Changes"}
    sheet_for: dict[str, str] = {}
    for col in res.collectors:
        title = re.sub(r"\s+", " ", re.sub(r"[\[\]:*?/\\]", " ", col.title)).strip()[:31]
        n = 2
        while title in used_titles:
            title = f"{title[:28]}_{n}"
            n += 1
        used_titles.add(title)
        sheet_for[col.key] = title

    table_header(("Resource type", "Section", "Count"))
    for (title, group, count), col in zip(_summary_rows(res), res.collectors):
        ws.append((title, section_of(col.key), count))
        r = ws.max_row
        if count:
            internal_link(ws.cell(row=r, column=1), sheet_for[col.key])
            ws.cell(row=r, column=1).font = link_font
        else:
            for c in range(1, 4):
                ws.cell(row=r, column=c).font = grey
    ws.append(())

    # Resources per region, busiest first; empty regions listed last in grey.
    per_region = {r: 0 for r in res.regions}
    for key, rows in res.rows.items():
        if key in NOT_RESOURCES:
            continue
        for row in rows:
            reg = row.get("Region", "")
            per_region[reg] = per_region.get(reg, 0) + 1
    table_header(("Region", "Resources"))
    for reg, cnt in sorted(per_region.items(), key=lambda kv: (kv[1] == 0, -kv[1], kv[0])):
        ws.append((reg, cnt))
        ws.cell(row=ws.max_row, column=2).alignment = left
        if cnt == 0:
            for c in range(1, 3):
                ws.cell(row=ws.max_row, column=c).font = grey

    ws.column_dimensions["A"].width = 34
    ws.column_dimensions["B"].width = 24
    ws.column_dimensions["C"].width = 11
    ws.sheet_view.showGridLines = False

    # Operations Checks (right after Summary): what needs doing, then the per-check status
    if ops is not None:
        from .opschecks import FINDING_COLUMNS, NOT_COVERED, check_rows, finding_rows
        findings, results = ops
        sh = wb.create_sheet("Operations Checks", 1)
        banner(sh, res)
        sh.append(("Operations Checks",))
        sh.cell(row=sh.max_row, column=1).font = Font(bold=True, size=14)
        sh.append((f"Read-only findings from this scan, highest severity first. {NOT_COVERED}",))
        note = sh.max_row
        sh.cell(row=note, column=1).font = Font(italic=True, color="666666")
        sh.cell(row=note, column=1).alignment = Alignment(wrap_text=True, vertical="top")
        sh.merge_cells(start_row=note, start_column=1, end_row=note, end_column=len(FINDING_COLUMNS))
        sh.row_dimensions[note].height = 32
        sh.append(())
        sh.append(FINDING_COLUMNS)
        head = sh.max_row
        for c in range(1, len(FINDING_COLUMNS) + 1):
            cell = sh.cell(row=head, column=c)
            cell.font, cell.fill = head_font, head_fill
        sev_fill = {"High": PatternFill("solid", fgColor="F8CBAD"), "Medium": PatternFill("solid", fgColor="FFE699")}
        frows = finding_rows(findings)
        for r in frows:
            sh.append([_cell(r[c]) for c in FINDING_COLUMNS])
            if r["Severity"] in sev_fill:
                sh.cell(row=sh.max_row, column=1).fill = sev_fill[r["Severity"]]
        if not frows:
            sh.append(("None", "", "No operations findings in the data collected"))
        sh.auto_filter.ref = f"A{head}:{get_column_letter(len(FINDING_COLUMNS))}{sh.max_row}"
        sh.freeze_panes = f"A{head + 1}"
        sh.append(())
        sh.append(())
        sh.append(("Check status",))
        crow = sh.max_row
        sh.cell(row=crow, column=1).font = Font(bold=True)
        cols = ("Findings", "Category", "Check", "Checked", "Status")   # lines up with the widths above
        sh.append(cols)
        for c in range(1, len(cols) + 1):
            cell = sh.cell(row=sh.max_row, column=c)
            cell.font, cell.fill = head_font, head_fill
        orange = Font(color="C65911")
        for r in check_rows(results):
            sh.append([r[c] for c in cols])
            for c in (1, 4):
                sh.cell(row=sh.max_row, column=c).alignment = left
            if r["Status"].startswith("Partly"):
                sh.cell(row=sh.max_row, column=5).font = orange
        for letter, width in zip("ABCDEFGHIJ", (11, 22, 46, 18, 34, 22, 14, 15, 60, 70)):
            sh.column_dimensions[letter].width = width
        if ops_link_row:
            cell = ws.cell(row=ops_link_row, column=2)
            internal_link(cell, "Operations Checks")
            cell.font = link_font

    # Patch Manager: dashboard, then (with the collector sheets) Patch Compliance per instance
    pos = 1 + (ops is not None)
    if "patch_compliance" in res.rows:
        write_patch_dashboard(wb.create_sheet("Patch Dashboard", pos), res, Font, head_font, head_fill, link_font,
                              sheet_for)
        pos += 1
        if patch_link_row:
            cell = ws.cell(row=patch_link_row, column=2)
            internal_link(cell, "Patch Dashboard")
            cell.font = link_font
        if "patch_details" in res.rows:
            from .patching import missing_patch_rows
            mp = missing_patch_rows(res)
            sh = wb.create_sheet("Missing Patches", pos)
            pos += 1
            cols = ["Severity", "KnownExploited", "Ransomware", "Classification", "Title", "KBId", "Instances",
                    "Missing", "Failed", "OldestDaysMissing", "CVEs", "InstanceNames"]
            start_table(sh, cols)
            for r in mp:
                sh.append([_cell(r[c]) for c in cols])
            if not mp:
                sh.append(("", "", "No missing or failed patches reported by Patch Manager"))
            style_header(sh, len(cols))
            if mp:
                filter_all(sh)
            autosize(sh, mp, cols)

    # Patch schedule coverage: what patches each instance, when, and the gaps
    if "patch_schedules" in res.rows and "ec2_instances" in res.rows:
        from .schedule import coverage_rows
        cov = coverage_rows(res)
        sh = wb.create_sheet("Patch Coverage")
        cols = ["Coverage", "Gap", "InstanceId", "Name", "Account", "Region", "State", "PatchStatus",
                "MissingCount", "NextInstall", "NextScan", "Reboots", "Schedules"]
        start_table(sh, cols)
        for r in cov:
            sh.append([_cell(r[c]) for c in cols])
        if not cov:
            sh.append(("", "", "No EC2 instances in this scan"))
        style_header(sh, len(cols))
        if cov:
            filter_all(sh)
        autosize(sh, cov, cols)
        _colour_column(sh, "Coverage", PatternFill, {"Not scheduled": "F8CBAD", "Scan only": "FFE699",
                                                     "Schedule disabled": "F8CBAD", "Installs": "C6EFCE",
                                                     "Unknown (schedule data unreadable)": "EDEDED"})

    # Lifecycle: the End of Support register
    if _has_lifecycle(res):
        from .lifecycle import support_rows
        sup = support_rows(res)
        sh = wb.create_sheet("End of Support")
        cols = ["Status", "ResourceType", "Resource", "Name", "Account", "Region", "Version",
                "StandardSupportEnds", "ExtendedSupportEnds", "DaysLeft", "Note", "Source"]
        start_table(sh, cols)
        for r in sup:
            sh.append([_cell(r[c]) for c in cols])
        if not sup:
            sh.append(("", "", "Nothing in this scan has a published end of support date"))
        style_header(sh, len(cols))
        if sup:
            filter_all(sh)
        autosize(sh, sup, cols)
        from .lifecycle import DEPRECATED, EXTENDED, PAST, SOON, SUPPORTED
        _colour_column(sh, "Status", PatternFill, {PAST: "F8CBAD", EXTENDED: "F8CBAD", DEPRECATED: "FFE699",
                                                   SOON: "FFE699", SUPPORTED: "C6EFCE"})

    # Systems Manager: EC2 instances SSM doesn't manage, with the likely cause and the fix
    if "ssm_managed_nodes" in res.rows:
        from .ssm import unmanaged_rows
        um = unmanaged_rows(res)
        sh = wb.create_sheet("SSM Not Managed")
        cols = ["Status", "InstanceId", "Name", "Account", "Region", "State", "OS", "InstanceType",
                "IamInstanceProfile", "LikelyCause", "Fix", "VpcId", "SubnetId", "PrivateIp", "LaunchTime"]
        start_table(sh, cols)
        for r in um:
            sh.append([_cell(r[c]) for c in cols])
        if not um:
            sh.append(("", "", "Every EC2 instance in this scan is managed by Systems Manager"))
        style_header(sh, len(cols))
        if um:
            filter_all(sh)
        autosize(sh, um, cols)
        if ssm_link_row:
            cell = ws.cell(row=ssm_link_row, column=2)
            internal_link(cell, "SSM Not Managed")
            cell.font = link_font

    # OS summary
    summary = os_summary(res)
    if summary:
        sh = wb.create_sheet("OS Summary", pos)
        cols = list(summary[0])
        start_table(sh, cols)
        for r in summary:
            sh.append([r[c] for c in cols])
        style_header(sh, len(cols))
        filter_all(sh)
        autosize(sh, summary, cols)
        warn = PatternFill("solid", fgColor="FCE4D6")
        for row in sh.iter_rows(min_row=DATA_HEADER_ROW + 1):
            if row[1].value:
                for cell in row:
                    cell.fill = warn
        from .osinfo import support_table_as_of
        sh.append(())
        sh.append((f"End-of-support dates as of {support_table_as_of()}, from vendor lifecycle pages "
                   "(cloudsitrep/data/os_support.csv, one source per row). Versions not listed are not flagged.",))
        sh.cell(row=sh.max_row, column=1).font = Font(italic=True, color="666666")
        if os_link_row:
            cell = ws.cell(row=os_link_row, column=2)
            internal_link(cell, "OS Summary")
            cell.font = link_font

    # Software summary (distinct software, how many instances have it)
    sw = software_summary(res)
    if sw:
        sh = wb.create_sheet("Software Summary", pos + bool(summary))
        cols = list(sw[0])
        start_table(sh, cols)
        for r in sw:
            sh.append([r[c] for c in cols])
        style_header(sh, len(cols))
        filter_all(sh)
        autosize(sh, sw, cols)
        if sw_link_row:
            cell = ws.cell(row=sw_link_row, column=2)
            internal_link(cell, "Software Summary")
            cell.font = link_font

    # One sheet per collector
    for col in res.collectors:
        rows = res.rows.get(col.key, [])
        if col.key == "patch_compliance":
            from .patching import status_rows
            rows = status_rows(res)   # every instance, including those Patch Manager can't see
        elif col.key == "ssm_managed_nodes":
            from .ssm import managed_rows
            rows = managed_rows(res)
        sh = wb.create_sheet(sheet_for[col.key])
        cols = _columns(rows) or ["Account", "Region", "(no resources found)"]
        start_table(sh, cols)
        if col.key in GROUPED_SHEETS and rows:
            write_grouped_rows(sh, rows, cols, GROUPED_SHEETS[col.key])
        else:
            for r in rows:
                sh.append([_cell(r.get(c, "")) for c in cols])
        style_header(sh, len(cols))
        if rows:
            filter_all(sh)
        autosize(sh, rows, cols)

    if "ec2_instances" in sheet_for and "software_inventory" in sheet_for:
        link_blocks(wb, sheet_for["ec2_instances"], sheet_for["software_inventory"], link_font)
    if "patch_compliance" in sheet_for and "patch_details" in sheet_for:
        link_blocks(wb, sheet_for["patch_compliance"], sheet_for["patch_details"], link_font,
                    link_header="PatchDetails")
    if "patch_compliance" in sheet_for:
        _colour_status(wb[sheet_for["patch_compliance"]], PatternFill)
    if "ssm_managed_nodes" in sheet_for:
        _colour_column(wb[sheet_for["ssm_managed_nodes"]], "Health", PatternFill,
                       {"Offline - agent not checking in": "F8CBAD", "Agent out of date": "FFE699", "Healthy": "C6EFCE"})
    if "image_age" in sheet_for:
        _colour_column(wb[sheet_for["image_age"]], "Status", PatternFill,
                       {"Deprecated": "F8CBAD", "Stale": "FFE699", "OK": "C6EFCE", "Unknown": "EDEDED"})
    if "SSM Not Managed" in wb.sheetnames:
        _colour_column(wb["SSM Not Managed"], "Status", PatternFill,
                       {"Not managed": "F8CBAD", "Unknown (SSM data unreadable)": "EDEDED"})
    if ops is not None and "patch_compliance" in res.rows:
        from .fixfirst import POINTS, fix_first_rows
        ff = res.extras["fix_first"] = fix_first_rows(res)
        sh = wb.create_sheet("Fix First")
        cols = ["Rank", "Score", "InstanceId", "Name", "Account", "Region", "OS", "PatchStatus",
                "KnownExploitedCVEs", "CriticalSecurityMissing", "OldestMissingDays", "Exposure", "Why"]
        start_table(sh, cols)
        for r in ff:
            sh.append([_cell(r[c]) for c in cols])
        from .fixfirst import unranked_note
        if not ff:
            sh.append(("", "", "Nothing to rank" if unranked_note(res) else "Nothing to patch on running instances"))
        if unranked_note(res):
            sh.append(("", "", unranked_note(res)))
            sh.cell(row=sh.max_row, column=3).font = Font(bold=True, color="C00000")
        style_header(sh, len(cols))
        if ff:
            filter_all(sh)
        autosize(sh, ff, cols)
        sh.append(())
        sh.append(("", "", "Score: " + ", ".join(f"{k.replace('_', ' ')} +{v}" for k, v in POINTS.items())
                   + ". Every point is listed in Why."))
        sh.cell(row=sh.max_row, column=3).font = Font(italic=True, color="666666")
    if any(k in res.rows for k in ("cost_by_service", "cost_forecast", "cost_optimization_hub", "compute_optimizer")):
        from .cost import savings_rows
        recs = savings_rows(res)
        cols = ["Action", "MonthlySavings", "ResourceType", "ResourceId", "Name", "Account", "Region", "Current",
                "Recommended", "Why", "Effort", "Basis", "Source", "Fix"]
        for title, rows, empty in (("Savings Recommendations", recs, "No savings recommendations found"),
                                   ("Delete Candidates", [r for r in recs if r["DeleteCandidate"]],
                                    "Nothing found to delete")):
            sh = wb.create_sheet(title)
            start_table(sh, cols)
            for r in rows:
                sh.append([_cell(r[c]) for c in cols])
            if not rows:
                sh.append(("", "", empty))
            style_header(sh, len(cols))
            if rows:
                filter_all(sh)
            autosize(sh, rows, cols)
            money = cols.index("MonthlySavings") + 1
            for row in sh.iter_rows(min_row=DATA_HEADER_ROW + 1, min_col=money, max_col=money):
                row[0].number_format = '"$"#,##0.00'
            fixc = get_column_letter(cols.index("Fix") + 1)
            sh.column_dimensions[fixc].width = 80
            for row in sh.iter_rows(min_row=DATA_HEADER_ROW + 1, min_col=cols.index("Fix") + 1,
                                    max_col=cols.index("Fix") + 1):
                row[0].alignment = Alignment(wrap_text=True, vertical="top")
            if title == "Delete Candidates" and rows:
                sh.append(())
                sh.append(("", "", "Deleting is permanent. The commands are shown, never run: check owners, AMIs and "
                                   "backup plans that use a resource, and take the snapshot first where it says so."))
                sh.cell(row=sh.max_row, column=3).font = Font(bold=True, color="C00000")
        write_cost_dashboard(wb.create_sheet("Cost Dashboard"), res, Font, head_font, head_fill, link_font)
    if ops is not None and ops[0]:
        from .tickets import fix_command_rows
        fixes = fix_command_rows(ops[0])
        sh = wb.create_sheet("Fix Commands")
        cols = ["Severity", "Due", "Check", "Account", "Region", "Resources", "Command", "ResourceIds", "FindingIds"]
        start_table(sh, cols)
        for r in fixes:
            sh.append([_cell(r[c]) for c in cols])
        if not fixes:
            sh.append(("", "", "No finding has a one-line CLI fix"))
        style_header(sh, len(cols))
        if fixes:
            filter_all(sh)
        autosize(sh, fixes, cols)
        sh.column_dimensions[get_column_letter(cols.index("Command") + 1)].width = 90
        for row in sh.iter_rows(min_row=DATA_HEADER_ROW + 1, min_col=cols.index("Command") + 1,
                                max_col=cols.index("Command") + 1):
            row[0].alignment = Alignment(wrap_text=True, vertical="top")
        sh.append(())
        sh.append(("", "", "CloudSitrep never runs these. Review each command, run it with an operator role, "
                           "then re-run the sitrep to confirm. Also saved as '... - Fix Commands.txt'."))
        sh.cell(row=sh.max_row, column=3).font = Font(italic=True, color="666666")
    if ops is not None:
        write_briefing(wb.create_sheet("Briefing", 0), res, ops, account_name, Font, head_font, head_fill, link_font)
    if res.extras.get("changes") is not None:
        write_changes(wb.create_sheet("Changes"), res, Font, head_font, head_fill)
    # Group the tabs: each section's sheets together, in reading order, with the section's tab colour
    order, colour = [], {}
    for name, tab, lead, keys in SECTIONS:
        names = lead + [k[2:] if k.startswith("__") else sheet_for.get(k) for k in keys]
        for n in names:
            if n and n in wb.sheetnames and wb[n] not in order:
                order.append(wb[n])
                colour[n] = tab
    order += [ws for ws in wb.worksheets if ws not in order]
    wb._sheets = order   # noqa: SLF001 - openpyxl has no public reorder
    for ws in wb.worksheets:
        ws.sheet_properties.tabColor = colour.get(ws.title, "A6A6A6")
    if "Briefing" in wb.sheetnames:
        write_workbook_guide(wb, sheet_for, Font, head_font, head_fill, link_font, counts=sheet_counts(res, sheet_for))
    add_navigation(wb, res, link_font)
    wb.active = 0
    if capture is not None:            # the HTML report reads the finished workbook from memory
        from .htmlreport import workbook_sheets
        capture["sheets"] = workbook_sheets(wb)
    return _save_workbook(wb, res, path, report_title(res, account_name))


def workbook_guide(wb, sheet_for: dict) -> list[tuple[str, str, str, list[tuple[str, str]]]]:
    """[(section, tab colour, section note, [(sheet name, note), ...]), ...] in tab order, for the
    sheets actually in this workbook."""
    note_of = {sheet_for.get(k, k): n for k, n in SHEET_NOTES.items()}
    colour_of = {name: tab for name, tab, _, _ in SECTIONS}
    groups: dict[str, list] = {}
    for ws in wb.worksheets:
        section = next((name for name, _, lead, keys in SECTIONS
                        if ws.title in lead or ws.title in [k[2:] if k.startswith("__") else sheet_for.get(k)
                                                            for k in keys]), "Other")
        groups.setdefault(section, []).append((ws.title, note_of.get(ws.title, "")))
    return [(s, colour_of.get(s, "A6A6A6"), SECTION_NOTES.get(s, ""), groups[s]) for s in groups]


def write_workbook_guide(wb, sheet_for: dict, Font, head_font, head_fill, link_font, collapsed: bool = True,
                         counts: dict | None = None) -> None:
    """Workbook guide at the foot of the Briefing: a colour legend for the tab sections, each
    section a collapsible group (+/-) listing its sheets as links with a one-line description."""
    from openpyxl.styles import Alignment, PatternFill
    from openpyxl.worksheet.pagebreak import Break
    sh = wb["Briefing"]
    sh.append(())
    sh.row_breaks.append(Break(id=sh.max_row))   # the guide prints on its own page
    sh.append(("WORKBOOK GUIDE",))
    sh.cell(row=sh.max_row, column=1).font = Font(bold=True, size=12)
    sh.append(("Tab colours mark the section. Click + beside a section to list its sheets; click a sheet name to "
               "open it. Every sheet has '< Briefing', '< Previous' and 'Next >' links on its first row.",))
    sh.cell(row=sh.max_row, column=1).font = Font(italic=True, color="666666")
    sh.cell(row=sh.max_row, column=1).alignment = Alignment(wrap_text=True, vertical="top")
    sh.merge_cells(start_row=sh.max_row, start_column=1, end_row=sh.max_row, end_column=4)
    sh.row_dimensions[sh.max_row].height = 30
    sh.append(("Section (tab colour)", "Size", "", "What it covers"))
    for c in range(1, 5):
        cell = sh.cell(row=sh.max_row, column=c)
        cell.font, cell.fill = head_font, head_fill
    sh.sheet_properties.outlinePr.summaryBelow = False   # +/- on the section row
    top = Alignment(vertical="top")
    wrap = Alignment(wrap_text=True, vertical="top")
    for section, colour, note, sheets in workbook_guide(wb, sheet_for):
        sh.append((section, f"{len(sheets)} sheet{'s' if len(sheets) != 1 else ''}", "", note))
        hr = sh.max_row
        sh.cell(row=hr, column=1).fill = PatternFill("solid", fgColor=colour)
        sh.cell(row=hr, column=1).font = Font(bold=True, color="FFFFFF")
        sh.cell(row=hr, column=1).alignment = top
        sh.cell(row=hr, column=2).alignment = top
        sh.cell(row=hr, column=4).alignment = wrap
        sh.cell(row=hr, column=4).font = Font(bold=True)
        for title, desc in sheets:
            n = (counts or {}).get(title)
            size = "" if n is None else ("empty" if n == 0 else f"{n:,} row{'s' if n != 1 else ''}")
            sh.append((title, size, "", desc))
            r = sh.max_row
            cell = sh.cell(row=r, column=1)
            internal_link(cell, title)
            cell.font = link_font
            cell.alignment = Alignment(indent=2, vertical="top")
            sh.cell(row=r, column=2).alignment = top
            if n == 0:
                sh.cell(row=r, column=2).font = Font(italic=True, color="999999")
            sh.cell(row=r, column=4).alignment = wrap
        if sheets:
            sh.row_dimensions.group(hr + 1, sh.max_row, outline_level=1, hidden=collapsed)
            if collapsed:
                sh.row_dimensions[hr].collapsed = True
    # the Briefing is now more than one page: fit to width only
    sh.page_setup.fitToHeight = 0


def sheet_counts(res: ScanResult, sheet_for: dict) -> dict:
    """Data rows per sheet, for the guide's Size column (report-only sheets are left out)."""
    counts = {sheet_for[k]: len(v) for k, v in res.rows.items() if k in sheet_for}
    if "patch_compliance" in sheet_for:
        from .patching import missing_patch_rows, status_rows
        counts[sheet_for["patch_compliance"]] = len(status_rows(res))
        counts["Missing Patches"] = len(missing_patch_rows(res))
    if "ssm_managed_nodes" in sheet_for:
        from .ssm import unmanaged_rows
        counts["SSM Not Managed"] = len(unmanaged_rows(res))
    if "patch_schedules" in res.rows and "ec2_instances" in res.rows:
        from .schedule import coverage_rows
        counts["Patch Coverage"] = len(coverage_rows(res))
    if _has_lifecycle(res):
        from .lifecycle import support_rows
        counts["End of Support"] = len(support_rows(res))
    if "patch_compliance" in res.rows:
        from .fixfirst import fix_first_rows
        counts["Fix First"] = len(fix_first_rows(res))
    if any(k in res.rows for k in ("cost_by_service", "cost_optimization_hub", "compute_optimizer")):
        from .cost import savings_rows
        recs = savings_rows(res)
        counts["Savings Recommendations"] = len(recs)
        counts["Delete Candidates"] = sum(r["DeleteCandidate"] for r in recs)
    return counts


def _find(ws, header: str, max_rows: int = 12):
    """(header row, column) of the first cell reading `header` near the top of a sheet, or None."""
    for row in ws.iter_rows(min_row=1, max_row=min(max_rows, ws.max_row)):
        for c in row:
            if c.value == header:
                return c.row, c.column
    return None


def _link(cell, sheet: str, row: int, font) -> None:
    internal_link(cell, sheet, row)
    cell.font = font


# Briefing key figure -> sheet that explains it (first one present)
FIGURE_SHEETS = {
    "Scan status": ["Summary"], "Accounts": ["Summary"],
    "Instances in patch scope": ["Patch Dashboard", "Patch Compliance"],
    "Patch compliance (% of scanned)": ["Patch Dashboard", "Patch Compliance"],
    "Critical patches missing": ["Missing Patches", "Patch Dashboard"],
    "Instances missing known-exploited fixes (CISA KEV)": ["Missing Patches", "Patch Compliance"],
    "Instances with overdue patches": ["Patch Compliance"],
    "Instances not managed by SSM": ["SSM Not Managed", "Patch Compliance"],
    "Instances missing patches that no schedule installs": ["Patch Coverage"],
    "AWS cost last month": ["Cost Dashboard"], "AWS forecast for next month": ["Cost Dashboard"],
    "Savings found (per month)": ["Savings Recommendations"],
    "Next month if every recommendation is done": ["Cost Dashboard"],
    "High findings": ["Operations Checks"], "Medium findings": ["Operations Checks"],
    "Low findings": ["Operations Checks"], "Patch compliance trend": ["Changes", "Patch Dashboard"],
}


def add_navigation(wb, res: ScanResult, link_font) -> None:
    """Links that let the report be read by clicking instead of scrolling tabs:
    - row 1 of every sheet except the Briefing: < Briefing | < Previous | Next > and where you are
      (section, n of m): beside the marking on report sheets, across the top of data sheets (whose
      row 1 is kept free for it); it stays in view while scrolling
    - Briefing key figures and top actions open the sheet (and row) behind them
    - instance IDs on the patch, SSM and findings sheets open that instance's EC2 Instances row
    - header rows repeat on every printed page"""
    from openpyxl.styles import Font as _F
    bold_link = _F(name="Calibri", size=11, bold=True, underline="single", color=link_font.color)
    where_font = _F(name="Calibri", size=10, italic=True, color="666666")
    from openpyxl.styles import PatternFill
    nav_fill = PatternFill("solid", fgColor="F2F2F2")
    names = wb.sheetnames
    section_of_sheet = {}
    for name, _, lead, keys in SECTIONS:
        for t in lead:
            section_of_sheet[t] = name
    for ws in wb.worksheets:   # collector sheets: section from the tab colour
        if ws.title not in section_of_sheet:
            colour = (ws.sheet_properties.tabColor.rgb or "")[-6:] if ws.sheet_properties.tabColor else ""
            section_of_sheet[ws.title] = next((n for n, tab, _, _ in SECTIONS if tab == colour), "Other")

    # 1. navigation bar
    for i, ws in enumerate(wb.worksheets):
        if ws.title == "Briefing":
            continue
        has_banner = bool(res.marking) and ws.cell(row=1, column=1).value == res.marking
        data_sheet = not has_banner and ws.cell(row=1, column=1).value is None
        last_col, last_row = ws.max_column, ws.max_row     # the printed part: links don't print
        col = 9 if has_banner else (1 if data_sheet else ws.max_column + 2)
        if data_sheet:
            for c in range(1, max(ws.max_column, 4) + 1):
                ws.cell(row=1, column=c).fill = nav_fill
        links = [("< Briefing", "Briefing")]
        if i > 0:
            links.append(("< Previous", names[i - 1]))
        if i + 1 < len(names):
            links.append(("Next >", names[i + 1]))
        for text, target in links:
            cell = ws.cell(row=1, column=col)
            cell.value = text
            _link(cell, target, 1, bold_link)
            col += 1
        section = section_of_sheet.get(ws.title, "Other")
        same = [n for n in names if section_of_sheet.get(n) == section]
        cell = ws.cell(row=1, column=col)
        cell.value = f"{section}: sheet {same.index(ws.title) + 1} of {len(same)}"
        cell.font = where_font
        from openpyxl.utils import get_column_letter
        ws.print_area = f"A{2 if data_sheet else 1}:{get_column_letter(last_col)}{last_row}"

    # 2. Briefing: key figures and top actions open what is behind them
    if "Briefing" in names:
        br = wb["Briefing"]
        ops_sheet = wb["Operations Checks"] if "Operations Checks" in names else None
        check_row = {}
        if ops_sheet is not None:
            hit = _find(ops_sheet, "Check")
            if hit:
                hr, hc = hit
                for r in range(hr + 1, ops_sheet.max_row + 1):
                    v = ops_sheet.cell(row=r, column=hc).value
                    if v is None and ops_sheet.cell(row=r, column=1).value is None:
                        break                              # end of the findings table
                    check_row.setdefault(v, r)
        in_actions = False
        for r in range(1, br.max_row + 1):
            a = br.cell(row=r, column=1)
            if a.value == "Top actions":
                in_actions = True
                continue
            if in_actions:
                if not a.value:
                    in_actions = False
                elif a.value in check_row:
                    _link(a, "Operations Checks", check_row[a.value], link_font)
                continue
            if a.value == "WORKBOOK GUIDE":
                break
            target = next((t for t in FIGURE_SHEETS.get(a.value, []) if t in names), None)
            if target and a.hyperlink is None:
                _link(a, target, 1, link_font)

    # 3. instance IDs -> their EC2 Instances row
    if "EC2 Instances" in names:
        ec2 = wb["EC2 Instances"]
        hit = _find(ec2, "InstanceId")
        rows = {}
        if hit:
            hr, hc = hit
            for r in range(hr + 1, ec2.max_row + 1):
                v = ec2.cell(row=r, column=hc).value
                if isinstance(v, str) and v.startswith("i-"):
                    rows.setdefault(v, r)
        for title, header in (("Patch Compliance", "InstanceId"), ("SSM Managed", "InstanceId"),
                              ("Fix First", "InstanceId"),
                              ("Patch Coverage", "InstanceId"), ("Patch Run Failures", "InstanceId"),
                              ("EC2 Health and Events", "InstanceId"), ("Inspector Findings", "ResourceId"),
                              ("End of Support", "Resource"),
                              ("SSM Not Managed", "InstanceId"), ("Operations Checks", "Resource")):
            if title not in names or not rows:
                continue
            ws = wb[title]
            hit = _find(ws, header)
            if not hit:
                continue
            hr, hc = hit
            for r in range(hr + 1, ws.max_row + 1):
                cell = ws.cell(row=r, column=hc)
                if cell.value in rows and cell.hyperlink is None:
                    _link(cell, "EC2 Instances", rows[cell.value], link_font)

    # 4. repeat the header row(s) on every printed page
    for ws in wb.worksheets:
        fp = ws.freeze_panes
        if fp and fp[0] == "A" and fp[1:].isdigit() and int(fp[1:]) > 1:
            last = int(fp[1:]) - 1
            first = last if ws.cell(row=1, column=1).value == "< Briefing" else 1   # data sheet: header row only
            ws.print_title_rows = f"{first}:{last}"


# Sheets written as one collapsible group per instance: key -> (label column, unit word)
GROUPED_SHEETS = {"software_inventory": ("Software", "packages"), "patch_details": ("Title", "patches")}


def write_grouped_rows(ws, rows: list[dict], cols: list[str], spec: tuple[str, str],
                       collapsed: bool = True) -> None:
    """One bold header row per instance ("web1 (i-0abc) - 214 packages") with that instance's
    rows grouped beneath it (Excel outline level 1), collapsed by default; the +/- sits on the
    header row. Rows must already be sorted so each instance's rows are contiguous."""
    from openpyxl.styles import Font, PatternFill
    label_col, unit = spec
    bold = Font(name="Calibri", size=11, bold=True)
    fill = PatternFill("solid", fgColor="DDEBF7")
    ws.sheet_properties.outlinePr.summaryBelow = False   # +/- on the header row above its group
    i = 0
    while i < len(rows):
        iid = rows[i].get("InstanceId", "")
        j = i
        while j < len(rows) and rows[j].get("InstanceId", "") == iid:
            j += 1
        first = rows[i]
        header = {c: "" for c in cols}
        header.update({k: first.get(k, "") for k in ("Account", "Region", "InstanceId", "InstanceName")
                       if k in header})
        name = first.get("InstanceName") or ""
        header[label_col] = f"{name + ' (' + iid + ')' if name else iid} - {j - i} {unit}"
        ws.append([_cell(header.get(c, "")) for c in cols])
        hr = ws._current_row          # the row just appended (ws.max_row rescans the sheet: quadratic)
        for c in range(1, len(cols) + 1):
            ws.cell(row=hr, column=c).font, ws.cell(row=hr, column=c).fill = bold, fill
        for r in rows[i:j]:
            ws.append([_cell(r.get(c, "")) for c in cols])
        if j > i:
            ws.row_dimensions.group(hr + 1, hr + (j - i), outline_level=1, hidden=collapsed)
            if collapsed:
                ws.row_dimensions[hr].collapsed = True
        i = j


def internal_link(cell, sheet: str, row: int = 1) -> None:
    """A real in-workbook hyperlink (location), not an external '#...' target."""
    from openpyxl.worksheet.hyperlink import Hyperlink
    cell.hyperlink = Hyperlink(ref=cell.coordinate, location=f"'{sheet}'!A{row}")


def link_blocks(wb, src: str, dst: str, link_font, id_header: str = "InstanceId",
                link_header: str = "InstalledSoftware") -> None:
    """For each row of sheet `src`, turn its `link_header` cell into a link to the first row of
    that instance's (contiguous) block on sheet `dst`; that first row links back."""
    if src not in wb.sheetnames or dst not in wb.sheetnames:
        return
    s_ws, d_ws = wb[src], wb[dst]
    h = DATA_HEADER_ROW
    s_hdr, d_hdr = [c.value for c in s_ws[h]], [c.value for c in d_ws[h]]
    if id_header not in s_hdr or link_header not in s_hdr or id_header not in d_hdr:
        return
    d_id = d_hdr.index(id_header) + 1
    first_row: dict[str, int] = {}
    for r in range(h + 1, d_ws.max_row + 1):
        first_row.setdefault(d_ws.cell(row=r, column=d_id).value, r)
    s_id, s_link = s_hdr.index(id_header) + 1, s_hdr.index(link_header) + 1
    for r in range(h + 1, s_ws.max_row + 1):
        iid = s_ws.cell(row=r, column=s_id).value
        if iid in first_row:
            cell = s_ws.cell(row=r, column=s_link)
            internal_link(cell, dst, first_row[iid])
            cell.font = link_font
            back = d_ws.cell(row=first_row[iid], column=d_id)
            internal_link(back, src, r)
            back.font = link_font


def _save_workbook(wb, res: ScanResult, path: Path, title: str, neutralise: bool = True) -> Path:
    """Save with the scan's caller as author and Excel-standard document properties."""
    path.parent.mkdir(parents=True, exist_ok=True)
    author = caller_name(res.arn)
    props = wb.properties
    props.creator = author
    props.lastModifiedBy = author
    props.title = title
    props.created = props.modified = res.started.astimezone(timezone.utc).replace(tzinfo=None)
    _provenance(wb, res)
    from .marking import apply_print_marking
    apply_print_marking(wb, res.marking)
    if res.marking:
        props.category = res.marking
        props.keywords = res.marking
    if neutralise:
        _neutralise_formulas(wb)
    wb.save(path)
    _rewrite_app_props(path)
    return path


def resumed_text(res: ScanResult) -> str:
    """Says so when part of the data was carried over from an interrupted run (older than the scan start)."""
    r = (getattr(res, "extras", None) or {}).get("resumed")
    if not r or not r.get("tasks"):
        return ""
    return (f"{r['tasks']} task(s) carried over from an interrupted run, oldest collected "
            f"{r['oldest'].astimezone(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')} UTC")


def _provenance(wb, res: ScanResult) -> None:
    """Custom document properties an assessor can check (File > Info > Properties > Custom)."""
    from openpyxl.packaging.custom import StringProperty
    from . import __version__
    from .audit import build_manifest_digest
    from .runner import scan_status
    values = {"CloudSitrep version": __version__,
              "Build manifest SHA-256": build_manifest_digest() or "(not run from a verified bundle)",
              "Scan status": scan_status(res),
              "Scanned by": res.arn,
              "Scan started (UTC)": res.started.strftime("%Y-%m-%d %H:%M:%S"),
              "Marking": res.marking or "(none)"}
    if resumed_text(res):
        values["Resumed tasks"] = resumed_text(res)
    existing = {p.name for p in wb.custom_doc_props.props}
    for name, value in values.items():
        if name not in existing:
            wb.custom_doc_props.append(StringProperty(name=name, value=str(value)))


def errors_title(res: ScanResult, account_name: str = "") -> str:
    return f"{report_title(res, account_name)} - Scan Errors"


def write_errors_xlsx(res: ScanResult, path: Path, account_name: str = "") -> Path:
    """Separate workbook listing every API call that failed or was skipped during the scan."""
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    def font(**kw):
        kw.setdefault("name", "Calibri")
        kw.setdefault("size", 11)
        return Font(**kw)

    titles = {c.key: c.title for c in res.collectors}
    wb = Workbook()
    ws = wb.active
    ws.title = "Scan Errors"
    banner(ws, res)
    ws.append((errors_title(res, account_name),))
    ws.cell(row=ws.max_row, column=1).font = font(bold=True, size=14)
    ws.append(())
    real = sum(e["Severity"] == "error" for e in res.errors)
    for label, value in (
        ("Account", res.account + (f" ({account_name})" if account_name else "")),
        ("Date (UTC)", res.started.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")),
        ("Errors", real),
        ("Regions denied by organization policy (SCP)",
         ", ".join(sorted({e["Region"] for e in res.errors if e["Severity"] == "policy"})) or "none"),
        ("Regions with no network route (no internet, no VPC endpoints)",
         ", ".join(sorted({e["Region"] for e in res.errors if e["Severity"] == "noroute"})) or "none"),
        ("Not enabled / not available", sum(e["Severity"] == "info" for e in res.errors)),
    ):
        ws.append((label, value))
        ws.cell(row=ws.max_row, column=1).font = font(bold=True)
        ws.cell(row=ws.max_row, column=2).alignment = Alignment(horizontal="left")
    ws.append(())
    cols = ["Resource type", "Region", "Severity", "Code", "Message"]
    ws.append(cols)
    hdr = ws.max_row
    for c in range(1, len(cols) + 1):
        cell = ws.cell(row=hdr, column=c)
        cell.font, cell.fill = font(bold=True, color="FFFFFF"), PatternFill("solid", fgColor="1F3B57")
    for e in sorted(res.errors, key=lambda e: (e["Severity"] != "error", titles.get(e["Collector"], ""),
                                                e["Region"])):
        ws.append((titles.get(e["Collector"], e["Collector"]), e["Region"], e["Severity"], e["Code"],
                   e["Message"]))
    ws.auto_filter.ref = f"A{hdr}:E{ws.max_row}"
    ws.freeze_panes = f"A{hdr + 1}"
    for i, w in enumerate((32, 16, 10, 28, 100), 1):
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.sheet_view.showGridLines = False
    return _save_workbook(wb, res, path, errors_title(res, account_name))


def write_csv(res: ScanResult, directory: Path, ops=None) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    if res.marking:
        # CSV has no header/footer: the marking travels as a file that sorts first in the folder
        from .marking import handling_note
        (directory / f"_{safe_filename(res.marking)} - READ FIRST.txt").write_text(
            f"{res.marking}\n\n{res.designation + chr(10) + chr(10) if res.designation else ''}"
            f"Every file in this folder is {res.marking}. {handling_note(res.marking)}\n", encoding="utf-8")
    if ops is not None:
        from .opschecks import FINDING_COLUMNS, finding_rows
        with open(directory / "Operations Checks.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(FINDING_COLUMNS))
            w.writeheader()
            w.writerows({k: _csv_safe(v) for k, v in r.items()} for r in finding_rows(ops[0]))
    extra = []
    if "patch_compliance" in res.rows:
        from .patching import missing_patch_rows, status_rows
        extra = [("Missing Patches", missing_patch_rows(res))]
    if "ssm_managed_nodes" in res.rows:
        from .ssm import managed_rows, unmanaged_rows
        extra.append(("SSM Not Managed", unmanaged_rows(res)))
    if "patch_schedules" in res.rows and "ec2_instances" in res.rows:
        from .schedule import coverage_rows
        extra.append(("Patch Coverage", coverage_rows(res)))
    if _has_lifecycle(res):
        from .lifecycle import support_rows
        extra.append(("End of Support", support_rows(res)))
    if "patch_compliance" in res.rows:
        from .fixfirst import fix_first_rows
        extra.insert(0, ("Fix First", fix_first_rows(res)))
    if any(k in res.rows for k in ("cost_by_service", "cost_optimization_hub", "compute_optimizer")):
        from .cost import savings_rows
        recs = savings_rows(res)
        extra += [("Savings Recommendations", recs), ("Delete Candidates", [r for r in recs if r["DeleteCandidate"]])]
    for col in res.collectors:
        rows = res.rows.get(col.key, [])
        if col.key == "patch_compliance":
            rows = status_rows(res)
        elif col.key == "ssm_managed_nodes":
            rows = managed_rows(res)
        if not rows:
            continue
        cols = _columns(rows)
        with open(directory / f"{safe_filename(col.title)}.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            for r in rows:
                w.writerow({c: _csv_safe(r.get(c, "")) for c in cols})
    for title, rows in extra:
        if rows:
            with open(directory / f"{title}.csv", "w", newline="", encoding="utf-8") as fh:
                w = csv.DictWriter(fh, fieldnames=list(rows[0]))
                w.writeheader()
                w.writerows({k: _csv_safe(v) for k, v in r.items()} for r in rows)
    summary = os_summary(res)
    if summary:
        with open(directory / "OS Summary.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(summary[0]))
            w.writeheader()
            w.writerows({k: _csv_safe(v) for k, v in r.items()} for r in summary)
    sw = software_summary(res)
    if sw:
        with open(directory / "Software Summary.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(sw[0]))
            w.writeheader()
            w.writerows({k: _csv_safe(v) for k, v in r.items()} for r in sw)
    return directory


def write_json(res: ScanResult, path: Path, ops=None) -> Path:
    def default(o):
        if isinstance(o, (datetime, date)):
            return o.isoformat()
        if isinstance(o, set):
            return sorted(o)
        return str(o)

    doc = {
        "marking": res.marking,
        "account": res.account, "partition": res.partition, "caller": res.arn, "regions": res.regions,
        "started": res.started, "finished": res.finished,
        "resources": {k: [{c: v for c, v in r.items() if not c.startswith("_")} for r in rows]
                      for k, rows in res.rows.items()},
        "os_summary": os_summary(res),
    }
    if "patch_compliance" in res.rows:
        from .patching import dashboard, missing_patch_rows, status_rows
        d = dashboard(res)
        doc["patching"] = {"status": status_rows(res), "missing_patches": missing_patch_rows(res),
                           "summary": {k: v for k, v in d.items() if k not in ("top_missing", "schedules")}}
        doc["resources"]["patch_compliance"] = doc["patching"]["status"]
    if "ssm_managed_nodes" in res.rows:
        from .ssm import coverage, managed_rows, unmanaged_rows
        doc["ssm"] = {"managed": managed_rows(res), "not_managed": unmanaged_rows(res), "summary": coverage(res)}
        doc["resources"]["ssm_managed_nodes"] = doc["ssm"]["managed"]
    if "patch_compliance" in res.rows:
        from .fixfirst import fix_first_rows
        doc["fix_first"] = fix_first_rows(res)
    if any(k in res.rows for k in ("cost_by_service", "cost_optimization_hub", "compute_optimizer")):
        from .cost import by_service_rows, cost_summary, savings_rows
        doc["cost"] = {"summary": cost_summary(res), "by_service": by_service_rows(res),
                       "recommendations": savings_rows(res)}
    if "patch_schedules" in res.rows and "ec2_instances" in res.rows:
        from .schedule import coverage_rows, coverage_summary
        cov = coverage_rows(res)
        doc["patch_coverage"] = {"instances": cov, "summary": coverage_summary(cov)}
    if ops is not None:
        from .opschecks import check_rows, finding_rows
        doc["operations_checks"] = {"findings": finding_rows(ops[0]), "checks": check_rows(ops[1])}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, default=default, indent=2), encoding="utf-8")
    return path


NOT_RESOURCES = ("software_inventory", "patch_compliance", "patch_details", "ssm_managed_nodes", "cost_by_service",
                 "cost_forecast", "cost_optimization_hub", "compute_optimizer")  # rows about instances

def split_inventory(res: ScanResult) -> ScanResult:
    """The report's view of the scan: sheets in reading order and rows grouped per instance."""
    from dataclasses import replace
    # Sheets grouped by section (patching, compute, network, ...), in reading order within each
    cols = sorted(res.collectors, key=lambda c: _KEY_ORDER.index(c.key) if c.key in _KEY_ORDER else 999)
    rows = dict(res.rows)
    if "software_inventory" in rows:
        rows["software_inventory"] = sorted(
            rows["software_inventory"],
            key=lambda r: ((r.get("InstanceName") or "~").lower(), r.get("InstanceId", ""),
                           str(r.get("Software", "")).lower(), str(r.get("Version", ""))))
    if "patch_details" in rows:
        # one contiguous block per instance (stable sort keeps Missing/Failed first within it)
        rows["patch_details"] = sorted(rows["patch_details"],
                                       key=lambda r: ((r.get("InstanceName") or "~").lower(), r.get("InstanceId", "")))
    if "software_inventory" in rows and "ec2_instances" in rows:
        per: dict[str, int] = {}
        for r in rows["software_inventory"]:
            per[r["InstanceId"]] = per.get(r["InstanceId"], 0) + 1
        rows["ec2_instances"] = [
            {**r, "InstalledSoftware": f"{per[r['InstanceId']]} packages" if per.get(r["InstanceId"])
             else ("Not collected (SSM Inventory)" if r.get("State") == "running" else "")}
            for r in rows["ec2_instances"]]
    return replace(res, collectors=cols, rows=rows)


_STATUS_FILL = {"Non-compliant": "F8CBAD", "Reboot pending": "FFE699", "Compliant": "C6EFCE",
                "Never scanned": "FCE4D6", "Not managed (no SSM agent)": "FCE4D6",
                "Unknown (patch data unreadable)": "EDEDED"}


def _colour_column(ws, header: str, PatternFill, colours: dict) -> None:
    hdr = [c.value for c in ws[DATA_HEADER_ROW]]
    if header not in hdr:
        return
    col = hdr.index(header) + 1
    for r in range(DATA_HEADER_ROW + 1, ws.max_row + 1):
        colour = colours.get(ws.cell(row=r, column=col).value)
        if colour:
            ws.cell(row=r, column=col).fill = PatternFill("solid", fgColor=colour)


def _colour_status(ws, PatternFill) -> None:
    hdr = [c.value for c in ws[DATA_HEADER_ROW]]
    if "PatchStatus" not in hdr:
        return
    col = hdr.index("PatchStatus") + 1
    for r in range(DATA_HEADER_ROW + 1, ws.max_row + 1):
        colour = _STATUS_FILL.get(ws.cell(row=r, column=col).value)
        if colour:
            ws.cell(row=r, column=col).fill = PatternFill("solid", fgColor=colour)


def money(v, cur: str = "USD") -> str:
    if v is None:
        return "n/a"
    return (f"${v:,.2f}" if cur == "USD" else f"{v:,.2f} {cur}")


def write_cost_dashboard(sh, res: ScanResult, Font, head_font, head_fill, link_font) -> None:
    from collections import defaultdict
    from openpyxl.styles import Alignment
    from .cost import COMMITMENT, UNBLENDED_NOTE, by_service_rows, cost_summary, prices, savings_rows
    c = cost_summary(res)
    cur = c["currency"]
    left = Alignment(horizontal="left", vertical="top")
    wrap = Alignment(wrap_text=True, vertical="top")
    banner(sh, res)
    sh.append(("Cost Dashboard",))
    sh.cell(row=sh.max_row, column=1).font = Font(bold=True, size=14)
    note = (f"Costs from AWS Cost Explorer (this account only; {UNBLENDED_NOTE}); savings from Cost Optimization "
            "Hub and Compute Optimizer, plus CloudSitrep's own estimates for what the scan found.")
    if res.partition != "aws":
        note = ("GovCloud: Cost Explorer and Cost Optimization Hub aren't offered here - costs are billed to the "
                "associated commercial account (run CloudSitrep with -s cost there). Savings below come from Compute "
                "Optimizer and CloudSitrep's own estimates.")
    sh.append((note,))
    sh.cell(row=sh.max_row, column=1).font = Font(italic=True, color="666666")
    sh.append(())

    def header(*cols):
        sh.append(cols)
        for i in range(1, len(cols) + 1):
            cell = sh.cell(row=sh.max_row, column=i)
            cell.font, cell.fill = head_font, head_fill

    header("Cost", "Amount", "Notes")
    for label, v, n in (
            (f"Last month ({c['last_month_period']})" if c["last_month_period"] else "Last month", c["last_month"], ""),
            ("This month so far", c["month_to_date"], ""),
            ("This month, forecast", c["forecast_this_month"], "so far + AWS forecast for the rest of the month"),
            ("Next month, AWS forecast", c["forecast_next_month"],
             f"80% range {money(_num(c['next_low']), cur)} - {money(_num(c['next_high']), cur)}"
             if c["next_low"] not in (None, "") else ""),
            ("Savings found (per month)", c["savings"], f"{c['recommendations']} recommendations, "
                                                         f"{c['delete_candidates']} to delete or release"),
            ("Extra with Savings Plans / Reserved Instances", c["savings_commitments"], "needs a 1- or 3-year commitment"),
            ("NEXT MONTH IF EVERY RECOMMENDATION IS DONE", c["next_if_done"],
             f"{c['baseline_basis']} minus the savings found" if c["baseline_basis"] else "no cost baseline"),
            ("... and with the commitments too", c["next_if_done_with_commitments"], "")):
        sh.append((label, money(v, cur), n))
        sh.cell(row=sh.max_row, column=2).alignment = left
        if label.startswith("NEXT MONTH"):
            for i in (1, 2):
                sh.cell(row=sh.max_row, column=i).font = Font(bold=True, color="375623")
    if c["last_month"] is None:
        sh.append(("", "", "No billing data in this run: needs ce:GetCostAndUsage in the commercial (billing) account."))
    sh.append(())
    groups = defaultdict(lambda: [0, 0.0])
    for r in savings_rows(res):
        groups[r["Action"]][0] += 1
        groups[r["Action"]][1] += r["MonthlySavings"]
    header("Savings by action", "Per month", "Resources")
    for action, (n, v) in sorted(groups.items(), key=lambda kv: (kv[0] in COMMITMENT, -kv[1][1])):
        sh.append((action, money(round(v, 2), cur), n))
        sh.cell(row=sh.max_row, column=2).alignment = left
        sh.cell(row=sh.max_row, column=3).alignment = left
    if not groups:
        sh.append(("No recommendations - see the notes below for what was available.",))
    sh.append(("", "All recommendations ->"))
    internal_link(sh.cell(row=sh.max_row, column=2), "Savings Recommendations")
    sh.cell(row=sh.max_row, column=2).font = link_font
    sh.append(())
    svc = by_service_rows(res)
    if svc:
        header("Top services (last month)", "Last month", "Share", "This month so far")
        for r in svc[:12]:
            sh.append((r["Service"], money(r["LastMonth"], cur), r["ShareOfLastMonth"], money(r["MonthToDate"], cur)))
            for i in (2, 3, 4):
                sh.cell(row=sh.max_row, column=i).alignment = left
        sh.append(())
    notes = [e for e in res.errors if e.get("Collector") in ("cost_by_service", "cost_forecast", "cost_optimization_hub",
                                                             "compute_optimizer")]
    sh.append(("How these numbers were made",))
    sh.cell(row=sh.max_row, column=1).font = Font(bold=True)
    for line in (["AWS estimates come from Cost Optimization Hub and Compute Optimizer and are used whenever AWS has "
                  "one for a resource; each resource is counted once.",
                  f"CloudSitrep estimates use list prices for {prices()['region']} ({prices()['as_of']}): other "
                  "regions, GovCloud and discounts change the real figure.",
                  "Cost Explorer bills $0.01 per API request; a run makes four."]
                 + sorted({f"{e.get('Collector')}: {str(e.get('Message'))[:220]}" for e in notes})):
        sh.append((line,))
        sh.cell(row=sh.max_row, column=1).alignment = wrap
        sh.merge_cells(start_row=sh.max_row, start_column=1, end_row=sh.max_row, end_column=4)
        sh.row_dimensions[sh.max_row].height = 30
    for letter, width in zip("ABCD", (52, 18, 60, 18)):
        sh.column_dimensions[letter].width = width
    sh.sheet_view.showGridLines = False


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def write_patch_dashboard(sh, res: ScanResult, Font, head_font, head_fill, link_font, sheet_for) -> None:
    from openpyxl.styles import Alignment, PatternFill
    from .patching import PATCH_SLA_DAYS, SCAN_STALE_DAYS, dashboard
    d = dashboard(res)
    left = Alignment(horizontal="left")
    banner(sh, res)
    sh.append(("Patch Dashboard",))
    sh.cell(row=sh.max_row, column=1).font = Font(bold=True, size=14)
    sh.append((f"From AWS Systems Manager Patch Manager. Scope: running EC2 instances and SSM-managed servers "
               f"({d['in_scope']}). A scan older than {SCAN_STALE_DAYS} days counts as out of date.",))
    sh.cell(row=sh.max_row, column=1).font = Font(italic=True, color="666666")
    sh.append(())
    first_data = sh.max_row + 1

    def header(*cols):
        sh.append(cols)
        for c in range(1, len(cols) + 1):
            cell = sh.cell(row=sh.max_row, column=c)
            cell.font, cell.fill = head_font, head_fill

    header("Fleet status", "Instances", "Share")
    for status, n in d["status"]:
        sh.append((status, n, f"{round(100 * n / d['in_scope'])}%" if d["in_scope"] else ""))
        colour = _STATUS_FILL.get(status)
        if colour and n:
            sh.cell(row=sh.max_row, column=1).fill = PatternFill("solid", fgColor=colour)
        sh.cell(row=sh.max_row, column=2).alignment = left
    if "patch_compliance" in sheet_for:
        sh.append(("", "Per-instance list ->"))
        internal_link(sh.cell(row=sh.max_row, column=2), sheet_for["patch_compliance"])
        sh.cell(row=sh.max_row, column=2).font = link_font
    sh.append(())

    header("Key figures", "Value")
    pct = "n/a (nothing scanned)" if d["compliance_pct"] is None else f"{d['compliance_pct']}% of {d['scanned']} scanned"
    for label, value in (("Compliance rate (AWS definition: reboot-pending and rejected count as non-compliant)", pct),
                         ("Critical patches missing", d["critical"]),
                         ("Security patches missing", d["security"]), ("All missing patches", d["missing"]),
                         ("Failed patch installs", d["failed"]), ("Instances needing a reboot", d["reboot"]),
                         ("Instances with a rejected patch installed", d["rejected"]),
                         (f"Scans older than {SCAN_STALE_DAYS} days", d["stale"]),
                         ("SSM agent offline", d["agent_offline"]),
                         ("Missing patches that fix known-exploited CVEs (CISA KEV)", d["kev_patches"]),
                         ("Instances missing known-exploited fixes", d["kev_instances"]),
                         (f"Instances with a critical/security patch missing over {PATCH_SLA_DAYS} days",
                          d["overdue_instances"]),
                         ("Patching schedules found", len(d["schedules"]))):
        sh.append((label, value))
        sh.cell(row=sh.max_row, column=2).alignment = left
    sh.append(())

    def breakdown(title, rows):
        if not rows:
            return
        cols = ("Instances", "Compliant", "Non-compliant", "Never scanned", "Not managed", "Critical missing",
                "Compliance %")
        header(title, *cols)
        for r in rows:
            sh.append([r["Group"]] + [r[c] for c in cols])
        sh.append(())

    breakdown("By operating system", d["by_os"])
    breakdown("By region", d["by_region"])
    if any(r["Group"] != "(unknown)" for r in d["by_group"]):
        breakdown("By patch group", d["by_group"])
    if d["top_missing"]:
        header("Most widespread missing patches", "Instances", "Severity", "KB / ID")
        for r in d["top_missing"]:
            sh.append((r["Title"], r["Instances"], r["Severity"], r["KBId"]))
        sh.append(("", "All missing patches ->"))
        internal_link(sh.cell(row=sh.max_row, column=2), "Missing Patches")
        sh.cell(row=sh.max_row, column=2).font = link_font
    elif not d["has_details"]:
        sh.append(("Missing-patch titles need the patch_details collector (included by default).",))
    for row in sh.iter_rows(min_row=first_data):
        for c in row[1:]:
            if isinstance(c.value, (int, float)):
                c.alignment = left
    sh.column_dimensions["A"].width = 60
    for letter in "BCDEFGH":
        sh.column_dimensions[letter].width = 16
    sh.sheet_view.showGridLines = False


def software_summary(res: ScanResult) -> list[dict]:
    """Distinct software name/version/publisher with the number of instances it is installed on."""
    groups: dict[tuple, set] = {}
    for r in res.rows.get("software_inventory", []):
        key = (r.get("Software", ""), r.get("Version", ""), r.get("Publisher", ""))
        groups.setdefault(key, set()).add(r.get("InstanceId", ""))
    out = []
    for (name, ver, pub), ids in sorted(groups.items(), key=lambda kv: (kv[0][0].lower(), kv[0][1])):
        ids_sorted = sorted(ids)
        out.append({"Software": name, "Version": ver, "Publisher": pub, "Instances": len(ids_sorted),
                    "InstanceIds": ", ".join(ids_sorted[:25]) + (" ..." if len(ids_sorted) > 25 else "")})
    return out


def _clock() -> float:
    import time
    return time.monotonic()


def _progress(msg: str, detail: bool = False) -> None:
    """Progress on stderr while the reports are written (big accounts take a while). Quiet with -q."""
    import sys
    if os.environ.get("CLOUDSITREP_QUIET") == "1" or (detail and not msg.strip()):
        return
    print(msg, file=sys.stderr, flush=True)


def write_all(res: ScanResult, out_dir: Path, formats: list[str], account_name: str = "") -> list[Path]:
    base = base_name(res, account_name)
    from .opschecks import run_ops_checks
    from .patching import enrich
    enrich(res)                     # known-exploited CVEs on missing patches
    ops = run_ops_checks(res)
    res.extras["ops"] = ops          # for the export data saved after the reports
    summary = sitrep_summary(res, ops)
    res.extras["summary"] = summary
    from . import history
    status = []
    if "patch_compliance" in res.rows:
        from .patching import status_rows
        status = status_rows(res)
    res.extras["changes"] = history.changes(res, ops[0], status, summary, checks=ops[1])
    res.extras["trend"] = history.trend(res)
    from .tickets import enrich_findings
    enrich_findings(res, ops[0])       # finding IDs, first seen, due dates, fix commands
    inv = split_inventory(res)
    written = []
    captured: dict = {}
    want_html = "html" in formats
    rows_total = sum(len(v) for v in res.rows.values())
    for fmt in sorted(formats, key=lambda f: f != "xlsx"):        # the HTML is built from the workbook
        t0 = _clock()
        if fmt == "xlsx":
            _progress(f"Writing the Excel report ({rows_total:,} rows)...")
            written.append(write_xlsx(inv, _unique(out_dir / f"{base}.xlsx"), account_name, ops,
                                      capture=captured if want_html else None))
        elif fmt == "html":
            from .htmlreport import write_html
            _progress("Writing the HTML report...")
            if "sheets" not in captured:     # html without xlsx: build the workbook in a scratch folder
                import shutil
                import tempfile
                tmp = Path(tempfile.mkdtemp(prefix=".cloudsitrep-html-", dir=out_dir))
                try:
                    write_xlsx(inv, tmp / "report.xlsx", account_name, ops, capture=captured)
                finally:
                    shutil.rmtree(tmp, ignore_errors=True)
            written.append(write_html(inv, _unique(out_dir / f"{base}.html"), account_name, ops,
                                      sheets=captured["sheets"]))
        elif fmt == "csv":
            _progress("Writing CSV...")
            written.append(write_csv(inv, _unique(out_dir / f"{base} CSV"), ops))
        elif fmt == "json":
            _progress("Writing JSON...")
            written.append(write_json(inv, _unique(out_dir / f"{base}.json"), ops))
        else:
            raise ValueError(f"unknown format {fmt!r}; choose from {', '.join(FORMATS)}")
        _progress(f"  done in {_clock() - t0:.0f}s", detail=True)
    if ops[0]:
        from .tickets import fix_command_rows, write_fix_commands_txt, write_ticket_csvs
        fixes = fix_command_rows(ops[0])
        if fixes:
            written.append(write_fix_commands_txt(fixes, _unique(out_dir / f"{base} - Fix Commands.txt"),
                                                  report_title(res, account_name) + " - Fix Commands"))
        tdir = _unique(out_dir / f"{base} Tickets")
        write_ticket_csvs(res, ops[0], tdir, base)
        written.append(tdir)
    if res.errors:  # kept out of the report itself; written as its own workbook
        written.append(write_errors_xlsx(res, _unique(out_dir / f"{base} - Scan Errors.xlsx"), account_name))
    history.save(res, ops[0], status, summary)   # only after the reports were written
    for p in written:
        owner_only(p)
    return written


def owner_only(path: Path) -> None:
    """Reports describe the environment: owner read/write only (folders 700, files 600), however
    CloudSitrep was started (zip, run.sh, pip install, --no-zip)."""
    path = Path(path)
    try:
        if path.is_dir():
            os.chmod(path, 0o700)
            for f in path.rglob("*"):
                os.chmod(f, 0o700 if f.is_dir() else 0o600)
        elif path.exists():
            os.chmod(path, 0o600)
    except OSError:
        pass   # e.g. a filesystem without POSIX permissions


def sitrep_summary(res: ScanResult, ops) -> dict:
    """The handful of numbers the briefing compares from run to run."""
    from .runner import scan_status
    findings, _ = ops
    out = {"status": scan_status(res), "accounts": len(res.accounts or [res.account]),
           "high": sum(f.severity == "High" for f in findings),
           "medium": sum(f.severity == "Medium" for f in findings),
           "low": sum(f.severity == "Low" for f in findings)}
    if "patch_compliance" in res.rows:
        from .patching import dashboard
        d = dashboard(res)
        out.update({"in_scope": d["in_scope"], "compliance_pct": d["compliance_pct"], "critical": d["critical"],
                    "kev_instances": d["kev_instances"], "overdue_instances": d["overdue_instances"],
                    "not_managed": dict(d["status"])["Not managed (no SSM agent)"]})
    if "patch_schedules" in res.rows and "ec2_instances" in res.rows:
        from .schedule import coverage_rows, coverage_summary
        out["unscheduled_gap"] = coverage_summary(coverage_rows(res))["gap"]
    if any(k in res.rows for k in ("cost_by_service", "cost_optimization_hub", "compute_optimizer")):
        from .cost import cost_summary
        c = cost_summary(res)
        out.update({"cost_last_month": c["last_month"], "cost_forecast_next": c["forecast_next_month"],
                    "cost_savings": c["savings"], "cost_next_if_done": c["next_if_done"]})
    return out


BRIEFING_ROWS = (
    ("status", "Scan status"), ("accounts", "Accounts"), ("in_scope", "Instances in patch scope"),
    ("compliance_pct", "Patch compliance (% of scanned)"), ("critical", "Critical patches missing"),
    ("kev_instances", "Instances missing known-exploited fixes (CISA KEV)"),
    ("overdue_instances", "Instances with overdue patches"),
    ("unscheduled_gap", "Instances missing patches that no schedule installs"),
    ("not_managed", "Instances not managed by SSM"),
    ("cost_last_month", "AWS cost last month"), ("cost_forecast_next", "AWS forecast for next month"),
    ("cost_savings", "Savings found (per month)"), ("cost_next_if_done", "Next month if every recommendation is done"),
    ("high", "High findings"), ("medium", "Medium findings"), ("low", "Low findings"))


def write_briefing(sh, res: ScanResult, ops, account_name, Font, head_font, head_fill, link_font) -> None:
    """One printable page: bottom line, key figures against the last sitrep, top actions."""
    from openpyxl.styles import Alignment
    from .kev import as_of as kev_as_of
    from .marking import handling_note
    from .opschecks import CATEGORY_ORDER
    findings, _ = ops
    now = res.extras.get("summary") or sitrep_summary(res, ops)
    chg = res.extras.get("changes")
    prev = (chg or {}).get("summary_prev") or {}
    wrap = Alignment(wrap_text=True, vertical="top")
    left = Alignment(horizontal="left", vertical="top")
    banner(sh, res)
    sh.append((f"{report_title(res, account_name)} - Briefing",))
    sh.cell(row=sh.max_row, column=1).font = Font(bold=True, size=14)
    sh.append((f"Generated {res.started.astimezone(timezone.utc).strftime('%d %b %Y %H:%M')} UTC - partition "
               f"{res.partition}, {len(res.regions)} region(s), FIPS endpoints {'on' if res.fips else 'off'}",))
    sh.cell(row=sh.max_row, column=1).font = Font(italic=True, color="666666")
    sh.append(())

    # Bottom line up front
    parts = []
    if now.get("compliance_pct") is not None:
        parts.append(f"Patching {now['compliance_pct']}% compliant")
    if now.get("kev_instances"):
        parts.append(f"{now['kev_instances']} instance(s) missing fixes for actively exploited CVEs")
    if now.get("not_managed"):
        parts.append(f"{now['not_managed']} instance(s) invisible to Patch Manager")
    parts.append(f"{now['high']} High finding(s)")
    if now["status"] != "Complete":
        parts.append(f"scan {now['status'].upper()} - see Scan Errors")
    sh.append(("BOTTOM LINE",))
    sh.cell(row=sh.max_row, column=1).font = Font(bold=True)
    sh.append(("; ".join(parts) + ".",))
    sh.cell(row=sh.max_row, column=1).font = Font(bold=True, size=12, color="C00000" if now["high"] else "375623")
    sh.cell(row=sh.max_row, column=1).alignment = wrap
    sh.merge_cells(start_row=sh.max_row, start_column=1, end_row=sh.max_row, end_column=4)
    sh.row_dimensions[sh.max_row].height = 34
    sh.append(())

    def header(*cols):
        sh.append(cols)
        for c in range(1, len(cols) + 1):
            cell = sh.cell(row=sh.max_row, column=c)
            cell.font, cell.fill = head_font, head_fill

    # Fix these first: the instances to patch first, and why (exploited CVEs x exposure x age)
    ff = res.extras.get("fix_first")
    if ff is None:
        from .fixfirst import fix_first_rows
        ff = fix_first_rows(res)
    from .fixfirst import unranked_note
    if not ff and unranked_note(res):
        sh.append(("FIX FIRST: " + unranked_note(res),))
        sh.cell(row=sh.max_row, column=1).font = Font(bold=True, color="C00000")
        sh.append(())
    if ff:
        header(f"Fix these {min(5, len(ff))} first", "Score", "Account", "Why")
        for r in ff[:5]:
            sh.append((f"{r['Rank']}. {r['Name'] or r['InstanceId']} ({r['InstanceId']})", r["Score"],
                       r["Account"], r["Why"]))
            a = sh.cell(row=sh.max_row, column=1)
            if "Fix First" in sh.parent.sheetnames:
                internal_link(a, "Fix First", r["Rank"] + DATA_HEADER_ROW)
                a.font = link_font
            for c in (1, 2, 3):
                sh.cell(row=sh.max_row, column=c).alignment = left
            sh.cell(row=sh.max_row, column=4).alignment = wrap
        if unranked_note(res):
            sh.append(("Also: " + unranked_note(res),))
            sh.cell(row=sh.max_row, column=1).font = Font(italic=True, color="C00000")
        sh.append(("", f"All {len(ff)} ranked ->" if len(ff) > 5 else "Ranking ->"))
        if "Fix First" in sh.parent.sheetnames:
            internal_link(sh.cell(row=sh.max_row, column=2), "Fix First")
            sh.cell(row=sh.max_row, column=2).font = link_font
        sh.append(())

    have_prev = bool(prev)
    header("Key figure", "Now", "Last sitrep" if have_prev else "", "Change" if have_prev else "")
    for key, label in BRIEFING_ROWS:
        if key not in now:
            continue
        v, p = now.get(key), prev.get(key)
        delta = ""
        if have_prev and isinstance(v, (int, float)) and isinstance(p, (int, float)) and v != p:
            delta = f"{v - p:+}"
        fmt = (lambda x: f"{x}%") if key == "compliance_pct" else (lambda x: money(x)) if key.startswith("cost_") \
            else (lambda x: x)
        shown = "n/a" if v is None else fmt(v)
        before = "" if not have_prev or p is None else fmt(p)
        if key.startswith("cost_") and delta:
            delta = f"{'+' if v - p > 0 else '-'}{money(abs(round(v - p, 2)))}"
        sh.append((label, shown, before, delta))
        for c in (2, 3, 4):
            sh.cell(row=sh.max_row, column=c).alignment = left
    trend = [t for t in res.extras.get("trend") or [] if t.get("compliance_pct") is not None]
    if trend:
        line = " -> ".join(f"{t['taken'][5:10]} {t['compliance_pct']}%" for t in trend)
        sh.append(("Patch compliance trend", f"{line} -> now {now.get('compliance_pct')}%"))
    sh.append(())

    # Top actions: High findings grouped by check (patching first), topped up with Medium
    header("Top actions", "Resources", "Severity", "Suggested action")
    groups: dict = {}
    for f in findings:
        g = groups.setdefault((f.severity, f.category, f.check), {"n": 0, "action": f.action})
        g["n"] += 1
    sev = {"High": 0, "Medium": 1, "Low": 2}
    ranked = sorted(groups.items(), key=lambda kv: (sev.get(kv[0][0], 9), CATEGORY_ORDER.index(kv[0][1])
                                                     if kv[0][1] in CATEGORY_ORDER else 9, -kv[1]["n"]))
    shown = [kv for kv in ranked if kv[0][0] in ("High", "Medium")][:10]
    for (severity, _, check_name), g in shown:
        sh.append((check_name, g["n"], severity, g["action"]))
        for c in (1, 2, 3):
            sh.cell(row=sh.max_row, column=c).alignment = left
        sh.cell(row=sh.max_row, column=4).alignment = wrap
    if not shown:
        sh.append(("No High or Medium findings.",))
    sh.append(("", "All findings ->"))
    internal_link(sh.cell(row=sh.max_row, column=2), "Operations Checks")
    sh.cell(row=sh.max_row, column=2).font = link_font
    sh.append(())

    # Changes since the last sitrep
    sh.append(("Since the last sitrep",))
    sh.cell(row=sh.max_row, column=1).font = Font(bold=True)
    if chg is None:
        sh.append(("History is off for this run (--no-history).",))
    elif chg["first_run"]:
        sh.append(("First sitrep for these accounts: changes and patch aging start from the next run.",))
    else:
        new_high = sum(f.severity == "High" for f in chg["new"])
        sh.append((f"Previous sitrep {chg['previous_taken'][:10]}: {len(chg['new'])} new findings ({new_high} High), "
                   f"{len(chg['resolved'])} resolved, {len(chg['status'])} instance(s) changed patch status"
                   + (f"; {len(chg['not_rechecked'])} not re-checked (data unreadable this run)"
                      if chg.get("not_rechecked") else "") + ".",))
        sh.append(("", "Details ->"))
        internal_link(sh.cell(row=sh.max_row, column=2), "Changes")
        sh.cell(row=sh.max_row, column=2).font = link_font
    sh.append(())
    note = handling_note(res.marking)
    sh.append((f"Known-exploited CVE data: CISA KEV {kev_as_of()}." + (f" {note}" if note else ""),))
    sh.cell(row=sh.max_row, column=1).font = Font(italic=True, color="666666", size=9)
    sh.column_dimensions["A"].width = 52
    sh.column_dimensions["B"].width = 14
    sh.column_dimensions["C"].width = 14
    sh.column_dimensions["D"].width = 70
    sh.sheet_view.showGridLines = False
    sh.page_setup.orientation = "portrait"
    sh.page_setup.fitToWidth = 1
    sh.page_setup.fitToHeight = 1
    sh.sheet_properties.pageSetUpPr.fitToPage = True


def write_changes(sh, res: ScanResult, Font, head_font, head_fill) -> None:
    chg = res.extras["changes"]
    banner(sh, res)
    sh.append(("Changes since the last sitrep",))
    sh.cell(row=sh.max_row, column=1).font = Font(bold=True, size=14)
    if chg["first_run"]:
        sh.append(("This is the first sitrep for these accounts; the next run will list what changed.",))
        return
    sh.append((f"Compared with the sitrep of {chg['previous_taken'][:10]}.",))
    sh.cell(row=sh.max_row, column=1).font = Font(italic=True, color="666666")

    def table(title, cols, rows):
        sh.append(())
        sh.append((f"{title} ({len(rows)})",))
        sh.cell(row=sh.max_row, column=1).font = Font(bold=True)
        sh.append(cols)
        for c in range(1, len(cols) + 1):
            cell = sh.cell(row=sh.max_row, column=c)
            cell.font, cell.fill = head_font, head_fill
        for r in rows:
            sh.append([_cell(x) for x in r])
        if not rows:
            sh.append(("None",))

    table("New findings", ("Severity", "Check", "Resource", "Name", "Account", "Region", "Detail"),
          [(f.severity, f.check, f.resource, f.name, f.account, f.region, f.detail) for f in chg["new"]])
    table("Resolved findings", ("Severity", "Check", "Resource", "Name", "Account", "Region", "Was"),
          [(f["severity"], f["check"], f["resource"], f.get("name", ""), f.get("account", ""), f["region"],
            f.get("detail", "")) for f in chg["resolved"]])
    if chg.get("not_rechecked"):
        table("Not re-checked this run - data unreadable, carried forward (not resolved)",
              ("Severity", "Check", "Resource", "Name", "Account", "Region", "Last seen"),
              [(f["severity"], f["check"], f["resource"], f.get("name", ""), f.get("account", ""), f["region"],
                f.get("detail", "")) for f in chg["not_rechecked"]])
    carried = (res.extras.get("history") or {}).get("carried_patches")
    if carried:
        sh.append(())
        sh.append((f"{carried} missing patch(es) on instances whose patch data couldn't be read this run keep "
                   "their first-seen dates, so patch aging does not restart.",))
        sh.cell(row=sh.max_row, column=1).font = Font(italic=True, color="666666")
    table("Patch status changes", ("InstanceId", "Name", "Account", "Region", "Was", "Now"),
          [(r["InstanceId"], r["Name"], r["Account"], r["Region"], r["Was"], r["Now"]) for r in chg["status"]])
    for letter, width in zip("ABCDEFG", (12, 46, 24, 22, 14, 15, 60)):
        sh.column_dimensions[letter].width = width
