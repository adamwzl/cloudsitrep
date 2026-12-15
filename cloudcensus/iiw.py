"""FedRAMP Integrated Inventory Workbook (IIW; SSP Appendix M / former Attachment 13).

Two ways to produce it:
  * write_iiw(..., template=None)  -> a workbook with the standard IIW columns.
  * write_iiw(..., template=path)  -> fills YOUR copy of the official FedRAMP template:
    finds the header row (the one containing "UNIQUE ASSET IDENTIFIER"), matches each
    column by its header text, and writes rows beneath it. Columns this tool can't know
    (e.g. "In Latest Scan", "Diagram Label") are left blank for you to complete.

Columns the scan cannot know are filled from resource tags when present
(case-insensitive): Function/Role, Owner/SystemOwner, ApplicationOwner/AppOwner,
BaselineConfiguration, AuthenticatedScan, InLatestScan, PatchLevel, DiagramLabel.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Callable

from .runner import ScanResult

IIW_COLUMNS = [
    "UNIQUE ASSET IDENTIFIER", "IPv4 or IPv6 Address", "Physical/Virtual", "Public", "DNS Name or URL",
    "NetBIOS Name", "MAC Address", "Authenticated Scan", "Baseline Configuration Name",
    "OS Name and Version", "Location", "Asset Type", "Hardware Make/Model", "In Latest Scan",
    "Software/Database Vendor", "Software/Database Name & Version", "Patch Level", "Function",
    "Comments", "Serial No. /Asset Tag", "VLAN/Network ID", "System Administrator/Owner",
    "Application Administrator/Owner",
]

# Template header -> our field. Matched on the header with everything but letters/digits removed.
_HEADER_RULES: list[tuple[Callable[[str], bool], str]] = [
    (lambda h: h.startswith("uniqueassetidentifier"), "UNIQUE ASSET IDENTIFIER"),
    (lambda h: h.startswith("ipv4") or h.startswith("ipaddress"), "IPv4 or IPv6 Address"),
    (lambda h: h in ("physicalvirtual", "virtual", "isvirtual"), "Physical/Virtual"),
    (lambda h: h in ("public", "ispublic"), "Public"),
    (lambda h: h.startswith("dnsname"), "DNS Name or URL"),
    (lambda h: h.startswith("netbios"), "NetBIOS Name"),
    (lambda h: h.startswith("macaddress"), "MAC Address"),
    (lambda h: h.startswith("authenticatedscan"), "Authenticated Scan"),
    (lambda h: h.startswith("baselineconfiguration"), "Baseline Configuration Name"),
    (lambda h: h.startswith("osname"), "OS Name and Version"),
    (lambda h: h == "location", "Location"),
    (lambda h: h == "assettype", "Asset Type"),
    (lambda h: h.startswith("hardwaremake"), "Hardware Make/Model"),
    (lambda h: h.startswith("inlatestscan"), "In Latest Scan"),
    (lambda h: h.startswith("softwaredatabasevendor"), "Software/Database Vendor"),
    (lambda h: h.startswith("softwaredatabasename"), "Software/Database Name & Version"),
    (lambda h: h.startswith("patchlevel"), "Patch Level"),
    (lambda h: h == "function", "Function"),
    (lambda h: h == "comments", "Comments"),
    (lambda h: h.startswith("serial"), "Serial No. /Asset Tag"),
    (lambda h: h.startswith("vlan"), "VLAN/Network ID"),
    (lambda h: h.startswith("systemadministrator"), "System Administrator/Owner"),
    (lambda h: h.startswith("applicationadministrator"), "Application Administrator/Owner"),
    (lambda h: h.startswith("diagramlabel"), "Diagram Label"),
    (lambda h: h.startswith("endoflife") or h == "eol", "End-of-Life"),
]

_TAGS = {
    "Function": ("function", "role", "purpose"),
    "System Administrator/Owner": ("owner", "systemowner", "systemadministrator", "sysadmin", "admin"),
    "Application Administrator/Owner": ("applicationowner", "appowner", "applicationadministrator",
                                        "appadmin"),
    "Baseline Configuration Name": ("baselineconfiguration", "baselineconfig", "baseline"),
    "Authenticated Scan": ("authenticatedscan",),
    "In Latest Scan": ("inlatestscan",),
    "Patch Level": ("patchlevel",),
    "Diagram Label": ("diagramlabel",),
}

PARTITION_LABEL = {"aws": "AWS", "aws-us-gov": "AWS GovCloud (US)", "aws-cn": "AWS China"}

DB_VENDOR = [("aurora-postgresql", "PostgreSQL Global Development Group"), ("aurora-mysql", "Oracle (MySQL)"),
             ("aurora", "Oracle (MySQL)"), ("postgres", "PostgreSQL Global Development Group"),
             ("mysql", "Oracle (MySQL)"), ("mariadb", "MariaDB Foundation"), ("oracle", "Oracle"),
             ("sqlserver", "Microsoft"), ("db2", "IBM")]


def _norm(text) -> str:
    return re.sub(r"[^a-z0-9]", "", str(text or "").lower())


def _yn(value) -> str:
    return "Yes" if value is True or str(value).lower() in ("true", "yes", "internet-facing") else "No"


def _tag(row: dict, field: str) -> str:
    tags = {_norm(k): v for k, v in (row.get("_tags") or {}).items()}
    for key in _TAGS.get(field, ()):
        if tags.get(key):
            return str(tags[key])
    return ""


def _location(res: ScanResult, region: str, az: str = "") -> str:
    where = az or region
    return f"{PARTITION_LABEL.get(res.partition, res.partition)} {where}".strip()


def _common(res: ScanResult, row: dict, **fields) -> dict:
    out = {"Physical/Virtual": "Virtual"}
    for field in _TAGS:
        out[field] = _tag(row, field)
    out.update({k: v for k, v in fields.items() if v not in (None, "")})
    if not out.get("Function"):
        out["Function"] = row.get("Name", "")
    return out


def _os_text(row: dict) -> str:
    name, ver = row.get("OS", ""), str(row.get("OSVersion", "") or "")
    if not name or name.startswith("Unknown"):
        return row.get("Platform", "")
    return name if not ver or ver in name else f"{name} ({ver})"


def _vendor(engine: str) -> str:
    e = (engine or "").lower()
    return next((v for k, v in DB_VENDOR if e.startswith(k)), engine or "")


def build_rows(res: ScanResult) -> list[dict]:
    rows: list[dict] = []
    R = res.rows
    patches = {p["InstanceId"]: p for p in R.get("patch_compliance", [])}

    def patch_level(iid: str) -> str:
        p = patches.get(iid)
        if not p:
            return ""
        if not p.get("LastOperation"):
            return p.get("PatchStatus", "")
        end = p.get("LastOperationEnd")
        when = end.strftime("%Y-%m-%d") if hasattr(end, "strftime") else str(end or "")[:10]
        return (f"{p.get('PatchStatus')}: {p.get('MissingCount', 0)} missing, {p.get('FailedCount', 0)} failed "
                f"(Patch Manager {str(p.get('LastOperation')).lower()} {when})")

    for r in R.get("ec2_instances", []):
        ips = ", ".join(x for x in (r.get("PrivateIp"), r.get("PublicIp"), r.get("Ipv6")) if x)
        dns = ", ".join(x for x in (r.get("PrivateDnsName"), r.get("PublicDnsName")) if x)
        rows.append(_common(
            res, r,
            **{"UNIQUE ASSET IDENTIFIER": r.get("InstanceId"), "IPv4 or IPv6 Address": ips,
               "Public": _yn(bool(r.get("PublicIp"))), "DNS Name or URL": dns,
               "MAC Address": r.get("MacAddress"),
               "Baseline Configuration Name": _tag(r, "Baseline Configuration Name")
               or f"{r.get('ImageId', '')} {('(' + r['OSDetail'] + ')') if r.get('OSDetail') else ''}".strip(),
               "OS Name and Version": _os_text(r),
               "Location": _location(res, r.get("Region", ""), r.get("AvailabilityZone", "")),
               "Asset Type": "AWS EC2 Instance", "Hardware Make/Model": f"AWS EC2 {r.get('InstanceType', '')}",
               "Comments": "; ".join(x for x in (
                   f"State: {r.get('State')}", f"OS source: {r.get('OSSource')}" if r.get("OSSource") else "",
                   f"OS support: {r.get('OSSupport')}" if r.get("OSSupport") else "",
                   f"SSM: {r.get('SSMAgent')}" if r.get("SSMAgent") else "") if x),
               "Serial No. /Asset Tag": r.get("InstanceId"),
               "Patch Level": _tag(r, "Patch Level") or patch_level(r.get("InstanceId", "")),
               "VLAN/Network ID": " / ".join(x for x in (r.get("VpcId"), r.get("SubnetId")) if x),
               "End-of-Life": r.get("OSSupport", "")}))

    for r in R.get("rds_instances", []):
        rows.append(_common(
            res, r,
            **{"UNIQUE ASSET IDENTIFIER": r.get("_arn") or r.get("DBInstanceIdentifier"),
               "Public": _yn(r.get("PubliclyAccessible")),
               "DNS Name or URL": f"{r.get('Endpoint')}:{r.get('Port')}" if r.get("Endpoint") else "",
               "Location": _location(res, r.get("Region", "")), "Asset Type": "AWS RDS DB Instance",
               "Hardware Make/Model": f"AWS RDS {r.get('InstanceClass', '')}",
               "Software/Database Vendor": _vendor(r.get("Engine")),
               "Software/Database Name & Version": f"{r.get('Engine', '')} {r.get('EngineVersion', '')}".strip(),
               "Patch Level": _tag(r, "Patch Level") or r.get("EngineVersion"),
               "Function": _tag(r, "Function") or r.get("DBInstanceIdentifier"),
               "Comments": f"Multi-AZ: {r.get('MultiAZ')}; Encrypted: {r.get('StorageEncrypted')}",
               "Serial No. /Asset Tag": r.get("DBInstanceIdentifier"), "VLAN/Network ID": r.get("VpcId")}))

    public_dbs = {d.get("ClusterIdentifier") for d in R.get("rds_instances", [])
                  if d.get("ClusterIdentifier") and _yn(d.get("PubliclyAccessible")) == "Yes"}
    for r in R.get("rds_clusters", []):
        rows.append(_common(
            res, r,
            **{"UNIQUE ASSET IDENTIFIER": r.get("DBClusterIdentifier"),
               "Public": "Yes" if r.get("DBClusterIdentifier") in public_dbs else "No",
               "DNS Name or URL": r.get("Endpoint"), "Location": _location(res, r.get("Region", "")),
               "Asset Type": "AWS RDS Cluster", "Software/Database Vendor": _vendor(r.get("Engine")),
               "Software/Database Name & Version": f"{r.get('Engine', '')} {r.get('EngineVersion', '')}".strip(),
               "Patch Level": r.get("EngineVersion"), "Function": r.get("DBClusterIdentifier"),
               "Comments": f"Members: {r.get('Members', '')}"}))

    for r in R.get("load_balancers", []):
        rows.append(_common(
            res, r,
            **{"UNIQUE ASSET IDENTIFIER": r.get("_arn") or r.get("Name"),
               "Public": _yn(r.get("Scheme") == "internet-facing"), "DNS Name or URL": r.get("DNSName"),
               "Location": _location(res, r.get("Region", "")),
               "Asset Type": f"AWS Elastic Load Balancer ({r.get('Type', '')})",
               "Software/Database Vendor": "Amazon Web Services",
               "Software/Database Name & Version": "Elastic Load Balancing",
               "Function": r.get("Name"), "Comments": f"Listeners: {r.get('Listeners', '')}",
               "VLAN/Network ID": r.get("VpcId")}))

    for r in R.get("lambda_functions", []):
        rows.append(_common(
            res, r,
            **{"UNIQUE ASSET IDENTIFIER": r.get("_arn") or r.get("FunctionName"),
               "Public": "Yes" if "NONE" in str(r.get("FunctionUrlAuth", "")).split(", ") else "No",
               "Location": _location(res, r.get("Region", "")), "Asset Type": "AWS Lambda Function",
               "Software/Database Vendor": "Amazon Web Services",
               "Software/Database Name & Version": f"AWS Lambda {r.get('Runtime', '')}".strip(),
               "Function": r.get("Description") or r.get("FunctionName"),
               "VLAN/Network ID": r.get("VpcId")}))

    for r in R.get("eks_clusters", []):
        rows.append(_common(
            res, r,
            **{"UNIQUE ASSET IDENTIFIER": r.get("_arn") or r.get("ClusterName"),
               "Public": _yn(r.get("PublicEndpoint")), "DNS Name or URL": r.get("Endpoint"),
               "Location": _location(res, r.get("Region", "")), "Asset Type": "AWS EKS Cluster",
               "Software/Database Vendor": "Amazon Web Services (EKS)",
               "Software/Database Name & Version": f"Kubernetes {r.get('Version', '')}",
               "Patch Level": r.get("PlatformVersion"), "Function": r.get("ClusterName"),
               "VLAN/Network ID": r.get("VpcId")}))

    for r in R.get("opensearch_domains", []):
        eng = str(r.get("EngineVersion", "")).replace("_", " ")
        rows.append(_common(
            res, r,
            **{"UNIQUE ASSET IDENTIFIER": r.get("_arn") or r.get("DomainName"),
               "Public": _yn(r.get("VpcId") == "(public)"), "DNS Name or URL": r.get("Endpoint"),
               "Location": _location(res, r.get("Region", "")), "Asset Type": "AWS OpenSearch Domain",
               "Hardware Make/Model": f"{r.get('InstanceType', '')} x{r.get('InstanceCount', '')}",
               "Software/Database Vendor": "Amazon Web Services", "Software/Database Name & Version": eng,
               "Function": r.get("DomainName"),
               "VLAN/Network ID": "" if r.get("VpcId") == "(public)" else r.get("VpcId")}))

    for r in R.get("s3_buckets", []):
        region = r.get("BucketRegion", "")
        rows.append(_common(
            res, r,
            **{"UNIQUE ASSET IDENTIFIER": f"arn:{res.partition}:s3:::{r.get('Bucket')}",
               "Public": _yn(r.get("PolicyIsPublic") is True or r.get("AclPublic") is True),
               "DNS Name or URL": f"{r.get('Bucket')}.s3.{region}.amazonaws.com" if region else "",
               "Location": _location(res, region), "Asset Type": "AWS S3 Bucket",
               "Software/Database Vendor": "Amazon Web Services", "Software/Database Name & Version": "Amazon S3",
               "Function": r.get("Bucket"),
               "Comments": f"Encryption: {r.get('DefaultEncryption')}; Versioning: {r.get('Versioning')}"}))
    return rows


def _find_header(wb):
    for ws in wb.worksheets:
        for row in ws.iter_rows(min_row=1, max_row=min(ws.max_row, 40)):
            for cell in row:
                if _norm(cell.value).startswith("uniqueassetidentifier"):
                    return ws, cell.row
    raise ValueError("no 'UNIQUE ASSET IDENTIFIER' header found in the IIW template")


def write_iiw(res: ScanResult, path: Path, account_name: str = "", template: Path | None = None) -> Path:
    from openpyxl import Workbook, load_workbook
    from openpyxl.styles import Font, PatternFill
    from openpyxl.utils import get_column_letter

    from .output import _save_workbook, report_title  # late import: avoid a cycle

    rows = build_rows(res)
    title = f"{report_title(res, account_name)} - Integrated Inventory Workbook"
    if template:
        wb = load_workbook(template)
        ws, hdr = _find_header(wb)
        mapping = {}
        for cell in ws[hdr]:
            h = _norm(cell.value)
            for rule, field in _HEADER_RULES:
                if h and rule(h):
                    mapping[cell.column] = field
                    break
        for i, data in enumerate(rows, start=hdr + 1):
            for col, field in mapping.items():
                c = ws.cell(row=i, column=col, value=data.get(field, "") or None)
                if isinstance(c.value, str) and c.value.startswith("="):
                    c.data_type = "s"  # never let resource data become a formula
        # Clear any leftover sample rows from the template below our data
        for i in range(hdr + 1 + len(rows), ws.max_row + 1):
            for col in mapping:
                ws.cell(row=i, column=col).value = None
        return _save_workbook(wb, res, path, title, neutralise=False)

    wb = Workbook()
    ws = wb.active
    ws.title = "Inventory"
    ws.append(IIW_COLUMNS)
    for c in range(1, len(IIW_COLUMNS) + 1):
        cell = ws.cell(row=1, column=c)
        cell.font = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="1F3B57")
    for data in rows:
        ws.append([data.get(h, "") for h in IIW_COLUMNS])
    ws.freeze_panes = "B2"
    ws.auto_filter.ref = ws.dimensions
    for i, h in enumerate(IIW_COLUMNS, 1):
        width = max([len(h)] + [min(len(str(d.get(h, "") or "")), 50) for d in rows[:500]])
        ws.column_dimensions[get_column_letter(i)].width = max(12, width + 2)
    return _save_workbook(wb, res, path, title)
