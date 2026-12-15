"""NIST SP 800-53 Rev. 5 evidence workbook.

Runs automated checks over the scan results and maps each to the control it supports.
This is *evidence* for an assessor, not an assessment: a clean result means "no issue found
by these checks", not "control satisfied". Thresholds (e.g. 90 days) are defaults; set your
system's organization-defined parameters in the SSP and adjust here if they differ.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .runner import ScanResult
from .util import days_since

INACTIVE_DAYS = 90      # AC-2(3) disable inactive accounts (org-defined)
KEY_AGE_DAYS = 90       # IA-5 authenticator refresh (org-defined)
CERT_WARN_DAYS = 30     # SC-17 certificate expiry warning
STALE_PATCH_DAYS = 35   # SI-2 patch scan data older than a monthly cycle
ADMIN_PORTS_OK_PUBLIC = {"80", "443"}

CONTROLS = {
    "AC-2(3)": "Account Management | Disable Accounts",
    "AC-6": "Least Privilege",
    "AU-2": "Event Logging",
    "AU-9": "Protection of Audit Information",
    "AU-12": "Audit Record Generation",
    "CA-7": "Continuous Monitoring",
    "CM-6": "Configuration Settings",
    "CM-8": "System Component Inventory",
    "CP-9": "System Backup",
    "IA-2(1)": "Identification and Authentication | Multi-factor Authentication to Privileged Accounts",
    "IA-2(2)": "Identification and Authentication | Multi-factor Authentication to Non-privileged Accounts",
    "IA-5": "Authenticator Management",
    "IA-5(1)": "Authenticator Management | Password-based Authentication",
    "SA-22": "Unsupported System Components",
    "SC-7": "Boundary Protection",
    "SC-8": "Transmission Confidentiality and Integrity",
    "SC-12": "Cryptographic Key Establishment and Management",
    "SC-17": "Public Key Infrastructure Certificates",
    "SC-28": "Protection of Information at Rest",
    "SI-2": "Flaw Remediation",
    "SI-4": "System Monitoring",
}

# Which collector(s) a control's checks depend on: if none ran, the control is "Not assessed".
CONTROL_SOURCES = {
    "AC-2(3)": ["iam_users"], "AC-6": ["iam_policies", "iam_roles", "iam_account_settings"],
    "AU-2": ["cloudtrail_trails"], "AU-9": ["cloudtrail_trails"], "AU-12": ["vpcs", "cloudtrail_trails"],
    "CA-7": ["securityhub", "config_recorders"], "CM-6": ["ec2_instances"], "CM-8": [],
    "CP-9": ["rds_instances", "rds_clusters"], "IA-2(1)": ["iam_account_settings", "iam_users"],
    "IA-2(2)": ["iam_users"], "IA-5": ["iam_users"], "IA-5(1)": ["iam_account_settings"],
    "SA-22": ["ec2_instances"],
    "SC-7": ["security_group_rules", "rds_instances", "s3_buckets", "opensearch_domains", "eks_clusters",
             "lambda_functions"],
    "SC-8": ["load_balancers", "opensearch_domains"], "SC-12": ["kms_keys"],
    "SC-17": ["acm_certificates"],
    "SC-28": ["ebs_volumes", "ebs_snapshots", "rds_instances", "rds_clusters", "s3_buckets",
              "opensearch_domains", "eks_clusters"],
    "SI-2": ["patch_compliance"],
    "SI-4": ["guardduty_detectors"],
}


@dataclass
class Finding:
    control: str
    severity: str  # High / Moderate / Low
    resource_type: str
    resource: str
    region: str
    issue: str
    recommendation: str


def _truthy(v) -> bool:
    return v is True or str(v).lower() == "true"


def read_errors(res: ScanResult) -> dict[str, set]:
    """collector key -> regions where it failed or partly failed (severity error/partial)."""
    out: dict[str, set] = {}
    for e in res.errors:
        if e["Severity"] in ("error", "partial"):
            out.setdefault(e["Collector"], set()).add(e["Region"])
    return out


def control_errors(res: ScanResult) -> dict[str, int]:
    """control -> number of read errors in the collectors its checks depend on."""
    counts: dict[str, int] = {}
    for ctl in CONTROLS:
        sources = CONTROL_SOURCES.get(ctl, [])
        relevant = [e for e in res.errors if e["Severity"] in ("error", "partial")
                    and (ctl == "CM-8" or e["Collector"] in sources)]
        if relevant:
            counts[ctl] = len(relevant)
    return counts


def run_checks(res: ScanResult) -> tuple[list[Finding], dict[str, int]]:
    """Return findings and, per control, how many resources were checked.

    A finding that rests on something being ABSENT (no trail, no patch data) is only raised
    when the data it depends on was read without errors - a denied API call must never turn
    into a finding, or into a clean result (control status shows Incomplete instead)."""
    R = res.rows
    f: list[Finding] = []
    checked: dict[str, int] = {}
    failed = read_errors(res)

    def add(control, sev, rtype, rid, region, issue, rec):
        f.append(Finding(control, sev, rtype, str(rid), region, issue, rec))

    def count(control, n):
        checked[control] = checked.get(control, 0) + n

    # ---- IAM ------------------------------------------------------------------------------------
    users = R.get("iam_users", [])
    for ctl in ("AC-2(3)", "IA-2(2)", "IA-5"):
        count(ctl, len(users))
    for u in users:
        name = u.get("UserName")
        if _truthy(u.get("Privileged")):
            count("IA-2(1)", 1)
        if _truthy(u.get("ConsoleAccess")) and u.get("MFAEnabled") is False:
            if _truthy(u.get("Privileged")):
                add("IA-2(1)", "High", "IAM User", name, "global",
                    f"Privileged user ({u.get('PrivilegedVia')}) has a console password without MFA",
                    "Require MFA now; consider moving admins to IAM Identity Center or roles.")
            else:
                add("IA-2(2)", "High", "IAM User", name, "global", "Console password enabled without MFA",
                    "Require MFA for all console users (IAM policy condition aws:MultiFactorAuthPresent).")
        age = u.get("OldestActiveKeyAgeDays")
        if isinstance(age, int) and age > KEY_AGE_DAYS:
            add("IA-5", "Moderate", "IAM User", name, "global",
                f"Active access key is {age} days old (> {KEY_AGE_DAYS})",
                "Rotate access keys or replace them with IAM roles / IAM Identity Center.")
        last = [days_since(u.get(k)) for k in ("PasswordLastUsed", "AccessKey1LastUsed", "AccessKey2LastUsed")]
        last = [d for d in last if d is not None]
        created = days_since(u.get("CreateDate"))
        idle = min(last) if last else created
        if idle is not None and idle > INACTIVE_DAYS and (_truthy(u.get("ConsoleAccess"))
                                                          or (u.get("ActiveAccessKeys") or 0) > 0):
            add("AC-2(3)", "Moderate", "IAM User", name, "global",
                f"No sign-in or key use for {idle} days (> {INACTIVE_DAYS}) but credentials still active",
                "Disable the console password and access keys of inactive users.")

    settings = {r.get("Setting"): r.get("Value") for r in R.get("iam_account_settings", [])}
    if settings:
        count("IA-2(1)", 1)
        count("IA-5(1)", 1)
        count("AC-6", 1)
        if str(settings.get("Summary.AccountMFAEnabled")) == "0":
            add("IA-2(1)", "High", "AWS Account", res.account, "global", "Root user does not have MFA enabled",
                "Enable hardware or virtual MFA on the root user.")
        if str(settings.get("Summary.AccountAccessKeysPresent")) == "1":
            add("AC-6", "High", "AWS Account", res.account, "global", "Root user has access keys",
                "Delete root access keys; use IAM roles for programmatic access.")
        if "PasswordPolicy" in settings and str(settings["PasswordPolicy"]).startswith("NOT SET"):
            add("IA-5(1)", "Moderate", "AWS Account", res.account, "global", "No IAM password policy is set",
                "Set an account password policy that meets your SSP's IA-5(1) parameters.")

    for p in R.get("iam_policies", []):
        count("AC-6", 1)
        if _truthy(p.get("GrantsFullAdmin")):
            add("AC-6", "Moderate", "IAM Policy", p.get("PolicyName"), "global",
                f"Customer policy allows Action '*' on Resource '*' (attached {p.get('AttachmentCount')}x)",
                "Scope the policy to the actions and resources required.")
    for r in R.get("iam_roles", []):
        count("AC-6", 1)
        if _truthy(r.get("InlineAdmin")):
            add("AC-6", "Moderate", "IAM Role", r.get("RoleName"), "global",
                "Inline policy allows Action '*' on Resource '*'", "Replace with a least-privilege policy.")

    # ---- Logging & monitoring --------------------------------------------------------------------
    trails = R.get("cloudtrail_trails", [])
    if trails or "cloudtrail_trails" in R:
        count("AU-2", 1)
        count("AU-9", len(trails))
        logging_mr = [t for t in trails if _truthy(t.get("MultiRegion")) and _truthy(t.get("IsLogging"))]
        if not logging_mr and "cloudtrail_trails" not in failed:
            add("AU-2", "High", "CloudTrail", "(account)", "all",
                "No multi-region CloudTrail trail is logging",
                "Create a multi-region trail (or organization trail) that logs management events.")
        for t in trails:
            if not _truthy(t.get("LogFileValidation")):
                add("AU-9", "Moderate", "CloudTrail Trail", t.get("Name"), t.get("Region"),
                    "Log file integrity validation is off", "Enable log file validation on the trail.")
            if not t.get("KmsKeyId"):
                add("AU-9", "Low", "CloudTrail Trail", t.get("Name"), t.get("Region"),
                    "Trail logs are not encrypted with a KMS key (SSE-S3 only)",
                    "Encrypt the trail with a customer-managed KMS key.")
    for v in R.get("vpcs", []):
        count("AU-12", 1)
        if not _truthy(v.get("FlowLogsEnabled")):
            add("AU-12", "Low", "VPC", v.get("VpcId"), v.get("Region"), "VPC flow logs are not enabled",
                "Enable VPC flow logs to CloudWatch Logs or S3.")
    for g in R.get("guardduty_detectors", []):
        count("SI-4", 1)
        if g.get("Status") != "ENABLED":
            add("SI-4", "Moderate", "GuardDuty", g.get("DetectorId"), g.get("Region"),
                "GuardDuty is not enabled in this region", "Enable GuardDuty in every region in use.")
        elif isinstance(g.get("ActiveFindingsHigh"), int) and g["ActiveFindingsHigh"] > 0:
            add("SI-4", "High", "GuardDuty", g.get("DetectorId"), g.get("Region"),
                f"{g['ActiveFindingsHigh']} active high-severity GuardDuty findings",
                "Triage and remediate or document as POA&M items.")
    for h in R.get("securityhub", []):
        count("CA-7", 1)
        if not _truthy(h.get("Enabled")):
            add("CA-7", "Low", "Security Hub", "(region)", h.get("Region"), "Security Hub is not enabled",
                "Enable Security Hub with the NIST SP 800-53 Rev. 5 standard.")
    for c in R.get("config_recorders", []):
        count("CA-7", 1)
        if not _truthy(c.get("Recording")):
            add("CA-7", "Moderate", "AWS Config", c.get("Name"), c.get("Region"),
                "AWS Config is not recording in this region",
                "Enable AWS Config recording of all resource types (supports CM-8 and CA-7).")

    # ---- Configuration / components --------------------------------------------------------------
    for i in R.get("ec2_instances", []):
        if i.get("State") == "terminated":
            continue
        count("CM-6", 1)
        count("SA-22", 1)
        if not _truthy(i.get("IMDSv2Required")):
            add("CM-6", "Moderate", "EC2 Instance", i.get("InstanceId"), i.get("Region"),
                "IMDSv2 is not required (IMDSv1 allowed)", "Set HttpTokens=required on the instance.")
        sup = i.get("OSSupport") or ""
        if sup and not sup.startswith("Support ends"):
            add("SA-22", "High", "EC2 Instance", i.get("InstanceId"), i.get("Region"),
                f"{i.get('OS')} - {sup}",
                "Upgrade or replace the OS; if not possible, document the risk and compensating controls.")
        elif sup:
            add("SA-22", "Low", "EC2 Instance", i.get("InstanceId"), i.get("Region"),
                f"{i.get('OS')} - {sup}", "Plan the OS upgrade before the support end date.")
    for kind in ("rds_instances", "rds_clusters"):
        for d in R.get(kind, []):
            count("CP-9", 1)
            rid = d.get("DBInstanceIdentifier") or d.get("DBClusterIdentifier")
            if (d.get("BackupRetentionDays") or 0) == 0:
                add("CP-9", "High", "RDS", rid, d.get("Region"), "Automated backups are disabled",
                    "Set a backup retention period that meets your CP-9 parameters.")

    # ---- Flaw remediation (Patch Manager) ------------------------------------------------------
    if "patch_compliance" in R:
        patched = {p["InstanceId"] for p in R["patch_compliance"]}
        unread = failed.get("patch_compliance", set())
        for i in R.get("ec2_instances", []):
            if i.get("State") == "running" and i["InstanceId"] not in patched and i.get("Region") not in unread:
                count("SI-2", 1)
                add("SI-2", "Moderate", "EC2 Instance", i["InstanceId"], i.get("Region"),
                    "Not managed by Systems Manager - patch state unknown",
                    "Install/register the SSM agent and include the instance in Patch Manager scans.")
        for p in R["patch_compliance"]:
            count("SI-2", 1)
            iid, reg = p["InstanceId"], p.get("Region")
            if not p.get("LastOperation"):
                add("SI-2", "Moderate", "EC2 Instance", iid, reg, "Never scanned by Patch Manager",
                    "Run AWS-RunPatchBaseline (Scan) on a schedule, e.g. via a patch policy.")
                continue
            crit = (p.get("CriticalNonCompliant") or 0) + (p.get("SecurityNonCompliant") or 0)
            if p.get("MissingCount"):
                add("SI-2", "High" if crit else "Moderate", "EC2 Instance", iid, reg,
                    f"{p['MissingCount']} missing patches"
                    + (f" ({crit} critical/security)" if crit else ""),
                    "Install missing patches within your SI-2 remediation timeframes or record a POA&M item.")
            if p.get("FailedCount"):
                add("SI-2", "Moderate", "EC2 Instance", iid, reg, f"{p['FailedCount']} patches failed to install",
                    "Investigate the failed installation and re-run patching.")
            age = days_since(p.get("LastOperationEnd"))
            if age is not None and age > STALE_PATCH_DAYS:
                add("SI-2", "Low", "EC2 Instance", iid, reg, f"Last Patch Manager scan was {age} days ago",
                    "Scan at least monthly so ConMon data is current.")

    # ---- Boundary protection ---------------------------------------------------------------------
    for r in R.get("security_group_rules", []):
        count("SC-7", 1)
        if _truthy(r.get("OpenToWorld")) and str(r.get("Ports")) not in ADMIN_PORTS_OK_PUBLIC:
            sev = "High" if str(r.get("Ports")) in ("22", "3389", "all") else "Moderate"
            add("SC-7", sev, "Security Group", r.get("GroupId"), r.get("Region"),
                f"Inbound {r.get('Protocol')}/{r.get('Ports')} open to {r.get('Source')}",
                "Restrict the source to known CIDRs or use SSM Session Manager / a bastion.")
    for d in R.get("rds_instances", []):
        count("SC-7", 1)
        if _truthy(d.get("PubliclyAccessible")):
            add("SC-7", "High", "RDS Instance", d.get("DBInstanceIdentifier"), d.get("Region"),
                "Database is publicly accessible", "Set PubliclyAccessible=false.")
    for b in R.get("s3_buckets", []):
        count("SC-7", 1)
        if b.get("PolicyIsPublic") is True or b.get("AclPublic") is True:
            via = "policy" if b.get("PolicyIsPublic") is True else "ACL"
            add("SC-7", "High", "S3 Bucket", b.get("Bucket"), b.get("BucketRegion"),
                f"Bucket {via} makes the bucket public", "Remove public access unless explicitly authorized.")
        elif b.get("PublicAccessBlock") not in ("all blocked",):
            add("SC-7", "Low", "S3 Bucket", b.get("Bucket"), b.get("BucketRegion"),
                f"S3 Block Public Access not fully enabled ({b.get('PublicAccessBlock')})",
                "Enable all four Block Public Access settings.")
    for o in R.get("opensearch_domains", []):
        count("SC-7", 1)
        if o.get("VpcId") == "(public)":
            add("SC-7", "Moderate", "OpenSearch Domain", o.get("DomainName"), o.get("Region"),
                "Domain has a public endpoint (not in a VPC)", "Deploy the domain inside a VPC.")
    for fn in R.get("lambda_functions", []):
        count("SC-7", 1)
        if "NONE" in str(fn.get("FunctionUrlAuth", "")).split(", "):
            add("SC-7", "Moderate", "Lambda Function", fn.get("FunctionName"), fn.get("Region"),
                "Function URL with AuthType NONE is reachable by anyone on the internet",
                "Use AuthType AWS_IAM, or front it with API Gateway/CloudFront and authentication.")
    for e in R.get("eks_clusters", []):
        count("SC-7", 1)
        if _truthy(e.get("PublicEndpoint")) and "0.0.0.0/0" in str(e.get("PublicAccessCidrs")):
            add("SC-7", "Moderate", "EKS Cluster", e.get("ClusterName"), e.get("Region"),
                "API endpoint is public to 0.0.0.0/0", "Use a private endpoint or restrict public CIDRs.")

    # ---- Cryptography -----------------------------------------------------------------------------
    for lb in R.get("load_balancers", []):
        count("SC-8", 1)
        plain = str(lb.get("HTTPWithoutRedirect") or "")
        if lb.get("Scheme") == "internet-facing" and plain and not plain.startswith("<"):
            add("SC-8", "Moderate", "Load Balancer", lb.get("Name"), lb.get("Region"),
                f"Internet-facing HTTP listener on port {plain} serves plain text (no redirect to HTTPS)",
                "Redirect HTTP to HTTPS or remove the listener.")
    for o in R.get("opensearch_domains", []):
        count("SC-8", 1)
        if not _truthy(o.get("EnforceHTTPS")):
            add("SC-8", "Moderate", "OpenSearch Domain", o.get("DomainName"), o.get("Region"),
                "HTTPS is not enforced", "Enable EnforceHTTPS.")
        if not _truthy(o.get("NodeToNodeEncryption")):
            add("SC-8", "Moderate", "OpenSearch Domain", o.get("DomainName"), o.get("Region"),
                "Node-to-node encryption is off", "Enable node-to-node encryption.")
        tls = str(o.get("TLSPolicy") or "")
        if tls and "TLS-1-2" not in tls:
            add("SC-8", "Moderate", "OpenSearch Domain", o.get("DomainName"), o.get("Region"),
                f"TLS policy {tls} allows TLS versions below 1.2",
                "Use Policy-Min-TLS-1-2-2019-07 or Policy-Min-TLS-1-2-PFS-2023-10.")
    for k in R.get("kms_keys", []):
        count("SC-12", 1)
        if k.get("RotationEnabled") is False:
            add("SC-12", "Low", "KMS Key", k.get("KeyId"), k.get("Region"), "Automatic key rotation is off",
                "Enable automatic rotation for symmetric customer-managed keys.")
    for c in R.get("acm_certificates", []):
        count("SC-17", 1)
        days = c.get("DaysToExpiry")
        if isinstance(days, int) and days < CERT_WARN_DAYS and c.get("Status") == "ISSUED":
            add("SC-17", "High" if days < 0 else "Moderate", "ACM Certificate", c.get("DomainName"),
                c.get("Region"), f"Certificate {'expired' if days < 0 else 'expires in ' + str(days) + ' days'}",
                "Renew or replace the certificate.")

    def at_rest(kind, rtype, id_key, enc_key, rec):
        for r in R.get(kind, []):
            count("SC-28", 1)
            if not _truthy(r.get(enc_key)):
                add("SC-28", "Moderate", rtype, r.get(id_key), r.get("Region") or r.get("BucketRegion"),
                    "Not encrypted at rest", rec)

    at_rest("ebs_volumes", "EBS Volume", "VolumeId", "Encrypted", "Enable EBS encryption by default; migrate data.")
    at_rest("ebs_snapshots", "EBS Snapshot", "SnapshotId", "Encrypted", "Copy the snapshot with encryption.")
    at_rest("rds_instances", "RDS Instance", "DBInstanceIdentifier", "StorageEncrypted",
            "Restore from an encrypted snapshot copy.")
    at_rest("rds_clusters", "RDS Cluster", "DBClusterIdentifier", "StorageEncrypted",
            "Restore from an encrypted snapshot copy.")
    at_rest("opensearch_domains", "OpenSearch Domain", "DomainName", "EncryptionAtRest",
            "Enable encryption at rest.")
    at_rest("eks_clusters", "EKS Cluster", "ClusterName", "SecretsEncryption",
            "Enable envelope encryption of Kubernetes secrets with KMS.")
    for b in R.get("s3_buckets", []):
        count("SC-28", 1)
        if str(b.get("DefaultEncryption")) == "none":
            add("SC-28", "Moderate", "S3 Bucket", b.get("Bucket"), b.get("BucketRegion"),
                "No default encryption configured", "Set default encryption (SSE-KMS recommended).")

    count("CM-8", sum(len(v) for v in R.values()))
    return f, checked


def write_evidence(res: ScanResult, path: Path, account_name: str = "", include_checks: bool = True) -> Path:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    from .output import SECURITY_SHEETS, _cell, _columns, _save_workbook, security_title

    def font(**kw):
        kw.setdefault("name", "Calibri")
        kw.setdefault("size", 11)
        return Font(**kw)

    head = (font(bold=True, color="FFFFFF"), PatternFill("solid", fgColor="1F3B57"))
    sev_fill = {"High": "F8CBAD", "Moderate": "FFE699", "Low": "DDEBF7"}
    findings, checked = run_checks(res)
    errs = control_errors(res)
    ran = set(res.rows)
    title = security_title(res, account_name)

    wb = Workbook()
    if not include_checks:
        wb.remove(wb.active)
        _add_security_sheets(wb, res, SECURITY_SHEETS, _cell, _columns, font, head)
        _add_method(wb, res, font)
        return _save_workbook(wb, res, path, title)
    ws = wb.active
    ws.title = "Control Summary"
    ws.append((title,))
    ws["A1"].font = font(bold=True, size=14)
    ws.append(("Automated evidence from a read-only scan of account "
               f"{res.account}. Supports - does not replace - control assessment.",))
    ws["A2"].font = font(italic=True, color="666666")
    from .runner import scan_status
    st = scan_status(res)
    ws.append((f"Scan status: {st}" + ("" if st == "Complete" else
               " - some data could not be read; affected controls show Incomplete. See the Scan Errors workbook."),))
    ws.cell(row=ws.max_row, column=1).font = font(bold=True, color="548235" if st == "Complete" else "C55A11")
    cols = ("Control", "Title", "Status", "Resources checked", "High", "Moderate", "Low")
    ws.append(cols)
    hdr = ws.max_row
    for c in range(1, len(cols) + 1):
        ws.cell(row=hdr, column=c).font, ws.cell(row=hdr, column=c).fill = head
    by_ctl: dict[str, list[Finding]] = {}
    for x in findings:
        by_ctl.setdefault(x.control, []).append(x)
    for ctl, name in CONTROLS.items():
        items = by_ctl.get(ctl, [])
        sources = CONTROL_SOURCES.get(ctl, [])
        assessed = ctl == "CM-8" or any(s in ran for s in sources)
        n_err = errs.get(ctl, 0)
        if not assessed:
            status = "Not assessed (resource types not scanned)"
        elif n_err:
            status = f"Incomplete - {n_err} read error{'s' if n_err > 1 else ''}" + (" (has findings)" if items else "")
        elif items:
            status = "Findings"
        elif not checked.get(ctl):
            status = "No applicable resources found"
        else:
            status = "No findings"
        ws.append((ctl, name, status, checked.get(ctl, 0),
                   sum(i.severity == "High" for i in items) or "",
                   sum(i.severity == "Moderate" for i in items) or "",
                   sum(i.severity == "Low" for i in items) or ""))
        color = "C55A11" if status.startswith("Incomplete") else \
            {"Findings": "C00000", "No findings": "548235"}.get(status, "999999")
        ws.cell(row=ws.max_row, column=3).font = font(bold=status == "Findings" or status.startswith("Incomplete"),
                                                      color=color)
    for i, w in enumerate((10, 70, 40, 18, 8, 10, 8), 1):
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.freeze_panes = f"A{hdr + 1}"
    ws.sheet_view.showGridLines = False

    fs = wb.create_sheet("Findings")
    fcols = ("Control", "Severity", "Resource type", "Resource", "Region", "Finding", "Recommendation")
    fs.append(fcols)
    for c in range(1, len(fcols) + 1):
        fs.cell(row=1, column=c).font, fs.cell(row=1, column=c).fill = head
    order = {"High": 0, "Moderate": 1, "Low": 2}
    for x in sorted(findings, key=lambda x: (order[x.severity], x.control, x.resource_type, x.resource)):
        fs.append((x.control, x.severity, x.resource_type, x.resource, x.region, x.issue, x.recommendation))
        fs.cell(row=fs.max_row, column=2).fill = PatternFill("solid", fgColor=sev_fill[x.severity])
    for i, w in enumerate((10, 11, 20, 40, 15, 60, 70), 1):
        fs.column_dimensions[get_column_letter(i)].width = w
    for row in fs.iter_rows(min_row=2):
        for c in row[5:]:
            c.alignment = Alignment(wrap_text=True, vertical="top")
    fs.freeze_panes = "A2"
    if findings:
        fs.auto_filter.ref = fs.dimensions

    _add_security_sheets(wb, res, SECURITY_SHEETS, _cell, _columns, font, head)
    _add_method(wb, res, font)
    return _save_workbook(wb, res, path, title)


def _add_security_sheets(wb, res: ScanResult, keys, _cell, _columns, font, head) -> None:
    """One sheet per security-configuration resource type (moved here from the inventory)."""
    from openpyxl.utils import get_column_letter
    titles = {c.key: c.title for c in res.collectors}
    prepared = dict(res.rows)
    if "patch_details" in prepared:
        # one contiguous block per instance (stable sort keeps Missing/Failed first within it)
        prepared["patch_details"] = sorted(
            prepared["patch_details"],
            key=lambda r: ((r.get("InstanceName") or "~").lower(), r.get("InstanceId", "")))
        if "patch_compliance" in prepared:
            per: dict[str, int] = {}
            for r in prepared["patch_details"]:
                per[r["InstanceId"]] = per.get(r["InstanceId"], 0) + 1
            prepared["patch_compliance"] = [
                {**r, "PatchDetails": f"{per[r['InstanceId']]} patches" if per.get(r["InstanceId"]) else ""}
                for r in prepared["patch_compliance"]]
    for key in keys:
        if key not in prepared:
            continue  # not scanned this run
        rows = prepared[key]
        ws = wb.create_sheet(titles.get(key, key)[:31])
        cols = _columns(rows) or ["Account", "Region", "(no resources found)"]
        ws.append(cols)
        from .output import GROUPED_SHEETS, write_grouped_rows
        if key in GROUPED_SHEETS and rows:
            write_grouped_rows(ws, rows, cols, GROUPED_SHEETS[key])
        else:
            for r in rows:
                ws.append([_cell(r.get(c, "")) for c in cols])
        for c in range(1, len(cols) + 1):
            ws.cell(row=1, column=c).font, ws.cell(row=1, column=c).fill = head
        ws.freeze_panes = "A2"
        if rows:
            ws.auto_filter.ref = ws.dimensions
        for i, name in enumerate(cols, 1):
            width = max([len(str(name))] + [min(len(str(_cell(r.get(name, "")))), 60) for r in rows[:500]])
            ws.column_dimensions[get_column_letter(i)].width = max(10, width + 2)
    from openpyxl.styles import Font
    from .output import link_blocks
    link_blocks(wb, titles.get("patch_compliance", "Patch Compliance"), titles.get("patch_details", "Patch Details"),
                Font(name="Calibri", size=11, color="0563C1", underline="single"), link_header="PatchDetails")


def _add_method(wb, res: ScanResult, font) -> None:
    from openpyxl.styles import Alignment
    ms = wb.create_sheet("Method")
    for line in (
        ("How this evidence was produced",),
        (),
        ("Tool", "Read-only API calls (Describe/List/Get, plus iam:GenerateCredentialReport)."),
        ("Account", res.account),
        ("Partition", res.partition),
        ("Regions", ", ".join(res.regions)),
        ("Date (UTC)", res.started.strftime("%Y-%m-%d %H:%M:%S")),
        ("Thresholds", f"Inactive accounts > {INACTIVE_DAYS} days; access keys > {KEY_AGE_DAYS} days; "
                       f"certificates < {CERT_WARN_DAYS} days. Align with your SSP parameters."),
        ("Limits", "Checks cover AWS configuration only. Host/OS settings, vulnerability scan results, "
                   "procedures and personnel controls require separate evidence."),
    ):
        ms.append(line)
    ms["A1"].font = font(bold=True, size=13)
    for r in range(3, ms.max_row + 1):
        ms.cell(row=r, column=1).font = font(bold=True)
        ms.cell(row=r, column=2).alignment = Alignment(wrap_text=True, vertical="top")
    ms.column_dimensions["A"].width = 14
    ms.column_dimensions["B"].width = 110
