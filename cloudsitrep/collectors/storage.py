from botocore.exceptions import ClientError

from ..registry import collector
from ..util import error_code, join, name_tag, paginate, tags_str


def _bucket_region(s3, name):
    try:
        loc = s3.get_bucket_location(Bucket=name).get("LocationConstraint")
    except ClientError as exc:
        return f"<{error_code(exc)}>"
    # Legacy values: None == us-east-1, "EU" == eu-west-1
    return {None: "us-east-1", "": "us-east-1", "EU": "eu-west-1"}.get(loc, loc)


def _encryption(s3, name):
    try:
        rules = s3.get_bucket_encryption(Bucket=name)["ServerSideEncryptionConfiguration"]["Rules"]
        algs = [r["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] for r in rules
                if "ApplyServerSideEncryptionByDefault" in r]
        return join(algs) or "none"
    except ClientError as exc:
        code = error_code(exc)
        return "none" if code == "ServerSideEncryptionConfigurationNotFoundError" else f"<{code}>"


def _public_access_block(s3, name):
    try:
        cfg = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
        return "all blocked" if all(cfg.values()) else join(k for k, v in cfg.items() if not v) + " OFF"
    except ClientError as exc:
        code = error_code(exc)
        return "not configured" if code == "NoSuchPublicAccessBlockConfiguration" else f"<{code}>"


_PUBLIC_GRANTEES = ("http://acs.amazonaws.com/groups/global/AllUsers",
                    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers")


def _acl_public(s3, name):
    """True if the bucket ACL grants anything to everyone / any AWS account."""
    try:
        grants = s3.get_bucket_acl(Bucket=name).get("Grants", [])
    except ClientError as exc:
        return f"<{error_code(exc)}>"
    return any((g.get("Grantee") or {}).get("URI") in _PUBLIC_GRANTEES for g in grants)


def _policy_public(s3, name):
    try:
        return s3.get_bucket_policy_status(Bucket=name).get("PolicyStatus", {}).get("IsPublic", False)
    except ClientError as exc:
        code = error_code(exc)
        return False if code == "NoSuchBucketPolicy" else f"<{code}>"


@collector("s3_buckets", "S3 Buckets", "core", "s3", is_global=True,
           actions=["s3:ListAllMyBuckets", "s3:GetBucketLocation", "s3:GetEncryptionConfiguration",
                    "s3:GetBucketVersioning", "s3:GetBucketPublicAccessBlock",
                    "s3:GetBucketPolicyStatus", "s3:GetBucketLogging", "s3:GetBucketAcl"])
def s3_buckets(ctx):
    s3 = ctx.client("s3")
    rows = []
    scope = getattr(ctx.aws, "scope", None)     # the authorization boundary's Regions, when one is in force
    outside = unknown = 0
    for b in s3.list_buckets().get("Buckets", []):
        try:
            region = None
            if scope:                           # checked before any detail call
                try:
                    region = _bucket_region(s3, b["Name"])
                except Exception:  # noqa: BLE001 - can't tell where it is: leave it alone
                    region = "<unknown>"
                if region not in scope:
                    outside += 1
                    unknown += str(region).startswith("<")
                    continue
            rows.append(_bucket_row(ctx, s3, b, region))
        except Exception as exc:  # noqa: BLE001 - one odd bucket must not drop the rest
            rows.append({"Bucket": b["Name"], "BucketRegion": f"<{error_code(exc)}: {exc}>"[:200]})
    if outside:
        ctx.note("BucketsOutsideBoundary", f"{outside} bucket(s) skipped: outside the boundary's Regions"
                 + (f" ({unknown} of them because their Region couldn't be read)" if unknown else ""),
                 severity="info", truncated=bool(unknown))
    return rows


def _bucket_row(ctx, s3, b, region=None):
    name = b["Name"]
    region = region or _bucket_region(s3, name)
    # Detail calls go to the bucket's own region (avoids redirects; required for FIPS).
    rs3 = ctx.client("s3", region) if region and not region.startswith("<") else s3
    try:
        versioning = rs3.get_bucket_versioning(Bucket=name).get("Status", "Disabled")
    except ClientError as exc:
        versioning = f"<{error_code(exc)}>"
    try:
        logging_target = rs3.get_bucket_logging(Bucket=name).get("LoggingEnabled", {}).get("TargetBucket", "")
    except ClientError as exc:
        logging_target = f"<{error_code(exc)}>"
    row = {
        "Bucket": name,
        "BucketRegion": region,
        "CreationDate": b.get("CreationDate"),
        "DefaultEncryption": _encryption(rs3, name),
        "Versioning": versioning,
        "PublicAccessBlock": _public_access_block(rs3, name),
        "PolicyIsPublic": _policy_public(rs3, name),
        "AclPublic": _acl_public(rs3, name),
        "AccessLoggingTarget": logging_target,
    }
    # Any detail that could not be read is shown as <ErrorCode> in its cell AND recorded.
    for k, v in row.items():
        if isinstance(v, str) and v.startswith("<"):
            ctx.note(v.strip("<>").split(":")[0], f"s3 {name}: {k} not readable ({v})")
    return row


# ---- FSx ----------------------------------------------------------------------------------------
# Each FSx type keeps its settings in its own block of the file system description.
FSX_CONFIG = {"WINDOWS": "WindowsConfiguration", "ONTAP": "OntapConfiguration",
              "OPENZFS": "OpenZFSConfiguration", "LUSTRE": "LustreConfiguration"}


@collector("fsx", "FSx File Systems", "ops", "fsx", actions=["fsx:DescribeFileSystems"])
def fsx_filesystems(ctx):
    rows = []
    for f in paginate(ctx.client("fsx"), "describe_file_systems", "FileSystems"):
        kind = f.get("FileSystemType")
        cfg = f.get(FSX_CONFIG.get(kind, "")) or {}
        ad = cfg.get("ActiveDirectoryId") or (cfg.get("SelfManagedActiveDirectoryConfiguration") or {}).get("DomainName", "")
        rows.append({
            "FileSystemId": f["FileSystemId"],
            "Name": name_tag(f.get("Tags")),
            "Type": kind,
            "Lifecycle": f.get("Lifecycle"),
            "StorageGiB": f.get("StorageCapacity"),
            "StorageType": f.get("StorageType", ""),
            "DeploymentType": cfg.get("DeploymentType", ""),
            # ONTAP gen 2 and 3 state throughput per HA pair; Lustre per TiB of storage
            "ThroughputMBps": cfg.get("ThroughputCapacity") or cfg.get("ThroughputCapacityPerHAPair", ""),
            "ThroughputPerTiB": cfg.get("PerUnitStorageThroughput", ""),
            "WeeklyMaintenance": cfg.get("WeeklyMaintenanceStartTime", ""),
            "BackupRetentionDays": cfg.get("AutomaticBackupRetentionDays", ""),   # 0 = automatic backups off
            "DailyBackupStart": cfg.get("DailyAutomaticBackupStartTime", ""),
            "KmsKey": f.get("KmsKeyId") or "service-managed key",
            "ActiveDirectory": ad,
            "VpcId": f.get("VpcId", ""),
            "SubnetIds": join(f.get("SubnetIds", [])),
            "DNSName": f.get("DNSName", ""),
            "CreationTime": f.get("CreationTime"),
            "Tags": tags_str(f.get("Tags")),
            "_subnets": list(f.get("SubnetIds", [])),
        })
    return rows
