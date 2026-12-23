from botocore.exceptions import BotoCoreError, ClientError

from ..registry import collector
from ..session import TaskTimeout
from ..util import error_code, join, name_tag, paginate, tags_str


def _detail(failed, action, name, call, absent=None):
    """call()'s answer. `absent`: {error code: the answer it stands for} (nothing is configured). Any other
    failure gives "<Code>" and is collected in `failed`, to be reported once per action."""
    try:
        return call()
    except (ClientError, BotoCoreError) as exc:
        code = error_code(exc)
        if code in (absent or {}):
            return absent[code]
        # a bucket policy's own explicit deny is kept apart from a missing permission
        key = (action, code, "explicit deny" in str(exc).lower())
        failed.setdefault(key, ([], str(exc)))[0].append(name)
        return f"<{code}>"


def _bucket_region(s3, name, failed):
    # Legacy values: None == us-east-1, "EU" == eu-west-1
    def call():
        loc = s3.get_bucket_location(Bucket=name).get("LocationConstraint")
        return {None: "us-east-1", "": "us-east-1", "EU": "eu-west-1"}.get(loc, loc)
    return _detail(failed, "s3:GetBucketLocation", name, call)


def _encryption(s3, name, failed):
    def call():
        rules = s3.get_bucket_encryption(Bucket=name)["ServerSideEncryptionConfiguration"]["Rules"]
        algs = [r["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] for r in rules
                if "ApplyServerSideEncryptionByDefault" in r]
        return join(algs) or "none"
    return _detail(failed, "s3:GetEncryptionConfiguration", name, call,
                   {"ServerSideEncryptionConfigurationNotFoundError": "none"})


def _public_access_block(s3, name, failed):
    def call():
        cfg = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
        return "all blocked" if all(cfg.values()) else join(k for k, v in cfg.items() if not v) + " OFF"
    return _detail(failed, "s3:GetBucketPublicAccessBlock", name, call,
                   {"NoSuchPublicAccessBlockConfiguration": "not configured"})


_PUBLIC_GRANTEES = ("http://acs.amazonaws.com/groups/global/AllUsers",
                    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers")


def _acl_public(s3, name, failed):
    """True if the bucket ACL grants anything to everyone / any AWS account."""
    return _detail(failed, "s3:GetBucketAcl", name, lambda: any(
        (g.get("Grantee") or {}).get("URI") in _PUBLIC_GRANTEES
        for g in s3.get_bucket_acl(Bucket=name).get("Grants", [])))


def _policy_public(s3, name, failed):
    return _detail(failed, "s3:GetBucketPolicyStatus", name,
                   lambda: s3.get_bucket_policy_status(Bucket=name).get("PolicyStatus", {}).get("IsPublic", False),
                   {"NoSuchBucketPolicy": False})


def _buckets(s3):
    """Every bucket. Paged: AWS rejects an unpaged ListBuckets where the bucket quota is over 10,000."""
    if not s3.can_paginate("list_buckets"):      # an SDK from before the paginator has no page size either
        return s3.list_buckets().get("Buckets", [])
    pages = s3.get_paginator("list_buckets").paginate(PaginationConfig={"PageSize": 1000})
    return (b for page in pages for b in page.get("Buckets", []))


_SETTINGS = ("DefaultEncryption", "Versioning", "PublicAccessBlock", "PolicyIsPublic", "AclPublic",
             "AccessLoggingTarget")


@collector("s3_buckets", "S3 Buckets", "core", "s3", is_global=True,
           actions=["s3:ListAllMyBuckets", "s3:GetBucketLocation", "s3:GetEncryptionConfiguration",
                    "s3:GetBucketVersioning", "s3:GetBucketPublicAccessBlock",
                    "s3:GetBucketPolicyStatus", "s3:GetBucketLogging", "s3:GetBucketAcl",
                    "s3:GetAccountPublicAccessBlock"])
def s3_buckets(ctx):
    s3 = ctx.client("s3")
    rows = []
    scope = getattr(ctx.aws, "scope", None)     # the selected Regions; None = every Region
    outside = unknown = 0
    failed: dict[tuple, tuple] = {}             # (action, code, explicit deny) -> (buckets, first message)
    for b in _buckets(s3):
        try:
            region = None
            if scope:                           # checked before any detail call
                try:
                    region = _bucket_region(s3, b["Name"], failed)
                except TaskTimeout:
                    raise
                except Exception:  # noqa: BLE001 - can't tell where it is: leave it alone
                    region = "<unknown>"
                if region not in scope:
                    outside += 1
                    unknown += str(region).startswith("<")
                    continue
            rows.append(_bucket_row(ctx, s3, b, failed, region))
        except TaskTimeout:                     # ends the task: the rest would only be placeholders
            raise
        except Exception as exc:  # noqa: BLE001 - one odd bucket must not drop the rest
            code = error_code(exc)
            failed.setdefault(("s3 bucket", code, False), ([], str(exc)))[0].append(b["Name"])
            rows.append({"Bucket": b["Name"], "BucketRegion": f"<{code}: {exc}>"[:200],
                         **dict.fromkeys(_SETTINGS, f"<{code}>")})
    _mark_blocked(ctx, rows)
    for (action, code, _), (names, message) in failed.items():
        shown = ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else "")
        ctx.note(code, f"{action}: not readable for {len(names)} bucket(s) ({shown}): {message}")
    if outside:
        ctx.note("BucketsOutsideBoundary", f"{outside} bucket(s) skipped: outside the selected Regions"
                 + (f" ({unknown} of them because their Region couldn't be read)" if unknown else ""),
                 severity="info", truncated=bool(unknown))
    return rows


def _account_block(ctx) -> dict | None:
    """The account's Block Public Access settings (an organization's policy included), {} when there are none,
    None when they were not read."""
    if getattr(getattr(ctx, "aws", None), "no_cost", False):
        ctx.note("NoCostSkipped", "s3:GetAccountPublicAccessBlock: not read in a no-cost scan, so a bucket listed as "
                 "public may be blocked for the whole account", severity="info")
        return None

    def call():
        try:
            return ctx.client("s3control").get_public_access_block(AccountId=ctx.account)[
                "PublicAccessBlockConfiguration"]
        except ClientError as exc:
            if error_code(exc) == "NoSuchPublicAccessBlockConfiguration":
                return {}
            raise
    return ctx.try_call("s3:GetAccountPublicAccessBlock", call)


# (column that says public, setting that cancels it, mark for the checks, words for the cell)
_CANCELS = (("AclPublic", "IgnorePublicAcls", "_acl_ignored", "public ACLs ignored"),
            ("PolicyIsPublic", "RestrictPublicBuckets", "_policy_restricted", "public policies restricted"))


def _mark_blocked(ctx, rows) -> None:
    """Mark each public ACL or policy that Block Public Access cancels. The account's own settings are read only
    when some bucket's settings leave a public one in force."""
    def on(cell, setting):          # the cell is "all blocked" or lists the settings that are OFF
        return cell == "all blocked" or (cell.endswith(" OFF") and setting not in cell)

    left = []
    for r in rows:
        for public, setting, mark, words in _CANCELS:
            if r.get(public) is True:
                r[mark] = on(str(r.get("PublicAccessBlock")), setting)
                if not r[mark]:
                    left.append((r, setting, mark, words))
    account = _account_block(ctx) if left else None
    for r, setting, mark, words in left:
        if account is None:         # not read: it may or may not cancel this, so the row has to say so
            if not r.get("_block_unread"):
                r["_block_unread"] = True
                r["PublicAccessBlock"] = f"{r['PublicAccessBlock']}; account-wide: not read"
        elif account.get(setting):
            r[mark] = True
            r["PublicAccessBlock"] = f"{r['PublicAccessBlock']}; account-wide: {words}"


def _bucket_row(ctx, s3, b, failed, region=None):
    name = b["Name"]
    region = region or _bucket_region(s3, name, failed)
    # Detail calls go to the bucket's own region (avoids redirects; required for FIPS).
    rs3 = ctx.client("s3", region) if region and not region.startswith("<") else s3
    versioning = _detail(failed, "s3:GetBucketVersioning", name,
                         lambda: rs3.get_bucket_versioning(Bucket=name).get("Status", "Disabled"))
    logging_target = _detail(failed, "s3:GetBucketLogging", name, lambda: rs3.get_bucket_logging(
        Bucket=name).get("LoggingEnabled", {}).get("TargetBucket", ""))
    # a detail that could not be read shows as <ErrorCode> in its cell
    return {
        "Bucket": name,
        "BucketRegion": region,
        "CreationDate": b.get("CreationDate"),
        "DefaultEncryption": _encryption(rs3, name, failed),
        "Versioning": versioning,
        "PublicAccessBlock": _public_access_block(rs3, name, failed),
        "PolicyIsPublic": _policy_public(rs3, name, failed),
        "AclPublic": _acl_public(rs3, name, failed),
        "AccessLoggingTarget": logging_target,
    }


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
