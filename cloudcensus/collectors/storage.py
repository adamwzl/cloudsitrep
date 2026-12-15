from botocore.exceptions import ClientError

from ..registry import collector
from ..util import error_code, join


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
    for b in s3.list_buckets().get("Buckets", []):
        try:
            rows.append(_bucket_row(ctx, s3, b))
        except Exception as exc:  # noqa: BLE001 - one odd bucket must not drop the rest
            rows.append({"Bucket": b["Name"], "BucketRegion": f"<{error_code(exc)}: {exc}>"[:200]})
    return rows


def _bucket_row(ctx, s3, b):
    name = b["Name"]
    region = _bucket_region(s3, name)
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
