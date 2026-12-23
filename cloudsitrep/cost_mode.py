"""No-cost scan: the one place that says what AWS charges for, what is left out and what a full scan costs.

A no-cost scan never sends a request to a service that AWS prices per request (SKIPPED_SERVICES, including the
ones that are free only up to a monthly allowance). S3 is the one exception (the user's choice): the bucket-level
reads of the S3 collector stay, about $0.0003 for 100 buckets. Every client AwsContext builds refuses the rest
before it is sent; the skipped collectors are not run, so their data counts as not read (coverage.py). The
coverage record of each account carries "no_cost": the collectors that were left out, in full or in part.
"""
from __future__ import annotations

from botocore.exceptions import BotoCoreError

# boto3 service names whose every operation is refused (s3control has no allowed read)
SKIPPED_SERVICES = ("ce", "cloudwatch", "secretsmanager", "kms", "sqs", "sns", "s3control")
# The S3 collector's reads. HeadBucket is what the SDK itself sends when one of them hits the wrong Region.
S3_ALLOWED = ("ListBuckets", "GetBucketLocation", "GetBucketEncryption", "GetBucketVersioning",
              "GetPublicAccessBlock", "GetBucketPolicyStatus", "GetBucketLogging", "GetBucketAcl", "HeadBucket")

# IAM action prefixes a collector may declare. A new one must be added to PRICED or FREE (tests/test_no_cost.py).
PRICED_PREFIXES = ("ce", "cloudwatch", "secretsmanager", "kms", "sqs", "sns", "s3")
FREE_PREFIXES = (     # no charge per request; Compute Optimizer and Cost Optimization Hub included
    "access-analyzer", "acm", "apigateway", "appstream", "autoscaling", "backup", "cloudfront", "cloudtrail",
    "compute-optimizer", "config", "cost-optimization-hub", "directconnect", "ds", "dynamodb", "ec2", "ecr",
    "ecs", "eks", "elasticache", "elasticbeanstalk", "elasticfilesystem", "elasticloadbalancing",
    "elasticmapreduce", "es", "fsx", "globalaccelerator", "guardduty", "iam", "imagebuilder", "inspector2",
    "kafka", "lambda", "logs", "macie2", "mq", "network-firewall", "organizations", "rds", "redshift",
    "resource-groups", "route53", "route53resolver", "sagemaker", "savingsplans", "securityhub",
    "servicequotas", "ssm", "sts", "transfer", "wafv2", "workspaces")

# collector -> what the reader loses. SKIPPED are not run; PARTIAL keep their free part.
SKIPPED = {
    "cost_by_service": "what each AWS service cost last month and this month",
    "cost_forecast": "AWS's cost forecast",
    "disk_space": "disk space used on each server, and full-disk findings",
    "zombie_instances": "idle and low-use (zombie) servers",
    "cloudwatch_alarms": "CloudWatch alarms: which are in ALARM or do nothing",
    "secrets": "Secrets Manager: secrets not rotated or not used",
    "kms_keys": "KMS keys, including keys scheduled for deletion",
    "sqs_queues": "SQS queues, including those with no dead-letter queue",
    "sns_topics": "SNS topics",
}
PARTIAL = {"service_quotas": "how much of each EC2 quota is in use (VPC, network interface and Elastic IP "
                             "counts stay)"}
LEFT_OUT = {**SKIPPED, **PARTIAL}

# USD, us-east-1 / us-gov-west-1, from AWS's public price files and pricing pages as read on PRICES_AS_OF
PRICES_AS_OF = "22 Dec 2026"
PRICES = {   # per single request (GetMetricData: per metric requested); None = not offered
    "ce_request": {"aws": 0.01, "aws-us-gov": None},
    "metric": {"aws": 0.01 / 1000, "aws-us-gov": 0.013 / 1000},
    "s3_list": {"aws": 0.005 / 1000, "aws-us-gov": 0.005 / 1000},
    "s3_get": {"aws": 0.0004 / 1000, "aws-us-gov": 0.0004 / 1000},
    "secrets_request": {"aws": 0.05 / 10_000, "aws-us-gov": 0.05 / 10_000},
    # after a free monthly allowance a scan stays far inside (20,000 KMS; 1 million SQS, SNS, CloudWatch)
    "kms_request": {"aws": 0.0, "aws-us-gov": 0.0},
    "sqs_request": {"aws": 0.0, "aws-us-gov": 0.0},
    "sns_request": {"aws": 0.0, "aws-us-gov": 0.60 / 1_000_000},     # no free allowance in GovCloud
}
# assumptions of the estimate
ESTIMATE_SERVERS = (10, 100, 1000)
BUCKETS = 100
CE_REQUESTS = {"cost_by_service": 2, "cost_forecast": 1}      # per account (collectors/cost.py)
S3_GETS_PER_BUCKET = len([o for o in S3_ALLOWED if o not in ("ListBuckets", "HeadBucket")])
# EC2 vCPU quotas with a CloudWatch usage metric: the 10 On-Demand and 8 Spot quotas of the EC2 quota table
QUOTA_METRICS_PER_REGION = 18
# Regions enabled without opting in, used when the menu only knows "all" or "us"
REGION_COUNT = {"aws": {"all": 17, "us": 4}, "aws-us-gov": {"all": 2, "us": 2}}

S3_BLOCK_LOST = "whether the account-wide Block Public Access setting covers an S3 bucket that looks public"
S3_BLOCK_NOTE = ("S3 buckets listed as public are not confirmed: the account-wide Block Public Access setting costs "
                 "money to read, so it was left out.")
S3_NOTE = "S3 bucket checks cost a fraction of a cent (about $0.0003 for 100 buckets)."
EVENT_NOTE = ("Services that bill by event (a second CloudTrail trail, GuardDuty) count a scan's calls like any "
              "other API calls.")


class NoCostRefused(BotoCoreError):
    """Raised before a priced request is sent: the data was skipped by choice, it is not an access problem."""

    fmt = "No-cost scan: {service}:{operation} was not sent (AWS charges per request)"


def refuse_priced(model, **_kwargs) -> None:
    """botocore before-parameter-build handler: nothing is built, signed or sent after it raises."""
    service = model.service_model.service_name
    if service in SKIPPED_SERVICES or (service == "s3" and model.name not in S3_ALLOWED):
        raise NoCostRefused(service=service, operation=model.name)


def runnable(collectors) -> list:
    """The collectors a no-cost scan runs."""
    return [c for c in collectors if c.key not in SKIPPED]


def left_out(collectors) -> list[str]:
    """Keys of the chosen collectors a no-cost scan leaves out, in full or in part."""
    return [c.key for c in collectors if c.key in LEFT_OUT]


def all_left_out_error() -> str:
    return ("--no-cost leaves out everything you selected (" + ", ".join(SKIPPED) + " cost money per request). "
            "Select something else, or run without --no-cost.")


# ---- what a result says about it ------------------------------------------------------------------

def by_account(res) -> dict[str, list[str]]:
    """{account: collectors left out} for the accounts whose data came from a no-cost scan."""
    saved = (getattr(res, "extras", None) or {}).get("no_cost")       # an export of saved data
    if saved is not None:
        return saved
    return {a: e["no_cost"] for a, e in (res.coverage or {}).items() if "no_cost" in e}


def keys_left_out(res, key: str | None = None) -> list[str]:
    """Accounts that left `key` out; with no key, every collector any account left out."""
    got = by_account(res)
    if key is None:
        return sorted({k for keys in got.values() for k in keys})
    return sorted(a for a, keys in got.items() if key in keys)


def not_checked(res, sources) -> str:
    """Why a check over `sources` can't say OK, or ''."""
    accounts = sorted({a for s in sources for a in keys_left_out(res, s)})
    if not accounts:
        return ""
    return "not read: left out of the no-cost scan" + (
        f" of account(s) {', '.join(accounts)}" if len(accounts) < len(res.accounts or [res.account]) else "")


def note_lines(res) -> list[str]:
    """What the report's front page says; [] for a full scan."""
    got = by_account(res)
    if not got:
        return []
    scanned = {a for a, e in (res.coverage or {}).items() if e.get("read")}
    who = "" if scanned <= set(got) else f" for account(s) {', '.join(sorted(got))}; the others were full scans"
    lost = [LEFT_OUT[k] for k in LEFT_OUT if k in keys_left_out(res)]
    first = f"No-cost scan{who}. " + (
        "Left out, so not checked (not OK and not zero): " + "; ".join(lost) + "." if lost
        else "Nothing in the chosen selection had to be left out.")
    s3 = any(c.key == "s3_buckets" for c in res.collectors)
    unconfirmed = any(r.get("_block_unread") and str(r.get("Account") or res.account) in got
                      for r in res.rows.get("s3_buckets", []))
    return [first] + [S3_BLOCK_NOTE] * unconfirmed + [S3_NOTE] * s3 + [EVENT_NOTE]


# ---- estimate -------------------------------------------------------------------------------------

def region_count(partition: str, regions: list[str]) -> int:
    counts = REGION_COUNT.get(partition, REGION_COUNT["aws"])
    n = 0
    for r in regions:
        n += counts.get(r, 1)
    return n or counts["all"]


def estimate(keys, partition: str, regions: int, servers: int, buckets: int = BUCKETS) -> dict[str, float]:
    """USD one full scan of one account adds, by part, for the collectors in `keys`: one Linux disk per server
    with the CloudWatch agent, every server running 14+ days, no extra result pages."""
    from .collectors.diskspace import LINUX
    from .collectors.zombie import _QUERIES
    price = {k: v.get(partition, v["aws"]) for k, v in PRICES.items()}
    keys = set(keys)
    metrics = servers * ((len(LINUX) if "disk_space" in keys else 0)
                         + (len(_QUERIES) if "zombie_instances" in keys else 0))
    quota = QUOTA_METRICS_PER_REGION * regions if "service_quotas" in keys else 0
    parts = {
        "Cost Explorer": sum(n for k, n in CE_REQUESTS.items() if k in keys) * (price["ce_request"] or 0),
        "server metrics": metrics * price["metric"],
        "quota metrics": quota * price["metric"],
        "Secrets Manager": regions * price["secrets_request"] if "secrets" in keys else 0,
        "SNS": regions * price["sns_request"] if "sns_topics" in keys else 0,
        "S3": price["s3_list"] + buckets * S3_GETS_PER_BUCKET * price["s3_get"] if "s3_buckets" in keys else 0,
    }
    return {k: v for k, v in parts.items() if v}


def dollars(v: float) -> str:
    """'about $0.12'; under a cent one significant figure ('about $0.002'); never $0."""
    if v < 0.0001:
        return "under $0.0001"
    return f"about ${v:.2f}" if v >= 0.01 else "about $" + f"{float(f'{v:.1g}'):.4f}".rstrip("0")


def estimate_table(keys_by_partition: dict[str, list[str]], regions: dict[str, int]) -> list[str]:
    """The table shown before the choice; a column per partition given."""
    names = {"aws": "Commercial", "aws-us-gov": "GovCloud"}
    cols = [p for p in names if p in keys_by_partition]
    head = [f"{names[p]} ({regions[p]} Region{'' if regions[p] == 1 else 's'})" for p in cols]
    lines = ["  " + "Servers".ljust(10) + "".join(h.ljust(26) for h in head).rstrip()]
    for n in ESTIMATE_SERVERS:
        cells = [dollars(sum(estimate(keys_by_partition[p], p, regions[p], n).values())) for p in cols]
        lines.append("  " + f"{n:,}".ljust(10) + "".join(c.ljust(26) for c in cells).rstrip())
    return lines
