"""End of Support register: everything running a version that is past, or near, the end of support.

One place for all lifecycle dates, worst first:

| Resource | Where the date comes from |
|---|---|
| EC2 and WorkSpaces operating systems | data/os_support.csv (vendor pages) - only the flagged ones; OS Summary has the rest |
| Lambda runtimes | data/lambda_runtimes.csv (AWS Lambda runtime tables) |
| RDS and Aurora engines | rds:DescribeDBMajorEngineVersions (live) |
| EKS clusters | eks:DescribeClusterVersions (live) |
| Elastic Beanstalk platforms | elasticbeanstalk:DescribePlatformVersion branch lifecycle (live) |
| ElastiCache (Redis OSS) and OpenSearch / Elasticsearch | data/engine_support.csv (AWS pages) |
| Amazon MQ engine versions | mq:DescribeBrokerEngineTypes (live): a version AWS no longer offers is unsupported |
| MSK Kafka versions | kafka:ListKafkaVersions (live): status DEPRECATED |
| SageMaker notebook platforms, EMR releases | AWS documentation tables kept in this module (no API) |

Past standard support, RDS, Aurora, EKS, ElastiCache and OpenSearch keep running on paid
Extended Support (security fixes only), so "Extended support" is both a lifecycle and a cost finding.
"""
from __future__ import annotations

import csv
import os
import re
from datetime import date, datetime
from functools import lru_cache
from pathlib import Path

from .osinfo import TableUnavailable, load_support_table
from .runner import ScanResult

SOON_DAYS = 180          # "ends within" window for planning

PAST = "Past end of support"
EXTENDED = "Extended support (extra cost)"
SOON = f"Ends within {SOON_DAYS} days"
DEPRECATED = "Deprecated (retirement announced)"
SUPPORTED = "Supported"
UNKNOWN = "Unknown"
ORDER = {PAST: 0, EXTENDED: 1, DEPRECATED: 2, SOON: 3, UNKNOWN: 4, SUPPORTED: 5}

DATA = Path(__file__).parent / "data"

# SageMaker notebook platform identifier -> end of support. No API reports it; checked 2026-12-16 against
# https://docs.aws.amazon.com/sagemaker/latest/dg/nbi-al2.html (AL1 and AL2 maintenance plans) and
# https://docs.aws.amazon.com/sagemaker/latest/dg/nbi-jl.html (JupyterLab 1 and 3 ended 2025-06-30).
NOTEBOOK_PLATFORMS = {
    "notebook-al1-v1": ("2024-03-31", "Amazon Linux 1: end of life 2024-03-31"),
    "notebook-al2-v1": ("2025-06-30", "Amazon Linux 2 with JupyterLab 1: end of standard support 2025-06-30"),
    "notebook-al2-v2": ("2025-06-30", "Amazon Linux 2 with JupyterLab 3: end of standard support 2025-06-30"),
    "notebook-al2-v3": ("2026-06-30", "Amazon Linux 2: end of support 2026-06-30 (no restart from 2026-07-01, "
                                      "upgrade to AL2023 from 2026-08-01)"),
}
# EMR release -> support, from the Support Lifecycle table at
# https://docs.aws.amazon.com/emr/latest/ReleaseGuide/emr-standard-support.html (checked 2026-12-16): releases before
# 5.36 and 6.0-6.5 have no extended support (end of support 2026-09-01, end of life 2027-09-01); 5.36 and 6.6-6.15 got free
# best-effort Extended Support until 2027-06-30. 7.x is not listed (still in standard or extended support).
EMR_BRIDGE_END = "2026-08-31"
EMR_EXTENDED_END = "2027-06-30"


def emr_support(label: str, today: date) -> tuple[str, str | None, str | None, str] | None:
    """(status, standard end, extended end, note) for an EMR release label, None when it is not flagged."""
    try:
        major, minor = (int(p) for p in str(label).replace("emr-", "").split(".")[:2])
    except ValueError:
        return None
    if major in (2, 3, 4) or (major == 5 and minor < 36) or (major == 6 and minor <= 5):
        return (classify(today, EMR_BRIDGE_END), EMR_BRIDGE_END, None,
                f"EMR {major}.{minor}: end of support 2026-09-01, end of life 2027-09-01 (no extended support)")
    if (major, minor) == (5, 36) or (major == 6 and 6 <= minor <= 15):
        return (DEPRECATED, EMR_BRIDGE_END, EMR_EXTENDED_END,
                f"EMR {major}.{minor}: standard support ended {EMR_BRIDGE_END}; free best-effort Extended Support "
                f"(critical security fixes) until {EMR_EXTENDED_END}")
    return None


@lru_cache(maxsize=4)
def _csv(name: str, env: str, *columns: str) -> tuple:
    path = os.environ.get(env) or str(DATA / name)
    try:
        with open(path, newline="", encoding="utf-8") as fh:
            rows = tuple(csv.DictReader(fh))
        if not rows or any(r.get(c) is None for r in rows for c in columns):
            raise ValueError("no rows, or a column is missing")
    except (OSError, ValueError, csv.Error) as exc:
        raise TableUnavailable(f"{path} could not be read ({exc})") from exc
    return rows


def lambda_runtimes() -> dict[str, dict]:
    return {r["runtime"]: r for r in _csv("lambda_runtimes.csv", "CLOUDSITREP_LAMBDA_RUNTIMES_CSV",
                                          "runtime", "name", "deprecation")}


def engine_support() -> list[dict]:
    return list(_csv("engine_support.csv", "CLOUDSITREP_ENGINE_SUPPORT_CSV", "service", "engine", "version",
                     "standard_support_ends", "extended_support_ends", "note"))


# table -> (scanned rows that need it, reader, the check that can't run without it)
TABLES = {
    "os_support": (("ec2_instances", "workspaces"), load_support_table,
                   "Operating system past or near end of support"),
    "lambda_runtimes": (("lambda_functions",), lambda_runtimes, "Lambda runtime deprecated or ending soon"),
    "engine_support": (("elasticache_clusters", "opensearch_domains"), engine_support,
                       "ElastiCache and OpenSearch end of standard support"),
}


def check_tables(res: ScanResult) -> set[str]:
    """Names of the bundled tables this scan needs and can't read, each recorded once in Scan Errors."""
    broken = set()
    for name, (keys, read, check) in TABLES.items():
        if not any(res.rows.get(k) for k in keys):
            continue
        try:
            read()
        except TableUnavailable as exc:
            broken.add(name)
            if not any(e.get("Collector") == name for e in res.errors):
                res.errors.append({"Account": res.account, "Collector": name, "Region": "global", "Severity": "error",
                                   "Code": "TableUnavailable",
                                   "Message": f"{exc}; not checked: {check}"[:500]})
    return broken


def _d(v) -> date | None:
    if not v:
        return None
    if isinstance(v, datetime):
        return v.date()
    if isinstance(v, date):
        return v
    try:
        return date.fromisoformat(str(v)[:10])
    except ValueError:
        return None


def classify(today: date, std_end, ext_end=None) -> str:
    std, ext = _d(std_end), _d(ext_end)
    if std is None:
        return UNKNOWN
    if today > std:
        if ext and today <= ext:
            return EXTENDED
        return PAST
    if (std - today).days <= SOON_DAYS:
        return SOON
    return SUPPORTED


def rds_major(engine: str, version: str, majors: list[str]) -> str | None:
    """The major version (as RDS names it) that an engine version belongs to: the longest listed major
    that equals the version or prefixes it ("8.0" for "8.0.mysql_aurora.3.05.2", "14" for "14.9")."""
    hits = [m for m in majors if version == m or version.startswith(m + ".")]
    return max(hits, key=len) if hits else None


def support_rows(res: ScanResult, today: date | None = None) -> list[dict]:
    today = today or res.started.date()
    R = res.rows
    out: list[dict] = []

    def add(rtype, rid, name, region, acct, version, status, std, ext, note, source):
        out.append({"Status": status, "ResourceType": rtype, "Resource": rid, "Name": name or "",
                    "Version": version or "", "StandardSupportEnds": _d(std), "ExtendedSupportEnds": _d(ext),
                    "DaysLeft": (_d(std) - today).days if _d(std) else None, "Note": note, "Source": source,
                    "Account": acct or res.account, "Region": region or ""})

    def add_os(rtype, rid, name, row):
        sup = str(row.get("OSSupport") or "")
        if not sup:
            return
        dates = re.findall(r"\d{4}-\d{2}-\d{2}", sup)
        end = _d(dates[-1]) if dates else None          # the real date, judged like everything else
        status = classify(today, end) if end else SOON if sup.startswith("Support ends") else PAST
        add(rtype, rid, name, row.get("Region"), row.get("Account"), row.get("OS"), status, end, None, sup,
            "os_support.csv")

    for i in R.get("ec2_instances", []):
        add_os("EC2 Instance", i.get("InstanceId"), i.get("Name"), i)

    for w in R.get("workspaces", []):        # the desktop OS, like an EC2 instance (not SSM-managed, so no live inventory)
        add_os("WorkSpace", w.get("WorkspaceId"), w.get("UserName"), w)

    broken = check_tables(res)
    runtimes = {} if "lambda_runtimes" in broken else lambda_runtimes()
    for f in [] if "lambda_runtimes" in broken else R.get("lambda_functions", []):
        rt = str(f.get("Runtime") or "")
        if not rt or rt == "Image":
            continue
        info = runtimes.get(rt)
        if not info:
            add("Lambda Function", f.get("FunctionName"), f.get("FunctionName"), f.get("Region"), f.get("Account"),
                rt, UNKNOWN, None, None, "runtime not in lambda_runtimes.csv", "lambda_runtimes.csv")
            continue
        status = classify(today, info["deprecation"])
        note = f"{info['name']}: deprecated {info['deprecation']}"
        if info.get("block_update"):
            note += f"; function create blocked from {info['block_create']}, update from {info['block_update']}"
        add("Lambda Function", f.get("FunctionName"), f.get("FunctionName"), f.get("Region"), f.get("Account"),
            rt, status, info["deprecation"], None, note, "lambda_runtimes.csv")

    life = {}
    for r in R.get("rds_engine_lifecycle", []):
        life.setdefault(r.get("Engine"), {})[str(r.get("MajorVersion"))] = r
    if life:
        for kind, key, rows in (("RDS Cluster", "DBClusterIdentifier", R.get("rds_clusters", [])),
                                ("RDS Instance", "DBInstanceIdentifier", R.get("rds_instances", []))):
            for d in rows:
                eng, ver = str(d.get("Engine") or ""), str(d.get("EngineVersion") or "")
                if kind == "RDS Instance" and (d.get("ClusterIdentifier") or eng.startswith("aurora")):
                    continue                         # the cluster row covers Aurora / Multi-AZ cluster members
                majors = life.get(eng)
                if not majors:
                    continue                         # commercial engines (Oracle, SQL Server): vendor lifecycle
                m = rds_major(eng, ver, list(majors))
                if not m:
                    add(kind, d.get(key), d.get(key), d.get("Region"), d.get("Account"), f"{eng} {ver}", UNKNOWN,
                        None, None, "major version not listed by DescribeDBMajorEngineVersions",
                        "rds:DescribeDBMajorEngineVersions")
                    continue
                lc = majors[m]
                status = classify(today, lc.get("StandardSupportEnds"), lc.get("ExtendedSupportEnds"))
                note = (f"{eng} {m}: standard support ends {str(lc.get('StandardSupportEnds'))[:10]}"
                        + (f", RDS Extended Support until {str(lc.get('ExtendedSupportEnds'))[:10]}"
                           if lc.get("ExtendedSupportEnds") else ""))
                add(kind, d.get(key), d.get(key), d.get("Region"), d.get("Account"), f"{eng} {ver}", status,
                    lc.get("StandardSupportEnds"), lc.get("ExtendedSupportEnds"), note,
                    "rds:DescribeDBMajorEngineVersions")

    eks = {str(v.get("KubernetesVersion")): v for v in R.get("eks_versions", [])}
    for c in R.get("eks_clusters", []):
        v = eks.get(str(c.get("Version")))
        if not eks:
            add("EKS Cluster", c.get("ClusterName"), c.get("ClusterName"), c.get("Region"), c.get("Account"),
                c.get("Version"), UNKNOWN, None, None, "no version support dates were read from EKS",
                "eks:DescribeClusterVersions")
            continue
        if not v:
            add("EKS Cluster", c.get("ClusterName"), c.get("ClusterName"), c.get("Region"), c.get("Account"),
                c.get("Version"), PAST, None, None, "Kubernetes version no longer listed by EKS",
                "eks:DescribeClusterVersions")
            continue
        status = classify(today, v.get("StandardSupportEnds"), v.get("ExtendedSupportEnds"))
        add("EKS Cluster", c.get("ClusterName"), c.get("ClusterName"), c.get("Region"), c.get("Account"),
            c.get("Version"), status, v.get("StandardSupportEnds"), v.get("ExtendedSupportEnds"),
            f"Kubernetes {c.get('Version')}: {v.get('Status') or ''}".strip(), "eks:DescribeClusterVersions")

    for e in R.get("beanstalk_environments", []):
        branch = str(e.get("BranchLifecycle") or "")
        status = {"Retired": PAST, "Deprecated": DEPRECATED, "Supported": SUPPORTED, "Beta": SUPPORTED}.get(branch, UNKNOWN)
        add("Beanstalk Environment", e.get("EnvironmentName"), e.get("Application"), e.get("Region"), e.get("Account"),
            e.get("Platform"), status, None, None,
            f"platform branch {e.get('PlatformBranch') or '?'}: {branch or 'lifecycle unknown'}",
            "elasticbeanstalk:DescribePlatformVersion")

    table = [] if "engine_support" in broken else engine_support()
    seen_cache = set()
    for c in R.get("elasticache_clusters", []):
        eng, ver = str(c.get("Engine") or "").lower(), str(c.get("EngineVersion") or "")
        if eng != "redis" or not ver:
            continue                                # Valkey and Memcached: no published end dates
        row = next((t for t in table if t["service"] == "elasticache" and t["engine"] == "redis"
                    and ver.split(".")[0] == t["version"]), None)
        rid = c.get("ReplicationGroup") or c.get("CacheClusterId")   # one row per replication group
        if row and (c.get("Account"), c.get("Region"), rid) not in seen_cache:
            seen_cache.add((c.get("Account"), c.get("Region"), rid))
            add("ElastiCache Cluster", rid, rid, c.get("Region"), c.get("Account"), f"Redis OSS {ver}",
                classify(today, row["standard_support_ends"], row["extended_support_ends"]),
                row["standard_support_ends"], row["extended_support_ends"], row["note"], "engine_support.csv")
    for d in R.get("opensearch_domains", []):
        raw = str(d.get("EngineVersion") or "")
        eng, _, ver = raw.partition("_")
        row = next((t for t in table if t["service"] == "opensearch" and t["engine"] == eng and t["version"] == ver),
                   None)
        if row:
            add("OpenSearch Domain", d.get("DomainName"), d.get("DomainName"), d.get("Region"), d.get("Account"),
                raw, classify(today, row["standard_support_ends"], row["extended_support_ends"]),
                row["standard_support_ends"], row["extended_support_ends"], row["note"], "engine_support.csv")
        elif eng and table:
            add("OpenSearch Domain", d.get("DomainName"), d.get("DomainName"), d.get("Region"), d.get("Account"),
                raw, SUPPORTED, None, None, "no end of support announced", "engine_support.csv")

    for b in R.get("mq_brokers", []):
        if b.get("EngineSupported") in (True, False):
            add("MQ Broker", b.get("BrokerName"), b.get("BrokerName"), b.get("Region"), b.get("Account"),
                f"{b.get('Engine')} {b.get('EngineVersion')}", SUPPORTED if b["EngineSupported"] else PAST, None, None,
                "version is offered by Amazon MQ" if b["EngineSupported"] else
                "version is no longer in the list Amazon MQ offers (DescribeBrokerEngineTypes): past end of support, "
                "upgrade the engine" + (f"; pending upgrade to {b['PendingEngineVersion']}" if b.get("PendingEngineVersion") else ""),
                "mq:DescribeBrokerEngineTypes")
    for c in R.get("msk_clusters", []):
        if c.get("VersionStatus") in ("ACTIVE", "DEPRECATED"):
            dep = c["VersionStatus"] == "DEPRECATED"
            add("MSK Cluster", c.get("ClusterName"), c.get("ClusterName"), c.get("Region"), c.get("Account"),
                f"Kafka {c.get('KafkaVersion')}", DEPRECATED if dep else SUPPORTED, None, None,
                "ListKafkaVersions marks this version DEPRECATED: MSK auto-upgrades clusters after a version's end "
                "of support date, without notice" if dep else "ACTIVE Kafka version", "kafka:ListKafkaVersions")
    for n in R.get("sagemaker_notebooks", []):
        plat = str(n.get("PlatformIdentifier") or "")
        if plat.startswith("<") or not plat:
            continue
        std, note = NOTEBOOK_PLATFORMS.get(plat, (None, "platform with no announced end of support"))
        add("SageMaker Notebook", n.get("NotebookName"), n.get("NotebookName"), n.get("Region"), n.get("Account"),
            plat, classify(today, std) if std else SUPPORTED, std, None, note, "aws docs (nbi-al2, nbi-jl)")
    for e in R.get("emr_clusters", []):
        s = emr_support(e.get("ReleaseLabel"), today)
        if s:
            add("EMR Cluster", e.get("ClusterId"), e.get("Name"), e.get("Region"), e.get("Account"),
                e.get("ReleaseLabel"), s[0], s[1], s[2], s[3], "aws docs (emr-standard-support)")

    out.sort(key=lambda r: (ORDER.get(r["Status"], 9), r["DaysLeft"] if r["DaysLeft"] is not None else 99999,
                            r["ResourceType"], str(r["Resource"])))
    return out
