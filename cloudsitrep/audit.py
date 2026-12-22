"""Append-only JSON-lines audit record of each scan (supports AU-3 content of audit records).

One line per run: who ran it, when, against which account/regions, FIPS mode, every AWS
endpoint contacted, what was produced (with SHA-256 hashes), and the exact tool build.
AWS CloudTrail independently records every API call the scan makes.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import version_label
from .util import own_only


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _hash_output(p: Path) -> list[dict]:
    files = sorted(x for x in p.rglob("*") if x.is_file()) if p.is_dir() else [p]
    return [{"file": str(f.relative_to(p.parent)), "sha256": _sha256(f), "bytes": f.stat().st_size}
            for f in files]


def _host_fips() -> str:
    try:
        return "enabled" if Path("/proc/sys/crypto/fips_enabled").read_text().strip() == "1" else "disabled"
    except OSError:
        return "unknown"


def _sdk_record() -> dict:
    """The AWS SDK this run used, and whether it is the bundled (checked) copy or an installed one."""
    import boto3
    import botocore
    urllib3 = sys.modules.get("urllib3")        # botocore has loaded it; the tool itself imports no urllib3
    vendor = Path(__file__).resolve().parent.parent / "vendor-aws"
    return {"source": "bundled" if vendor in Path(boto3.__file__).resolve().parents else "installed",
            "boto3": boto3.__version__, "botocore": botocore.__version__,
            "urllib3": getattr(urllib3, "__version__", "")}


def build_manifest_digest() -> str:
    """SHA-256 of the SHA256SUMS manifest shipped with the bundle (identifies the exact build)."""
    m = Path(__file__).resolve().parent.parent / "SHA256SUMS"
    return _sha256(m) if m.is_file() else ""


def _resumed_record(result) -> dict:
    r = result.extras.get("resumed") or {}
    oldest = r.get("oldest")
    return {"tasks": r.get("tasks", 0),
            "oldest_collected_utc": oldest.astimezone(timezone.utc).isoformat(timespec="seconds") if oldest else None}


def append_audit_record(log: Path, aws, result, outputs: list[Path], account_name: str = "",
                        contexts: list | None = None) -> dict:
    endpoints = set(aws.endpoints)
    for ctx in contexts or []:
        endpoints |= ctx.endpoints
    rec = {
        "time_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "scan_started_utc": result.started.isoformat(timespec="seconds"),
        "scan_finished_utc": result.finished.isoformat(timespec="seconds") if result.finished else None,
        "tool": {"name": "cloudsitrep", "version": version_label(), "build_manifest_sha256": build_manifest_digest()},
        "sdk": _sdk_record(),
        "operator": {"caller_arn": aws.arn, "os_user": os.environ.get("USER", ""),
                     "aws_execution_env": os.environ.get("AWS_EXECUTION_ENV", "")},
        "target": {"account": aws.account, "accounts": getattr(result, "accounts", []) or [aws.account],
                   "account_name": account_name, "partition": aws.partition, "regions": result.regions,
                   "marking": getattr(result, "marking", ""), "no_cost": bool(getattr(aws, "no_cost", False))},
        "collectors": [c.key for c in result.collectors],
        "crypto": {"fips_endpoints": aws.fips, "endpoints_contacted": sorted(endpoints),
                   "python": platform.python_version(), "openssl": ssl.OPENSSL_VERSION,
                   "host_kernel_fips_mode": _host_fips()},
        "results": {"status": __import__("cloudsitrep.runner", fromlist=["scan_status"]).scan_status(result),
                    "resources": sum(len(v) for v in result.rows.values()),
                    "errors": sum(e["Severity"] == "error" for e in result.errors),
                    "partial": sum(e["Severity"] == "partial" for e in result.errors),
                    "not_available": sum(e["Severity"] == "info" for e in result.errors),
                    "resumed": _resumed_record(result)},
        "outputs": [h for p in outputs for h in _hash_output(Path(p))],
        "argv": sys.argv[1:],
    }
    log.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(log, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    default = Path(os.environ.get("CLOUDSITREP_OUTPUT_ROOT") or Path.home() / "cloudsitrep-output") / "audit.log"
    if os.path.abspath(log) == os.path.abspath(default):       # a path the user chose keeps its mode
        own_only(fd)
    with os.fdopen(fd, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, default=str) + "\n")
    return rec
