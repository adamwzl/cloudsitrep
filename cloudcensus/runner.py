"""Run collectors concurrently across regions and gather rows and errors."""
from __future__ import annotations

import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone

from botocore.exceptions import (BotoCoreError, ClientError, EndpointConnectionError,
                                 NoCredentialsError)

from .registry import Collector
from .session import AwsContext, RegionContext
from .util import error_code

# Error codes meaning "not enabled / not available here" rather than a real failure.
NOT_AVAILABLE = {
    "UnrecognizedClientException", "InvalidAction", "OptInRequired", "SubscriptionRequiredException",
    "UnsupportedOperation", "UnknownOperationException", "AuthFailure",
}


@dataclass
class ScanResult:
    account: str
    partition: str
    arn: str
    regions: list[str]
    started: datetime
    finished: datetime | None = None
    rows: dict[str, list[dict]] = field(default_factory=dict)
    errors: list[dict] = field(default_factory=list)
    collectors: list[Collector] = field(default_factory=list)


def _run_one(aws: AwsContext, col: Collector, region: str) -> list[dict]:
    ctx = RegionContext(aws, region)
    try:
        rows = col.func(ctx)
    except EndpointConnectionError:
        if not aws.fips:
            raise
        # No FIPS endpoint for this service/region: fall back to the standard endpoint.
        rows = col.func(RegionContext(aws, region, fips=False))
    out = []
    for row in rows or []:
        out.append({"Account": aws.account, "Region": "global" if col.is_global else region, **row})
    return out


def run_scan(aws: AwsContext, collectors: list[Collector], regions: list[str],
             workers: int = 8, quiet: bool = False) -> ScanResult:
    result = ScanResult(aws.account, aws.partition, aws.arn, regions,
                        started=datetime.now(timezone.utc), collectors=collectors)
    tasks: list[tuple[Collector, str]] = []
    for col in collectors:
        result.rows[col.key] = []
        if col.is_global:
            tasks.append((col, aws.home_region))
            continue
        offered = aws.service_regions(col.service)
        for region in regions:
            if offered and region not in offered:
                continue
            tasks.append((col, region))

    def log(msg: str) -> None:
        if not quiet:
            print(msg, file=sys.stderr, flush=True)

    log(f"Scanning account {aws.account} ({aws.partition}{', FIPS' if aws.fips else ''}) "
        f"- {len(collectors)} collectors x {len(regions)} regions = {len(tasks)} tasks")
    t0 = time.monotonic()
    done = 0
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = {pool.submit(_run_one, aws, c, r): (c, r) for c, r in tasks}
        for fut in as_completed(futures):
            col, region = futures[fut]
            done += 1
            where = "global" if col.is_global else region
            try:
                rows = fut.result()
                result.rows[col.key].extend(rows)
                log(f"  [{done}/{len(tasks)}] {col.key:<24} {where:<16} {len(rows)} rows")
            except NoCredentialsError:
                raise
            except (ClientError, BotoCoreError) as exc:
                code = error_code(exc)
                severity = "info" if code in NOT_AVAILABLE else "error"
                result.errors.append({"Collector": col.key, "Region": where, "Severity": severity,
                                      "Code": code, "Message": str(exc)[:500]})
                log(f"  [{done}/{len(tasks)}] {col.key:<24} {where:<16} {severity.upper()}: {code}")
            except Exception as exc:  # noqa: BLE001 - never let one collector kill the run
                result.errors.append({"Collector": col.key, "Region": where, "Severity": "error",
                                      "Code": type(exc).__name__, "Message": str(exc)[:500]})
                log(f"  [{done}/{len(tasks)}] {col.key:<24} {where:<16} ERROR: {exc!r}")

    for key in result.rows:
        result.rows[key].sort(key=lambda r: (str(r.get("Region", "")),))
    result.finished = datetime.now(timezone.utc)
    log(f"Done in {time.monotonic() - t0:.1f}s: {sum(map(len, result.rows.values()))} resources, "
        f"{sum(e['Severity'] == 'error' for e in result.errors)} errors")
    return result
