"""Run collectors concurrently across regions and gather rows and errors."""
from __future__ import annotations

import os
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from concurrent.futures import TimeoutError as FuturesTimeout
from dataclasses import dataclass, field
from datetime import datetime, timezone

from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

from . import cost_mode
from .coverage import ON_PURPOSE, SUSPECT, read_anything
from .coverage import of as coverage_of
from .registry import Collector
from .session import AwsContext, RegionContext
from .util import error_code, own_only

# Error codes meaning "not enabled / not available here" rather than a real failure. Those that are also in
# coverage.SUSPECT can mean bad credentials or a wrong call, so they stay errors.
NOT_AVAILABLE = {
    "UnrecognizedClientException", "InvalidAction", "OptInRequired", "SubscriptionRequiredException",
    "UnsupportedOperation", "UnknownOperationException",
}
# AuthFailure is NOT "not available": regions come from describe_regions(AllRegions=False), so an
# AuthFailure in an enabled region is a real credentials problem and makes the scan Partial.


HEARTBEAT_SECONDS = 60   # report what is still running after this long without progress

_DENY_CODES = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "UnauthorizedAccess"}


def _scp_denied(e: dict) -> bool:
    return e.get("Code") in _DENY_CODES and "service control polic" in str(e.get("Message", "")).lower()


def _closed_regions(result: "ScanResult", why, severity: str) -> list[str]:
    """Regions where nothing was read and `why` explains every failure: each regional collector failed there, in
    full or call by call, or isn't offered. Their errors get `severity` instead of "error" or "partial"."""
    by_region: dict[tuple, list[dict]] = {}
    for e in result.errors:
        if e.get("Region") not in ("global", "") and (e.get("Severity") in ("error", "partial") or e.get("Code") in SUSPECT):
            by_region.setdefault((str(e.get("Account")), e["Region"]), []).append(e)
    read = coverage_of(result)
    regional = [c.key for c in result.collectors if not c.is_global]
    closed = set()
    for (acct, region), errs in by_region.items():
        states = {(read.get(acct, {}).get("read", {}).get(k) or {}).get(region) for k in regional}
        got_rows = any(r.get("Region") == region and str(r.get("Account")) == acct
                       for rows in result.rows.values() for r in rows)
        if not got_rows and "failed" in states and states <= {"failed", "partial", "na", "skipped"} and all(map(why, errs)):
            for e in errs:
                e["Severity"] = severity
            for k in regional:          # "partial" with no rows and only refusals: nothing was read
                m = read[acct]["read"].get(k) or {}
                if m.get(region) == "partial":
                    m[region] = "failed"
            closed.add(region)
    return sorted(closed)


def mark_policy_blocked(result: "ScanResult") -> list[str]:
    """Regions where EVERY regional task was denied by a service control policy (and nothing was
    read) are blocked by the organization on purpose. Their errors become Severity "policy": still
    unread (checks and history treat them as not checked), but they don't make the scan Partial, so
    the status stays meaningful in organizations whose SCPs deny most regions."""
    return _closed_regions(result, _scp_denied, "policy")


def policy_blocked_regions(result: "ScanResult") -> list[str]:
    return sorted({e["Region"] for e in result.errors if e.get("Severity") == "policy"})


def mark_no_route(result: "ScanResult") -> list[str]:
    """Regions where EVERY regional task failed with NoNetworkRoute and nothing was read: the scan
    ran on a network with no internet and no VPC endpoints for that region (e.g. from a private VPC
    that only has endpoints for its own region). Like SCP-blocked regions, their errors become
    Severity "noroute": still unread, listed separately, but they don't make the scan Partial.
    A single service without a route in a region that is otherwise reachable stays an error."""
    return _closed_regions(result, lambda e: e.get("Code") == "NoNetworkRoute", "noroute")


def no_route_regions(result: "ScanResult") -> list[str]:
    return sorted({e["Region"] for e in result.errors if e.get("Severity") == "noroute"})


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
    fips: bool = False
    boundary: str = ""       # authorization-boundary file used to scope the scan, if any
    accounts: list[str] = field(default_factory=list)   # every account in a multi-account sitrep
    marking: str = ""        # handling banner on every report ("CUI", "COMPANY CONFIDENTIAL", ...)
    designation: str = ""    # optional CUI designation indicator (controlled by / category / POC)
    extras: dict = field(default_factory=dict)   # history and other derived data for the report
    coverage: dict = field(default_factory=dict)  # what was read, per account, collector and Region (coverage.py)


def _run_one(aws: AwsContext, col: Collector, region: str) -> tuple[list[dict], list[dict]]:
    # No fallback: with FIPS on, a service without a reachable FIPS endpoint is reported as
    # an error and skipped - it is never retried against a non-FIPS endpoint.
    ctx = RegionContext(aws, region)
    rows = col.func(ctx)
    out = []
    for row in rows or []:
        out.append({"Account": aws.account, "Region": "global" if col.is_global else region, **row})
    return out, ctx.problems


def scan_status(result: "ScanResult") -> str:
    """Complete | Partial | Failed - the single answer to 'can I trust this inventory?'."""
    if result.extras.get("saved_status"):     # an export of saved data: the scan's own answer
        return result.extras["saved_status"]
    # a SUSPECT code is unread data, even in saved scans that filed it as "info"
    bad = [e for e in result.errors if e["Severity"] in ("error", "partial") or e.get("Code") in SUSPECT]
    failed = bad or any(e["Severity"] in ("policy", "noroute") for e in result.errors)
    if not failed:
        return "Complete"
    if not any(result.rows.values()) and not read_anything(result):
        return "Failed"
    return "Partial" if bad else "Complete"


def task_minutes() -> float:
    """How long one task (one collector in one region) may run: CLOUDSITREP_TASK_MINUTES, default 15."""
    try:
        return float(os.environ.get("CLOUDSITREP_TASK_MINUTES", "15"))
    except ValueError:
        return 15.0


def _run_log(msg: str) -> None:
    """Progress also goes to a file (CLOUDSITREP_RUN_LOG), so it survives a dropped terminal session."""
    path = os.environ.get("CLOUDSITREP_RUN_LOG")
    if not path:
        return
    try:
        old = os.umask(0o077)
        try:
            with open(path, "a", encoding="utf-8") as fh:
                if os.path.basename(path) == "last-run.log":        # ours, never a device the user named
                    own_only(fh.fileno())
                fh.write(f"{datetime.now().strftime('%H:%M:%S')} {msg}\n")
        finally:
            os.umask(old)
    except OSError:
        pass


def run_scan(aws: AwsContext, collectors: list[Collector], regions: list[str],
             workers: int = 8, quiet: bool = False, timeout_minutes: float = 60,
             checkpoint=None) -> ScanResult:
    skipped = None
    if getattr(aws, "no_cost", False):    # not run, so missing from the coverage record: not read
        skipped = cost_mode.left_out(collectors)
        collectors = cost_mode.runnable(collectors)
    result = ScanResult(aws.account, aws.partition, aws.arn, regions,
                        started=datetime.now(timezone.utc), collectors=collectors,
                        fips=bool(getattr(aws, "fips", False)))
    tasks: list[tuple[Collector, str]] = []
    read: dict[str, dict] = {}
    result.coverage = {aws.account: {"started": result.started, "fips": result.fips, "read": read,
                                     **({} if skipped is None else {"no_cost": skipped})}}
    scope = getattr(aws, "scope", None)      # the selected Regions; None = every Region

    def mark(col, where, state):
        if col.key == "s3_buckets" and scope:            # only buckets in the selected Regions are read
            read[col.key] = dict.fromkeys(sorted(scope), state)
        else:
            read[col.key][where] = state

    for col in collectors:
        result.rows[col.key] = []
        if col.is_global:
            tasks.append((col, aws.home_region))
            read[col.key] = {}
            mark(col, "global", "failed")            # until the task says otherwise
            continue
        offered = aws.service_regions(col.service)
        read[col.key] = {}
        for region in regions:
            if offered and region not in offered:
                read[col.key][region] = "na"
                continue
            tasks.append((col, region))
            read[col.key][region] = "failed"
    for p in getattr(aws, "region_problems", []):    # Region discovery (session.enabled_regions)
        result.errors.append({"Account": aws.account, "Collector": "regions", "Region": "global", **p})

    def log(msg: str) -> None:
        _run_log(msg)
        if not quiet:
            print(msg, file=sys.stderr, flush=True)

    def record(col, region, rows, problems):
        where = "global" if col.is_global else region
        result.rows[col.key].extend(rows)
        if any(p.get("Severity", "partial") != "info" or p.get("truncated") for p in problems):
            got = "partial"
        else:       # no rows and a note that nothing was looked at: "na" or "skipped"
            got = next((ON_PURPOSE[p["Code"]] for p in problems if not rows and p["Code"] in ON_PURPOSE), "ok")
        mark(col, where, got)
        for p in problems:
            result.errors.append({"Account": aws.account, "Collector": col.key, "Region": where,
                                  "Severity": p.get("Severity", "partial"), "Code": p["Code"], "Message": p["Message"]})

    # Resume: tasks an earlier, interrupted run of this same scan already finished
    done_before = checkpoint.load() if checkpoint is not None else {}
    resumed = [(c, r) for c, r in tasks if (c.key, r) in done_before]
    if resumed:
        for c, r in resumed:
            record(c, r, *done_before[(c.key, r)][:2])
        tasks = [(c, r) for c, r in tasks if (c.key, r) not in done_before]
        oldest = min(done_before[(c.key, r)][2] for c, r in resumed)
        result.extras["resumed"] = {"tasks": len(resumed), "oldest": oldest}   # the report must say so
        result.coverage[aws.account]["oldest"] = oldest                        # and ages count from it
        log(f"Resuming an interrupted scan: {len(resumed)} task(s) already done (oldest collected "
            f"{oldest.strftime('%Y-%m-%d %H:%M:%S')} UTC), {len(tasks)} to go (--no-resume starts over)")

    log(f"Scanning account {aws.account} ({aws.partition}{', FIPS' if aws.fips else ''}{'' if skipped is None else ', NO COST'}) "
        f"- {len(collectors)} collectors x {len(regions)} regions = {len(tasks)} tasks")
    t0 = time.monotonic()
    done = 0
    started: dict[tuple[str, str], float] = {}
    finished: set[tuple[str, str]] = set()
    last_done = [time.monotonic()]
    stop = threading.Event()

    limit = task_minutes()

    def timed(c, r):
        from .session import set_task_deadline
        started[(c.key, r)] = time.monotonic()
        set_task_deadline(time.monotonic() + limit * 60 if limit > 0 else None)
        try:
            out = _run_one(aws, c, r)
        finally:
            set_task_deadline(None)
        if checkpoint is not None:
            checkpoint.save(c.key, r, *out)
        return out

    def heartbeat():
        """When nothing has finished for a minute, say what is still running (and for how long)."""
        while not stop.wait(HEARTBEAT_SECONDS):
            if time.monotonic() - last_done[0] < HEARTBEAT_SECONDS:
                continue
            now = time.monotonic()
            running = sorted(((now - t, k, r) for (k, r), t in list(started.items()) if (k, r) not in finished),
                             reverse=True)
            if running:
                log("  ... still running: " + ", ".join(
                    f"{k} {'global' if r == '' else r} ({int(age // 60)}m{int(age % 60):02d}s)"
                    for age, k, r in running[:6]) + (f" and {len(running) - 6} more" if len(running) > 6 else ""))

    beat = threading.Thread(target=heartbeat, daemon=True)
    beat.start()
    pool = ThreadPoolExecutor(max_workers=max(1, workers))
    futures = {pool.submit(timed, c, r): (c, r) for c, r in tasks}
    pending = set(futures)
    try:
        for fut in as_completed(futures, timeout=timeout_minutes * 60 if timeout_minutes else None):
            pending.discard(fut)
            col, region = futures[fut]
            finished.add((col.key, region))
            last_done[0] = time.monotonic()
            done += 1
            where = "global" if col.is_global else region
            try:
                rows, problems = fut.result()
                record(col, region, rows, problems)
                n_bad = sum(p.get("Severity", "partial") == "partial" for p in problems)
                flag = f"  ({n_bad} detail calls failed)" if n_bad else ""
                log(f"  [{done}/{len(tasks)}] {col.key:<24} {where:<16} {len(rows)} rows{flag}")
            except NoCredentialsError:
                raise
            except (ClientError, BotoCoreError) as exc:
                code = error_code(exc)
                severity = "info" if code in NOT_AVAILABLE - SUSPECT else "error"
                if isinstance(exc, cost_mode.NoCostRefused):
                    code, severity = "NoCostSkipped", "info"
                if code in NOT_AVAILABLE - SUSPECT:
                    mark(col, where, "na")
                result.errors.append({"Account": aws.account, "Collector": col.key, "Region": where, "Severity": severity,
                                      "Code": code, "Message": str(exc)[:500]})
                log(f"  [{done}/{len(tasks)}] {col.key:<24} {where:<16} {severity.upper()}: {code}")
            except Exception as exc:  # noqa: BLE001 - never let one collector kill the run
                result.errors.append({"Account": aws.account, "Collector": col.key, "Region": where, "Severity": "error",
                                      "Code": type(exc).__name__, "Message": str(exc)[:500]})
                log(f"  [{done}/{len(tasks)}] {col.key:<24} {where:<16} ERROR: {exc!r}")
    except FuturesTimeout:
        # Whatever has not finished by the deadline is reported, not waited on.
        for fut in pending:
            col, region = futures[fut]
            result.errors.append({"Account": aws.account, "Collector": col.key, "Region": "global" if col.is_global else region,
                                  "Severity": "error", "Code": "Timeout",
                                  "Message": f"not finished within the {timeout_minutes:g}-minute scan limit"})
        log(f"  TIMEOUT: {len(pending)} tasks still running after {timeout_minutes:g} minutes - reported as errors")
    finally:
        stop.set()
        pool.shutdown(wait=not pending, cancel_futures=True)

    by_key = {c.key: c for c in collectors}
    for key in result.rows:
        rows = result.rows[key]
        dedupe = by_key[key].dedupe if key in by_key else None
        if dedupe:  # e.g. a multi-region trail seen from every region: keep one row per trail
            seen, unique = set(), []
            for r in sorted(rows, key=lambda r: (r.get("Region") != r.get("HomeRegion"), str(r.get("Region")))):
                if r.get(dedupe) not in seen:
                    seen.add(r.get(dedupe))
                    unique.append(r)
            rows = unique
        result.rows[key] = sorted(rows, key=lambda r: (str(r.get("Region", "")),))
    result.finished = datetime.now(timezone.utc)
    blocked = mark_policy_blocked(result)
    if blocked:
        log(f"  {len(blocked)} region(s) denied by organization policy (SCP), listed separately: {', '.join(blocked)}")
    from .permissions import missing_summary
    if missing_summary(result):
        log("  " + missing_summary(result, show=8))
    no_route = mark_no_route(result)
    if no_route:
        log(f"  {len(no_route)} region(s) with no network route (no internet, no VPC endpoints), "
            f"listed separately: {', '.join(no_route)}")
    if getattr(aws, "unreachable", None):
        log(f"  No network route to {len(aws.unreachable)} AWS endpoint(s); `cloudsitrep preflight` lists the "
            "VPC endpoints to create")
    n_err = sum(e["Severity"] == "error" for e in result.errors)
    n_part = sum(e["Severity"] == "partial" for e in result.errors)
    log(f"Done in {time.monotonic() - t0:.1f}s: {sum(map(len, result.rows.values()))} resources - "
        f"scan {scan_status(result).upper()} ({n_err} failed collectors, {n_part} failed detail calls)")
    return result


def merge_results(results: list[ScanResult], extra_errors: list[dict] | None = None, arn: str = "") -> ScanResult:
    """One report from several accounts' scans (rows keep their own Account column). `arn` is the operator's
    own identity; without it the first scan's (possibly an assumed member-account role) is used."""
    first = results[0]
    merged = ScanResult(account=first.account if len(results) == 1 else f"{len(results)} accounts",
                        partition=first.partition, arn=arn or first.arn,
                        regions=sorted({r for x in results for r in x.regions}),
                        started=min(x.started for x in results), finished=max(x.finished or x.started for x in results),
                        collectors=first.collectors, fips=any(x.fips for x in results),
                        accounts=[x.account for x in results])
    for x in results:
        for key, rows in x.rows.items():
            merged.rows.setdefault(key, []).extend(rows)
        merged.errors.extend(x.errors)
    res = [x.extras["resumed"] for x in results if x.extras.get("resumed")]
    if res:
        merged.extras["resumed"] = {"tasks": sum(r["tasks"] for r in res), "oldest": min(r["oldest"] for r in res)}
    merged.errors.extend(extra_errors or [])
    cov: dict = {}
    for x in results:                                 # each input keeps its own record
        for account, entry in coverage_of(x).items():
            if not cov.get(account, {}).get("read"):
                cov[account] = entry
    for e in extra_errors or []:
        if e.get("Collector") == "account-access":
            cov.setdefault(str(e.get("Account")), {"started": merged.started, "fips": merged.fips, "read": {}})
    merged.coverage = cov
    # an account one input could not reach and another scanned: the scan is what counts
    merged.errors = [e for e in merged.errors
                     if not (e.get("Collector") == "account-access" and cov.get(str(e.get("Account")), {}).get("read"))]
    from .collectors.diskspace import join_ec2
    join_ec2(merged)                # disk space onto the EC2 Instances rows (scan, drill-down and combine)
    return merged
