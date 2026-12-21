"""combine: one report from several single-account scans, with no AWS access.

Each scan saves its raw data (see scandata.py) inside its zip. `combine a.zip b.zip ...` loads them,
merges them as an `--accounts` scan would, and writes the same report, zip and export data.
"""
from __future__ import annotations

import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import scandata
from .output import FORMATS


class CombineError(Exception):
    """A usage problem: message to stderr, exit code 2, nothing written."""


def _accounts_of(res) -> list[str]:
    return [str(a) for a in (res.accounts or [res.account])]


def load_inputs(paths: list[Path]) -> list[tuple[Path, object, str, str]]:
    """[(path, ScanResult, account_name, tool_version)], refusing anything that can't be combined."""
    if len(paths) < 2:
        raise CombineError("combine needs at least two scans (report .zip files or Scan Data files)")
    loaded = []
    for p in paths:
        try:
            res, name, ver = scandata.load(Path(p).expanduser())
        except scandata.ScanDataError as exc:
            raise CombineError(str(exc)) from None
        loaded.append((Path(p), res, name, ver))
    check_combinable(loaded)
    return loaded


def check_combinable(loaded: list[tuple[Path, object, str, str]], warn: bool = True) -> None:
    """Raise CombineError unless these loaded scans can be one report: at least two, one partition,
    no account twice. (The menu checks its picks with this too.)"""
    if len(loaded) < 2:
        raise CombineError("combine needs at least two scans (report .zip files or Scan Data files)")
    parts = sorted({r.partition for _, r, _, _ in loaded})
    if len(parts) > 1:
        raise CombineError(f"can't combine {' and '.join(parts)} scans")
    seen: dict[str, Path] = {}
    for p, r, _, _ in loaded:
        for acct in _accounts_of(r):
            if acct in seen:
                raise CombineError(f"account {acct} is in both {seen[acct].name} and {p.name}; "
                                   f"use only one of them")
            seen[acct] = p
    versions = sorted({v for _, _, _, v in loaded})
    if warn and len(versions) > 1:
        print(f"warning: these scans were made by different versions ({', '.join(v or '?' for v in versions)}); "
              f"combining anyway", file=sys.stderr)


def combine_results(results: list):
    """One ScanResult from several (single- or multi-account) results."""
    from .registry import COLLECTORS
    from .runner import merge_results
    merged = merge_results(results, arn=results[0].arn)
    accounts: list[str] = []
    for r in results:
        accounts += [a for a in _accounts_of(r) if a not in accounts]
    merged.accounts = accounts
    merged.account = accounts[0] if len(accounts) == 1 else f"{len(accounts)} accounts"
    keys = {c.key for r in results for c in r.collectors}
    merged.collectors = [c for k, c in COLLECTORS.items() if k in keys]
    merged.fips = any(r.fips for r in results)
    bounds = {r.boundary for r in results}
    merged.boundary = bounds.pop() if len(bounds) == 1 else ""
    return merged


def cmd_combine(args) -> int:
    from .cli import EXIT_CODES, finish_scan
    from .runner import scan_status
    formats = list(args.format)
    for f in formats:
        if f not in FORMATS:
            print(f"error: unknown format {f!r} (choose from {', '.join(FORMATS)})", file=sys.stderr)
            return 2
    quiet = bool(args.quiet)
    if quiet:
        os.environ["CLOUDSITREP_QUIET"] = "1"
    old = os.umask(0o077)
    try:
        try:
            loaded = load_inputs(list(args.inputs))
            results = [r for _, r, _, _ in loaded]
            mark, designation = _marking(args, results)
        except CombineError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        result = combine_results(results)
        result.marking, result.designation = mark, (designation if mark == "CUI" else "")
        output = Path(args.output).expanduser()
        if not quiet:
            print(f"Combining {len(loaded)} scans, {len(result.accounts)} account(s). "
                  f"Report marking: {mark or '(none)'}", file=sys.stderr)
        if args.use_history:
            from .history import apply_history
            apply_history(result, Path(args.history) if args.history else output / ".cloudsitrep-history")
        code = finish_scan(result, output, formats, args.account_name, zip_output=args.zip, quiet=quiet,
                           stamp=datetime.now(timezone.utc))
        return code
    finally:
        os.umask(old)


def _marking(args, results: list) -> tuple[str, str]:
    from .marking import MarkingRequired, _check_allowed, clean_org, resolve
    if args.marking is not None and args.marking.strip():
        try:
            mark = resolve(results[0].partition, args.marking, args.organization)
        except MarkingRequired as exc:
            raise CombineError(str(exc)) from None
        except ValueError as exc:   # a marking that isn't allowed in this partition
            raise CombineError(str(exc)) from None
        designation = args.cui_designation
        if mark == "CUI" and not designation:
            if clean_org(args.organization):
                designation = f"Controlled by: {clean_org(args.organization)}"
            else:
                shared = {r.designation for r in results}
                designation = shared.pop() if len(shared) == 1 else ""
        return mark, designation
    pairs = {(r.marking, r.designation) for r in results}
    if len(pairs) > 1:
        shown = ", ".join(sorted({repr(m or "(none)") for m, _ in pairs}))
        raise CombineError(f"these scans have different markings or CUI designations ({shown}); "
                           f"pass --marking to choose the one for the combined report")
    mark, designation = pairs.pop()
    if mark:     # a marking read from the input files gets the same check as one typed in
        try:
            _check_allowed(results[0].partition, mark)
        except ValueError as exc:
            raise CombineError(str(exc)) from None
    return mark, (args.cui_designation or designation)
