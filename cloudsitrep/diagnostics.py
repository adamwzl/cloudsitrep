"""Diagnostics: what went wrong in the last scan, with no account data, so it can be shared.

`cloudsitrep diagnostics` reads the newest saved scan (the data kept for Export, in <output>/.cloudsitrep-data)
and prints one line per problem: collector, region, severity, AWS error code and the API it came from. It
prints no account IDs, ARNs, resource names or IDs, IP addresses, counts or AWS error messages (those can
quote ARNs and account IDs). Read it before you share it.

Nothing is called in AWS. A run with no saved scan data says so and exits 4.
"""
from __future__ import annotations

import platform
import re
import sys
from collections import Counter
from pathlib import Path

from . import version_label

# "svc:Action" (or "svc:Action <id>") at the start of a detail-call message (session.try_call)
_LABEL = re.compile(r"^([a-z0-9-]+:[A-Za-z0-9]+)\b")
# botocore's "... when calling the DescribeThing operation ..."
_OPERATION = re.compile(r"when calling the ([A-Za-z0-9]+) operation")
# anything that could identify the account or a resource, in case it slips into a field we print
_SCRUB = (re.compile(r"arn:[^\s,;\"']+"), re.compile(r"\b\d{12}\b"),
          re.compile(r"\b(?:i|vol|snap|sg|eni|vpc|subnet|ami|rtb|igw|nat|eipalloc|fs|db|cluster)-[0-9a-f]{6,}\b"),
          re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"))
_CODE = re.compile(r"^[A-Za-z0-9_.:-]{1,80}$")
_REGION = re.compile(r"^(?:global|[a-z]{2}(?:-[a-z]+)+-\d)$")
SEVERITY_ORDER = {"error": 0, "partial": 1, "info": 2}


def scrub(text: str) -> str:
    out = str(text or "")
    for rx in _SCRUB:
        out = rx.sub("<redacted>", out)
    return out


def api_of(message: str) -> str:
    """The API a problem came from ("elasticache:DescribeUpdateActions"), or "" when it can't be told.
    Never the rest of the message."""
    msg = str(message or "")
    m = _LABEL.match(msg)
    if m:
        return m.group(1)
    m = _OPERATION.search(msg)
    return m.group(1) if m else ""


def _safe(value: str, pattern: re.Pattern, fallback: str = "?") -> str:
    v = scrub(str(value or "")).strip()
    return v if pattern.fullmatch(v) else fallback


def problem_lines(errors: list[dict]) -> list[str]:
    """One line per distinct (severity, collector, API, code), with the regions it happened in."""
    groups: dict[tuple, set] = {}
    for e in errors or []:
        sev = str(e.get("Severity") or "partial")
        sev = sev if sev in SEVERITY_ORDER else "partial"
        collector = _safe(e.get("Collector"), re.compile(r"^[a-z0-9_]{1,60}$"))
        code = _safe(e.get("Code"), _CODE, "unknown")
        api = scrub(api_of(e.get("Message", ""))) or "-"
        region = _safe(e.get("Region"), _REGION, "?")
        groups.setdefault((sev, collector, api, code), set()).add(region)
    lines = []
    for (sev, collector, api, code), regions in sorted(
            groups.items(), key=lambda kv: (SEVERITY_ORDER[kv[0][0]], kv[0][1], kv[0][2], kv[0][3])):
        where = ", ".join(sorted(regions)) if len(regions) <= 4 else f"{len(regions)} regions"
        lines.append(f"{sev.upper():<8} {collector:<26} {api:<44} {code:<34} {where}")
    return lines


def report(doc: dict) -> str:
    """The whole diagnostics text for one saved scan (`doc` = the saved scan's metadata)."""
    errors = doc.get("errors") or []
    sev = Counter(str(e.get("Severity") or "partial") for e in errors)
    regions = doc.get("regions") or []
    partition = _safe(doc.get("partition"), re.compile(r"^aws(?:-[a-z-]+)?$"))
    lines = [
        "AWS Situation Report - diagnostics (no account data: check before you share it)",
        f"Tool version now:    {version_label()}",
        f"Scan made by:        {_safe(doc.get('tool_version'), re.compile(r'^[0-9A-Za-z.+-]{1,40}$'), 'unknown (before 0.29)')}",
        f"Python / platform:   {platform.python_version()} / {platform.system()}",
        f"Partition:           {partition}",
        f"Regions scanned:     {len(regions)} ({', '.join(r for r in regions if _REGION.fullmatch(str(r)))})",
        f"Scan started (UTC):  {str(doc.get('started') or '')[:16]}",
        f"Scan status:         {_safe(doc.get('status'), re.compile(r'^(Complete|Partial|Failed)$'))}",
        f"Problems:            {sev.get('error', 0)} error, {sev.get('partial', 0)} partial, "
        f"{sev.get('info', 0)} not available (expected where a service isn't offered)",
        "",
    ]
    body = problem_lines(errors)
    if body:
        lines.append(f"{'SEVERITY':<8} {'COLLECTOR':<26} {'API':<44} {'CODE':<34} REGIONS")
        lines += body
    else:
        lines.append("No problems: every call the scan made succeeded.")
    return "\n".join(lines) + "\n"


def cmd_diagnostics(output: Path, source: str | None = None) -> int:
    from .export import ExportError, list_snapshots, load_snapshot
    try:
        if source:
            snap = load_snapshot(Path(source).expanduser())
        else:
            found = list_snapshots(Path(output).expanduser())
            if not found:
                print(f"No saved scan data in {Path(output).expanduser()}. Run a scan first "
                      "(saved scan data must be on: CLOUDSITREP_SNAPSHOTS not 0).", file=sys.stderr)
                return 4
            snap = load_snapshot(found[0])
    except ExportError as exc:
        print(str(exc), file=sys.stderr)
        return 4
    sys.stdout.write(report(snap.meta))
    return 0
