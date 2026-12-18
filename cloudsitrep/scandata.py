"""A scan's raw data, saved so reports from several single-account scans can be combined later.

Every scan writes "<report name> - Scan Data.json.gz" next to its reports (and into its zip, in the Data
folder). `combine` reads these files back, with no AWS access, and builds one report from them.
Dates are stored with a type tag so they come back as dates, not text.
CLOUDSITREP_SCANDATA=off turns the file off.
"""
from __future__ import annotations

import gzip
import json
import os
import sys
import zipfile
from datetime import date, datetime
from pathlib import Path

FORMAT = "aws-situation-report-scan-data"
VERSION = 1
SUFFIX = " - Scan Data.json.gz"
FIRST_VERSION = "0.30.0"      # the first release whose report zips carry scan data
KEEP_EXTRAS = ("resumed",)


class ScanDataError(Exception):
    """A user-facing problem with a scan data file (exit code 2)."""


def enabled() -> bool:
    return os.environ.get("CLOUDSITREP_SCANDATA", "").strip().lower() not in ("off", "no", "false", "0")


def _encode(o):
    if isinstance(o, datetime):
        return {"__dt__": o.isoformat()}
    if isinstance(o, date):
        return {"__date__": o.isoformat()}
    if isinstance(o, (set, frozenset)):
        return sorted(o, key=str)
    return str(o)


def _decode(d: dict):
    if len(d) == 1:
        if "__dt__" in d:
            return datetime.fromisoformat(d["__dt__"])
        if "__date__" in d:
            return date.fromisoformat(d["__date__"])
    return d


def serialize(result, account_name: str = "") -> bytes:
    """The scan data as gzip JSON bytes. Call this BEFORE the reports are written: writing them
    adds to the rows and extras."""
    from . import version_label
    res = {
        "account": result.account, "partition": result.partition, "arn": result.arn,
        "regions": list(result.regions), "started": result.started, "finished": result.finished,
        "rows": result.rows, "errors": result.errors,
        "collectors": [c.key for c in result.collectors],
        "fips": bool(result.fips), "boundary": result.boundary, "accounts": list(result.accounts),
        "marking": result.marking, "designation": result.designation,
        "extras": {k: result.extras[k] for k in KEEP_EXTRAS if k in result.extras},
    }
    doc = {"format": FORMAT, "version": VERSION, "tool_version": version_label(),
           "account_name": account_name, "result": res}
    raw = json.dumps(doc, default=_encode).encode("utf-8")
    return gzip.compress(raw, mtime=0)


def write(data: bytes, path: Path) -> Path:
    """Write serialized scan data, owner-only."""
    from .xlsxutil import owner_only
    path = Path(path)
    old = os.umask(0o077)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        owner_only(path)
    finally:
        os.umask(old)
    return path


def _parse(raw: bytes, label: str):
    try:
        doc = json.loads(gzip.decompress(raw).decode("utf-8"), object_hook=_decode)
    except (OSError, EOFError, ValueError, UnicodeDecodeError) as exc:
        raise ScanDataError(f"could not read {label}: {exc}") from None
    if not isinstance(doc, dict) or doc.get("format") != FORMAT:
        raise ScanDataError(f"{label} is not a scan data file")
    if doc.get("version") != VERSION:
        raise ScanDataError(f"{label} has scan data version {doc.get('version')!r}; this version reads "
                            f"version {VERSION}. Use the same CloudSitrep version that made it, or scan again")
    return doc


def _read_bytes(path: Path) -> bytes:
    """The scan data bytes of a .json.gz file, or of the one Data member of a report zip."""
    path = Path(path)
    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as z:
                found = [n for n in z.namelist() if n.startswith("Data/") and n.endswith(SUFFIX)]
                if not found:
                    raise ScanDataError(
                        f"{path.name} has no scan data - it was made by a version before {FIRST_VERSION} or with "
                        f"CLOUDSITREP_SCANDATA=off; scan that account again")
                if len(found) > 1:
                    raise ScanDataError(f"{path.name} holds {len(found)} scan data files; expected one")
                return z.read(found[0])
        return path.read_bytes()
    except (OSError, zipfile.BadZipFile) as exc:
        raise ScanDataError(f"could not read {path}: {exc}") from None


def load(path: Path):
    """(ScanResult, account_name, tool_version) from a report zip or a scan data file."""
    from .registry import COLLECTORS, load_all
    from .runner import ScanResult
    doc = _parse(_read_bytes(path), Path(path).name)
    r = doc.get("result")
    try:
        load_all()
        keys = list(r.get("collectors") or [])
        unknown = [k for k in keys if k not in COLLECTORS]
        if unknown:
            print(f"  note: {Path(path).name}: skipping unknown collector(s) {', '.join(unknown)} "
                  f"(made by another version?)", file=sys.stderr)
        res = ScanResult(account=str(r["account"]), partition=r["partition"], arn=r.get("arn", ""),
                         regions=list(r.get("regions") or []), started=r["started"], finished=r.get("finished"),
                         rows=r.get("rows") or {}, errors=r.get("errors") or [],
                         collectors=[COLLECTORS[k] for k in keys if k in COLLECTORS],
                         fips=bool(r.get("fips")), boundary=r.get("boundary", ""),
                         accounts=[str(a) for a in r.get("accounts") or []],
                         marking=r.get("marking", ""), designation=r.get("designation", ""),
                         extras=dict(r.get("extras") or {}))
    except (KeyError, AttributeError, TypeError) as exc:
        raise ScanDataError(f"{Path(path).name} is damaged: missing {exc}") from None
    return res, doc.get("account_name", ""), str(doc.get("tool_version", ""))
