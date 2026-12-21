"""A scan's raw data, saved so reports from several single-account scans can be combined later.

Every scan writes "<report name> - Scan Data.json.gz" next to its reports (and into its zip, in the Data
folder). `combine` reads these files back, with no AWS access, and builds one report from them.
Dates are stored with a type tag so they come back as dates, not text.
CLOUDSITREP_SCANDATA=off turns the file off.
"""
from __future__ import annotations

import gzip
import io
import json
import os
import re
import sys
import zipfile
from datetime import date, datetime
from pathlib import Path

FORMAT = "aws-situation-report-scan-data"
VERSION = 1
SUFFIX = " - Scan Data.json.gz"
FIRST_VERSION = "0.30.0"      # the first release whose report zips carry scan data
KEEP_EXTRAS = ("resumed",)
# Files come from other people (combine), so they are limited and checked, never trusted. A big scan's data is
# tens of MB; 256 MiB leaves a wide margin and still stops a decompression bomb.
MAX_BYTES = 256 << 20
_PARTITION = re.compile(r"aws(-[a-z]+)*")
_ACCOUNT = re.compile(r"[0-9]{12}")
_MULTI = re.compile(r"[0-9]{1,6} accounts")        # runner/combine name a multi-account result "N accounts"
# control characters (keeps tab, LF and CR), C1 controls, lone surrogates (a later utf-8 write would raise on them),
# and bidi controls (they reorder text on screen)
_CONTROL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ud800-\udfff\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
# resource IDs and Regions end up in generated commands: check their shape (lenient, any partition)
_REGION = re.compile(r"[a-z]{2}(-[a-z]+)+-\d{1,2}")
_ID_FIELDS = {"InstanceId": re.compile(r"(i|mi)-[0-9a-f]{1,17}"), "VolumeId": re.compile(r"vol-[0-9a-f]{1,17}"),
              "SnapshotId": re.compile(r"snap-[0-9a-f]{1,17}"), "AllocationId": re.compile(r"eipalloc-[0-9a-f]{1,17}")}   # ImageId is left out: launch templates can hold resolve:ssm:..., and it never reaches a command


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


def strip_control(doc):
    """Remove control characters from every string in a loaded document, keys included (in place; no recursion,
    so a deeply nested file can't overflow the stack). A control character in a name or tag is never wanted:
    it can break out of a report line, a file name or a generated command."""
    stack = [doc]
    while stack:
        o = stack.pop()
        items = list(o.items()) if isinstance(o, dict) else list(enumerate(o))
        for k, v in items:
            if isinstance(v, str):
                v = _CONTROL.sub("", v)
            elif isinstance(v, (dict, list)):
                stack.append(v)
            if isinstance(o, dict):
                nk = _CONTROL.sub("", k) if isinstance(k, str) else k
                if nk != k:
                    del o[k]
                o[nk] = v
            else:
                o[k] = v
    return doc


def _inflate(raw: bytes, label: str) -> bytes:
    """gzip bytes -> bytes, refusing more than MAX_BYTES (a few KB can expand to terabytes)."""
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
        out = gz.read(MAX_BYTES + 1)
    if len(out) > MAX_BYTES:
        raise ScanDataError(f"{label} is not a valid scan data file: it expands to more than "
                            f"{MAX_BYTES >> 20} MiB")
    return out


def _parse(raw: bytes, label: str):
    try:
        doc = json.loads(_inflate(raw, label).decode("utf-8"), object_hook=_decode)
        if isinstance(doc, dict):
            strip_control(doc)
    except ScanDataError:
        raise
    except (OSError, EOFError, ValueError, TypeError, RecursionError, UnicodeDecodeError, MemoryError) as exc:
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
                info = z.getinfo(found[0])
                if info.file_size > MAX_BYTES:
                    raise ScanDataError(f"{path.name} is not a valid scan data file: its scan data member is "
                                        f"{info.file_size >> 20} MiB (limit {MAX_BYTES >> 20} MiB)")
                with z.open(info) as fh:
                    data = fh.read(MAX_BYTES + 1)     # the declared size can lie: read bounded
                if len(data) > MAX_BYTES:
                    raise ScanDataError(f"{path.name} is not a valid scan data file: its scan data member is "
                                        f"larger than {MAX_BYTES >> 20} MiB")
                return data
        if path.stat().st_size > MAX_BYTES:
            raise ScanDataError(f"{path.name} is not a valid scan data file: it is larger than "
                                f"{MAX_BYTES >> 20} MiB")
        return path.read_bytes()
    except (OSError, zipfile.BadZipFile) as exc:
        raise ScanDataError(f"could not read {path}: {exc}") from None


def _check_row(row: dict, bad) -> None:
    """Refuse a row whose Region or resource ID is not shaped like AWS's (empty is fine)."""
    for field, pat in _ID_FIELDS.items():
        v = row.get(field)
        if v not in (None, "") and (not isinstance(v, str) or not pat.fullmatch(v)):
            bad(field, v)
    v = row.get("Region")
    if v not in (None, "", "global") and (not isinstance(v, str) or not _REGION.fullmatch(v)):
        bad("Region", v)


def _check(r: dict, name: str) -> None:
    """Refuse a result whose partition, accounts or shape would be unsafe to use in file names and commands."""
    def bad(what, v):
        raise ScanDataError(f"{name} is not a valid scan data file: bad {what} {str(v)[:40]!r}")
    p = r.get("partition")
    if not isinstance(p, str) or not _PARTITION.fullmatch(p):
        bad("partition", p)
    a = r.get("account")
    if not isinstance(a, str) or not (_ACCOUNT.fullmatch(a) or _MULTI.fullmatch(a)):
        bad("account", a)
    accts = r.get("accounts") or []
    if not isinstance(accts, list):
        bad("accounts", accts)
    for x in accts:
        if not isinstance(x, str) or not _ACCOUNT.fullmatch(x):
            bad("account in accounts", x)
    for key, kind in (("rows", dict), ("errors", list), ("regions", list), ("collectors", list), ("extras", dict)):
        if r.get(key) is not None and not isinstance(r[key], kind):
            bad(key, type(r[key]).__name__)
    if not all(isinstance(k, str) for k in r.get("collectors") or []):
        bad("collectors", "")
    for rows in (r.get("rows") or {}).values():
        for row in rows if isinstance(rows, list) else []:
            if isinstance(row, dict):
                _check_row(row, bad)
    for row in r.get("errors") or []:
        if isinstance(row, dict):
            _check_row({"Region": row.get("Region")}, bad)
    if not isinstance(r.get("started"), datetime) or (r.get("finished") is not None
                                                      and not isinstance(r["finished"], datetime)):
        bad("start/finish time", r.get("started"))


def load(path: Path):
    """(ScanResult, account_name, tool_version) from a report zip or a scan data file."""
    from .registry import COLLECTORS, load_all
    from .runner import ScanResult
    doc = _parse(_read_bytes(path), Path(path).name)
    r = doc.get("result")
    name = Path(path).name
    if not isinstance(r, dict):
        raise ScanDataError(f"{name} is not a valid scan data file: no scan result")
    _check(r, name)
    try:
        load_all()
        keys = list(r.get("collectors") or [])
        unknown = [k for k in keys if k not in COLLECTORS]
        if unknown:
            print(f"  note: {Path(path).name}: skipping unknown collector(s) {', '.join(unknown)} "
                  f"(made by another version?)", file=sys.stderr)
        res = ScanResult(account=r["account"], partition=r["partition"], arn=r.get("arn", ""),
                         regions=list(r.get("regions") or []), started=r["started"], finished=r.get("finished"),
                         rows=r.get("rows") or {}, errors=r.get("errors") or [],
                         collectors=[COLLECTORS[k] for k in keys if k in COLLECTORS],
                         fips=bool(r.get("fips")), boundary=r.get("boundary", ""),
                         accounts=list(r.get("accounts") or []),
                         marking=r.get("marking", ""), designation=r.get("designation", ""),
                         extras=dict(r.get("extras") or {}))
    except (KeyError, AttributeError, TypeError) as exc:
        raise ScanDataError(f"{Path(path).name} is damaged: missing {exc}") from None
    return res, doc.get("account_name", ""), str(doc.get("tool_version", ""))
