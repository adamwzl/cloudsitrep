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
from datetime import date, datetime, timedelta
from pathlib import Path

FORMAT = "aws-situation-report-scan-data"
VERSION = 2                   # 2: carries the coverage record (what was read, per account and Region)
SUFFIX = " - Scan Data.json.gz"
RESCAN = "run the scan again with this version"
KEEP_EXTRAS = ("resumed",)
# Files come from other people (combine), so they are limited and checked, never trusted. A big scan's data is
# tens of MB; 256 MiB leaves a wide margin and still stops a decompression bomb.
MAX_BYTES = 256 << 20
# Parsed, "[]," takes ~60x its size in memory, so the values are counted before parsing. A real scan has about
# 2 brackets and 15 commas in each ~400-byte row, so even a MAX_BYTES file stays near half of these; a file at
# both limits needs at most about 3 GB.
MAX_CONTAINERS = 5_000_000      # "[" and "{"
MAX_COMMAS = 20_000_000
_PARTITION = re.compile(r"aws(-[a-z]+)*")
_ACCOUNT = re.compile(r"[0-9]{12}")
_MULTI = re.compile(r"[0-9]{1,6} accounts")        # runner/combine name a multi-account result "N accounts"
# control characters (keeps tab, LF and CR), C1 controls, lone surrogates (a later utf-8 write would raise on them),
# and bidi controls (they reorder text on screen)
_CONTROL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ud800-\udfff\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
# resource IDs and Regions end up in generated commands: check their shape (lenient, any partition)
_REGION = re.compile(r"[a-z]{2,}(-[a-z]+)+-\d{1,2}")
_SEVERITIES = ("error", "partial", "info", "policy", "noroute")
_STATES = ("ok", "partial", "failed", "na", "skipped")
_ISO_DAY = re.compile(r"\d{4}-\d{2}-\d{2}")
_ID_FIELDS = {"InstanceId": re.compile(r"(i|mi)-[0-9a-f]{1,17}"), "VolumeId": re.compile(r"vol-[0-9a-f]{1,17}"),
              "SnapshotId": re.compile(r"snap-[0-9a-f]{1,17}"), "AllocationId": re.compile(r"eipalloc-[0-9a-f]{1,17}"),
              "GroupId": re.compile(r"sg-[0-9a-f]{1,17}"), "NetworkInterfaceId": re.compile(r"eni-[0-9a-f]{1,17}"),
              "SubnetId": re.compile(r"subnet-[0-9a-f]{1,17}")}
# ImageId is left out: launch templates can hold resolve:ssm:..., and it never reaches a command.
# VpcId can list several (internet gateways, ", "-joined) or be "(public)" (OpenSearch domains).
_VPC = re.compile(r"vpc-[0-9a-f]{1,17}|\(public\)")
# Columns the reports sort, add up, compare or call string methods on: a wrong type would crash them much later.
# Text columns hold text or nothing; number columns hold a finite number, "" or nothing.
_TEXT = frozenset("""Action AgentVersion AssociationStatus AttachedTo BaselineId BaselineName CVEs CidrBlock
    Classification ComputerName Engine FunctionUrlAuth IPAddress IamInstanceProfile IamRole ImageId
    InstanceName InstanceType KBId KnownExploited LastOperation Level Name NodeType OS PatchGroup PatchStatus PingStatus
    Platform Ports PrivateIp Protocol Publisher Ransomware ResourceType Schedule Scheme SecurityGroups Service
    Severity Source SSMAgent State Status Timezone Title Type UsageSource Verdict Version VolumeType""".split())
_NUMBER = frozenset("""ActiveAccessKeys Critical CriticalMissing DaysMissing DaysRunning Desired EstMonthlyCost
    FailedCount Forecast FreeGiB FreePct High InService InstalledPendingReboot InstalledRejected LastMonth MissingCount
    MonthToDate MonthlyCost MonthlySavings OtherNonCompliant SecurityMissing SizeGiB StoredGB TotalGiB Unhealthy
    UsedPct""".split())
_SHEET_NUMBER = {"service_quotas": ("Usage", "UsagePct", "Value")}    # other sheets use these names for text
# the reports call .lower() on these or sort by them, where "nothing" must be "" rather than null
_NEVER_NULL = ("ComputerName", "InstanceName", "Name", "Publisher", "Version")
# the reports look rows of these sheets up by instance ID: a row without one gets an empty one, not a crash
_HAS_ID = ("ec2_instances", "patch_compliance", "patch_details", "ssm_managed_nodes")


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
    from .coverage import of
    res = {
        "account": result.account, "partition": result.partition, "arn": result.arn,
        "regions": list(result.regions), "started": result.started, "finished": result.finished,
        "rows": result.rows, "errors": result.errors,
        "collectors": [c.key for c in result.collectors],
        "fips": bool(result.fips), "boundary": result.boundary, "accounts": list(result.accounts),
        "marking": result.marking, "designation": result.designation,
        "extras": {k: result.extras[k] for k in KEEP_EXTRAS if k in result.extras},
        "coverage": of(result),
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


def check_structure(data: bytes, label: str) -> None:
    """Refuse JSON with far more values than any real scan, before parsing it (memory)."""
    if data.count(b"[") + data.count(b"{") > MAX_CONTAINERS or data.count(b",") > MAX_COMMAS:
        raise ScanDataError(f"{label} is not a valid scan data file: it holds far more lists and values "
                            f"than a real scan")


def _parse(raw: bytes, label: str):
    try:
        data = _inflate(raw, label)
        check_structure(data, label)
        doc = json.loads(data.decode("utf-8"), object_hook=_decode)
        if isinstance(doc, dict):
            strip_control(doc)
    except ScanDataError:
        raise
    except (OSError, EOFError, ValueError, TypeError, RecursionError, UnicodeDecodeError, MemoryError) as exc:
        raise ScanDataError(f"could not read {label}: {exc}") from None
    if not isinstance(doc, dict) or doc.get("format") != FORMAT:
        raise ScanDataError(f"{label} is not a scan data file")
    version = doc.get("version")
    if version != VERSION:
        if isinstance(version, int) and version < VERSION:
            raise ScanDataError(f"{label} was made by an older CloudSitrep version; {RESCAN}")
        raise ScanDataError(f"{label} has scan data version {str(version)[:20]!r}; this version reads "
                            f"version {VERSION}. Combine it with the newer CloudSitrep version that made it")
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
                        f"{path.name} has no scan data - it was made by an older CloudSitrep version or with "
                        f"CLOUDSITREP_SCANDATA=off; {RESCAN}")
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


def _check_types(row: dict, bad, sheet: str) -> None:
    for field, v in row.items():
        if v is None:
            continue
        if field in _TEXT or field in _ID_FIELDS or field in ("Account", "Region", "VpcId"):
            if not isinstance(v, str):
                bad(field, v)
        elif ((field in _NUMBER or field in _SHEET_NUMBER.get(sheet, ()))
              and v != "" and not (isinstance(v, (int, float)) and -1e18 < v < 1e18)):     # refuses NaN too
            bad(field, v)
    for field in _NEVER_NULL:
        if field in row and row[field] is None:
            row[field] = ""
    if sheet in _HAS_ID and row.get("InstanceId") is None:
        row["InstanceId"] = ""


def _check_row(row: dict, bad, sheet: str = "") -> None:
    """Refuse a row whose Region or resource ID is not shaped like AWS's (empty is fine), or whose columns have
    a type the reports can't use."""
    _check_types(row, bad, sheet)
    for field, pat in _ID_FIELDS.items():
        v = row.get(field)
        if v not in (None, "") and (not isinstance(v, str) or not pat.fullmatch(v)):
            bad(field, v)
    v = row.get("VpcId")
    if v not in (None, "") and (not isinstance(v, str) or not all(map(_VPC.fullmatch, v.split(", ")))):
        bad("VpcId", v)
    v = row.get("ResourceId")     # Compute Optimizer's EC2 rows put it in a command
    if (sheet == "compute_optimizer" and row.get("ResourceType") == "EC2 Instance" and v not in (None, "")
            and (not isinstance(v, str) or not _ID_FIELDS["InstanceId"].fullmatch(v))):
        bad("ResourceId", v)
    v = row.get("Region")
    if v not in (None, "", "global") and (not isinstance(v, str) or not _REGION.fullmatch(v)):
        bad("Region", v)


def _aware(v) -> bool:
    return isinstance(v, datetime) and v.utcoffset() is not None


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
    for key in ("regions", "collectors"):
        if not all(isinstance(k, str) for k in r.get(key) or []):
            bad(key, "")
    for key in ("arn", "boundary", "marking", "designation"):
        if r.get(key) is not None and not isinstance(r[key], str):
            bad(key, r[key])
    # One set of accounts: the overlap check (combine) and the row check must mean the same one.
    if _ACCOUNT.fullmatch(a):
        if accts and accts != [a]:
            bad("accounts (they don't match the account)", accts)
    elif len(set(accts)) != len(accts) or len(accts) != int(a.split()[0]):
        bad("accounts (they don't match the account count)", accts)
    # A row is only ever stamped with the account that was scanned: another account's ID would put findings and
    # fix commands under an account this file does not cover.
    own = set(accts) or {a}
    if r.get("fips") is not None and not isinstance(r["fips"], bool):
        bad("fips", r["fips"])

    def check_account(row, bad=bad):
        v = row.get("Account")
        if v not in (None, "") and (not isinstance(v, str) or v not in own):
            bad("Account (not one of this file's accounts)", v)
    for sheet, rows in (r.get("rows") or {}).items():
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            bad("rows of", sheet)
        for number, row in enumerate(rows, 1):
            def bad_row(column, _value, where=f"row {number} of {sheet[:40]!r}"):    # never echo the value
                raise ScanDataError(f"{name} is not a valid scan data file: bad {column} in {where}")
            _check_row(row, bad_row, sheet)
            check_account(row, bad_row)
            seen = row.get("FirstSeenMissing")
            if seen not in (None, "") and not (isinstance(seen, str) and _ISO_DAY.fullmatch(seen) and _day(seen)):
                bad_row("FirstSeenMissing date", seen)
    for e in r.get("errors") or []:
        if not isinstance(e, dict):
            bad("errors entry", e)
        _check_row({"Region": e.get("Region")}, bad)
        for k, missing in (("Collector", ""), ("Region", ""), ("Severity", "error")):    # the report reads these
            if not isinstance(e.setdefault(k, missing), str):
                bad("errors entry", e)
        if not all(isinstance(e.get(k, ""), str) for k in ("Code", "Message")):
            bad("errors entry", e)
        if e["Severity"] not in _SEVERITIES:
            bad("errors severity", e["Severity"])
        if e["Collector"] != "account-access":    # names an account that could not be scanned
            check_account(e)
    denied = {e.get("Account") for e in r.get("errors") or [] if e["Collector"] == "account-access"}
    if not all(isinstance(x, str) and _ACCOUNT.fullmatch(x) for x in denied):
        bad("account that could not be scanned", "")
    _check_coverage(r.get("coverage"), own, denied, bad)
    res = (r.get("extras") or {}).get("resumed")
    if res and not (isinstance(res, dict) and isinstance(res.get("tasks"), int) and _aware(res.get("oldest"))):
        bad("resumed", res)
    if not _aware(r.get("started")) or (r.get("finished") is not None and not _aware(r["finished"])):
        bad("start/finish time", r.get("started"))


def _day(v: str) -> bool:
    try:
        date.fromisoformat(v)
        return True
    except ValueError:
        return False


def _check_coverage(cov, own: set, denied: set, bad) -> None:
    """The record of what was read decides what counts as fixed, so it is required and checked."""
    if not isinstance(cov, dict) or not own <= set(cov) or not set(cov) <= own | denied:
        bad("coverage record (missing, or for other accounts)", "")
    for entry in cov.values():
        if not (isinstance(entry, dict) and _aware(entry.get("started")) and isinstance(entry.get("fips"), bool)
                and isinstance(entry.get("read"), dict)
                and isinstance(entry.get("no_cost", []), list)
                and all(isinstance(k, str) for k in entry.get("no_cost", []))):
            bad("coverage entry", entry)
        # when a resumed scan's oldest data was collected: never after the scan it belongs to
        if "oldest" in entry and not (_aware(entry["oldest"])
                                      and entry["oldest"] - timedelta(minutes=5) <= entry["started"]):
            bad("coverage entry (oldest)", "")
        for regions in entry["read"].values():
            if not (isinstance(regions, dict)
                    and all((k == "global" or _REGION.fullmatch(k)) and v in _STATES for k, v in regions.items())):
                bad("coverage states", regions)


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
    for key in ("account_name", "tool_version"):
        if doc.get(key) is not None and not isinstance(doc[key], str):
            raise ScanDataError(f"{name} is not a valid scan data file: bad {key}")
    try:
        load_all()
        keys = list(r.get("collectors") or [])
        unknown = [k for k in keys if k not in COLLECTORS]
        if unknown:
            print(f"  note: {Path(path).name}: skipping unknown collector(s) {', '.join(unknown)} "
                  f"(made by another version?)", file=sys.stderr)
        res = ScanResult(account=r["account"], partition=r["partition"], arn=r.get("arn") or "",
                         regions=list(r.get("regions") or []), started=r["started"], finished=r.get("finished"),
                         rows=r.get("rows") or {}, errors=r.get("errors") or [],
                         collectors=[COLLECTORS[k] for k in keys if k in COLLECTORS],
                         fips=bool(r.get("fips")), boundary=r.get("boundary") or "",
                         accounts=list(r.get("accounts") or []),
                         marking=r.get("marking") or "", designation=r.get("designation") or "",
                         extras=dict(r.get("extras") or {}), coverage=r["coverage"])
    except (KeyError, AttributeError, TypeError) as exc:
        raise ScanDataError(f"{Path(path).name} is damaged: missing {exc}") from None
    return res, doc.get("account_name") or "", str(doc.get("tool_version") or "")
