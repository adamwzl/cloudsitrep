"""Export / drill-down: one or more report sheets, filtered, as a small Excel workbook or CSV files.

    cloudsitrep export -s ec2_instances --where State=stopped
    cloudsitrep export -s ec2_instances,rds_instances --where State=stopped,available --scan -r us
    cloudsitrep export -s operations_checks --where Severity=High --columns Resource,Check,Due

Data comes from the last scan (every scan saves its data for this, owner-only, under
<output>/.cloudsitrep-data) or, with --scan, from a scan of just what is needed for the chosen
sheets. Nothing else is written: no Briefing, history, tickets or zip. Exports go to <output>/exports.
"""
from __future__ import annotations

import gzip
import json
import os
import re
import sys
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from .output import _cell, _columns, _csv_safe, owner_only, safe_filename
from .cost_mode import by_account, keys_left_out
from .coverage import SUSPECT
from .registry import COLLECTORS, GROUPS, load_all
from .util import file_part, inside
from .xlsxutil import guard_cells

SNAPSHOT_DIR = ".cloudsitrep-data"
EXPORT_DIR = "exports"
PATCHING = ["core", "ssm", "patching"]
LIFECYCLE = ["ec2_instances", "lambda_functions", "rds_engine_lifecycle", "eks_versions", "eks_clusters",
             "beanstalk_environments", "elasticache_clusters", "opensearch_domains", "rds_instances",
             "rds_clusters", "workspaces", "mq_brokers", "msk_clusters", "emr_clusters", "sagemaker_notebooks"]

# Report sheets built from several resource types: key -> (title, what a --scan has to collect).
# patch_compliance and ssm_managed_nodes keep their collector key but export the report's view of them.
DERIVED: dict[str, tuple[str, list[str]]] = {
    "fix_first": ("Fix First", PATCHING),
    "operations_checks": ("Operations Checks", ["all"]),
    "patch_compliance": ("Patch Compliance", PATCHING),
    "missing_patches": ("Missing Patches", PATCHING),
    "patch_coverage": ("Patch Coverage", PATCHING),
    "ssm_managed_nodes": ("SSM Managed", ["ec2_instances", "ssm_managed_nodes"]),
    "ssm_not_managed": ("SSM Not Managed", ["ec2_instances", "ssm_managed_nodes"]),
    "end_of_support": ("End of Support", LIFECYCLE),
    "savings_recommendations": ("Savings Recommendations", ["cost", "ec2_instances", "ebs_volumes"]),
    "delete_candidates": ("Delete Candidates", ["cost", "ec2_instances", "ebs_volumes"]),
    "ip_history": ("IP Address History", ["ec2_instances"]),
    "os_summary": ("OS Summary", ["ec2_instances"]),
    "software_summary": ("Software Summary", ["software_inventory"]),
    "poam": ("POA&M", ["all"]),                       # every open finding as a plan-of-action item
    "fix_commands": ("Fix Commands", ["all"]),       # one command per check, from the operations findings
}
# Collectors a report sheet can't be empty without: when one wasn't read, "no rows" must not read as none.
_SAVINGS_NEEDS = ("cost_optimization_hub", "compute_optimizer", "ebs_volumes", "ec2_instances")
NEEDS: dict[str, tuple[str, ...]] = {
    "fix_first": ("patch_compliance", "patch_details", "ec2_instances"),
    "patch_compliance": ("patch_compliance", "ec2_instances"),
    "missing_patches": ("patch_details",),
    "patch_coverage": ("patch_schedules", "patch_compliance", "ec2_instances"),
    "ssm_managed_nodes": ("ssm_managed_nodes",),
    "ssm_not_managed": ("ec2_instances", "ssm_managed_nodes"),
    "end_of_support": tuple(LIFECYCLE),
    "savings_recommendations": _SAVINGS_NEEDS,
    "delete_candidates": _SAVINGS_NEEDS,
    "ip_history": ("ec2_instances",),
    "os_summary": ("ec2_instances",),
    "software_summary": ("software_inventory",),
}
# built from whatever the checks looked at: empty is only "none" when everything was read
FROM_CHECKS = ("operations_checks", "poam", "fix_commands")
# Columns worth offering as filters first, in this order (others follow if they have few values).
PREFERRED = ("State", "Status", "Severity", "PatchStatus", "Compliance", "ComplianceStatus", "Health",
             "Region", "Account", "Platform", "OS", "OSName", "Engine", "EngineVersion", "InstanceType",
             "Type", "Protocol", "ReachableFrom", "Category", "Check", "Managed", "ResourceType", "Runtime", "Classification")
MAX_FILTER_VALUES = 30

# Sheets of things that can be started and stopped, and the column that holds the run state. Anything
# else (EBS in-use/available, key Active/Inactive, health statuses) is deliberately not here.
RUN_STATE_COLUMNS = {"ec2_instances": "State", "ec2_health": "State", "rds_instances": "Status",
                     "rds_clusters": "Status", "ssm_managed_nodes": "State", "ssm_not_managed": "State",
                     "patch_compliance": "State", "patch_coverage": "State",
                     "workspaces": "State", "appstream": "State",   # WorkSpaces AVAILABLE / STOPPED, AppStream RUNNING / STOPPED
                     "emr_clusters": "State", "sagemaker_notebooks": "State", "redshift_clusters": "State"}  # EMR WAITING = idle but running, SageMaker InService / Stopped, Redshift available / paused
# shutting-down / terminated (and any in-between RDS status) are in neither group; they show under All
RUN_STATE = {"running": ("running", "pending", "starting", "available", "rebooting", "bootstrapping", "waiting",
                         "inservice", "resuming"),
             "stopped": ("stopped", "stopping", "paused", "pausing")}


class ExportError(Exception):
    """A user-facing problem (unknown sheet or column, no saved data): exit code 2."""


# ---------------------------------------------------------------- views

def view_title(key: str) -> str:
    load_all()
    if key in DERIVED:
        return DERIVED[key][0]
    if key in COLLECTORS:
        return COLLECTORS[key].title
    return key


def all_view_keys() -> list[str]:
    """Report sheets first (Fix First, Operations Checks, ...), then each group's resource types."""
    load_all()
    keys = [k for k in DERIVED if k not in COLLECTORS]
    order = list(GROUPS)
    cols = sorted(COLLECTORS.values(), key=lambda c: order.index(c.group) if c.group in order else 99)
    return keys + [c.key for c in cols]


def view_group(key: str) -> str:
    load_all()
    if key in DERIVED and key not in COLLECTORS:
        return "report"
    return COLLECTORS[key].group if key in COLLECTORS else "other"


def resolve_views(spec: list[str]) -> list[str]:
    """Sheet keys, group names or sheet titles (case-insensitive) -> sheet keys, in the order given."""
    load_all()
    known = all_view_keys()
    by_title = {view_title(k).lower(): k for k in known}
    out: list[str] = []
    bad: list[str] = []
    for raw in spec:
        s = raw.strip()
        low = s.lower()
        if not s:
            continue
        if low == "all":
            out += known
        elif low in GROUPS:
            out += [c.key for c in COLLECTORS.values() if c.group == low]
        elif low in known:
            out.append(low)
        elif low in by_title:
            out.append(by_title[low])
        else:
            bad.append(s)
    if bad:
        raise ExportError(f"unknown sheet(s): {', '.join(bad)}. `cloudsitrep export --list` shows them")
    if not out:
        raise ExportError("choose at least one sheet with -s (for example -s ec2_instances)")
    return list(dict.fromkeys(out))


# A sheet that shows columns joined from another collector: scanning the sheet scans that one too
# (EC2 Instances carries DiskStatus, DiskUsedMaxPct and Disks from Disk Space).
ALSO_SCAN = {"ec2_instances": ["disk_space"]}


def scan_services(views: list[str]) -> list[str]:
    """What a --scan has to collect for these sheets."""
    need: list[str] = []
    for v in views:
        need += DERIVED[v][1] if v in DERIVED else [v, *ALSO_SCAN.get(v, [])]
    return ["all"] if "all" in need else list(dict.fromkeys(need))


def _clean(rows: list[dict]) -> list[dict]:
    return [{k: v for k, v in r.items() if not str(k).startswith("_")} for r in rows]


def build_views(res, ops=None, log=None) -> dict[str, list[dict]]:
    """Every sheet this scan can produce, as plain rows (what an export or snapshot holds)."""
    from .output import _has_lifecycle, split_inventory
    inv = split_inventory(res)
    R = inv.rows
    views: dict[str, list[dict]] = {}
    for col in inv.collectors:
        if col.key in R:
            views[col.key] = _clean(R[col.key])

    def derived(key, fn):
        try:
            views[key] = _clean(fn())
        except Exception as exc:  # noqa: BLE001 - one sheet failing must not lose the others
            if log:
                log(f"  note: could not build {DERIVED[key][0]} for export: {exc}")

    if "patch_compliance" in R:
        from .fixfirst import fix_first_rows
        from .patching import missing_patch_rows, status_rows
        derived("patch_compliance", lambda: status_rows(inv))
        derived("missing_patches", lambda: missing_patch_rows(inv))
        derived("fix_first", lambda: fix_first_rows(inv))
    if "ssm_managed_nodes" in R:
        from .ssm import managed_rows, unmanaged_rows
        derived("ssm_managed_nodes", lambda: managed_rows(inv))
        derived("ssm_not_managed", lambda: unmanaged_rows(inv))
    if "patch_schedules" in R and "ec2_instances" in R:
        from .schedule import coverage_rows
        derived("patch_coverage", lambda: coverage_rows(inv))
    if _has_lifecycle(inv):
        from .lifecycle import support_rows
        derived("end_of_support", lambda: support_rows(inv))
    if any(k in R for k in ("cost_by_service", "cost_optimization_hub", "compute_optimizer")):
        from .cost import savings_rows
        derived("savings_recommendations", lambda: savings_rows(inv))
        derived("delete_candidates", lambda: [r for r in savings_rows(inv) if r.get("DeleteCandidate")])
    if "ec2_instances" in R:
        from .history import ip_history_rows
        derived("ip_history", lambda: ip_history_rows(inv))
        from .summarysheets import os_summary
        derived("os_summary", lambda: os_summary(inv))
    if "software_inventory" in R:
        from .summarysheets import software_summary
        derived("software_summary", lambda: software_summary(inv))
    if ops is not None:
        from .opschecks import finding_rows
        from .tickets import fix_command_rows
        derived("operations_checks", lambda: finding_rows(ops[0]))
        derived("fix_commands", lambda: fix_command_rows(ops[0]))
        from .poam import poam_rows
        derived("poam", lambda: poam_rows(inv, ops[0]))
    return views


# ---------------------------------------------------------------- snapshots (data saved by each scan)

def snapshots_enabled() -> int:
    """How many scans' data to keep for exports: CLOUDSITREP_SNAPSHOTS (default 10; 0 or off = none)."""
    raw = os.environ.get("CLOUDSITREP_SNAPSHOTS", "10").strip().lower()
    if raw in ("off", "no", "false"):
        return 0
    try:
        return max(0, int(raw))
    except ValueError:
        return 10


def _default(o):
    if isinstance(o, (datetime, date)):
        return o.isoformat()
    if isinstance(o, set):
        return sorted(o)
    return str(o)


def save_snapshot(res, output: Path, views: dict[str, list[dict]], account_name: str = "",
                  regions_asked: list[str] | None = None, stamp: datetime | None = None) -> Path | None:
    """Save this scan's sheets for later exports. Owner-only, newest N kept. Never fails a scan."""
    keep = snapshots_enabled()
    if not keep:
        return None
    from .runner import scan_status
    folder = Path(output) / SNAPSHOT_DIR
    accounts = res.accounts or [res.account]
    # `stamp` (combine) is when the data was saved, so the combined run sorts newest and `export` picks it
    stamp = (stamp or res.started).astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    try:
        path = inside(folder, folder / f"{file_part(stamp)}-{file_part(accounts[0])}{'-plus' if len(accounts) > 1 else ''}.json.gz")
    except ValueError:
        return None
    from . import version_label
    doc = {"version": 1, "tool_version": version_label(), "account": res.account, "accounts": accounts, "partition": res.partition,
           "arn": res.arn, "regions": res.regions, "started": res.started, "finished": res.finished,
           "marking": res.marking, "designation": res.designation, "status": scan_status(res),
           "account_name": account_name, "errors": res.errors, "unread": _unread(res), "read": _read(res),
           **({"no_cost": by_account(res)} if by_account(res) else {}),
           "views": {k: {"title": view_title(k), "rows": v} for k, v in views.items()}}
    old = os.umask(0o077)
    try:
        folder.mkdir(parents=True, exist_ok=True)
        owner_only(folder)
        tmp = path.with_suffix(".tmp")
        with gzip.open(tmp, "wt", encoding="utf-8") as fh:
            json.dump(doc, fh, default=_default)
        os.replace(tmp, path)
        owner_only(path)
    except OSError:
        return None
    finally:
        os.umask(old)
    for stale in list_snapshots(output)[keep:]:
        try:
            stale.unlink()
        except OSError:
            pass
    return path


def _unread(res) -> list[str]:
    """Collectors that were not read in full for some account or Region."""
    from .coverage import gaps
    return sorted({key for _, key, _ in gaps(res, [c.key for c in res.collectors])} | set(keys_left_out(res)))


def _read(res) -> list[str]:
    """Collectors that were read in full (or that AWS doesn't offer where the scan looked)."""
    from .coverage import extent
    load_all()
    return sorted(k for k in COLLECTORS if extent(res, (k,)) == "all")


def list_snapshots(output: Path) -> list[Path]:
    """Saved scan data, newest first."""
    folder = Path(output) / SNAPSHOT_DIR
    try:
        return sorted(folder.glob("*.json.gz"), key=lambda p: p.name, reverse=True)
    except OSError:
        return []


def _with_os_end_of_life(rows: list[dict]) -> list[dict]:
    """Export view of rows that have an OS: OSSupport becomes OSEndOfLife (the date support ends, from the
    bundled table; blank if unknown). Done here so old saved scans, xlsx, CSV and the filter menu all agree."""
    if not any(isinstance(r, dict) and "OS" in r for r in rows):
        return rows
    from .osinfo import support_ends
    return [_place_eol(r, support_ends(r.get("OS", ""))) for r in rows]


def _place_eol(r: dict, ends) -> dict:
    """Copy of r with OSEndOfLife where OSSupport was (else right after OS) and OSSupport dropped."""
    has_sup = "OSSupport" in r
    new = {}
    for k, v in r.items():
        if k == "OSEndOfLife":
            continue
        if k == "OSSupport":
            new["OSEndOfLife"] = ends or ""
        else:
            new[k] = v
            if k == "OS" and not has_sup:
                new["OSEndOfLife"] = ends or ""
    return new


@dataclass
class Snapshot:
    path: Path | None
    meta: dict
    views: dict[str, list[dict]] = field(default_factory=dict)

    def __post_init__(self):
        self.views = {k: _with_os_end_of_life(v) for k, v in self.views.items()}

    @property
    def started(self) -> datetime:
        s = self.meta.get("started")
        if isinstance(s, datetime):
            return s
        try:
            return datetime.fromisoformat(str(s))
        except ValueError:
            return datetime.now(timezone.utc)

    def describe(self) -> str:
        accts = self.meta.get("accounts") or [self.meta.get("account", "?")]
        who = accts[0] + (f" +{len(accts) - 1} more" if len(accts) > 1 else "")
        name = f" ({self.meta['account_name']})" if self.meta.get("account_name") else ""
        when = self.started.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        kind = ", no-cost scan" if self.meta.get("no_cost") else ""
        return f"{when}, account {who}{name}, {len(self.views)} sheets{kind}"


def load_snapshot(path: Path) -> Snapshot:
    """A saved scan file. `--from FILE` can point at one someone else sent, so it is size-limited and checked."""
    from . import scandata
    try:
        with gzip.open(path, "rb") as fh:
            raw = fh.read(scandata.MAX_BYTES + 1)
        if len(raw) > scandata.MAX_BYTES:
            raise ExportError(f"{path} is too large to be saved scan data (over {scandata.MAX_BYTES >> 20} MiB)")
        scandata.check_structure(raw, str(path))
        doc = json.loads(raw.decode("utf-8"))
        if not isinstance(doc, dict) or not isinstance(doc.get("views") or {}, dict):
            raise ExportError(f"{path} is not saved scan data")
        scandata.strip_control(doc)
        saved = doc.get("no_cost", {})
        if not (isinstance(saved, dict) and all(isinstance(v, list) and all(isinstance(k, str) for k in v)
                                                for v in saved.values())):
            raise ExportError(f"{path} is not valid saved scan data: bad no-cost record")
    except (OSError, EOFError, ValueError, TypeError, RecursionError, MemoryError, scandata.ScanDataError) as exc:
        raise ExportError(f"could not read saved scan data {path}: {exc}") from None
    accts = doc.get("accounts") or []
    if not (isinstance(doc.get("partition", "aws"), str) and scandata._PARTITION.fullmatch(doc.get("partition", "aws"))
            and isinstance(accts, list) and all(isinstance(a, str) and scandata._ACCOUNT.fullmatch(a) for a in accts)):
        raise ExportError(f"{path} is not valid saved scan data: bad partition or account")
    views = {k: v.get("rows", []) for k, v in (doc.get("views") or {}).items() if isinstance(v, dict)}
    errors, unread = doc.get("errors") or [], doc.get("unread") or []
    if not all(isinstance(v, list) and all(isinstance(r, dict) for r in v) for v in views.values()) \
            or not (isinstance(errors, list) and all(isinstance(e, dict) for e in errors)) \
            or not (isinstance(unread, list) and all(isinstance(k, str) for k in unread)) \
            or not (isinstance(doc.get("read", []), list) and all(isinstance(k, str) for k in doc.get("read", []))):
        raise ExportError(f"{path} is not valid saved scan data: bad rows or errors; run the scan again")
    return Snapshot(Path(path), doc, views)


def from_result(res, views: dict[str, list[dict]], account_name: str = "") -> Snapshot:
    from .runner import scan_status
    meta = {"account": res.account, "accounts": res.accounts or [res.account], "partition": res.partition,
            "arn": res.arn, "regions": res.regions, "started": res.started, "marking": res.marking,
            "designation": res.designation, "status": scan_status(res), "account_name": account_name,
            "errors": res.errors, "unread": _unread(res), "read": _read(res)}
    if by_account(res):
        meta["no_cost"] = by_account(res)
    return Snapshot(None, meta, views)


def pick_snapshot(output: Path, views: list[str], source: str | None = None) -> Snapshot:
    """The newest saved scan that has every requested sheet (or the file given with --from)."""
    if source and source != "latest":
        return load_snapshot(Path(source).expanduser())
    found = list_snapshots(output)
    if not found:
        raise ExportError(f"no saved scan data in {Path(output) / SNAPSHOT_DIR}. Run a scan first, or "
                          f"add --scan to scan just these sheets now")
    for p in found:
        snap = load_snapshot(p)
        if all(v in snap.views for v in views):
            return snap
    newest = load_snapshot(found[0])
    missing = [view_title(v) for v in views if v not in newest.views]
    raise ExportError(f"the saved scans don't include {', '.join(missing)}. Add --scan to scan "
                      f"{'it' if len(missing) == 1 else 'them'} now")


# ---------------------------------------------------------------- filters

@dataclass
class Filter:
    view: str | None        # None = every chosen sheet that has the column
    column: str
    op: str                 # "=", "!=", "~", or a comparison: "<", ">", "<=", ">="
    values: list[str]

    def text(self) -> str:
        if self.op in COMPARE_OPS:
            return f"{self.column} {_compare_words(self.op, self.values[0])}"
        return f"{self.column} {'contains' if self.op == '~' else self.op} {', '.join(self.values)}"


COMPARE_OPS = ("<", ">", "<=", ">=")
_WHERE = re.compile(r"^\s*(?:(?P<view>[A-Za-z0-9_]+)\.)?(?P<col>[^=!~<>]+?)\s*"
                    r"(?P<op>!=|<=|>=|=|~|<|>)\s*(?P<vals>.*)$")
_DAYS = re.compile(r"^(\d+(?:\.\d+)?)\s*d$", re.I)
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _now() -> datetime:
    """The clock the 'Nd' comparisons use (UTC). Tests replace this."""
    return datetime.now(timezone.utc)


def _compare_kind(value: str):
    """('days', N) for '30d', ('date', date) for '2025-01-01', ('num', N) for '30'; None if none of those."""
    v = value.strip()
    m = _DAYS.match(v)
    if m:
        return "days", float(m.group(1))
    if _DATE.match(v):
        try:
            return "date", date.fromisoformat(v)
        except ValueError:
            return None
    try:
        return "num", float(v)
    except ValueError:
        return None


def _compare_words(op: str, value: str) -> str:
    kind = _compare_kind(value)
    if kind and kind[0] == "days":
        return {">": f"more than {value[:-1]} days ago", ">=": f"{value[:-1]} days ago or more",
                "<": f"within the last {value[:-1]} days", "<=": f"within the last {value[:-1]} days"}[op].replace(
                    " 1 days", " 1 day")
    if kind and kind[0] == "num":
        return {">": "over", ">=": "at least", "<": "under", "<=": "at most"}[op] + f" {value}"
    return {">": "after", ">=": "on or after", "<": "before", "<=": "on or before"}[op] + f" {value}"


def parse_where(spec: str) -> Filter:
    """Row filters for `export --where`:

    'State=stopped', 'State=running,stopped', 'Severity!=Low', 'Name~web', 'ec2_instances.State=stopped'.

    Date and number comparisons use < > <= >= with one value:
      LaunchTime<2025-01-01   before that date (UTC; > is after it)
      LaunchTime>30d          more than 30 days ago (older than 30 days)
      LaunchTime<30d          within the last 30 days
      DaysMissing>30          plain numbers compare numerically
    Rows whose cell is empty or not a date/number are left out of a comparison.
    """
    m = _WHERE.match(spec or "")
    if not m or not m.group("vals").strip():
        raise ExportError(f"--where {spec!r}: use COLUMN=VALUE[,VALUE] (also != and ~ for 'contains', and "
                          f"< > <= >= with a date, Nd or number), optionally SHEET.COLUMN=VALUE")
    view = m.group("view")
    if view:
        view = resolve_views([view])[0]
    op = m.group("op")
    if op in COMPARE_OPS:
        value = m.group("vals").strip()
        if _compare_kind(value) is None:
            raise ExportError(f"--where {spec!r}: {op} needs a date (2025-01-01), a number of days (30d) or a "
                              f"number, not {value!r}")
        return Filter(view, m.group("col").strip(), op, [value])
    return Filter(view, m.group("col").strip(), op,
                  [v.strip() for v in m.group("vals").split(",") if v.strip()])


def _cell_datetime(v):
    """A UTC-aware datetime from a datetime/date or an ISO string; None if it isn't one."""
    if isinstance(v, bool) or v is None:
        return None
    if isinstance(v, datetime):
        d = v
    elif isinstance(v, date):
        d = datetime(v.year, v.month, v.day)
    elif isinstance(v, str):
        s = v.strip()
        if not re.match(r"^\d{4}-\d{2}-\d{2}", s):
            return None
        s = re.sub(r"Z$", "+00:00", s)
        s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s) if re.search(r"[T ]\d", s) else s
        s = re.sub(r"\.(\d+)", lambda m: "." + (m.group(1) + "000000")[:6], s)
        try:
            d = datetime.fromisoformat(s)
        except ValueError:
            return None
    else:
        return None
    return d.replace(tzinfo=timezone.utc) if d.tzinfo is None else d.astimezone(timezone.utc)


def _cell_number(v):
    if isinstance(v, bool) or v is None:
        return None
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, str):
        try:
            return float(v.strip())
        except ValueError:
            return None
    return None


def _compare(op: str, a, b) -> bool:
    return {"<": a < b, ">": a > b, "<=": a <= b, ">=": a >= b}[op]


def _compare_rows(rows: list[dict], col: str, op: str, value: str) -> list[dict]:
    kind, want = _compare_kind(value)
    out = []
    now = _now()
    for r in rows:
        raw = r.get(col)
        if kind == "num":
            n = _cell_number(raw)
            ok = n is not None and _compare(op, n, want)
        else:
            d = _cell_datetime(raw)
            if d is None:
                ok = False
            elif kind == "date":
                ok = _compare(op, d.date(), want)
            else:
                # age > 30d means dated before the cutoff; age < 30d means dated after it
                cutoff = now - timedelta(days=want)
                ok = _compare({"<": ">", ">": "<", "<=": ">=", ">=": "<="}[op], d, cutoff)
        if ok:
            out.append(r)
    return out


def _match_col(rows: list[dict], column: str) -> str | None:
    cols = _columns(rows)
    low = column.lower()
    return next((c for c in cols if c.lower() == low), None)


def _text(v) -> str:
    return str(_cell(v)).strip().lower()


def apply_filters(rows: list[dict], filters: list[Filter]) -> list[dict]:
    out = rows
    for f in filters:
        col = _match_col(rows, f.column)
        if col is None:
            continue
        if f.op in COMPARE_OPS:
            out = _compare_rows(out, col, f.op, f.values[0])
            continue
        want = [v.lower() for v in f.values]
        if f.op == "=":
            out = [r for r in out if _text(r.get(col)) in want]
        elif f.op == "!=":
            out = [r for r in out if _text(r.get(col)) not in want]
        else:
            out = [r for r in out if any(w in _text(r.get(col)) for w in want)]
    return out


def filters_for(view: str, rows: list[dict], filters: list[Filter]) -> list[Filter]:
    """The filters for this sheet, spelled as the data spells them (State=stopped, not state=STOPPED)."""
    out = []
    for f in filters:
        col = _match_col(rows, f.column) if f.view in (None, view) else None
        if col is None:
            continue
        values = f.values
        if f.op not in ("~",) + COMPARE_OPS:
            actual = {_text(r.get(col)): str(_cell(r.get(col))) for r in rows}
            values = [actual.get(v.lower(), v) for v in f.values]
        out.append(Filter(f.view, col, f.op, values))
    return out


def check_filters(views: dict[str, list[dict]], filters: list[Filter]) -> None:
    """Every filter must apply to at least one chosen sheet, so a typo never exports everything."""
    for f in filters:
        targets = [f.view] if f.view else list(views)
        if f.view and f.view not in views:
            raise ExportError(f"--where {f.view}.{f.column}: {view_title(f.view)} is not one of the chosen sheets")
        if not any(_match_col(views[v], f.column) for v in targets if views.get(v)):
            sample = sorted({c for v in targets for c in _columns(views.get(v) or [])})[:40]
            if not any(views.get(v) for v in targets):
                continue           # no rows at all: nothing to filter, the export says so
            raise ExportError(f"--where: no column {f.column!r} in {', '.join(view_title(v) for v in targets)}. "
                              f"Columns: {', '.join(sample)}")


def filter_columns(rows: list[dict], limit: int = 12) -> list[tuple[str, list[tuple[str, int]]]]:
    """Columns worth filtering on: few distinct values (State, Region, Severity...), preferred ones first."""
    from collections import Counter
    out = []
    cols = _columns(rows)
    ordered = [c for p in PREFERRED for c in cols if c.lower() == p.lower()] + \
              [c for c in cols if c.lower() not in {p.lower() for p in PREFERRED}]
    for c in ordered:
        counts = Counter(str(_cell(r.get(c))) for r in rows)
        counts.pop("", None)
        if 2 <= len(counts) <= MAX_FILTER_VALUES or (c in PREFERRED and len(counts) == 1 and len(rows) > 1):
            if any(len(k) > 60 for k in counts):
                continue
            out.append((c, sorted(counts.items(), key=lambda kv: (-kv[1], kv[0].lower()))))
        if len(out) >= limit:
            break
    return out


def run_state_split(view: str, rows: list[dict]):
    """(column, {"running": (n, values), "stopped": (n, values)}) for a sheet with a run state, listing only
    the groups that have rows and the values as the data spells them; None if the sheet has none."""
    col = _match_col(rows, RUN_STATE_COLUMNS[view]) if view in RUN_STATE_COLUMNS else None
    if col is None:
        return None
    groups = {}
    for name, names in RUN_STATE.items():
        have = {str(_cell(r.get(col))): _text(r.get(col)) for r in rows if _text(r.get(col)) in names}
        n = sum(1 for r in rows if _text(r.get(col)) in names)
        if n:
            groups[name] = (n, sorted(have))
    return (col, groups) if groups else None


def state_filter(view: str, which: str) -> Filter:
    """The --state running|stopped filter for one sheet (values are matched ignoring case)."""
    return Filter(view, RUN_STATE_COLUMNS[view], "=", list(RUN_STATE[which]))


def select_columns(rows: list[dict], wanted: list[str]) -> list[str]:
    cols = _columns(rows)
    if not wanted:
        return cols
    by_low = {c.lower(): c for c in cols}
    return [by_low[w.lower()] for w in wanted if w.lower() in by_low] or cols


# ---------------------------------------------------------------- writing

_ISO = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?$")


def _xl(v):
    """Snapshot values are JSON: turn ISO timestamps back into dates Excel can sort."""
    v = _cell(v)
    if isinstance(v, str) and _ISO.match(v):
        try:
            d = datetime.fromisoformat(v.replace("Z", "+00:00"))
            return d.astimezone(timezone.utc).replace(tzinfo=None) if d.tzinfo else d
        except ValueError:
            return v
    return v


def _result_for(snap: Snapshot):
    """A minimal ScanResult so exports carry the same marking, properties and print header as reports."""
    from .runner import ScanResult
    m = snap.meta
    res = ScanResult(account=str(m.get("account", "")), partition=m.get("partition", "aws"),
                     arn=m.get("arn", ""), regions=list(m.get("regions") or []), started=snap.started)
    res.accounts = list(m.get("accounts") or [])
    res.marking, res.designation = m.get("marking", ""), m.get("designation", "")
    res.errors = list(m.get("errors") or [])
    if m.get("no_cost"):
        res.extras["no_cost"] = m["no_cost"]
    if m.get("status") in ("Complete", "Partial", "Failed"):
        res.extras["saved_status"] = m["status"]       # the rows are not here to work it out again
    return res


@dataclass
class Part:
    view: str
    rows: list[dict]
    total: int
    filters: list[Filter]
    columns: list[str]
    unread: bool = False     # a source of this sheet could not be read: empty is not "none"
    absent: list[str] = field(default_factory=list)     # sources that weren't part of the scan


UNREAD_NOTE = ("Some of this sheet's data could not be read in the scan, was not part of it, or was left out of a "
               "no-cost scan, so it may be incomplete (see Scan Errors).")


def _sheet_unread(snap: Snapshot, view: str) -> bool:
    """Did a collector behind this sheet fail, for any account or Region?"""
    load_all()
    sources = scan_services([view])
    keys = {k for k in COLLECTORS if any(s in ("all", k, COLLECTORS[k].group) for s in sources)}
    bad = {e.get("Collector") for e in snap.meta.get("errors") or [] if e.get("Severity") != "info"
           or e.get("Code") in SUSPECT}
    return bool(keys & (bad | set(snap.meta.get("unread") or []))) or bool(bad & {"account-access", "regions"})


def _not_in_scan(snap: Snapshot, view: str, empty: bool) -> list[str]:
    """Collectors this sheet needs that the saved scan doesn't show as read."""
    load_all()
    needs = NEEDS.get(view) or (tuple(COLLECTORS) if view in FROM_CHECKS and empty else ())
    read = snap.meta.get("read")
    if read is None:       # saved before "read" was recorded: only a collector with its own sheet is known
        read = set(snap.views) - set(snap.meta.get("unread") or [])
    return [k for k in needs if k not in read]


def prepare(snap: Snapshot, views: list[str], filters: list[Filter],
            columns: list[str] | None = None) -> list[Part]:
    missing = [view_title(v) for v in views if v not in snap.views]
    if missing:
        raise ExportError(f"the saved scan doesn't include {', '.join(missing)}. Add --scan to scan "
                          f"{'it' if len(missing) == 1 else 'them'} now")
    check_filters({v: snap.views.get(v, []) for v in views}, filters)
    parts = []
    for v in views:
        rows = snap.views.get(v, [])
        fs = filters_for(v, rows, filters)
        kept = apply_filters(rows, fs)
        missing = _not_in_scan(snap, v, not rows)
        failed = set(snap.meta.get("unread") or []) | {e.get("Collector") for e in snap.meta.get("errors") or []}
        parts.append(Part(v, kept, len(rows), fs, select_columns(kept or rows, columns or []),
                          _sheet_unread(snap, v) or bool(missing),
                          [COLLECTORS[k].title for k in missing if k not in snap.views and k not in failed]))
    return parts


def _sheet_name(title: str, used: set[str]) -> str:
    base = re.sub(r"[\[\]:*?/\\]", "", title)[:31] or "Sheet"
    name, n = base, 2
    while name.lower() in used:
        suffix = f" ({n})"
        name, n = base[:31 - len(suffix)] + suffix, n + 1
    used.add(name.lower())
    return name


def export_name(snap: Snapshot, parts: list[Part]) -> str:
    who = snap.meta.get("account_name") or snap.meta.get("account", "")
    what = view_title(parts[0].view) + (f" and {len(parts) - 1} more" if len(parts) > 1 else "")
    if len(parts) == 1 and parts[0].filters:
        what += " - " + " - ".join(f.text() if f.op in COMPARE_OPS else
                                   f"{f.column} {'not ' if f.op == '!=' else ''}"
                                   f"{'containing ' if f.op == '~' else ''}{' or '.join(f.values)}"
                                   for f in parts[0].filters)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H%M")
    return safe_filename(f"{who} - Export - {what}")[:150] + f" - {stamp}"


def _unique(path: Path) -> Path:
    from .output import _unique as unique
    return unique(path)


def write_xlsx(snap: Snapshot, parts: list[Part], path: Path) -> Path:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    from .output import _save_workbook, banner
    res = _result_for(snap)
    guard_cells()
    wb = Workbook()
    wb.remove(wb.active)
    used: set[str] = set()
    head_font = Font(bold=True, color="FFFFFF")
    head_fill = PatternFill("solid", fgColor="1F3864")
    accts = [str(a) for a in (snap.meta.get("accounts") or [snap.meta.get("account", "")])]
    friendly = str(snap.meta.get("account_name") or "").strip()
    for part in parts:
        title = view_title(part.view)
        ws = wb.create_sheet(_sheet_name(title, used))
        banner(ws, res)
        ws.append((f"{friendly} - {title}" if friendly else title,))
        ws.cell(row=ws.max_row, column=1).font = Font(bold=True, size=14)
        ws.append((f"Account{'s' if len(accts) > 1 else ''}: {', '.join(accts)}",))
        ws.cell(row=ws.max_row, column=1).font = Font(italic=True, size=9, color="595959")
        if part.unread:
            ws.append((UNREAD_NOTE,))
            ws.cell(row=ws.max_row, column=1).font = Font(bold=True, color="C00000")
        ws.append(())
        if not part.rows:
            ws.append([f"No rows match this filter ({'; '.join(f.text() for f in part.filters)})."
                       if part.filters and part.total else
                       f"Not in this scan: {', '.join(part.absent[:6])}{' and more' if len(part.absent) > 6 else ''}"
                       " - this does not mean there is nothing of this type." if part.absent else
                       "Could not be read - this does not mean there is nothing of this type." if part.unread
                       else "Nothing of this type was found."])
            continue
        cols = part.columns
        ws.append(cols)
        hrow = ws.max_row
        for i in range(1, len(cols) + 1):
            c = ws.cell(row=hrow, column=i)
            c.font, c.fill = head_font, head_fill
            c.alignment = Alignment(vertical="top", wrap_text=True)
        widths = [len(c) for c in cols]
        for r in part.rows:
            vals = [_xl(r.get(c, "")) for c in cols]
            ws.append(vals)
            for i, v in enumerate(vals):
                widths[i] = max(widths[i], min(len(str(v)), 60))
                if isinstance(v, datetime):
                    ws.cell(row=ws.max_row, column=i + 1).number_format = "yyyy-mm-dd hh:mm"
                elif isinstance(v, date):
                    ws.cell(row=ws.max_row, column=i + 1).number_format = "yyyy-mm-dd"
        for i, w in enumerate(widths, 1):
            ws.column_dimensions[get_column_letter(i)].width = max(9, min(w + 2, 62))
        ws.freeze_panes = ws.cell(row=hrow + 1, column=1)
        ws.auto_filter.ref = f"A{hrow}:{get_column_letter(len(cols))}{ws.max_row}"
    title = path.stem
    _save_workbook(wb, res, path, title)
    owner_only(path)
    return path


def write_csvs(snap: Snapshot, parts: list[Part], directory: Path) -> Path:
    import csv
    res = _result_for(snap)
    directory.mkdir(parents=True, exist_ok=True)
    if res.marking:
        from .marking import handling_note
        (directory / f"_{safe_filename(res.marking)} - READ FIRST.txt").write_text(
            f"{res.marking}\n\n{res.designation + chr(10) + chr(10) if res.designation else ''}"
            f"Every file in this folder is {res.marking}. {handling_note(res.marking)}\n", encoding="utf-8")
    unread = [view_title(p.view) for p in parts if p.unread]
    if unread:
        (directory / "_NOT FULLY READ.txt").write_text(f"{UNREAD_NOTE}\nSheets: {', '.join(unread)}\n",
                                                        encoding="utf-8")
    for part in parts:
        with open(directory / f"{safe_filename(view_title(part.view))}.csv", "w", newline="",
                  encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=part.columns or ["(no rows)"], extrasaction="ignore")
            w.writerow({c: _csv_safe(c) for c in (part.columns or ["(no rows)"])})   # header, neutralised
            for r in part.rows:
                w.writerow({c: _csv_safe(r.get(c, "")) for c in part.columns})
    owner_only(directory)
    return directory


def write_export(snap: Snapshot, parts: list[Part], output: Path, formats: list[str]) -> list[Path]:
    bad = [f for f in formats if f not in ("xlsx", "csv")]
    if bad:
        raise ExportError(f"export formats are xlsx and csv (got {', '.join(bad)})")
    folder = Path(output) / EXPORT_DIR
    old = os.umask(0o077)
    try:
        folder.mkdir(parents=True, exist_ok=True)
        name = export_name(snap, parts)
        paths = []
        if "xlsx" in formats:
            paths.append(write_xlsx(snap, parts, _unique(folder / f"{name}.xlsx")))
        if "csv" in formats:
            paths.append(write_csvs(snap, parts, _unique(folder / f"{name} CSV")))
    finally:
        os.umask(old)
    return [Path(os.path.realpath(p)) for p in paths]


def report(parts: list[Part], paths: list[Path], snap: Snapshot) -> None:
    err = sys.stderr
    print("", file=err)
    print("=" * 72, file=err)
    print(f" Data from:  {snap.describe()}", file=err)
    for p in parts:
        filt = f"  ({'; '.join(f.text() for f in p.filters)})" if p.filters else ""
        print(f"   {view_title(p.view):<34} {len(p.rows):>6} of {p.total:<6}{filt}"
              + ("  - NOT FULLY READ" if p.unread else ""), file=err)
    for p in paths:
        print(f" Export:     {p}", file=err)
    if os.environ.get("AWS_EXECUTION_ENV", "").startswith("CloudShell"):
        print(" CloudShell: Actions -> Download file -> paste the full path above", file=err)
        if any(p.is_dir() for p in paths):
            print(" (a CSV folder can't be downloaded as one: zip it first, e.g. "
                  "cd ~/cloudsitrep-output/exports && zip -r export.zip '<folder name>')", file=err)
    print("=" * 72, file=err)
    for p in paths:
        print(p)


# Windows: what reads the same in cmd.exe and PowerShell. Anything else (& | < > ^ % ! $ ` ' " ( ) ; ~, non-ASCII)
# means no command line is shown.
_WIN_SAFE = re.compile(r"[A-Za-z0-9 ._:/\\@+=,-]+")
_WIN_BARE = re.compile(r"[A-Za-z0-9._:/\\=+-]+")      # space, comma (a list in PowerShell) and @ get double quotes
NO_COMMAND_LINE = ("(no command line shown: a value has characters that aren't safe to paste in a Windows console"
                   " - use the menu)")


def shell_line(args: list[str]) -> str:
    """run.sh / run.cmd and these arguments as one line to copy, or a sentence saying why there is none."""
    from .scandata import _CONTROL
    args = [str(a) for a in args]
    if any(_CONTROL.search(a) or set("\t\r\n") & set(a) for a in args):     # never to the terminal
        return "(no command line shown: a value has control characters - use the menu)"
    if os.name != "nt":
        import shlex
        return " ".join(shlex.quote(a) for a in ["./run.sh", *args])
    out = ["run.cmd"]
    for a in args:
        if _WIN_BARE.fullmatch(a):
            out.append(a)
        elif _WIN_SAFE.fullmatch(a) and not a.endswith("\\"):    # \" would be read as a literal quote
            out.append(f'"{a}"')
        else:
            return NO_COMMAND_LINE
    return " ".join(out)


def command_line(views: list[str], filters: list[Filter], formats: list[str], scan: bool,
                 regions: list[str] | None = None, profile: str | None = None, columns: list[str] | None = None,
                 fips: bool | None = None) -> str:
    args = ["export", "-s", ",".join(views)]
    for f in filters:
        col = f"{f.view}.{f.column}" if f.view else f.column
        args += ["--where", f"{col}{f.op}{','.join(f.values)}"]
    if columns:
        args += ["--columns", ",".join(columns)]
    if formats != ["xlsx"]:
        args += ["-f", ",".join(formats)]
    if scan:
        args.append("--scan")
        if regions:
            args += ["-r", ",".join(regions)]
        if fips is not None:
            args.append("--fips" if fips else "--no-fips")
    if profile:
        args += ["-p", profile]
    return shell_line(args)


def list_text(output: Path) -> str:
    """`cloudsitrep export --list`: every sheet key, and what the newest saved scan holds."""
    lines = ["Sheets you can export (-s takes keys, group names or titles):", ""]
    snaps = list_snapshots(output)
    snap = load_snapshot(snaps[0]) if snaps else None
    group = None
    for k in all_view_keys():
        g = view_group(k)
        if g != group:
            group = g
            lines.append(f"{'report sheets' if g == 'report' else g}:")
        count = ""
        if snap is not None and k in snap.views:
            count = f"{len(snap.views[k]):>7} rows"
            if k in DERIVED and not snap.views[k] and (_sheet_unread(snap, k) or _not_in_scan(snap, k, True)):
                count = "   not read"
        lines.append(f"  {k:<28}{view_title(k):<38}{count}")
    lines.append("")
    if snap is not None:
        lines.append(f"Row counts are from the newest saved scan: {snap.describe()}")
        lines.append(f"Saved scans ({len(snaps)}): {Path(output) / SNAPSHOT_DIR}")
    else:
        lines.append("No saved scan data yet: run a scan first, or use --scan.")
    lines += ["", "Filters: --where State=stopped   --where Severity=High,Critical   --where Name~web",
              "         --where ec2_instances.State=stopped (one sheet only)   --where State!=terminated",
              "Dates:   --where LaunchTime<2025-01-01 (before)   --where LaunchTime>30d (more than 30 days ago)",
              "         --where LaunchTime<30d (within the last 30 days)   --where DaysMissing>30 (numbers)"]
    return "\n".join(lines)
