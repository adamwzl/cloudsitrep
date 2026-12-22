"""Patch schedule coverage: which schedule patches each instance, and when.

Built from the Patch Schedules collector (maintenance windows with a patching task, and State
Manager associations) and the EC2 instances. Each schedule's targets (instance IDs, tags, tag keys,
resource groups, "*") are resolved to the instances they match. Nothing here calls AWS.

The point is the gap the Patch Manager console doesn't show in one place: an instance that is
missing patches while no schedule will ever install them.
"""
from __future__ import annotations

import calendar
import re
from datetime import datetime, timedelta, timezone

from .runner import ScanResult

COVERAGE_ORDER = ("Not scheduled", "Scan only", "Schedule disabled", "Unknown (schedule data unreadable)",
                  "Installs")

# ---- schedule expressions -----------------------------------------------------------------------

_RATE = re.compile(r"^rate\((\d+)\s+(minute|minutes|hour|hours|day|days)\)$", re.I)
_CRON = re.compile(r"^cron\((.+)\)$", re.I)
_AT = re.compile(r"^at\((\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2})?)\)$", re.I)
_DOW = {"SUN": 1, "MON": 2, "TUE": 3, "WED": 4, "THU": 5, "FRI": 6, "SAT": 7}
_MON = {m.upper(): i for i, m in enumerate(calendar.month_abbr) if m}


def _field(text: str, lo: int, hi: int, names: dict | None = None) -> set[int] | None:
    """Values allowed by one cron field (None = any). Supports *, ?, lists, ranges, steps, names."""
    if text in ("*", "?"):
        return None
    out: set[int] = set()
    for part in text.split(","):
        step = 1
        if "/" in part:
            part, st = part.split("/", 1)
            step = int(st)
        if part in ("*", ""):
            a, b = lo, hi
        elif "-" in part:
            a_s, b_s = part.split("-", 1)
            a, b = _val(a_s, names), _val(b_s, names)
        else:
            a = _val(part, names)
            b = hi if step > 1 else a
        if a < lo or b > hi:             # also stops a huge range from filling memory
            raise ValueError(text)
        out.update(range(a, b + 1, step))
    return out


def _val(text: str, names: dict | None) -> int:
    text = text.strip().upper()
    if names and text in names:
        return names[text]
    return int(text)


def next_run(expr: str, after: datetime, last: datetime | None = None) -> datetime | None:
    """Next time an SSM schedule expression fires after `after` (UTC), or None when it can't be
    worked out (unsupported cron features such as L, W or #, or values out of range)."""
    try:
        return _next_run(expr, after, last)
    except (ValueError, OverflowError):
        return None


def is_schedule(row: dict, now: datetime) -> bool:
    """False for a row that will never run again: a one-time at() already past with no next run, or an
    association with no schedule (it ran when it was created)."""
    expr = str(row.get("Schedule") or "").strip()
    if row.get("NextRun"):
        return True
    if not expr:
        return row.get("Type") != "State Manager association"
    return not _AT.match(expr) or next_run(expr, now) is not None


def _next_run(expr: str, after: datetime, last: datetime | None) -> datetime | None:
    expr = (expr or "").strip()
    after = after.astimezone(timezone.utc)
    m = _RATE.match(expr)
    if m:
        n, unit = int(m.group(1)), m.group(2).lower().rstrip("s")
        if n == 0:
            return None
        step = timedelta(minutes=n) if unit == "minute" else timedelta(hours=n) if unit == "hour" else timedelta(days=n)
        base = (last.astimezone(timezone.utc) if isinstance(last, datetime) else after)
        nxt = base + step
        if nxt <= after:
            nxt += step * ((after - nxt) // step + 1)
        return nxt
    m = _AT.match(expr)
    if m:
        when = datetime.fromisoformat(m.group(1)).replace(tzinfo=timezone.utc)
        return when if when > after else None
    m = _CRON.match(expr)
    if not m:
        return None
    parts = m.group(1).split()
    if len(parts) == 5:          # SSM also accepts 5 fields (no year)
        parts.append("*")
    if len(parts) != 6:
        return None
    # L, W and # are operators only in the two day fields (WED and JUL are just names)
    days = parts[4].upper()
    for name in _DOW:
        days = days.replace(name, "")
    if any(c in parts[2].upper() + days for c in "LW#"):
        return None
    minutes = _field(parts[0], 0, 59) or set(range(60))
    hours = _field(parts[1], 0, 23) or set(range(24))
    dom = _field(parts[2], 1, 31)
    months = _field(parts[3], 1, 12, _MON)
    dow = _field(parts[4], 1, 7, _DOW)
    years = _field(parts[5], 1970, 2199)
    day = after.replace(hour=0, minute=0, second=0, microsecond=0)
    for _ in range(0, 366 * 2):
        aws_dow = (day.weekday() + 1) % 7 + 1          # AWS: 1 = Sunday
        if ((months is None or day.month in months) and (years is None or day.year in years)
                and (dom is None or day.day in dom) and (dow is None or aws_dow in dow)):
            for h in sorted(hours):
                for mi in sorted(minutes):
                    t = day.replace(hour=h, minute=mi)
                    if t > after:
                        return t
        day += timedelta(days=1)
    return None


# ---- targets ------------------------------------------------------------------------------------

def matches(target_set: list[dict] | None, inst: dict) -> bool | None:
    """Does one target set (its entries ANDed) select this instance? None = can't tell."""
    if target_set is None:
        return None
    if not target_set:
        return False
    tags = inst.get("_tags") or {}
    for t in target_set:
        key, vals = t.get("Key", ""), t.get("Values") or []
        if key == "InstanceIds":
            ok = "*" in vals or inst["InstanceId"] in vals
        elif key.startswith("tag:"):
            ok = tags.get(key[4:]) in vals
        elif key == "tag-key":
            ok = any(v in tags for v in vals)
        elif key.startswith("resource-groups:"):
            return None                      # group couldn't be resolved
        elif key == "ParameterValues":
            ok = inst["InstanceId"] in vals
        else:
            return None
        if not ok:
            return False
    return True


# ---- coverage -----------------------------------------------------------------------------------

def _unread(res: ScanResult) -> set[tuple[str, str]]:
    return {(str(e.get("Account", res.account)), e.get("Region", "")) for e in res.errors
            if e.get("Collector") == "patch_schedules" and e.get("Severity") != "info"}


def _window_next_utc(value, tz_name) -> datetime | None:
    """A maintenance window's NextExecutionTime as an aware UTC datetime, or None if it can't be read.

    AWS documents no format: it may end in Z, carry an offset, or be naive (then it is in the window's own
    ScheduleTimezone). Never raises: zoneinfo can lack tzdata (Windows) and the string can be anything."""
    try:
        text = str(value).strip().replace("Z", "+00:00").replace("z", "+00:00")
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            if tz_name and tz_name.upper() not in ("UTC", "Z", "GMT"):
                from zoneinfo import ZoneInfo
                dt = dt.replace(tzinfo=ZoneInfo(tz_name))
            else:
                dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:  # noqa: BLE001 - ValueError, ZoneInfoNotFoundError, OverflowError, ...
        return None


def _earliest(hits: list[dict]) -> str:
    """Display string of the hit that runs first; hits with an unknown time come after every known one."""
    if not hits:
        return ""
    known = [h for h in hits if h.get("next_dt") is not None]
    return min(known, key=lambda h: h["next_dt"])["next"] if known else min(h["next"] for h in hits)


def coverage_rows(res: ScanResult, now: datetime | None = None) -> list[dict]:
    """One row per EC2 instance (not terminated): what patches it, when, and whether it reboots."""
    from .patching import status_rows
    now = now or res.started
    status = {(str(r.get("Account")), r["InstanceId"]): r for r in status_rows(res)} \
        if "patch_compliance" in res.rows else {}
    unread = _unread(res)
    scheds = res.rows.get("patch_schedules", [])
    rows = []
    for inst in res.rows.get("ec2_instances", []):
        if inst.get("State") == "terminated":
            continue
        acct, region = str(inst.get("Account", res.account)), inst.get("Region", "")
        hits, unknown, disabled = [], False, False
        for s in scheds:
            if (not s.get("Patching") or str(s.get("Account", acct)) != acct or s.get("Region") != region
                    or not is_schedule(s, now)):
                continue
            for run in s.get("_runs") or []:
                got = [matches(ts, inst) for ts in run.get("targets") or [None]]
                if any(g is True for g in got):
                    if s.get("Enabled") is False:
                        disabled = True
                        continue
                    nxt, nxt_dt = "", None
                    if s.get("NextRun") and s.get("Type") == "Maintenance window":
                        # AWS's own next execution time, in the window's time zone
                        nxt = f"{str(s['NextRun'])[:16].replace('T', ' ')} {s.get('Timezone') or 'UTC'}"
                        nxt_dt = _window_next_utc(s["NextRun"], s.get("Timezone"))
                    else:
                        calc = next_run(str(s.get("Schedule", "")), now, run.get("last"))
                        nxt = calc.strftime("%Y-%m-%d %H:%M UTC") if calc else ""
                        nxt_dt = (calc if calc.tzinfo else calc.replace(tzinfo=timezone.utc)) if calc else None
                    hits.append({"name": s.get("Name") or s.get("Id"), "type": s.get("Type", ""),
                                 "operation": run.get("operation") or "Scan", "reboot": run.get("reboot", ""),
                                 "next": nxt or f"per schedule {s.get('Schedule', '')}".strip(), "next_dt": nxt_dt})
                elif any(g is None for g in got) or not run.get("readable", True):
                    unknown = True
        installs = [h for h in hits if h["operation"].lower() == "install"]
        scans = [h for h in hits if h["operation"].lower() == "scan"]
        if any(h["operation"].lower() not in ("install", "scan") for h in hits):
            unknown = True          # a matching task whose Operation couldn't be read
        if installs:
            cov = "Installs"
        elif (acct, region) in unread or "patch_schedules" not in res.rows or unknown:
            cov = "Unknown (schedule data unreadable)"
        elif scans:
            cov = "Scan only"
        elif disabled:
            cov = "Schedule disabled"
        else:
            cov = "Not scheduled"
        st = status.get((acct, inst["InstanceId"]), {})
        missing = st.get("MissingCount") if isinstance(st.get("MissingCount"), int) else ""
        reboot = sorted({h["reboot"] for h in installs})
        rows.append({
            "InstanceId": inst["InstanceId"], "Name": inst.get("Name", ""), "Account": acct, "Region": region,
            "State": inst.get("State", ""), "PatchStatus": st.get("PatchStatus", ""), "MissingCount": missing,
            "Coverage": cov,
            "NextInstall": _earliest(installs),
            "NextScan": _earliest(scans),
            "Reboots": ("Yes (if needed)" if reboot == ["RebootIfNeeded"] else "No (NoReboot)" if reboot == ["NoReboot"]
                        else ", ".join(reboot)),
            "Schedules": "; ".join(f"{h['name']} ({h['type'].split()[0].lower()}, {h['operation']})" for h in hits),
            "Gap": ("Missing patches and nothing will install them" if cov in ("Not scheduled", "Scan only",
                                                                             "Schedule disabled") and missing
                    else ""),
        })
    order = {c: n for n, c in enumerate(COVERAGE_ORDER)}
    rows.sort(key=lambda r: (not r["Gap"], order.get(r["Coverage"], 9),
                             -(r["MissingCount"] if isinstance(r["MissingCount"], int) else 0), r["Name"].lower()))
    return rows


def coverage_summary(rows: list[dict]) -> dict:
    running = [r for r in rows if r["State"] == "running"]
    return {"installs": sum(r["Coverage"] == "Installs" for r in running),
            "scan_only": sum(r["Coverage"] == "Scan only" for r in running),
            "not_scheduled": sum(r["Coverage"] in ("Not scheduled", "Schedule disabled") for r in running),
            "unknown": sum(r["Coverage"].startswith("Unknown") for r in running),
            "gap": sum(bool(r["Gap"]) for r in running)}
