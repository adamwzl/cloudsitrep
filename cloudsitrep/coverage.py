"""What a scan actually read: per account, collector and Region.

run_scan records it, merge_results keeps each input's own, the scan data file carries it, and history and the
status sheets ask it before calling something fixed, unmanaged or unscheduled.

{account: {"started": datetime, "fips": bool, "read": {collector: {Region or "global": state}}}}
state: "ok", "partial" (some calls failed, or a list was cut off), "failed", "na" (not offered there, so there is
nothing to read) or "skipped" (it may exist, but it was left alone on purpose: no FIPS endpoint).
"oldest" (optional, a datetime): when the oldest data was collected, if an interrupted scan was resumed.
A requested account that could not be reached has "read": {}. A missing entry means not read.
"""
from __future__ import annotations

from datetime import date, datetime, timezone

from .registry import COLLECTORS, load_all

# Error codes that are reported as "not available" but can also mean bad credentials or a wrong call: the data
# counts as not read.
SUSPECT = {"UnrecognizedClientException", "InvalidAction", "UnknownOperationException"}
# Notes a collector leaves when it reads nothing on purpose -> the state of that read.
ON_PURPOSE = {"NoFipsEndpoint": "skipped", "NotOffered": "na", "NotInPartition": "na"}


def of(res) -> dict:
    """The result's coverage record; a ScanResult built without one gets it from its rows and errors."""
    return res.coverage or _derive(res)


def _derive(res) -> dict:
    load_all()
    accounts = [str(a) for a in (res.accounts or [res.account])]
    denied = {str(e.get("Account")) for e in res.errors if e.get("Collector") == "account-access"}
    keys = {c.key for c in res.collectors} | set(res.rows)
    regions = set(res.regions or []) | {r.get("Region") for rows in res.rows.values() for r in rows}
    regions -= {None, "", "global"}
    out = {}
    for a in [*accounts, *sorted(denied - set(accounts))]:
        read = {} if a in denied else {
            k: {r: "ok" for r in (["global"] if k in COLLECTORS and COLLECTORS[k].is_global else regions)}
            for k in keys}
        out[a] = {"started": res.started, "fips": bool(res.fips), "read": read}
    for e in res.errors:
        severity = e.get("Severity")
        code, key = e.get("Code"), e.get("Collector")
        if severity == "info" and code not in SUSPECT and (code not in ON_PURPOSE or res.rows.get(key)):
            continue
        m = out.get(str(e.get("Account", res.account)), {}).get("read", {}).get(key)
        if m is None:
            continue
        where = e.get("Region", "")
        for r in list(m) if where in ("global", "") else [where]:
            if m.get(r) != "failed":
                m[r] = "partial" if severity == "partial" else \
                    ON_PURPOSE.get(code, "failed") if severity == "info" else "failed"
    return out


def state(res, key: str, account, region) -> str | None:
    """The state of one read (None = not read). A global collector's one entry covers every Region."""
    m = of(res).get(str(account or res.account), {}).get("read", {}).get(key) or {}
    return m.get(str(region)) or m.get("global")


def was_read(res, keys, account, region, partial: bool = False) -> bool:
    """True only when every one of `keys` was read ("ok", or "partial" too when that is enough) for this
    account and Region. For a finding with no Region of its own, every Region of a regional collector must
    have been read. "kev" is the known-exploited catalog."""
    good = ("ok", "partial") if partial else ("ok",)
    cov = of(res)
    read = cov.get(str(account or res.account), {}).get("read", {})
    for key in keys:
        if key == "kev":
            if any(e.get("Collector") == "kev" for e in res.errors):
                return False
            continue
        m = read.get(key)
        if not m:
            return False
        one = m.get(str(region)) or m.get("global")
        if one:
            states = [one]
        elif region in ("global", "", None):
            states = [s for s in m.values() if s != "na"]
        else:
            return False
        if not states or any(s not in good for s in states):
            return False
    return True


def extent(res, keys) -> str:
    """How much of `keys` together was read, over every account: "all", "some" or "none". A Region the
    organization blocks, or with no network route, is left out (the report lists it as not scanned)."""
    cov = of(res)
    skip = {(str(e.get("Account")), e.get("Region")) for e in res.errors if e.get("Severity") in ("policy", "noroute")}
    full, some = True, False
    for account in requested_accounts(res):
        read = cov.get(account, {}).get("read", {})
        maps = [read.get(k) or {} for k in keys]
        regions = {r for m in maps for r in m if r != "global"} or {"global"}
        for region in regions:
            if (account, region) in skip:
                continue
            states = [m.get(region) or m.get("global") for m in maps]
            full &= all(s in ("ok", "na") for s in states)
            some |= all(s in ("ok", "partial", "na") for s in states)
        full &= all(maps)
    return "all" if full and some else "some" if some else "none"


def asked(res, key: str) -> bool:
    """Was this collector part of what the user chose, whether or not it could be read (or was left out by a
    no-cost scan)?"""
    from .cost_mode import keys_left_out
    return key in res.rows or bool(keys_left_out(res, key)) or any(key in a["read"] for a in of(res).values())


def not_offered(res, keys) -> bool:
    """True when AWS offers none of `keys` anywhere this result looked: nothing was read, so there is no zero to
    report either."""
    return _states(res, keys) == {"na"}


def left_alone(res, keys) -> bool:
    """True when nothing of `keys` was read, all of it on purpose: not offered, or no FIPS endpoint."""
    states = _states(res, keys)
    return bool(states) and states <= {"na", "skipped"}


def _states(res, keys) -> set:
    return {s for a in of(res).values() for k in keys for s in (a["read"].get(k) or {}).values()}


def none_text(res, keys, text: str) -> str:
    """What an empty sheet says: `text` only when everything it is built from was read."""
    keys = [k for k in keys if asked(res, k)]
    if not_offered(res, keys):
        return "Not checked: AWS does not offer this service in the Regions scanned"
    got = [extent(res, (k,)) for k in keys]
    if all(g == "all" for g in got):
        return text
    if all(g == "none" for g in got):
        return "Not checked: the data for this sheet was not read"
    return "Nothing found in what was read, but not all of the data for this sheet was read"


def read_anything(res) -> bool:
    return any(s in ("ok", "partial") for a in of(res).values() for m in a["read"].values() for s in m.values())


def requested_accounts(res) -> list[str]:
    """Every account this result was meant to cover, including ones that could not be reached."""
    denied = {str(e.get("Account")) for e in res.errors if e.get("Collector") == "account-access"}
    return sorted({str(a) for a in (res.accounts or [res.account])} | denied | set(res.coverage))


def scan_time(res, account) -> datetime:
    """When this account was scanned (UTC): a combined report mixes scans from different days."""
    started = res.coverage.get(str(account or res.account), {}).get("started") or res.started
    return (started if started.tzinfo else started.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def observed_at(res, account) -> datetime:
    """The age of this account's oldest data: like scan_time, but a resumed scan counts from what it resumed."""
    oldest = res.coverage.get(str(account or res.account), {}).get("oldest")
    return min(scan_time(res, account), oldest.astimezone(timezone.utc)) if oldest else scan_time(res, account)


def scan_day(res, account) -> date:
    """The day (UTC) this account's data was collected."""
    return scan_time(res, account).date()


def gaps(res, keys) -> list[tuple[str, str, str]]:
    """[(account, collector, Region)] of everything among `keys` that was not read in full."""
    out = []
    for account, entry in sorted(of(res).items()):
        for key in keys:
            m = entry["read"].get(key)
            if not m:
                out.append((account, key, "global"))
                continue
            out += [(account, key, r) for r, s in sorted(m.items()) if s in ("partial", "failed", "skipped")]
    return out
