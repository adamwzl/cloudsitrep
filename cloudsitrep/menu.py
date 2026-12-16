"""Interactive menu built on input(); no extra dependencies.

Start screen with presets (full sitrep, patching sitrep, repeat last scan, custom, network check) and
Export / drill-down: chosen sheets only, filtered on their real values (stopped EC2 instances, High
findings, one region...), from the last scan's saved data or a scan of just what those sheets need.
Answers are remembered in <output root>/.cloudsitrep-menu.json (owner-only; profile name, groups,
regions, formats and report details - never credentials) and offered as the defaults next time, so a
repeat run is a few Enter presses. Before anything runs, a summary shows what will be scanned, where
the report goes and the equivalent command line for scheduled or repeat runs.
"""
from __future__ import annotations

import json
import os
import shlex
from pathlib import Path

import boto3

from .output import FORMATS
from .registry import COLLECTORS, GROUPS, load_all

PATCHING_PRESET = ["core", "ssm", "patching"]
REGION_CHOICES = {"1": ["us"], "2": ["all"]}


class _Cancel(Exception):
    pass


def _ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        val = input(f"{prompt}{suffix}: ").strip()
    except EOFError:
        val = ""
    except KeyboardInterrupt:
        raise _Cancel from None
    return val or default


def _yes(prompt: str, default: bool) -> bool:
    """Yes/no with the default in capitals (Y/n); Enter takes the default."""
    raw = _ask(f"{prompt} ({'Y/n' if default else 'y/N'})")
    return default if not raw else raw.lower().startswith("y")


def _pick_many(title: str, options: list[tuple[str, str]], default: str = "a",
               headings: dict[int, str] | None = None) -> list[str]:
    """Numbers (1,3 or 2-4), 'a' for all. Invalid entries are named and asked again.
    `headings` prints a section line before the option with that (1-based) number."""
    print(f"\n{title}")
    for i, (_, label) in enumerate(options, 1):
        if headings and i in headings:
            print(f"   {headings[i]}")
        print(f"  {i:>2}. {label}")
    while True:
        raw = _ask("Choose numbers (e.g. 1,3 or 2-4) or 'a' for all", default)
        if raw.lower() in ("a", "all"):
            return [k for k, _ in options]
        picked, bad = [], []
        for part in raw.replace(" ", "").split(","):
            lo, _, hi = part.partition("-")
            if lo.isdigit() and (not hi or hi.isdigit()):
                for n in range(int(lo), int(hi or lo) + 1):
                    if 1 <= n <= len(options):
                        picked.append(options[n - 1][0])
                    else:
                        bad.append(str(n))
            elif part:
                bad.append(part)
        if bad:
            print(f"  Not on the list: {', '.join(bad)} - choose 1 to {len(options)}.")
            continue
        if picked:
            return list(dict.fromkeys(picked))
        print("  Choose at least one.")


def _settings_path() -> Path:
    from .cli import default_output
    return Path(os.environ.get("CLOUDSITREP_OUTPUT") or default_output()).expanduser() / ".cloudsitrep-menu.json"


def load_settings() -> dict:
    try:
        return json.loads(_settings_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save_settings(s: dict) -> None:
    keep = {k: s[k] for k in ("profile", "services", "regions", "formats", "output", "name", "organization",
                              "cui", "fips", "export_views", "export_formats", "export_regions") if k in s}
    path = _settings_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        old = os.umask(0o077)
        try:
            path.write_text(json.dumps(keep, indent=1), encoding="utf-8")
        finally:
            os.umask(old)
    except OSError:
        pass                                        # remembering answers is a convenience, never a failure


def _known_regions() -> set[str]:
    s = boto3.Session()
    out: set[str] = set()
    for p in s.get_available_partitions():
        out.update(s.get_available_regions("ec2", partition_name=p))
    return out


def _describe_services(services: list[str]) -> str:
    if services == ["all"] or set(services) >= set(GROUPS):
        return "everything (all service groups)"
    return ", ".join(services)


def _describe_regions(regions: list[str]) -> str:
    return {"us": "all US regions", "all": "all enabled regions"}.get(",".join(regions), ", ".join(regions))


def command_line(s: dict) -> str:
    """The run.sh / run.cmd command that repeats these choices (for cron, scheduled tasks, runbooks)."""
    args = ["run.cmd" if os.name == "nt" else "./run.sh"]
    if s.get("profile"):
        args += ["-p", s["profile"]]
    args += ["-s", ",".join(s["services"]), "-r", ",".join(s["regions"]), "-f", ",".join(s["formats"])]
    if s.get("name"):
        args += ["-n", s["name"]]
    if s.get("organization"):
        args += ["--organization", s["organization"]]
    if s.get("cui"):
        args += ["--marking", "CUI"]
    if s.get("fips") is not None and not os.environ.get("CLOUDSITREP_FIPS", "").strip():
        args.append("--fips" if s["fips"] else "--no-fips")
    from .cli import default_output
    if s.get("output") and Path(s["output"]).expanduser() != Path(default_output()).expanduser():
        args += ["-o", s["output"]]
    return " ".join(shlex.quote(a) for a in args)


def _profile(last: dict) -> str | None:
    profiles = boto3.Session().available_profiles
    if not profiles:
        return None                                 # instance role / CloudShell / environment credentials
    print("\nAWS credentials:")
    print("   0. Default credentials (environment, CloudShell, instance role)")
    for i, p in enumerate(profiles, 1):
        print(f"  {i:>2}. {p}")
    default = str(profiles.index(last["profile"]) + 1) if last.get("profile") in profiles else "0"
    while True:
        raw = _ask("Choose", default)
        if raw.isdigit() and 0 <= int(raw) <= len(profiles):
            return None if raw == "0" else profiles[int(raw) - 1]
        if raw in profiles:
            return raw
        print(f"  Choose 0 to {len(profiles)}.")


def _regions(last: dict) -> list[str]:
    print("\nRegions:")
    print("   1. All US regions (us-east-1, us-west-2, ... / us-gov-* in GovCloud)")
    print("   2. All enabled regions")
    print("   3. Choose specific regions")
    prev = last.get("regions")
    default = next((k for k, v in REGION_CHOICES.items() if v == prev), "3" if prev else "1")
    choice = _ask("Choose 1-3", default)
    if choice in REGION_CHOICES:
        return REGION_CHOICES[choice]
    known = _known_regions()
    while True:
        dflt = ",".join(prev) if prev and prev not in REGION_CHOICES.values() else ""
        raw = _ask("Regions (comma-separated, e.g. us-east-1,us-west-2)", dflt)
        regions = [r.strip() for r in raw.split(",") if r.strip()]
        bad = [r for r in regions if known and r not in known]
        if bad:
            print(f"  Unknown region(s): {', '.join(bad)}")
            continue
        if regions:
            return regions
        print("  Enter at least one region.")


def _details(s: dict, last: dict) -> None:
    s["name"] = _ask("Friendly account name for the report (optional)", last.get("name", ""))
    s["organization"] = _ask("Organization name for the banner - '<NAME> CONFIDENTIAL' (blank = COMPANY "
                             "CONFIDENTIAL)", os.environ.get("CLOUDSITREP_ORGANIZATION") or last.get("organization", ""))
    s["cui"] = False
    if not os.environ.get("CLOUDSITREP_MARKING", "").strip():
        s["cui"] = _yes("Is the information in this report CUI? Your organization decides that, not the "
                        "AWS partition", bool(last.get("cui")))
    s["fips"] = None
    if os.environ.get("CLOUDSITREP_FIPS", "").strip().lower() in ("", "auto"):
        s["fips"] = _yes("Use FIPS endpoints? Say yes for any federal system, Commercial or GovCloud",
                         last.get("fips", True) is not False)


def _summary(s: dict) -> None:
    from .cli import default_output
    out = s.get("output") or str(default_output())
    print("\n" + "-" * 60)
    print(f"  Scan:       {_describe_services(s['services'])}")
    print(f"  Regions:    {_describe_regions(s['regions'])}")
    print(f"  Account:    {s.get('profile') or 'default credentials'}"
          + (f"  (report name: {s['name']})" if s.get("name") else ""))
    banner = "CUI" if s.get("cui") else (f"{s['organization'].upper()} CONFIDENTIAL" if s.get("organization")
                                         else "COMPANY CONFIDENTIAL")
    print(f"  Marking:    {banner}" + ("" if s.get("fips") is None else f"    FIPS: {'on' if s['fips'] else 'off'}"))
    print(f"  Formats:    {', '.join(s['formats'])}")
    print(f"  Report to:  {out}")
    print(f"  Same scan from the command line:\n    {command_line(s)}")
    print("-" * 60)


def _menu(last: dict) -> int:
    from .cli import default_output, do_scan

    load_all()
    from . import __version__
    print(f"CloudSitrep {__version__} - read-only AWS operations sitrep\n" + "-" * 45)
    have_last = bool(last.get("services"))
    print("   1. Full sitrep       every service group (everything in the report)")
    print("   2. Patching sitrep   EC2, SSM and Patch Manager only - the quickest scan")
    if have_last:
        print(f"   3. Repeat last scan  {_describe_services(last['services'])}; {_describe_regions(last['regions'])}")
    else:
        print("   3. Repeat last scan  (no previous scan yet)")
    print("   4. Custom scan       choose service groups, resource types, regions, formats, folder")
    print("   5. Network check     can this machine reach every AWS endpoint? (no internet / VPC endpoints)")
    print("   6. Export / drill-down  just the sheets you pick, filtered (e.g. stopped EC2 instances),")
    print("                        from the last scan's data or a quick scan of only those - no full report")
    print("   q. Quit")
    while True:
        mode = _ask("Choose", "3" if have_last else "1").lower()
        if mode in ("1", "2", "4", "5", "6", "q") or (mode == "3" and have_last):
            break
        print("  Choose 1-6 or q." if mode != "3" else "  No previous scan to repeat yet.")
    if mode == "q":
        return 0
    if mode == "6":
        return _export_menu(last)

    b = os.environ.get("CLOUDSITREP_BOUNDARY", "")
    s: dict = {"formats": last.get("formats") or ["xlsx", "html"], "output": last.get("output", "")}
    if mode == "3":
        s.update({k: last[k] for k in ("profile", "services", "regions", "formats", "output", "name",
                                       "organization", "cui", "fips") if k in last})
    else:
        s["profile"] = _profile(last)
        if mode == "5":
            from .preflight import run_preflight
            regions = ["all"] if b else _regions(last)
            fips = None if os.environ.get("CLOUDSITREP_FIPS", "").strip().lower() in ("", "auto") else \
                os.environ["CLOUDSITREP_FIPS"].lower() in ("1", "on", "yes", "true")
            print()
            return run_preflight(s["profile"], regions, ["all"], fips)
        if mode == "1":
            s["services"] = ["all"]
        elif mode == "2":
            s["services"] = PATCHING_PRESET
        else:
            groups = _pick_many("Service groups:", list(GROUPS.items()))
            s["services"] = groups
            if _yes("Pick individual resource types within those groups?", False):
                opts = [(c.key, f"{c.title} ({c.group})") for c in COLLECTORS.values() if c.group in groups]
                s["services"] = _pick_many("Resource types:", opts) or groups
        if b:
            print(f"\nRegions: from the authorization-boundary file {b}")
            s["regions"] = ["all"]
        else:
            s["regions"] = _regions(last)
        if mode == "4":
            prev = ",".join(s["formats"])
            opts = [(f, f) for f in FORMATS]
            dflt = ",".join(str(i) for i, (f, _) in enumerate(opts, 1) if f in s["formats"]) or prev
            s["formats"] = _pick_many("Output formats:", opts, dflt)
            s["output"] = _ask("Output folder", os.environ.get("CLOUDSITREP_OUTPUT") or s.get("output")
                               or str(default_output()))
        print()
        _details(s, last)

    _summary(s)
    if not _yes("Start the scan?", True):
        print("Cancelled - nothing was scanned.")
        return 1
    save_settings(s)
    audit = os.environ.get("CLOUDSITREP_AUDIT_LOG")
    out = Path(s.get("output") or os.environ.get("CLOUDSITREP_OUTPUT") or default_output()).expanduser()
    print()
    return do_scan(s.get("profile"), s["regions"], s["services"], s["formats"], out, account_name=s.get("name", ""),
                   fips=s.get("fips"), audit_log=Path(audit) if audit else None, boundary=Path(b) if b else None,
                   organization=s.get("organization", ""), marking="CUI" if s.get("cui") else None)


GROUP_LABELS = {"report": "Report sheets (findings, patching, end of support, savings)"}


def _group_name(g: str) -> str:
    """'core: Core infrastructure', 'ops: IT operations' - the group key plus its short name."""
    desc = GROUPS.get(g, "").split(" (")[0].split(":")[0].strip()
    return f"{g}: {desc}" if desc else g


def _pick_sheets(keys: list[str], counts: dict[str, int] | None, default: list[str]) -> list[str]:
    """Sheets grouped by area. Long lists first ask which areas, so nobody scrolls 80 lines."""
    from . import export as ex
    groups = list(dict.fromkeys(ex.view_group(k) for k in keys))

    def label(k):
        n = f"  ({counts[k]:,} row{'' if counts[k] == 1 else 's'})" if counts is not None else ""
        return f"{ex.view_title(k)}{n}"

    if len(keys) > 25 and len(groups) > 1:
        areas = [(g, GROUP_LABELS.get(g) or _group_name(g)) for g in groups]
        want_g = {ex.view_group(k) for k in default if k in keys}
        dflt = ",".join(str(i) for i, (g, _) in enumerate(areas, 1) if g in want_g)
        chosen = _pick_many("Which areas?", areas, dflt or "")
        keys = [k for k in keys if ex.view_group(k) in chosen]
    headings, opts, group = {}, [], None
    for k in keys:
        g = ex.view_group(k)
        if g != group:
            group = g
            headings[len(opts) + 1] = f"-- {GROUP_LABELS.get(g) or _group_name(g)}"
        opts.append((k, label(k)))
    dflt = ",".join(str(i) for i, (k, _) in enumerate(opts, 1) if k in default)
    return _pick_many("Sheets to export (several allowed):", opts, dflt or "", headings)


def _choose_filters(view: str, rows: list[dict]):
    """Offer the columns with few values (State, Region, Severity...) and their real values and counts."""
    from . import export as ex
    title = ex.view_title(view)
    if not rows:
        print(f"\n{title}: no rows in this data.")
        return []
    filters, current = [], rows
    while True:
        cands = ex.filter_columns(current)
        print(f"\n{title}: {len(current):,} of {len(rows):,} rows. Filter by:")
        if not cands:
            print("   (no column with a short list of values)")
            break
        for i, (col, vals) in enumerate(cands, 1):
            shown = ", ".join(f"{v} ({n})" for v, n in vals[:4]) + (f", +{len(vals) - 4} more" if len(vals) > 4 else "")
            print(f"  {i:>2}. {col:<20} {shown}")
        print("   Enter = " + ("done" if filters else "keep every row"))
        raw = _ask("Column number or name", "")
        if not raw:
            break
        pick = next((c for c in cands if c[0].lower() == raw.lower()), None)
        if pick is None and raw.isdigit() and 1 <= int(raw) <= len(cands):
            pick = cands[int(raw) - 1]
        if pick is None:
            print(f"  Choose 1 to {len(cands)}, or press Enter.")
            continue
        col, vals = pick
        values = _pick_many(f"{col}: which values?", [(v, f"{v} ({n})") for v, n in vals], "")
        keep = _yes("Keep these rows? (n = leave them out instead)", True)
        f = ex.Filter(view, col, "=" if keep else "!=", values)
        filters.append(f)
        current = ex.apply_filters(current, [f])
        print(f"  -> {len(current):,} of {len(rows):,} rows")
        if not current:
            print("  Nothing left: the sheet will say no rows match.")
            break
    return filters


def _export_formats(last: dict) -> list[str]:
    print("\nFormat:")
    print("   1. Excel (xlsx)  one workbook, a sheet per choice, with filters on the header row")
    print("   2. CSV           one file per sheet")
    print("   3. Both")
    prev = last.get("export_formats") or ["xlsx"]
    dflt = {("xlsx",): "1", ("csv",): "2"}.get(tuple(prev), "3")
    while True:
        raw = _ask("Choose 1-3", dflt)
        if raw in ("1", "2", "3"):
            return {"1": ["xlsx"], "2": ["csv"], "3": ["xlsx", "csv"]}[raw]
        print("  Choose 1, 2 or 3.")


def _export_menu(last: dict) -> int:
    """Drill down: chosen sheets only, filtered, from saved data or a scan of just what they need."""
    from . import export as ex
    from .cli import default_output, run_export
    out = Path(last.get("output") or os.environ.get("CLOUDSITREP_OUTPUT") or default_output()).expanduser()
    newest = None
    for p in ex.list_snapshots(out)[:1]:
        try:
            newest = ex.load_snapshot(p)
        except ex.ExportError:
            newest = None
    print("\nExport / drill-down - only the sheets you pick, filtered; no full report is written.")
    scan = True
    if newest is not None:
        print(f"   1. Data from the last scan   {newest.describe()}")
        print("   2. Scan only what I pick now  (fresh data, just those resource types)")
        while True:
            raw = _ask("Choose 1-2", "1")
            if raw in ("1", "2"):
                scan = raw == "2"
                break
            print("  Choose 1 or 2.")
    else:
        print("   No saved scan data yet, so this scans only the sheets you pick.")
    prev = last.get("export_views") or ["ec2_instances"]
    if scan:
        views = _pick_sheets(ex.all_view_keys(), None, prev)
    else:
        keys = [k for k in ex.all_view_keys() if newest.views.get(k)]
        empty = sum(1 for k in newest.views if not newest.views[k])
        if empty:
            print(f"\n({empty} sheet(s) with no rows in that scan are not listed.)")
        views = _pick_sheets(keys, {k: len(newest.views[k]) for k in keys}, prev)

    s = dict(last)
    s["export_views"] = views
    regions = None
    if scan:
        need = ex.scan_services(views)
        print(f"\nThis scans: {_describe_services(need)}")
        s["profile"] = _profile(last)
        b = os.environ.get("CLOUDSITREP_BOUNDARY", "")
        if b:
            print(f"\nRegions: from the authorization-boundary file {b}")
            regions = ["all"]
        else:
            regions = _regions({"regions": last.get("export_regions") or last.get("regions")})
        s["export_regions"] = regions
        if last.get("organization") is not None and "cui" in last:
            banner = "CUI" if last.get("cui") else (f"{last['organization'].upper()} CONFIDENTIAL"
                                                    if last.get("organization") else "COMPANY CONFIDENTIAL")
            fips = "" if last.get("fips") is None else f", FIPS {'on' if last['fips'] else 'off'}"
            if not _yes(f"Marking {banner}{fips}, name '{last.get('name', '')}' - keep these?", True):
                _details(s, last)
        else:
            print()
            _details(s, last)

    def interactive(snap):
        filters = []
        for v in views:
            filters += _choose_filters(v, snap.views.get(v, []))
        formats = _export_formats(last)
        s["export_formats"] = formats
        save_settings(s)
        print("\nSame export from the command line:\n  "
              + ex.command_line(views, filters, formats, scan, regions, s.get("profile")), flush=True)
        return filters, formats

    if scan and not _yes("\nStart the scan? Filters are chosen from the results afterwards", True):
        print("Cancelled - nothing was scanned.")
        return 1
    if scan:
        save_settings(s)
        print()
    return run_export(views, [], ["xlsx"], out, source=str(newest.path) if not scan and newest.path else None,
                      scan=scan, profile=s.get("profile"), regions=regions, account_name=s.get("name", ""),
                      fips=s.get("fips"), marking="CUI" if s.get("cui") else None,
                      organization=s.get("organization", ""), interactive=interactive)


def run_menu() -> int:
    try:
        return _menu(load_settings())
    except (_Cancel, KeyboardInterrupt):
        print("\nCancelled - nothing was scanned.")
        return 130
