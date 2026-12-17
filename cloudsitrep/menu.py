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

from .marking import INTERNAL, clean_org
from .output import FORMATS
from .registry import COLLECTORS, GROUPS, load_all

PATCHING_PRESET = ["core", "ssm", "patching"]
REGION_CHOICES = {"1": ["us"], "2": ["all"]}


class _Cancel(Exception):
    pass


class _Back(Exception):
    """'b' at any prompt: the flow re-runs the previous step (or returns to the main menu)."""


class _Done(Exception):
    """A flow ended with this return code (cancelled at 'Start the scan?', or the scan ran)."""

    def __init__(self, code: int):
        super().__init__(code)
        self.code = code


def _ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        val = input(f"{prompt}{suffix}: ").strip()
    except (EOFError, KeyboardInterrupt):   # end of input (piped, closed terminal) would otherwise loop forever
        raise _Cancel from None
    if val.lower() in ("b", "back"):
        raise _Back
    return val or default


def _run_steps(steps: list, s: dict):
    """Run the steps in order; _Back re-runs the previous step that asked something (steps that
    returned False asked nothing, so going back skips them instead of looping). Returns False when
    backing out of the first step, else None. A step ends the flow with _Done(code)."""
    i, asked = 0, []
    while i < len(steps):
        try:
            if steps[i](s) is not False:
                asked.append(i)
            i += 1
        except _Back:
            if not asked:
                return False
            i = asked.pop()
    return None


def _nums(keys: list[str], chosen: list[str] | None) -> str:
    """The answer that re-selects `chosen` in a numbered list ('a' when nothing or everything)."""
    if not chosen or set(chosen) >= set(keys):
        return "a"
    return ",".join(str(i) for i, k in enumerate(keys, 1) if k in chosen)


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
        raw = _ask("Choose numbers (e.g. 1,3 or 2-4), 'a' for all, b = back", default)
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
        s = json.loads(_settings_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if isinstance(s, dict) and "classification" not in s and s.pop("cui", False) is True:
        s["classification"] = "cui"                 # settings from before the classification question
    return s if isinstance(s, dict) else {}


def save_settings(s: dict) -> None:
    keep = {k: s[k] for k in ("profile", "services", "regions", "formats", "output", "name", "organization",
                              "classification", "fips", "export_views", "export_formats", "export_regions") if k in s}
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
    if s.get("organization") and s.get("classification") != "internal":
        args += ["--organization", s["organization"]]
    if banner(s):
        args += ["--marking", banner(s)]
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


def _region_list(prev: list[str] | None) -> list[str]:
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


def _regions(last: dict) -> list[str]:
    print("\nRegions:")
    print("   1. All US regions (us-east-1, us-west-2, ... / us-gov-* in GovCloud)")
    print("   2. All enabled regions")
    print("   3. Choose specific regions")
    prev = last.get("regions")
    default = next((k for k, v in REGION_CHOICES.items() if v == prev), "3" if prev else "1")
    while True:
        choice = _ask("Choose 1-3", default)
        if choice in REGION_CHOICES:
            return REGION_CHOICES[choice]
        try:
            return _region_list(prev)
        except _Back:
            default = "3"                           # back from the list = back to this choice, not further


CLASSES = {"internal": INTERNAL, "cui": "CUI", "confidential": "CONFIDENTIAL"}
CLASS_OPTIONS = {"aws": ["internal", "cui"], "aws-us-gov": ["cui", "confidential"]}


def banner(s: dict) -> str:
    """The report banner for the chosen classification ('' = the partition's default applies)."""
    cls = s.get("classification")
    if cls == "confidential":
        org = clean_org(s.get("organization"))
        return f"{org} CONFIDENTIAL" if org else "COMPANY CONFIDENTIAL"
    return {"internal": INTERNAL, "cui": "CUI"}.get(cls, "")


def _org(s: dict) -> str:
    """The organization name to pass on: none for FOR INTERNAL USE ONLY, which doesn't name one."""
    return "" if s.get("classification") == "internal" else s.get("organization", "")


def _partition(s: dict) -> str | None:
    """Partition of the chosen credentials, or None when it can't be told (no credentials yet, no
    network). Goes through AwsContext, so FIPS, VPC endpoints and the wrong-partition retry apply."""
    from .session import AwsContext
    regions = s.get("export_regions") if s.get("_scan_export") else s.get("regions")
    region = next((r for r in regions or [] if r not in ("us", "all")), None)
    seen = s.setdefault("_partitions", {})
    key = (s.get("profile"), region)
    if key not in seen:
        try:
            seen[key] = AwsContext(profile=s.get("profile"), region=region).partition
        except Exception:  # noqa: BLE001 - the menu never fails over this; it offers every choice instead
            return None
    return seen[key]


def _class_valid(s: dict) -> bool:
    """Is the saved classification one this account's partition offers? (Unknown partition: yes.)"""
    cls = s.get("classification")
    if not cls or os.environ.get("CLOUDSITREP_MARKING", "").strip():
        return True
    part = _partition(s)
    return part not in CLASS_OPTIONS or cls in CLASS_OPTIONS[part]


def _details(s: dict, last: dict, only: tuple = ()) -> None:
    """Name, classification, organization (only when the banner or CUI line uses it), FIPS - each a
    step, so 'b' goes back one question; backing out of the first one goes back to the caller's step.
    `only` limits it to the named steps (e.g. just the classification)."""
    env_marking = bool(os.environ.get("CLOUDSITREP_MARKING", "").strip())

    def name(s):
        s["name"] = _ask("Friendly account name for the report (optional)", last.get("name", ""))

    def classification(s):
        previous = last.get("classification")       # read first: in the export menu `last` is `s`
        s["classification"] = None
        if env_marking:
            return False                            # CLOUDSITREP_MARKING decides the banner
        part = _partition(s)
        keys = CLASS_OPTIONS.get(part) or list(CLASSES)
        if part in CLASS_OPTIONS:
            print(f"\nClassification of this report ({'GovCloud' if part == 'aws-us-gov' else 'commercial'} account):")
        else:
            print("\nClassification of this report (" + (f"partition {part}" if part else "could not tell which "
                  "AWS partition these credentials are in") + ", so every choice is offered):")
        org = clean_org(s.get("organization") or last.get("organization"))
        labels = {"internal": INTERNAL, "cui": "CUI  (Controlled Unclassified Information - your organization decides)",
                  "confidential": f"{org or 'COMPANY'} CONFIDENTIAL"}
        for i, k in enumerate(keys, 1):
            print(f"  {i:>2}. {labels[k]}")
        default = str(keys.index(previous) + 1) if previous in keys else "1"
        while True:
            raw = _ask(f"Choose 1-{len(keys)}", default)
            if raw.isdigit() and 1 <= int(raw) <= len(keys):
                s["classification"] = keys[int(raw) - 1]
                return
            print(f"  Choose 1 to {len(keys)}.")

    def organization(s):
        cls = s.get("classification")
        if cls == "internal":
            return False                            # the banner has no organization name
        if cls == "cui":
            ask = "Organization name for the 'Controlled by' line (optional)"
        else:
            ask = "Organization name for the banner - '<NAME> CONFIDENTIAL' (blank = COMPANY CONFIDENTIAL)"
        s["organization"] = _ask(ask, os.environ.get("CLOUDSITREP_ORGANIZATION") or last.get("organization", ""))

    def fips(s):
        s["fips"] = None
        if os.environ.get("CLOUDSITREP_FIPS", "").strip().lower() not in ("", "auto"):
            return False
        s["fips"] = _yes("Use FIPS endpoints? Say yes for any federal system, Commercial or GovCloud",
                         last.get("fips", True) is not False)

    steps = {"name": name, "classification": classification, "organization": organization, "fips": fips}
    if _run_steps([f for k, f in steps.items() if not only or k in only], s) is False:
        raise _Back


def _summary(s: dict) -> None:
    from .cli import default_output
    out = s.get("output") or str(default_output())
    print("\n" + "-" * 60)
    print(f"  Scan:       {_describe_services(s['services'])}")
    print(f"  Regions:    {_describe_regions(s['regions'])}")
    print(f"  Account:    {s.get('profile') or 'default credentials'}"
          + (f"  (report name: {s['name']})" if s.get("name") else ""))
    print(f"  Marking:    {banner(s) or 'the default for the account'}" + ("" if s.get("fips") is None else f"    FIPS: {'on' if s['fips'] else 'off'}"))
    print(f"  Formats:    {', '.join(s['formats'])}")
    print(f"  Report to:  {out}")
    print(f"  Same scan from the command line:\n    {command_line(s)}")
    print("-" * 60)


def _scan_steps(mode: str, last: dict, b: str) -> list:
    """The questions for presets 1-5 as ordered steps over the settings dict `s` (each can be re-run
    after 'b'). Each returns False when it asked nothing, so going back skips it."""
    from .cli import default_output, do_scan

    def prior(s):
        return {**last, **s}                        # an earlier answer in this run beats the saved one

    def profile(s):
        if not boto3.Session().available_profiles:
            s["profile"] = None
            return False
        s["profile"] = _profile(prior(s))

    def groups(s):
        s["_groups"] = _pick_many("Service groups:", list(GROUPS.items()), _nums(list(GROUPS), s.get("_groups")))
        s["services"] = s["_groups"]

    def types(s):
        s["services"] = s["_groups"]
        while _yes("Pick individual resource types within those groups?", False):
            opts = [(c.key, f"{c.title} ({c.group})") for c in COLLECTORS.values() if c.group in s["_groups"]]
            try:
                s["services"] = _pick_many("Resource types:", opts) or s["_groups"]
                return
            except _Back:
                continue                            # back from the type list = back to the question above it

    def regions(s):
        if b:
            print(f"\nRegions: from the authorization-boundary file {b}")
            s["regions"] = ["all"]
            return False
        s["regions"] = _regions(prior(s))

    def formats(s):
        opts = [(f, f) for f in FORMATS]
        dflt = ",".join(str(i) for i, (f, _) in enumerate(opts, 1) if f in s["formats"]) or ",".join(s["formats"])
        s["formats"] = _pick_many("Output formats:", opts, dflt)

    def folder(s):
        s["output"] = _ask("Output folder", os.environ.get("CLOUDSITREP_OUTPUT") or s.get("output")
                           or str(default_output()))

    def details(s):
        print()
        _details(s, prior(s))

    def confirm(s):
        _summary(s)
        if not _yes("Start the scan?", True):
            print("Cancelled - nothing was scanned.")
            raise _Done(1)

    def run(s):
        save_settings(s)
        audit = os.environ.get("CLOUDSITREP_AUDIT_LOG")
        out = Path(s.get("output") or os.environ.get("CLOUDSITREP_OUTPUT") or default_output()).expanduser()
        print()
        raise _Done(do_scan(s.get("profile"), s["regions"], s["services"], s["formats"], out,
                            account_name=s.get("name", ""), fips=s.get("fips"),
                            audit_log=Path(audit) if audit else None, boundary=Path(b) if b else None,
                            organization=_org(s), marking=banner(s) or None))

    def preflight(s):
        from .preflight import run_preflight
        fips = None if os.environ.get("CLOUDSITREP_FIPS", "").strip().lower() in ("", "auto") else \
            os.environ["CLOUDSITREP_FIPS"].lower() in ("1", "on", "yes", "true")
        print()
        raise _Done(run_preflight(s["profile"], s["regions"], ["all"], fips))

    def preset(services):
        def step(s):
            s["services"] = services
            return False
        return step

    def recheck(s):
        # the saved profile may now be a different partition than the saved classification suits
        if _class_valid(s):
            return False
        print("\nThe saved classification isn't offered for this account's partition.")
        _details(s, prior(s), only=("classification", "organization"))

    if mode == "3":
        return [recheck, confirm, run]
    if mode == "5":
        return [profile, regions, preflight]
    if mode == "1":
        return [profile, preset(["all"]), regions, details, confirm, run]
    if mode == "2":
        return [profile, preset(PATCHING_PRESET), regions, details, confirm, run]
    return [profile, groups, types, regions, formats, folder, details, confirm, run]


def _scan_flow(mode: str, last: dict) -> int | None:
    """None = the user went back out of the first question (main menu again)."""
    b = os.environ.get("CLOUDSITREP_BOUNDARY", "")
    s: dict = {"formats": last.get("formats") or ["xlsx", "html"], "output": last.get("output", "")}
    if mode == "3":
        s.update({k: last[k] for k in ("profile", "services", "regions", "formats", "output", "name",
                                       "organization", "classification", "fips") if k in last})
    try:
        if _run_steps(_scan_steps(mode, last, b), s) is False:
            return None
    except _Done as done:
        return done.code
    return 0


def _menu(last: dict) -> int:
    load_all()
    from . import __version__
    print(f"CloudSitrep {__version__} - read-only AWS operations sitrep\n" + "-" * 45)
    have_last = bool(last.get("services"))
    while True:
        print("   1. Full sitrep       every service group (everything in the report)")
        print("   2. Patching sitrep   EC2, SSM and Patch Manager only - the quickest scan")
        if have_last:
            print(f"   3. Repeat last scan  {_describe_services(last['services'])}; {_describe_regions(last['regions'])}")
        else:
            print("   3. Repeat last scan  (no previous scan yet)")
        print("   4. Custom scan       choose service groups, resource types, regions, formats, folder")
        print("   5. Network check     can this machine reach every AWS endpoint? (no internet / VPC endpoints)")
        print("   6. Export / drill-down  any sheet on its own (EC2 instances, S3 buckets, volumes...), filtered,")
        print("                        from the last scan's data or a quick scan of only those - no full report")
        print("   q. Quit              (b at any question = go back one step)")
        while True:
            try:
                mode = _ask("Choose", "3" if have_last else "1").lower()
            except _Back:
                print("  Already at the main menu.")
                continue
            if mode in ("1", "2", "4", "5", "6", "q") or (mode == "3" and have_last):
                break
            print("  Choose 1-6 or q." if mode != "3" else "  No previous scan to repeat yet.")
        if mode == "q":
            return 0
        code = _export_menu(last) if mode == "6" else _scan_flow(mode, last)
        if code is not None:
            return code
        print()


GROUP_LABELS = {"report": "Report sheets (findings, patching, end of support, savings)"}


def _group_name(g: str) -> str:
    """'core: Core infrastructure', 'ops: IT operations' - the group key plus its short name."""
    desc = GROUPS.get(g, "").split(" (")[0].split(":")[0].strip()
    return f"{g}: {desc}" if desc else g


def _pick_sheets(keys: list[str], counts: dict[str, int] | None, default: list[str]) -> list[str]:
    """Every exportable sheet in one list under its area. `counts` (sheet -> rows in the last scan)
    adds the row count, or '(not in last scan)' for sheets that scan never collected."""
    from . import export as ex

    def label(k):
        if counts is None:
            return ex.view_title(k)
        if k not in counts:
            return f"{ex.view_title(k)}  (not in last scan)"
        return f"{ex.view_title(k)}  ({counts[k]:,} row{'' if counts[k] == 1 else 's'})"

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
    """First a quick running/stopped choice for sheets with a run state, then the columns with few values
    (State, Region, Severity...) and their real counts. Returns None when nothing was asked (no rows, no
    filterable column), so going back skips the sheet."""
    from . import export as ex
    title = ex.view_title(view)
    if not rows:
        print(f"\n{title}: no rows in this data.")
        return None
    while True:
        start, current = [], rows
        split = ex.run_state_split(view, rows)
        if split:
            col, groups = split
            names = {"running": "Running only", "stopped": "Stopped only"}
            opts = [None] + list(groups)
            print(f"\n{title}: {len(rows):,} rows")
            print(f"  {1:>2}. {'All':<15}({len(rows):,})")
            for i, g in enumerate(groups, 2):
                print(f"  {i:>2}. {names[g]:<15}({groups[g][0]:,})")
            while True:
                raw = _ask(f"Choose 1-{len(opts)}, b = back", "1")
                if raw.isdigit() and 1 <= int(raw) <= len(opts):
                    break
                print(f"  Choose 1 to {len(opts)}.")
            if opts[int(raw) - 1]:
                start = [ex.Filter(view, col, "=", groups[opts[int(raw) - 1]][1])]
                current = ex.apply_filters(rows, start)
        try:
            got = _filter_loop(view, rows, start, current)
        except _Back:
            if split:
                continue                            # back to the running/stopped question
            raise
        return got if (got is not None or split) else None


def _filter_loop(view: str, rows: list[dict], filters: list, current: list[dict]):
    from . import export as ex
    title = ex.view_title(view)
    filters, asked = list(filters), False
    while True:
        cands = ex.filter_columns(current)
        print(f"\n{title}: {len(current):,} of {len(rows):,} rows. Filter by:")
        if not cands:
            print("   (no column with a short list of values)")
            break
        for i, (col, vals) in enumerate(cands, 1):
            shown = ", ".join(f"{v} ({n})" for v, n in vals[:4]) + (f", +{len(vals) - 4} more" if len(vals) > 4 else "")
            print(f"  {i:>2}. {col:<20} {shown}")
        print("   Enter = " + ("done" if filters else "keep every row") + "   b = back")
        print("   Dates: type e.g. LaunchTime<2025-01-01 (before), LaunchTime>30d (more than 30 days ago), "
              "DaysMissing>30")
        asked = True
        raw = _ask("Column number or name", "")
        if not raw:
            break
        if any(ch in raw for ch in "<>"):
            try:
                f = ex.parse_where(raw)
                f = ex.Filter(view, f.column, f.op, f.values)
                if ex._match_col(rows, f.column) is None:
                    raise ex.ExportError(f"no column {f.column!r} on this sheet")
            except ex.ExportError as exc:
                print(f"  {exc}")
                continue
            filters.append(f)
            current = ex.apply_filters(current, [f])
            print(f"  -> {len(current):,} of {len(rows):,} rows")
            if not current:
                print("  Nothing left: the sheet will say no rows match.")
                break
            continue
        pick = next((c for c in cands if c[0].lower() == raw.lower()), None)
        if pick is None and raw.isdigit() and 1 <= int(raw) <= len(cands):
            pick = cands[int(raw) - 1]
        if pick is None:
            print(f"  Choose 1 to {len(cands)}, or press Enter.")
            continue
        col, vals = pick
        try:
            values = _pick_many(f"{col}: which values?", [(v, f"{v} ({n})") for v, n in vals], "")
            keep = _yes("Keep these rows? (n = leave them out instead)", True)
        except _Back:
            continue                                # back to the column list
        f = ex.Filter(view, col, "=" if keep else "!=", values)
        filters.append(f)
        current = ex.apply_filters(current, [f])
        print(f"  -> {len(current):,} of {len(rows):,} rows")
        if not current:
            print("  Nothing left: the sheet will say no rows match.")
            break
    return filters if (asked or filters) else None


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


def _export_menu(last: dict) -> int | None:
    """Drill down: chosen sheets only, filtered, from saved data or a scan of just what they need.
    None = the user went back out of the first question (main menu again)."""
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
    b = os.environ.get("CLOUDSITREP_BOUNDARY", "")
    s: dict = dict(last)                            # answers so far, on top of the saved ones
    s["_from_scan"] = False                         # source choice; the sheet step may still switch to a scan

    def source(s):
        if newest is None:
            print("   No saved scan data yet, so this scans only the sheets you pick.")
            return False
        print(f"   1. Data from the last scan   {newest.describe()}")
        print("   2. Scan only what I pick now  (fresh data, just those resource types)")
        while True:
            raw = _ask("Choose 1-2", "2" if s["_from_scan"] else "1")
            if raw in ("1", "2"):
                s["_from_scan"] = raw == "2"
                return
            print("  Choose 1 or 2.")

    def sheets(s):
        s["_scan"] = s["_from_scan"] or newest is None
        prev = s.get("export_views") or ["ec2_instances"]
        keys = ex.all_view_keys()
        if s["_scan"]:
            s["export_views"] = _pick_sheets(keys, None, prev)
            return
        counts = {k: len(newest.views[k]) for k in keys if k in newest.views}
        while True:
            picked = _pick_sheets(keys, counts, prev)
            s["export_views"] = picked
            missing = [k for k in picked if k not in counts]
            if not missing:
                return
            try:
                if _yes(f"{len(missing)} of the sheets you picked weren't in the last scan. "
                        f"Scan just those sheets now?", True):
                    s["_scan"] = True               # this export scans everything picked, fresh
                    return
            except _Back:
                pass
            prev = picked                           # no (or back): the list again, picks kept

    def profile(s):
        if not s["_scan"]:
            return False
        print(f"\nThis scans: {_describe_services(ex.scan_services(s['export_views']))}")
        if not boto3.Session().available_profiles:
            s["profile"] = None
            return False
        s["profile"] = _profile(s)

    def regions(s):
        if not s["_scan"]:
            return False
        if b:
            print(f"\nRegions: from the authorization-boundary file {b}")
            s["export_regions"] = ["all"]
            return False
        s["export_regions"] = _regions({"regions": s.get("export_regions") or s.get("regions")})

    def marking(s):
        if not s["_scan"]:
            return False
        s["_scan_export"] = True                    # the regions to read the partition from
        if last.get("organization") is not None and last.get("classification") and _class_valid(s):
            fips = "" if s.get("fips") is None else f", FIPS {'on' if s['fips'] else 'off'}"
            if _yes(f"Marking {banner(s)}{fips}, name '{s.get('name', '')}' - keep these?", True):
                return
        else:
            print()
        _details(s, s)

    def confirm(s):
        if not s["_scan"]:
            return False
        if not _yes("\nStart the scan? Filters are chosen from the results afterwards", True):
            print("Cancelled - nothing was scanned.")
            raise _Done(1)

    def run(s):
        views, scan = s["export_views"], s["_scan"]
        regions = s["export_regions"] if scan else None
        if scan:
            save_settings(s)
            print()

        def pick_filters(snap):
            # one step per sheet's filters, then the format; 'b' moves between them
            chosen: dict[str, list] = {}

            def per_sheet(v):
                def step(_):
                    got = _choose_filters(v, snap.views.get(v, []))
                    chosen[v] = got or []
                    return None if got is not None else False
                return step

            def fmt(_):
                s["export_formats"] = _export_formats(s)

            steps = [per_sheet(v) for v in views] + [fmt]
            while _run_steps(steps, s) is False:
                if not scan:
                    raise _Back                     # saved data: back to the sheet list, nothing lost
                print("  That scan has already run - you can only go back between the filters and the format.")
            save_settings(s)
            filters = [f for v in views for f in chosen.get(v, [])]
            formats = s["export_formats"]
            print("\nSame export from the command line:\n  "
                  + ex.command_line(views, filters, formats, scan, regions, s.get("profile")), flush=True)
            return filters, formats

        raise _Done(run_export(views, [], ["xlsx"], out,
                               source=str(newest.path) if not scan and newest.path else None,
                               scan=scan, profile=s.get("profile"), regions=regions,
                               account_name=s.get("name", ""), fips=s.get("fips"),
                               marking=banner(s) or None,
                               organization=_org(s), interactive=pick_filters))

    try:
        if _run_steps([source, sheets, profile, regions, marking, confirm, run], s) is False:
            return None
    except _Done as done:
        return done.code
    return 0


def run_menu() -> int:
    try:
        return _menu(load_settings())
    except (_Cancel, KeyboardInterrupt):
        print("\nCancelled - nothing was scanned.")
        return 130
