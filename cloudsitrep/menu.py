"""Interactive menu built on input(); no extra dependencies.

Start screen with presets (full report, patching report, repeat last scan, custom, network check), Check for
updates, Export / drill-down: chosen sheets only, filtered on their real values (stopped EC2 instances, High
findings, one region...), from the last scan's saved data or a scan of just what those sheets need, and
Combine scans: one report from several accounts' scans (their report zips, found in the output folder), with no
AWS access, then a drill-down across every account.
Answers are remembered in <output root>/.cloudsitrep-menu.json (owner-only; profile name, groups,
regions, formats and report details - never credentials) and offered as the defaults next time, so a
repeat run is a few Enter presses. Before anything runs, a summary shows what will be scanned, where
the report goes and the equivalent command line for scheduled or repeat runs.
"""
from __future__ import annotations

import json
import os
import shutil
import textwrap
from pathlib import Path

import boto3

from . import cost_mode
from .marking import INTERNAL, clean_org
from .output import FORMATS
from .registry import COLLECTORS, GROUPS, load_all, select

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


def _term_width() -> int:
    """Wrap width: the terminal's, capped so lines stay readable on wide screens."""
    return max(50, min(100, shutil.get_terminal_size(fallback=(100, 24)).columns - 1))


def _say(text: str = "", indent: int = 0, prefix: str = "", hang: int | None = None) -> None:
    """Print `text` wrapped to the terminal. The first line starts with `prefix`; the next lines line up
    under the text (a hanging indent), so option descriptions stay in their own column."""
    lead = " " * indent + prefix
    if not text:
        print(lead.rstrip())
        return
    print(textwrap.fill(text, width=_term_width(), initial_indent=lead,
                        subsequent_indent=" " * (len(lead) if hang is None else hang),
                        break_long_words=False, break_on_hyphens=False))


def _option(num: str, name: str, text: str, example: str = "", name_w: int = 0) -> None:
    """'   1. Name   description' with the description (and an Example: line) aligned under itself."""
    lead = f"  {num:>2}. " + (f"{name:<{name_w}} " if name else "")
    _say(text, prefix=lead)
    if example:
        _say(f"Example: {example}", indent=len(lead))


def _title(text: str, what: str = "", example: str = "") -> None:
    """A screen's heading, one line saying what it does, and an example where it helps."""
    print(f"\n{text}")
    if what:
        _say(what, indent=2)
    if example:
        _say(f"Example: {example}", indent=2)


def _plural(n: int, word: str) -> str:
    return f"{n:,} {word}{'' if n == 1 else 's'}"


def _nums(keys: list[str], chosen: list[str] | None) -> str:
    """The answer that re-selects `chosen` in a numbered list ('a' when nothing or everything)."""
    if not chosen or set(chosen) >= set(keys):
        return "a"
    return ",".join(str(i) for i, k in enumerate(keys, 1) if k in chosen)


def _yes(prompt: str, default: bool) -> bool:
    """Yes/no with the default in capitals (Y/n); Enter takes the default."""
    raw = _ask(f"{prompt} ({'Y/n' if default else 'y/N'})")
    return default if not raw else raw.lower().startswith("y")


def _show_options(options: list[tuple[str, str]], headings: dict[int, str] | None = None, hang: int = 0) -> None:
    """The numbered list. `hang` = width of a key column at the start of each label, so wrapped lines
    line up under the description instead of under the key."""
    width = 3 if len(options) > 99 else 2
    for i, (_, label) in enumerate(options, 1):
        if headings and i in headings:
            print(f"   {headings[i]}")
        lead = f"  {i:>{width}}. "
        _say(label, prefix=lead, hang=len(lead) + hang)


def _name_of(label: str) -> str:
    """A list label without its trailing '  (3 rows)' count: what a search matches against."""
    return label.split("  (")[0]


def _select(raw: str, options: list[tuple[str, str]], search: bool = False, hidden: tuple = ()):
    """Turn an answer into keys: numbers (1,3 or 2-4), 'a' for all and, with `search`, words matched
    case-insensitively against the titles (every word must appear). One hit is taken; several open a
    short numbered list. Returns None after saying what was wrong with the answer (ask again) and []
    when no title matched (callers may show the list again)."""
    if raw.lower() in ("a", "all"):
        return [k for k, _ in options]
    picked, bad = [], []
    for part in (p.strip() for p in raw.split(",")):
        lo, _, hi = part.replace(" ", "").partition("-")
        if not part:
            continue
        if lo.isdigit() and (not hi or hi.isdigit()):
            for n in range(int(lo), int(hi or lo) + 1):
                if 1 <= n <= len(options):
                    picked.append(options[n - 1][0])
                else:
                    bad.append(str(n))
        elif search:
            words = part.lower().split()

            def find(opts):
                return [(k, lb) for k, lb in opts if all(w in f"{k} {_name_of(lb)}".lower() for w in words)]
            hits = find(options)
            exact = [h for h in hits if _name_of(h[1]).lower() == part.lower()]
            hits = exact if len(exact) == 1 else hits       # the full title wins over longer titles containing it
            if len(hits) == 1:
                print(f"  '{part}' -> {_name_of(hits[0][1])}")
                picked.append(hits[0][0])
            elif hits:
                try:
                    picked += _pick_many(f"'{part}' matches {len(hits)}. Which do you want?", hits, "")
                except _Back:
                    return None
            else:
                other = find(hidden)
                note = (f" ({_name_of(other[0][1])}{' and others' if len(other) > 1 else ''} exists but isn't "
                        f"listed: type m to show every sheet)") if other else ""
                print(f"  Nothing matches '{part}'{note}.")
                return []                               # not an error in the answer: show the list again
        else:
            bad.append(part)
    if bad:
        print(f"  Not on the list: {', '.join(bad)} - choose 1 to {len(options)}.")
        return None
    if not picked:
        print("  Choose at least one.")
        return None
    return list(dict.fromkeys(picked))


def _pick_many(title: str, options: list[tuple[str, str]], default: str = "a",
               headings: dict[int, str] | None = None, *, what: str = "", example: str = "",
               search: bool = False, hang: int = 0) -> list[str]:
    """Numbers (1,3 or 2-4), 'a' for all; with `search` also words from the titles (ec2, iam users).
    Invalid entries are named and asked again. `headings` prints a section line before the option with
    that (1-based) number."""
    _title(title, what, example)
    _show_options(options, headings, hang)
    while True:
        raw = _ask("Choose numbers" + (" or words" if search else "") + " (e.g. 1,3 or 2-4), 'a' for all, b = back",
                   default)
        got = _select(raw, options, search)
        if got:
            return got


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
                              "classification", "fips", "export_views", "export_formats", "export_regions",
                              "combine_name", "no_cost") if k in s}
    path = _settings_path()
    try:
        old = os.umask(0o077)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(keep, indent=1), encoding="utf-8")
            if os.name == "posix":
                os.chmod(path, 0o600)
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


# Short names and one-line descriptions for the service groups (keys must match registry.GROUPS; the
# registry's own descriptions are long lists meant for `cloudsitrep list`).
GROUP_INFO = {
    "core": ("Core infrastructure", "EC2, EBS, VPC, security groups, load balancers, RDS, S3"),
    "ssm": ("Systems Manager", "which servers SSM manages and which it doesn't, and why"),
    "patching": ("Patch Manager", "patch compliance, baselines, schedules, patch runs, Inspector findings"),
    "ops": ("IT operations", "networking, containers, databases, backups, monitoring, security services, quotas"),
    "iam": ("IAM", "users, roles, policies and account settings"),
    "stack": ("Platform services", "Lambda, Elastic Beanstalk, EKS, OpenSearch, Route 53, ACM"),
    "cost": ("Cost", "spend by service, forecast, savings recommendations, Reserved Instances and Savings Plans"),
}
FORMAT_INFO = {
    "xlsx": "Excel workbook - the main report",
    "html": "one web page with dashboards; opens offline in any browser",
    "csv": "a folder with one CSV file per sheet, for scripts and other tools",
    "json": "every sheet as JSON, for other tools",
}


def _describe_services(services: list[str]) -> str:
    """Group names ('Core infrastructure, Patch Manager'), or resource-type titles when types were picked."""
    if services == ["all"] or set(services) >= set(GROUPS):
        return "everything (all service groups)"
    return ", ".join(GROUP_INFO[g][0] if g in GROUP_INFO else COLLECTORS[g].title if g in COLLECTORS else g
                     for g in services)


def _describe_regions(regions: list[str]) -> str:
    return {"us": "all US regions", "all": "all enabled regions"}.get(",".join(regions), ", ".join(regions))


def command_line(s: dict) -> str:
    """The run.sh / run.cmd command that repeats these choices (for cron, scheduled tasks, runbooks)."""
    args = []
    if s.get("profile"):
        args += ["-p", s["profile"]]
    args += ["-s", ",".join(s["services"]), "-r", ",".join(s["regions"]), "-f", ",".join(s["formats"])]
    if s.get("no_cost"):
        args.append("--no-cost")
    if s.get("name"):
        args += ["-n", s["name"]]
    if s.get("organization") and s.get("classification") != "internal":
        args += ["--organization", s["organization"]]
    if banner(s):
        args += ["--marking", banner(s)]
    if s.get("fips") is not None and os.environ.get("CLOUDSITREP_FIPS", "").strip().lower() in ("", "auto"):
        args.append("--fips" if s["fips"] else "--no-fips")
    boundary = os.environ.get("CLOUDSITREP_BOUNDARY")
    if boundary:        # the full path: a scheduled job starts elsewhere, without this environment
        args += ["--boundary", os.path.abspath(os.path.expanduser(boundary))]
    from .cli import default_output
    if s.get("output") and Path(s["output"]).expanduser() != Path(default_output()).expanduser():
        args += ["-o", s["output"]]
    from .export import shell_line
    return shell_line(args)


def _profile(last: dict) -> str | None:
    profiles = boto3.Session().available_profiles
    if not profiles:
        return None                                 # instance role / CloudShell / environment credentials
    _title("AWS credentials", "Which saved AWS profile to scan with.", "0 uses CloudShell or "
           "instance-role credentials; 2 uses the second profile.")
    _option("0", "Default credentials", "environment, CloudShell, instance role")
    for i, p in enumerate(profiles, 1):
        _option(str(i), p, "")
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
        raw = _ask("Regions, comma-separated (e.g. us-east-1,us-west-2 or us-gov-west-1)", dflt)
        regions = [r.strip() for r in raw.split(",") if r.strip()]
        bad = [r for r in regions if known and r not in known]
        if bad:
            print(f"  Unknown region(s): {', '.join(bad)}")
            continue
        if regions:
            return regions
        print("  Enter at least one region.")


def _regions(last: dict) -> list[str]:
    _title("Regions", "Where to look. Resources in other regions are not scanned.")
    _option("1", "", "All US regions (us-east-1, us-west-2, ...; us-gov-* in GovCloud)")
    _option("2", "", "All enabled regions")
    _option("3", "", "Choose specific regions", "us-east-1,us-west-2")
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


CLASSES = {"internal": INTERNAL, "cui": "CUI"}
# GovCloud holds unclassified workloads only, up to FedRAMP High / DoD IL5: its reports are CUI, no choice
CLASS_OPTIONS = {"aws": ["internal", "cui"], "aws-us-gov": ["cui"]}


def banner(s: dict) -> str:
    """The report banner for the chosen classification ('' = the partition's default applies)."""
    return {"internal": INTERNAL, "cui": "CUI"}.get(s.get("classification"), "")   # old "confidential": default


def _org(s: dict) -> str:
    """The organization name to pass on: none for FOR INTERNAL USE ONLY, which doesn't name one."""
    return "" if s.get("classification") == "internal" else s.get("organization", "")


def _partition(s: dict) -> str | None:
    """Partition of the chosen credentials, or None when it can't be told (no credentials yet, no
    network). Goes through AwsContext, so FIPS, VPC endpoints and the wrong-partition retry apply."""
    from .cli import fips_setting
    from .session import AwsContext
    regions = s.get("export_regions") if s.get("_scan_export") else s.get("regions")
    region = next((r for r in regions or [] if r not in ("us", "all")), None)
    seen = s.setdefault("_partitions", {})
    try:
        fips = fips_setting(s.get("fips"))      # the same setting the scan will use
    except ValueError:
        return None
    key = (s.get("profile"), region, fips)
    if key not in seen:
        try:
            seen[key] = AwsContext(profile=s.get("profile"), region=region, fips=fips).partition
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
    """Name, FIPS (before anything that calls AWS), classification, organization (only when the banner or CUI
    line uses it) - each a step, so 'b' goes back one question; backing out of the first one goes back to the caller's step.
    `only` limits it to the named steps (e.g. just the classification)."""
    env_marking = bool(os.environ.get("CLOUDSITREP_MARKING", "").strip())

    def name(s):
        _title("Report name", "Shown on the report and in its file names (optional).", "PROD-WEB")
        s["name"] = _ask("Friendly account name", last.get("name", ""))

    def classification(s):
        previous = last.get("classification")       # read first: in the export menu `last` is `s`
        s["classification"] = None
        if env_marking:
            return False                            # CLOUDSITREP_MARKING decides the banner
        part = _partition(s)
        keys = CLASS_OPTIONS.get(part) or list(CLASSES)
        if len(keys) == 1:
            s["classification"] = keys[0]
            _title("Classification of this report: CUI", "AWS GovCloud (US) holds unclassified workloads only, "
                   "up to FedRAMP High and DoD IL5, so there is nothing to choose.")
            return False                            # nothing to choose, so 'b' passes over it
        if part in CLASS_OPTIONS:
            _title(f"Classification of this report ({'GovCloud' if part == 'aws-us-gov' else 'commercial'} account)",
                   "The banner printed on every page of the report.")
        else:
            _title("Classification of this report (" + (f"partition {part}" if part else "could not tell which "
                   "AWS partition these credentials are in") + ", so every choice is offered)",
                   "The banner printed on every page of the report.")
        labels = {"internal": INTERNAL, "cui": "CUI  (Controlled Unclassified Information - your organization decides)"}
        for i, k in enumerate(keys, 1):
            _option(str(i), "", labels[k])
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
        _title("Organization", "Printed on CUI reports as 'Controlled by: <name>' (optional).", "Example Corp")
        ask = "Organization name for the 'Controlled by' line"
        s["organization"] = _ask(ask, os.environ.get("CLOUDSITREP_ORGANIZATION") or last.get("organization", ""))

    def fips(s):
        s["fips"] = None
        if os.environ.get("CLOUDSITREP_FIPS", "").strip().lower() not in ("", "auto"):
            return False
        _title("FIPS endpoints", "FIPS 140 validated AWS endpoints. Say yes for federal systems, commercial or GovCloud.")
        s["fips"] = _yes("Use FIPS endpoints?", last.get("fips", True) is not False)

    steps = {"name": name, "fips": fips, "classification": classification, "organization": organization}
    if _run_steps([f for k, f in steps.items() if not only or k in only], s) is False:
        raise _Back


def cost_screen(partition: str | None, services: list[str], regions: list[str], fips: bool | None) -> None:
    """What the no-cost scan leaves out and what the full one costs, shown before that choice. `partition` None =
    unknown: everything is listed and both price columns are shown."""
    from .preflight import scanned
    chosen = select(services)
    parts = [partition] if partition in ("aws", "aws-us-gov") else ["aws", "aws-us-gov"]
    keys = {}
    for p in parts:
        use_fips = (p == "aws-us-gov") if fips is None else fips
        keys[p] = [c.key for c in scanned(chosen, p, use_fips)]
    counts = {p: cost_mode.region_count(p, regions) for p in parts}
    lost = [text for k, text in cost_mode.LEFT_OUT.items() if any(k in v for v in keys.values())]
    if any("s3_buckets" in v for v in keys.values()):
        lost.append(cost_mode.S3_BLOCK_LOST)
    _title("Scan cost: NO COST or FULL (COST)?",
           "AWS charges a little for some of the requests a full scan makes.")
    _say("The NO COST scan leaves these out (shown as not checked, never as OK):", indent=2)
    for text in lost:
        _say(text, prefix="    - ")
    if any("s3_buckets" in v for v in keys.values()):
        _say(cost_mode.S3_NOTE + " They are in both scans.", indent=2)
    _say("Estimated AWS charge for one FULL scan of one account:", indent=2)
    for line in cost_mode.estimate_table(keys, counts):
        print(line)
    _say("An estimate: it assumes one disk per server with the CloudWatch agent and "
         f"{cost_mode.BUCKETS} S3 buckets; disks and Regions change it. " + cost_mode.EVENT_NOTE, indent=2)


def _summary(s: dict) -> None:
    from .cli import default_output
    out = s.get("output") or str(default_output())
    print("\n" + "-" * 60)
    _say(_describe_services(s["services"]), prefix="  Scan:       ", hang=14)
    print(f"  Regions:    {_describe_regions(s['regions'])}")
    print(f"  Account:    {s.get('profile') or 'default credentials'}"
          + (f"  (report name: {s['name']})" if s.get("name") else ""))
    print(f"  Marking:    {banner(s) or 'the default for the account'}" + ("" if s.get("fips") is None else f"    FIPS: {'on' if s['fips'] else 'off'}"))
    print(f"  Formats:    {', '.join(s['formats'])}")
    if "no_cost" in s:
        print(f"  Scan type:  {'NO COST' if s['no_cost'] else 'FULL (COST)'}")
    print(f"  Report to:  {out}")
    print("  Same scan from the command line:")
    print("    " + command_line(s))            # never wrapped: it is meant to be copied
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
        opts = [(g, f"{g:<9}{GROUP_INFO[g][0]}: {GROUP_INFO[g][1]}" if g in GROUP_INFO else f"{g:<9}{d}")
                for g, d in GROUPS.items()]
        s["_groups"] = _pick_many("Service groups", opts, _nums(list(GROUPS), s.get("_groups")),
                                  what="What to scan. The key on the left is what -s takes on the command line.", hang=9,
                                  example="1,3 for infrastructure and patching; a for everything.")
        s["services"] = s["_groups"]

    def types(s):
        s["services"] = s["_groups"]
        _title("Resource types", "Optional: scan only some resource types inside those groups, which is faster.",
               "only EC2 Instances and S3 Buckets.")
        while _yes("Pick individual resource types within those groups?", False):
            opts = [(c.key, f"{c.title} ({c.group})") for c in COLLECTORS.values() if c.group in s["_groups"]]
            try:
                s["services"] = _pick_many("Resource types", opts, what="Type numbers, or words to search "
                                           "the titles.", example="ec2, s3 or 1,3-5", search=True) or s["_groups"]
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
        opts = [(f, f"{f:<5} {FORMAT_INFO.get(f, '')}") for f in FORMATS]
        dflt = ",".join(str(i) for i, (f, _) in enumerate(opts, 1) if f in s["formats"]) or ",".join(s["formats"])
        s["formats"] = _pick_many("Output formats", opts, dflt, what="What files the scan writes (all go into one zip).", hang=6,
                                  example="1,2 for the Excel workbook and the web page.")

    def folder(s):
        _title("Output folder", "Where the report zip is written.", "~/cloudsitrep-output")
        s["output"] = _ask("Output folder", os.environ.get("CLOUDSITREP_OUTPUT") or s.get("output")
                           or str(default_output()))

    def details(s):
        print()
        _details(s, prior(s))

    def cost(s):
        from .cli import fips_setting
        chosen = select(s["services"])
        if not cost_mode.left_out(chosen):
            s["no_cost"] = False
            return False                            # nothing here costs more than the S3 reads
        try:
            fips = fips_setting(s.get("fips"))
        except ValueError:
            fips = None
        cost_screen(_partition(s), s["services"], ["all"] if b else s["regions"], fips)
        _option("1", "NO COST scan", "leaves out the list above", name_w=17)
        _option("2", "FULL (COST) scan", "everything, at the estimate above", name_w=17)
        default = "1" if prior(s).get("no_cost") else "2"
        while True:
            raw = _ask("Scan cost, 1 or 2", default)
            if raw in ("1", "2"):
                s["no_cost"] = raw == "1"
                return
            print("  Choose 1 or 2.")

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
                            organization=_org(s), marking=banner(s) or None, no_cost=bool(s.get("no_cost"))))

    def preflight(s):
        from .preflight import run_preflight
        fips = None if os.environ.get("CLOUDSITREP_FIPS", "").strip().lower() in ("", "auto") else \
            os.environ["CLOUDSITREP_FIPS"].lower() in ("1", "on", "yes", "true")
        print()
        raise _Done(run_preflight(s["profile"], s["regions"], ["all"], fips))

    def about_check(s):
        _title("Network check", "Tries to reach every AWS endpoint the scan needs and says which are blocked. "
               "It scans nothing.", "run it first from a VPC with no internet access.")
        return False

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
        return [about_check, profile, regions, preflight]
    if mode == "1":
        return [profile, preset(["all"]), regions, details, cost, confirm, run]
    if mode == "2":
        return [profile, preset(PATCHING_PRESET), regions, details, cost, confirm, run]
    return [profile, groups, types, regions, formats, folder, details, cost, confirm, run]


def _scan_flow(mode: str, last: dict) -> int | None:
    """None = the user went back out of the first question (main menu again)."""
    b = os.environ.get("CLOUDSITREP_BOUNDARY", "")
    s: dict = {"formats": last.get("formats") or ["xlsx", "html"], "output": last.get("output", "")}
    if mode == "3":
        s.update({k: last[k] for k in ("profile", "services", "regions", "formats", "output", "name",
                                       "organization", "classification", "fips", "no_cost") if k in last})
    try:
        if _run_steps(_scan_steps(mode, last, b), s) is False:
            return None
    except _Done as done:
        return done.code
    return 0


def _update_flow() -> int | None:
    """Menu choice 7. Returns None to go back to the main menu; a code when an update changed the code
    on disk (the menu must end: the files it was running from are gone)."""
    from . import update
    _title("Check for updates", "Compares this copy with the latest release on GitHub and updates it if you say "
           "yes. Nothing changes without your yes; reports and settings are never touched.",
           "once a month, before the monthly report.")
    try:
        # lines indented 4+ spaces are commands and commit lines: printed as they are, never re-wrapped
        outcome = update.run_update(False, lambda q: _yes(q, True),
                                    lambda t: print(t) if t.startswith("    ") else _say(t))
    except _Back:
        return None
    if outcome.stop:
        return outcome.code
    return None


def _menu(last: dict) -> int:
    load_all()
    from . import version_label
    have_last = bool(last.get("services"))
    while True:
        print(f"\nCloudSitrep {version_label()} - read-only AWS situation report (it never changes anything in AWS)")
        print("\nWhat do you want to do?")
        _option("1", "Full report", "Everything: patching, end of support, security, inventory and cost.",
                "the monthly report for an account.", 21)
        _option("2", "Patching report", "EC2, Systems Manager and Patch Manager only. The quickest scan.",
                '"which servers are missing patches?"', 21)
        if have_last:
            _option("3", "Repeat last scan", f"{_describe_services(last['services'])}; "
                    f"{_describe_regions(last['regions'])} (same answers as last time)", name_w=21)
        else:
            _option("3", "Repeat last scan", "(no previous scan yet)", name_w=21)
        _option("4", "Custom scan", "Choose the service groups, regions and formats yourself.",
                "just IAM and Cost, in us-east-1.", 21)
        _option("5", "Network check", "Can this machine reach the AWS endpoints a scan needs? Scans nothing.",
                "before scanning from a VPC with no internet access.", 21)
        _option("6", "Export / drill-down", "One or more sheets on their own, filtered. No full report.",
                "stopped EC2 instances; High findings in us-west-2.", 21)
        _option("7", "Check for updates", "Compares this copy with the latest release on GitHub and updates it if "
                "you say yes. The only thing CloudSitrep contacts besides AWS.",
                "once a month, before the monthly report.", 21)
        _option("8", "Combine scans", "One report from several accounts' scans (their report zips). Needs no "
                "AWS access.", "every account's monthly scan, for one picture.", 21)
        _option("q", "Quit", "", name_w=21)
        print("Enter takes the [default]; b at any question goes back one step.")
        while True:
            try:
                mode = _ask("Choose", "3" if have_last else "1").lower()
            except _Back:
                print("  Already at the main menu.")
                continue
            if mode in ("1", "2", "4", "5", "6", "7", "8", "q") or (mode == "3" and have_last):
                break
            print("  Choose 1-8 or q." if mode != "3" else "  No previous scan to repeat yet.")
        if mode == "q":
            return 0
        if mode == "6":
            code = _export_menu(last)
        elif mode == "7":
            code = _update_flow()
        elif mode == "8":
            code = _combine_menu(last)
        else:
            code = _scan_flow(mode, last)
        if code is not None:
            return code


GROUP_LABELS = {"report": "Report sheets (findings, patching, end of support, savings)"}


def _sheet_label(k: str, counts: dict[str, int] | None) -> str:
    from . import export as ex
    if counts is None:
        return ex.view_title(k)
    if k not in counts:
        return f"{ex.view_title(k)}  (not in last scan)"
    return f"{ex.view_title(k)}  ({_plural(counts[k], 'row')})"


def _pick_sheets(keys: list[str], counts: dict[str, int] | None, default: list[str]) -> list[str]:
    """The exportable sheets under their areas, with a number or a word to pick each. From saved data
    (`counts`: sheet -> rows in the last scan) only sheets that have rows are listed until 'm' shows
    every sheet, including those the last scan never collected or found empty."""
    from . import export as ex
    show_all = counts is None
    while True:
        shown = keys if show_all else [k for k in keys if counts.get(k)]
        if not shown:
            show_all, shown = True, keys                # nothing had rows: don't offer an empty list
        headings, opts, group = {}, [], None
        for k in shown:
            if ex.view_group(k) != group:
                group = ex.view_group(k)
                headings[len(opts) + 1] = f"-- {GROUP_LABELS.get(group) or GROUP_INFO.get(group, (group,))[0]}"
            opts.append((k, _sheet_label(k, counts)))
        hidden = [(k, _sheet_label(k, counts)) for k in keys if k not in shown]
        if counts is None:
            what = "A sheet is one table of the report. Each one you pick is scanned fresh."
        elif show_all:
            what = "Every sheet is listed, including those the last scan didn't cover or found empty."
        else:
            what = f"{len(opts)} sheets have rows in the last scan. Pick one or more."
        _title("Sheets to export (several allowed)", what)
        _show_options(opts, headings)
        _say("Type numbers (1,3 or 2-4) or words to search the titles (ec2, s3, iam users, findings); "
             "mix them with commas." + ("" if show_all else " m = show every sheet, including ones the last "
                                        "scan didn't cover or found empty."), indent=2)
        dflt = ",".join(str(i) for i, (k, _) in enumerate(opts, 1) if k in default) \
            or next((str(i) for i, (k, _) in enumerate(opts, 1) if k == "ec2_instances"), "")
        while True:
            raw = _ask("Sheets (numbers or words, b = back)", dflt)
            if raw.lower() == "m" and not show_all:
                show_all = True
                break
            got = _select(raw, opts, True, tuple(hidden))
            if got:
                return got
            if got == []:
                break                                   # nothing matched: the list again


def _worth_filtering(rows: list[dict]) -> list[tuple[str, list[tuple[str, int]]]]:
    """Columns that group rows usefully: a short list of values, and not one different value per row
    (instance ids, IPs, DNS names) unless it is one of the usual State / Region / Severity columns."""
    from . import export as ex
    cols = ex.filter_columns(rows, limit=999)
    return [(c, v) for c, v in cols if c in ex.PREFERRED or
            not (len(rows) > 1 and len(v) == len(rows)) and max(len(k) for k, _ in v) <= 40][:12]


def _rule_examples(rows: list[dict], cands: list) -> list[tuple[str, str]]:
    """Typed-rule examples written with THIS sheet's real columns (and a date rule only when it has a date)."""
    import re
    from . import export as ex
    cols = ex._columns(rows)
    low = {c.lower(): c for c in cols}

    def first(c):
        return next((r.get(c) for r in rows if r.get(c) not in (None, "")), None)
    text = next((low[p] for p in ("name", "check", "detail", "title") if p in low), None) or \
        next((c for c in cols if isinstance(first(c), str) and ex._cell_datetime(first(c)) is None), None)
    out = []
    if text:
        word = next(iter(re.findall(r"[A-Za-z]{3,}", str(first(text)))), "web").lower()
        word = "web" if word in ("none", "null", "nan") else word
        out.append((f"{text}~{word}", f"{text} contains '{word}'"))
    if cands:
        out.append((f"{cands[0][0]}!={cands[0][1][0][0]}", f"{cands[0][0]} is not {cands[0][1][0][0]}"))
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc)

    def past(c):                                    # "more than 30 days ago" reads right only for past dates
        d = ex._cell_datetime(first(c))
        return d is not None and (d if d.tzinfo else d.replace(tzinfo=timezone.utc)) <= now
    dated = [c for c in cols if ex._cell_datetime(first(c)) is not None]
    when = next((c for c in dated if past(c)), None)
    if when:
        out.append((f"{when}>30d", f"{when} more than 30 days ago"))
        out.append((f"{when}<2025-01-01", f"{when} before that date"))
    return out


def _choose_filters(view: str, rows: list[dict]):
    """First a quick running/stopped choice for sheets with a run state, then the columns worth filtering
    (State, Region, Severity...) with their real counts, and rules typed as text. Returns None when nothing
    was asked (no rows, nothing to narrow), so going back skips the sheet."""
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
            _title(f"{title} - {_plural(len(rows), 'row')}. Narrow it down (optional)", "Start with:")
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
                print(f"  -> {len(current):,} of {len(rows):,} rows")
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
        if len(current) <= 1:
            if not filters:
                print(f"\n{title}: nothing to narrow down - all {_plural(len(rows), 'row')} will be exported.")
            break
        cands = _worth_filtering(current)
        more = " further" if filters else ""
        _title(f"{title} - {len(current):,} of {_plural(len(rows), 'row')}. Narrow it down{more} (optional)")
        if filters:
            print("  Filters so far: " + "; ".join(f.text() for f in filters))
        for i, (col, vals) in enumerate(cands, 1):
            shown = ", ".join(f"{v} ({n})" for v, n in vals[:4]) + (f", +{len(vals) - 4} more" if len(vals) > 4 else "")
            _say(shown, prefix=f"  {i:>2}. {col:<20} ", hang=27)
        if not cands:
            print("  (no column has a short list of values to pick from)")
        _say(("Pick a column by number to choose its values, or type a rule:" if cands else "Type a rule:"), indent=2)
        rules = _rule_examples(rows, cands)
        for rule, meaning in rules:
            _say(meaning, prefix=f"      {rule:<24}", hang=30)
        if rules:
            _say("Rules use ~ (contains), =, !=, and < > <= >= for dates, days (30d) and numbers.", indent=6)
        _say("u = undo the last filter    Enter = " + ("done" if filters else "keep every row") + "    b = back",
             indent=2)
        asked = True
        raw = _ask("Column number or rule", "")
        if not raw:
            break
        if raw.lower() == "u":
            if filters:
                print(f"  Undone: {filters.pop().text()}")
                current = ex.apply_filters(rows, filters)
                print(f"  -> {len(current):,} of {len(rows):,} rows")
            else:
                print("  No filter to undo.")
            continue
        if any(op in raw for op in ("!=", "<", ">", "=", "~")):
            try:
                f = ex.parse_where(raw)
                col = ex._match_col(rows, f.column)
                if col is None:
                    raise ex.ExportError(f"no column {f.column!r} on this sheet. Columns: "
                                         + ", ".join(ex._columns(rows)[:12]))
                f = ex.Filter(view, col, f.op, f.values)
            except ex.ExportError as exc:
                print(f"  {exc}")
                continue
            filters.append(f)
        else:
            pick = next((c for c in cands if c[0].lower() == raw.lower()), None)
            if pick is None and raw.isdigit() and 1 <= int(raw) <= len(cands):
                pick = cands[int(raw) - 1]
            if pick is None:
                print(f"  {'Choose 1 to ' + str(len(cands)) + ', type a rule, ' if cands else 'Type a rule '}"
                      f"or press Enter.")
                continue
            col, vals = pick
            try:
                values = _pick_many(f"{col}: which values?", [(v, f"{v}  ({n})") for v, n in vals], "", search=True)
                _title("Keep or leave out?")
                _option("1", "", "Keep only these rows")
                _option("2", "", "Leave these rows out")
                while True:
                    keep = _ask("Choose 1-2", "1")
                    if keep in ("1", "2"):
                        break
                    print("  Choose 1 or 2.")
            except _Back:
                continue                            # back to the column list
            filters.append(ex.Filter(view, col, "=" if keep == "1" else "!=", values))
        current = ex.apply_filters(rows, filters)
        print(f"  -> {len(current):,} of {len(rows):,} rows")
        if not current:
            print("  Nothing left: the sheet will say no rows match.")
            break
    return filters if (asked or filters) else None


def _export_formats(last: dict) -> list[str]:
    _title("Format", "What the export is written as.", "3 for the workbook and the CSV files.")
    _option("1", "Excel (xlsx)", "one workbook, a sheet per choice, with filters on the header row", name_w=13)
    _option("2", "CSV", "one file per sheet, for scripts and other tools", name_w=13)
    _option("3", "Both", "", name_w=13)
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
    _title("Export / drill-down", "Pick one or more sheets, narrow them down, and write a small Excel or CSV "
           "file. No full report.", "stopped EC2 instances; High findings in us-west-2.")
    b = os.environ.get("CLOUDSITREP_BOUNDARY", "")
    s: dict = dict(last)                            # answers so far, on top of the saved ones
    s["_from_scan"] = False                         # source choice; the sheet step may still switch to a scan

    def source(s):
        if newest is None:
            print("   No saved scan data yet, so this scans only the sheets you pick.")
            return False
        filled = sum(1 for v in newest.views.values() if v)
        _title("Where should the data come from?", f"Last scan: {newest.describe()} ({filled} with rows).")
        _option("1", "", "Use the last scan's data (instant, nothing is scanned)",
                "yesterday's scan, to see which servers are stopped.")
        _option("2", "", "Scan only the sheets I pick (fresh data, takes a minute or two)",
                "after fixing something, to confirm the account looks right now.")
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
            print("\nExporting: " + ", ".join(ex.view_title(k) for k in s["export_views"]))
            return
        counts = {k: len(newest.views[k]) for k in keys if k in newest.views}
        while True:
            picked = _pick_sheets(keys, counts, prev)
            s["export_views"] = picked
            missing = [k for k in picked if k not in counts]
            if not missing:
                print("\nExporting: " + ", ".join(ex.view_title(k) for k in picked))
                return
            try:
                if _yes(f"{len(missing)} of the sheets you picked weren't in the last scan. "
                        f"Scan just those sheets now?", True):
                    s["_scan"] = True               # this export scans everything picked, fresh
                    print("\nExporting: " + ", ".join(ex.view_title(k) for k in picked))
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
            _title("Report details", "Marking, name and FIPS from your last run.")
            if _yes(f"Marking {banner(s)}{fips}, name '{s.get('name', '')}' - keep these?", True):
                return
        else:
            print()
        _details(s, s)

    def confirm(s):
        if not s["_scan"]:
            return False
        print("\nYou choose the filters after the scan, from what it finds.")
        if not _yes("Start the scan?", True):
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

            def review(_):
                # last look before anything is written; n ends the export (nothing is written), b = format
                filters = [f for v in views for f in chosen.get(v, [])]
                _title("Ready to export")
                for v in views:
                    rws = snap.views.get(v, [])
                    kept = len(ex.apply_filters(rws, chosen.get(v, [])))
                    fs = "; ".join(f.text() for f in chosen.get(v, []))
                    _say(f"{kept:,} of {_plural(len(rws), 'row')}" + (f"   {fs}" if fs else "   (no filter)"),
                         prefix=f"  {ex.view_title(v):<26} ", hang=29)
                names = {"xlsx": "Excel workbook", "csv": "CSV files"}
                print("  Format:  " + " and ".join(names[f] for f in s["export_formats"]))
                print(f"  Folder:  {out / ex.EXPORT_DIR}")
                print("  Same export from the command line:\n    "
                      + ex.command_line(views, filters, s["export_formats"], scan, regions, s.get("profile"),
                                        fips=s.get("fips") if os.environ.get("CLOUDSITREP_FIPS", "").strip().lower()
                                        in ("", "auto") else None),
                      flush=True)
                if scan and b:
                    print("  (export has no --boundary option: set CLOUDSITREP_BOUNDARY="
                          f"{os.path.abspath(os.path.expanduser(b))} when you run it.)")
                if not _yes("Export now?", True):
                    print("Cancelled - nothing was written." + (" (The scan data was saved: export it later "
                          "without --scan.)" if scan else ""))
                    raise _Done(1)

            steps = [per_sheet(v) for v in views] + [fmt, review]
            while _run_steps(steps, s) is False:
                if not scan:
                    raise _Back                     # saved data: back to the sheet list, nothing lost
                print("  That scan has already run - you can only go back between the filters and the format.")
            save_settings(s)
            return [f for v in views for f in chosen.get(v, [])], s["export_formats"]

        raise _Done(run_export(views, [], ["xlsx"], out,
                               source=str(newest.path) if not scan and newest.path else None,
                               scan=scan, profile=s.get("profile"), regions=regions,
                               account_name=s.get("name", ""), fips=s.get("fips"),
                               marking=banner(s) or None,
                               organization=_org(s), interactive=pick_filters,
                               audit_log=Path(os.environ["CLOUDSITREP_AUDIT_LOG"])
                               if os.environ.get("CLOUDSITREP_AUDIT_LOG") else None))

    try:
        if _run_steps([source, sheets, profile, regions, marking, confirm, run], s) is False:
            return None
    except _Done as done:
        return done.code
    return 0


class _NoScans(Exception):
    """Fewer than two usable scans: say so and return to the main menu."""


def _scan_files(folder: Path) -> list[Path]:
    """The report zips and loose scan data files at the top level of `folder`."""
    from . import scandata
    try:
        found = [p for p in folder.iterdir() if p.is_file() and not p.name.startswith(".")
                 and (p.suffix.lower() == ".zip" or p.name.endswith(scandata.SUFFIX))]
    except OSError:
        return []
    return sorted(found, key=lambda p: p.name.lower())


def _read_scans(folder: Path):
    """([(path, result, account_name, tool_version)] usable, [(path, why)] not usable) for a folder."""
    from . import scandata
    usable, skipped = [], []
    for p in _scan_files(folder):
        try:
            res, name, ver = scandata.load(p)
        except (scandata.ScanDataError, OSError) as exc:
            if p.suffix.lower() == ".zip" and "has no scan data" in str(exc):
                skipped.append((p, "no scan data - made before this version; scan again"))
            elif p.suffix.lower() == ".zip":
                skipped.append((p, "no scan data"))
            else:
                skipped.append((p, "could not be read"))
            continue
        usable.append((p, res, name, ver))
    return usable, skipped


def _stamp(res) -> str:
    """The scan's start as a sortable text (ISO, UTC)."""
    from datetime import datetime, timezone
    t = res.started
    if isinstance(t, datetime):
        return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).isoformat()
    return str(t)


def _started(res) -> str:
    from datetime import datetime, timezone
    t = res.started
    if isinstance(t, datetime):
        t = (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
        return t.strftime("%Y-%m-%d %H:%M UTC")
    return str(t)


def _scan_line(item) -> str:
    from .combine import _accounts_of
    from .runner import scan_status
    p, res, name, _ = item
    accounts = _accounts_of(res)
    ids = ", ".join(accounts) if len(accounts) <= 3 else f"{', '.join(accounts[:3])} +{len(accounts) - 3}"
    who = name or (accounts[0] if len(accounts) == 1 else f"{len(accounts)} accounts")
    return f"{who}  [{ids}]  {res.partition}  {_started(res)}  {scan_status(res)}  {p.name}"


def _newest_per_account(usable: list) -> list[int]:
    """Positions (0-based) of the newest scan of each account; a scan whose account is already taken
    by a newer one is left out."""
    from .combine import _accounts_of
    taken: set[str] = set()
    picks = []
    for i in sorted(range(len(usable)), key=lambda i: _stamp(usable[i][1]), reverse=True):
        accounts = set(_accounts_of(usable[i][1]))
        if accounts & taken:
            continue
        taken |= accounts
        picks.append(i)
    return sorted(picks)


def _combine_menu(last: dict) -> int | None:
    """Combine scans: pick the accounts' scans in a folder, write one report, then offer a drill-down across
    all of them. None = back to the main menu (nothing written)."""
    from . import combine as cb
    from .cli import build_parser, default_output
    out = Path(last.get("output") or os.environ.get("CLOUDSITREP_OUTPUT") or default_output()).expanduser()
    _title("Combine scans", "One report from several accounts' scans (their report zips, or their Scan Data "
           "files). Needs no AWS access.", "every account's monthly scan, for one picture.")
    s: dict = {"folder": out}

    def folder(s):
        while True:
            raw = _ask("Folder with the scans (Enter = use this one)", str(s["folder"]))
            path = Path(raw).expanduser()
            if path.is_dir():
                break
            print(f"  {raw} is not a folder.")
        s["folder"] = path
        print(f"\nReading the scans in {path} ...", flush=True)
        s["usable"], s["skipped"] = _read_scans(path)
        if len(s["usable"]) < 2:
            found = len(s["usable"])
            print(f"\n  Found {_plural(found, 'scan')} that can be combined in {path}; at least two are "
                  "needed.")
            for p, why in s["skipped"]:
                _say(f"{p.name}: {why}", indent=4)
            _say("Scan each account (choice 1 or 2, with that account's credentials), then put the report "
                 "zips in this folder - or type another folder next time.", indent=2)
            raise _NoScans

    def pick(s):
        usable = s["usable"]
        for p, why in s["skipped"]:
            _say(f"Not usable: {p.name} - {why}", indent=2)
        options = [(str(i), _scan_line(it)) for i, it in enumerate(usable)]
        dflt = _newest_per_account(usable)
        default = ",".join(str(i + 1) for i in dflt)
        print(f"\n  Several scans of one account are common: the default is the newest scan of each account "
              f"({len(dflt)} of {len(usable)}).")
        while True:
            keys = _pick_many("Which scans do you want to combine?", options, default,
                              what="One scan per account; all of them in one partition.",
                              example="1,3 for the first and third.")
            chosen = [usable[int(k)] for k in keys]
            try:
                cb.check_combinable(chosen, warn=False)
            except cb.CombineError as exc:
                _say(f"Can't combine those: {exc}", indent=2)
                default = ",".join(str(int(k) + 1) for k in keys)
                continue
            s["chosen"] = chosen
            return

    def marking(s):
        pairs = {(r.marking, r.designation) for _, r, _, _ in s["chosen"]}
        marks = sorted({m for m, _ in pairs})
        s["marking"] = None
        if len(pairs) == 1:
            m = marks[0]
            print(f"\nMarking: {m or '(none)'} (the same on every scan)")
            return False
        if len(marks) == 1:
            s["marking"] = marks[0] or "none"
            print(f"\nMarking: {marks[0] or '(none)'} (the scans differ only in the CUI designation line)")
            return False
        _title("Marking", "These scans have different handling markings. Which one goes on the combined report?",
               "the one your organization requires.")
        for i, m in enumerate(marks, 1):
            _option(str(i), "", m or "(none)")
        while True:
            raw = _ask(f"Choose 1-{len(marks)}", "1")
            if raw.isdigit() and 1 <= int(raw) <= len(marks):
                s["marking"] = marks[int(raw) - 1] or "none"
                return
            print(f"  Choose 1 to {len(marks)}.")

    def name(s):
        _title("Name for the combined report", "Shown in the report and used in its file name.", "All accounts")
        s["name"] = _ask("Name", last.get("combine_name") or "All accounts")

    def confirm(s):
        chosen = s["chosen"]
        args = ["combine"] + [str(p) for p, _, _, _ in chosen]
        args += ["-n", s["name"]]
        if s["marking"]:
            args += ["--marking", s["marking"]]
        s["argv"] = args[1:]
        if out != Path(default_output()).expanduser():
            args += ["-o", str(out)]
        _title("Ready to combine")
        for item in chosen:
            _say(_scan_line(item), prefix="  ", hang=4)
        print(f"  Name:    {s['name']}")
        print(f"  Folder:  {out}")
        from .export import shell_line
        print("  Same combine from the command line:\n    " + shell_line(args), flush=True)
        if not _yes("Combine now?", True):
            print("Cancelled - nothing was written.")
            raise _Done(1)

    def run(s):
        save = dict(last)
        save["combine_name"] = s["name"]
        save_settings(save)
        args = build_parser().parse_args(["combine", *s["argv"], "-o", str(out)])
        print()
        code = cb.cmd_combine(args)
        if code not in (0, 3):                      # 0 Complete, 3 Partial: a report was written
            raise _Done(code)
        print("\n  The zip above has the combined report.")
        try:
            drill = _yes("Drill down into the combined data now? (for example a master EC2 instance list "
                         "across every account)", True)
        except _Back:                               # the report is written: going back can't undo it
            drill = False
        if drill:
            raise _Done(_export_menu(last))
        raise _Done(code)

    try:
        if _run_steps([folder, pick, marking, name, confirm, run], s) is False:
            return None
    except _NoScans:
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
