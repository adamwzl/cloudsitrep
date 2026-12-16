"""Simple interactive menu built on input(); no extra dependencies."""
from __future__ import annotations

import os
from pathlib import Path

import boto3

from .output import FORMATS
from .registry import COLLECTORS, GROUPS, load_all


def _ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        val = input(f"{prompt}{suffix}: ").strip()
    except EOFError:
        val = ""
    return val or default


def _pick_many(title: str, options: list[tuple[str, str]], default_all: bool = True) -> list[str]:
    print(f"\n{title}")
    for i, (_, label) in enumerate(options, 1):
        print(f"  {i:>2}. {label}")
    raw = _ask("Choose numbers (e.g. 1,3) or 'a' for all", "a" if default_all else "")
    if raw.lower() in ("a", "all"):
        return [k for k, _ in options]
    picked = []
    for part in raw.replace(" ", "").split(","):
        if part.isdigit() and 1 <= int(part) <= len(options):
            picked.append(options[int(part) - 1][0])
    return picked


def run_menu() -> int:
    from .cli import do_scan

    load_all()
    print("CloudSitrep - read-only AWS operations sitrep\n" + "-" * 45)

    profiles = boto3.Session().available_profiles
    if profiles:
        print("\nAWS profiles: " + ", ".join(profiles))
    profile = _ask("Profile to use (blank = default credentials)", "") or None

    groups = _pick_many("Service groups:", list(GROUPS.items()))
    if not groups:
        print("Nothing selected.")
        return 1
    services = groups
    if _ask("Pick individual resource types within those groups? (y/N)", "n").lower().startswith("y"):
        opts = [(c.key, f"{c.title} ({c.group})") for c in COLLECTORS.values() if c.group in groups]
        services = _pick_many("Resource types:", opts) or groups

    b = os.environ.get("CLOUDSITREP_BOUNDARY", "")
    if b:
        print(f"\nRegions: from the authorization-boundary file {b}")
        choice, regions = "boundary", ["all"]
    else:
        print("\nRegions:")
        print("   1. All US regions (us-east-1, us-west-2, ... / us-gov-* in GovCloud)")
        print("   2. All enabled regions")
        print("   3. Choose specific regions")
        choice = _ask("Choose 1-3", "1")
        if choice == "2":
            regions = ["all"]
        elif choice == "3":
            raw = _ask("Regions (comma-separated, e.g. us-east-1,us-west-2)", "")
            regions = [r.strip() for r in raw.split(",") if r.strip()] or ["us"]
        else:
            regions = ["us"]

    fmts = _pick_many("Output formats (Enter = xlsx + html):", [(f, f) for f in FORMATS], default_all=False) \
        or ["xlsx", "html"]
    from .cli import default_output
    out = Path(_ask("Output directory", os.environ.get("CLOUDSITREP_OUTPUT") or str(default_output()))).expanduser()
    name = _ask("Friendly account name for the report (optional)", "")
    org = _ask("Company or organization name for the report banner - reports are marked "
               "'<NAME> CONFIDENTIAL' (blank = COMPANY CONFIDENTIAL)",
               os.environ.get("CLOUDSITREP_ORGANIZATION", ""))
    marking = None
    if not os.environ.get("CLOUDSITREP_MARKING", "").strip():
        if _ask("Is the information in this report CUI? Your organization decides that, not the AWS "
                "partition (y/N)", "n").lower().startswith("y"):
            marking = "CUI"
    fips = None
    env_fips = os.environ.get("CLOUDSITREP_FIPS", "").strip().lower()
    if env_fips in ("", "auto"):
        fips = not _ask("Use FIPS endpoints? Say yes for any federal system, Commercial or GovCloud. (Y/n)",
                        "y").lower().startswith("n")
    audit = os.environ.get("CLOUDSITREP_AUDIT_LOG")

    print()
    return do_scan(profile, regions, services, fmts, out, account_name=name, fips=fips,
                   audit_log=Path(audit) if audit else None,
                   boundary=Path(b) if b else None, organization=org, marking=marking)
