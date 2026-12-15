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
    print("CloudCensus - read-only AWS inventory\n" + "-" * 38)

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

    b = os.environ.get("CLOUDCENSUS_BOUNDARY", "")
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

    fmts = _pick_many("Output formats:", [(f, f) for f in FORMATS], default_all=False) or ["xlsx"]
    out = Path(_ask("Output directory", os.environ.get("CLOUDCENSUS_OUTPUT", "output")))
    name = _ask("Friendly account name for the report (optional)", "")
    evidence = not _ask("Write the security evidence workbook (NIST 800-53 checks)? (Y/n)",
                        "y").lower().startswith("n")
    iiw = _ask("Write the FedRAMP Integrated Inventory Workbook? Only cloud service providers preparing "
               "a FedRAMP package need it. (y/N)", "n").lower().startswith("y")
    template = None
    if iiw:
        t = _ask("Path to your official FedRAMP IIW template (blank = generate one)", "")
        template = Path(t).expanduser() if t else None
    fips = None
    env_fips = os.environ.get("CLOUDCENSUS_FIPS", "").strip().lower()
    if env_fips in ("", "auto"):
        fips = not _ask("Use FIPS endpoints? Say yes for any federal system, Commercial or GovCloud. (Y/n)",
                        "y").lower().startswith("n")
    audit = os.environ.get("CLOUDCENSUS_AUDIT_LOG")

    print()
    return do_scan(profile, regions, services, fmts, out, account_name=name, fips=fips, iiw=iiw,
                   iiw_template=template, evidence=evidence, audit_log=Path(audit) if audit else None,
                   boundary=Path(b) if b else None)
