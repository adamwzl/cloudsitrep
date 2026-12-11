"""Command-line entry point.

    cloudcensus                      interactive menu
    cloudcensus scan [options]       non-interactive scan
    cloudcensus list                 show available collectors
    cloudcensus policy               print a least-privilege read-only IAM policy
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError, ProfileNotFound

from . import __version__
from .output import FORMATS, write_all
from .registry import COLLECTORS, GROUPS, load_all, select
from .runner import run_scan
from .session import AwsContext


def _csv_list(value: str) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cloudcensus",
                                description="Read-only AWS inventory to Excel/CSV/JSON (Commercial & GovCloud).")
    p.add_argument("--version", action="version", version=f"cloudcensus {__version__}")
    sub = p.add_subparsers(dest="command")

    s = sub.add_parser("scan", help="run an inventory scan")
    s.add_argument("-p", "--profile", default=os.environ.get("AWS_PROFILE"), help="AWS profile name")
    s.add_argument("-r", "--regions", type=_csv_list, default=["all"],
                   help="comma-separated regions, or 'all' (default: all enabled regions)")
    s.add_argument("-s", "--services", type=_csv_list, default=["all"],
                   help=f"comma-separated groups ({', '.join(GROUPS)}) and/or collector keys; default all")
    s.add_argument("-f", "--format", type=_csv_list, default=["xlsx"],
                   help=f"comma-separated output formats: {', '.join(FORMATS)} (default xlsx)")
    s.add_argument("-o", "--output", type=Path, default=Path("output"), help="output directory")
    s.add_argument("-n", "--account-name", default="", help="friendly account name for the report")
    s.add_argument("-w", "--workers", type=int, default=8, help="parallel API workers (default 8)")
    fips = s.add_mutually_exclusive_group()
    fips.add_argument("--fips", dest="fips", action="store_true", default=None,
                      help="force FIPS endpoints (default: on in GovCloud, off elsewhere)")
    fips.add_argument("--no-fips", dest="fips", action="store_false", help="never use FIPS endpoints")
    s.add_argument("-q", "--quiet", action="store_true", help="no progress output")

    sub.add_parser("list", help="list collectors and groups")
    pol = sub.add_parser("policy", help="print a least-privilege read-only IAM policy")
    pol.add_argument("-s", "--services", type=_csv_list, default=["all"])
    sub.add_parser("menu", help="interactive menu (same as no arguments)")
    return p


def cmd_list() -> int:
    load_all()
    for g, desc in GROUPS.items():
        print(f"\n{g}: {desc}")
        for c in COLLECTORS.values():
            if c.group == g:
                print(f"  {c.key:<24} {c.title}{'  [global]' if c.is_global else ''}")
    return 0


def iam_policy(services: list[str]) -> dict:
    actions = sorted({a for c in select(services) for a in c.actions} | {"ec2:DescribeRegions",
                                                                       "sts:GetCallerIdentity"})
    return {"Version": "2012-10-17",
            "Statement": [{"Sid": "CloudCensusReadOnly", "Effect": "Allow", "Action": actions, "Resource": "*"}]}


def do_scan(profile, regions, services, formats, output, account_name="", workers=8, fips=None,
            quiet=False) -> int:
    for f in formats:
        if f not in FORMATS:
            print(f"error: unknown format {f!r} (choose from {', '.join(FORMATS)})", file=sys.stderr)
            return 2
    try:
        collectors = select(services)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        aws = AwsContext(profile=profile, fips=fips)
    except ProfileNotFound as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except NoCredentialsError:
        print("error: no AWS credentials found. Run `aws configure`, `aws sso login`, or pass --profile.",
              file=sys.stderr)
        return 2
    except (ClientError, BotoCoreError) as exc:
        print(f"error: could not verify credentials: {exc}", file=sys.stderr)
        return 2

    if not regions or regions == ["all"]:
        regions = aws.enabled_regions()
    else:
        known = set(aws.session.get_available_regions("ec2", partition_name=aws.partition))
        bad = [r for r in regions if known and r not in known]
        if bad:
            print(f"error: region(s) not in partition {aws.partition}: {', '.join(bad)}", file=sys.stderr)
            return 2

    result = run_scan(aws, collectors, regions, workers=workers, quiet=quiet)
    paths = write_all(result, output, formats, account_name)
    for p in paths:
        print(p)
    return 1 if any(e["Severity"] == "error" for e in result.errors) and \
        not any(result.rows.values()) else 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command in (None, "menu"):
        from .menu import run_menu
        return run_menu()
    if args.command == "list":
        return cmd_list()
    if args.command == "policy":
        print(json.dumps(iam_policy(args.services), indent=2))
        return 0
    return do_scan(args.profile, args.regions, args.services, args.format, args.output,
                   args.account_name, args.workers, args.fips, args.quiet)


if __name__ == "__main__":
    sys.exit(main())
