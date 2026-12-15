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


# Exit codes - for cron, CI and ConMon jobs: anything but 0 needs a look.
EXIT_CODES = {"Complete": 0, "Partial": 3, "Failed": 4}   # 2 = usage / credentials error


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
                   help="comma-separated regions; 'all' = every enabled region (default), "
                        "'us' = enabled US regions only. Can be mixed: us,eu-west-1")
    s.add_argument("-s", "--services", type=_csv_list, default=["all"],
                   help=f"comma-separated groups ({', '.join(GROUPS)}) and/or collector keys; default all")
    s.add_argument("-f", "--format", type=_csv_list, default=["xlsx"],
                   help=f"comma-separated output formats: {', '.join(FORMATS)} (default xlsx)")
    s.add_argument("-o", "--output", type=Path, default=Path("output"), help="output directory")
    s.add_argument("-n", "--account-name", default="", help="friendly account name for the report")
    s.add_argument("-w", "--workers", type=int, default=8, help="parallel API workers (default 8)")
    fips = s.add_mutually_exclusive_group()
    fips.add_argument("--fips", dest="fips", action="store_true", default=None,
                      help="use FIPS endpoints - set this for any federal system, Commercial or GovCloud "
                           "(default: CLOUDCENSUS_FIPS=on|off|auto; auto = on in GovCloud only)")
    fips.add_argument("--no-fips", dest="fips", action="store_false", help="never use FIPS endpoints")
    s.add_argument("--boundary", type=Path,
                   default=Path(os.environ["CLOUDCENSUS_BOUNDARY"]) if os.environ.get("CLOUDCENSUS_BOUNDARY") else None,
                   help="authorization-boundary file: the regions (and optionally accounts) in scope, "
                        "one per line; the scan is limited to them and refuses other accounts")
    s.add_argument("-q", "--quiet", action="store_true", help="no progress output")
    s.add_argument("--iiw", dest="iiw", action="store_true", default=False,
                   help="also write the FedRAMP Integrated Inventory Workbook (for cloud service providers "
                        "preparing a FedRAMP package; agencies usually do not need it)")
    s.add_argument("--no-iiw", dest="iiw", action="store_false", help=argparse.SUPPRESS)  # pre-0.4 scripts
    s.add_argument("--iiw-template", type=Path, default=None,
                   help="fill your copy of the official FedRAMP IIW template (implies --iiw)")
    s.add_argument("--no-evidence", dest="evidence", action="store_false", default=True,
                   help="skip the NIST 800-53 evidence workbook (written by default)")
    s.add_argument("--audit-log", type=Path, default=None,
                   help="append a JSON audit record of this run to this file")
    s.add_argument("--no-zip", dest="zip", action="store_false", default=True,
                   help="leave the reports as separate files instead of one zip "
                        "(default: one '<name> - AWS Reports - <Mon YYYY>.zip' with separate folders)")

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


# Actions that would reach more than metadata on Resource "*" are scoped to the list calls used.
# apigateway:GET on "*" could read API key values (GET /apikeys?includeValues=true).
SCOPED_ACTIONS = {"apigateway:GET": ["arn:*:apigateway:*::/restapis", "arn:*:apigateway:*::/apis"]}


def iam_policy(services: list[str]) -> dict:
    actions = sorted({a for c in select(services) for a in c.actions} | {"ec2:DescribeRegions",
                                                                       "sts:GetCallerIdentity"})
    statements = [{"Sid": "CloudCensusReadOnly", "Effect": "Allow",
                   "Action": [a for a in actions if a not in SCOPED_ACTIONS], "Resource": "*"}]
    for action, resources in SCOPED_ACTIONS.items():
        if action in actions:
            statements.append({"Sid": "CloudCensusApiGatewayListOnly", "Effect": "Allow",
                               "Action": [action], "Resource": resources})
    return {"Version": "2012-10-17", "Statement": statements}


def resolve_regions(aws, requested: list[str] | None) -> list[str]:
    """Expand shortcuts: 'all' = every enabled region, 'us' = enabled US regions (us-*, incl. us-gov-*).
    Shortcuts and explicit region names can be mixed, e.g. 'us,eu-west-1'."""
    requested = [r.strip().lower() for r in (requested or ["all"]) if r.strip()] or ["all"]
    enabled = None
    out: list[str] = []
    known = set(aws.session.get_available_regions("ec2", partition_name=aws.partition))
    for r in requested:
        if r in ("all", "us"):
            enabled = enabled if enabled is not None else aws.enabled_regions()
            picks = enabled if r == "all" else [x for x in enabled if x.startswith("us-")]
            if not picks:
                raise ValueError(f"no enabled {'US ' if r == 'us' else ''}regions found for this account")
            out.extend(picks)
        elif known and r not in known:
            raise ValueError(f"region {r!r} is not in partition {aws.partition}")
        else:
            out.append(r)
    return list(dict.fromkeys(out))  # de-duplicate, keep order


def fips_setting(flag: bool | None) -> bool | None:
    """--fips/--no-fips wins; else CLOUDCENSUS_FIPS=on|off|auto; auto (None) = on in GovCloud only."""
    if flag is not None:
        return flag
    env = os.environ.get("CLOUDCENSUS_FIPS", "auto").strip().lower()
    if env in ("1", "on", "true", "yes"):
        return True
    if env in ("0", "off", "false", "no"):
        return False
    if env not in ("", "auto"):
        raise ValueError(f"CLOUDCENSUS_FIPS must be on, off or auto (got {env!r})")
    return None


def read_boundary(path: Path) -> tuple[list[str], list[str]]:
    """Parse an authorization-boundary file -> (regions, accounts).
    One entry per line; '#' starts a comment. 12-digit lines are account IDs, the rest regions.
    'account: 123456789012' and 'region: us-gov-west-1' prefixes are accepted too."""
    regions, accounts = [], []
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip().lower()
        if not line:
            continue
        kind, _, value = line.partition(":") if ":" in line else ("", "", line)
        value = value.strip()
        if kind == "account" or (not kind and value.isdigit() and len(value) == 12):
            accounts.append(value)
        elif kind in ("", "region"):
            regions.append(value)
        else:
            raise ValueError(f"{path}: unrecognised line {raw.strip()!r}")
    if not regions:
        raise ValueError(f"{path}: no regions listed")
    return list(dict.fromkeys(regions)), accounts


def do_scan(profile, regions, services, formats, output, account_name="", workers=8, fips=None,
            quiet=False, iiw=False, iiw_template=None, evidence=True, audit_log=None, zip_output=True,
            boundary=None) -> int:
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
        fips = fips_setting(fips)
        bregions, baccounts = read_boundary(boundary) if boundary else (None, [])
    except (OSError, ValueError) as exc:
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

    if baccounts and aws.account not in baccounts:
        print(f"error: account {aws.account} is not in the boundary file {boundary} "
              f"({', '.join(baccounts)}); refusing to scan it", file=sys.stderr)
        return 2
    try:
        if bregions is not None:
            # The boundary decides the regions. -r can only narrow it, never widen it.
            in_scope = resolve_regions(aws, bregions)
            asked = resolve_regions(aws, regions) if regions not in (None, ["all"]) else in_scope
            outside = [r for r in asked if r not in in_scope]
            if outside:
                raise ValueError(f"region(s) {', '.join(outside)} are outside the boundary file {boundary}")
            regions = asked
        else:
            regions = resolve_regions(aws, regions)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    iiw = iiw or bool(iiw_template)

    if iiw_template and not Path(iiw_template).is_file():
        print(f"error: IIW template not found: {iiw_template}", file=sys.stderr)
        return 2
    result = run_scan(aws, collectors, regions, workers=workers, quiet=quiet)
    result.boundary = f"{Path(boundary).name} ({len(regions)} region{'' if len(regions) == 1 else 's'})" if boundary else ""
    output = Path(output)
    if zip_output:
        # Write into a private staging folder, then package everything into one zip in `output`.
        import shutil
        import tempfile
        from .output import base_name
        from .package import contents, package
        output.mkdir(parents=True, exist_ok=True)
        stage = Path(tempfile.mkdtemp(prefix=".cloudcensus-", dir=output))
        try:
            paths = write_all(result, stage, formats, account_name, iiw=iiw, iiw_template=iiw_template,
                              evidence=evidence)
            zpath = package(paths, output, base_name(result, account_name))
            if audit_log:
                from .audit import append_audit_record
                append_audit_record(Path(audit_log), aws, result, paths + [zpath], account_name)
        finally:
            shutil.rmtree(stage, ignore_errors=True)
        print(zpath)
        if not quiet:
            for folder, item in contents(zpath):
                print(f"  {folder + '/':<20}{item}", file=sys.stderr)
        result_file = os.environ.get("CLOUDCENSUS_RESULT_FILE")
        if result_file:
            Path(result_file).write_text(str(zpath), encoding="utf-8")
    else:
        paths = write_all(result, output, formats, account_name, iiw=iiw, iiw_template=iiw_template,
                          evidence=evidence)
        if audit_log:
            from .audit import append_audit_record
            append_audit_record(Path(audit_log), aws, result, paths, account_name)
        for p in paths:
            print(p)
    from .runner import scan_status
    status = scan_status(result)
    if not quiet and status != "Complete":
        print(f"WARNING: scan {status.upper()} - some data could not be read; see the Scan Errors workbook.",
              file=sys.stderr)
    return EXIT_CODES[status]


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
                   args.account_name, args.workers, args.fips, args.quiet, args.iiw, args.iiw_template,
                   args.evidence, args.audit_log, args.zip, args.boundary)


if __name__ == "__main__":
    sys.exit(main())
