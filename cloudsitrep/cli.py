"""Command-line entry point.

    cloudsitrep                      interactive menu
    cloudsitrep scan [options]       non-interactive scan
    cloudsitrep export [options]     export chosen sheets, filtered (e.g. stopped EC2 instances)
    cloudsitrep list                 show available collectors
    cloudsitrep policy               print a least-privilege read-only IAM policy
    cloudsitrep update [--check]     compare with the latest GitHub release and update (asks first)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError, ProfileNotFound

from . import cost_mode, version_label
from .output import FORMATS, write_all
from .registry import COLLECTORS, GROUPS, load_all, select
from .runner import run_scan
from .scandata import _REGION
from .session import AwsContext


# Exit codes - for cron, CI and ConMon jobs: anything but 0 needs a look.
EXIT_CODES = {"Complete": 0, "Partial": 3, "Failed": 4}   # 2 = usage / credentials error



def default_output() -> Path:
    """One place for reports whichever way CloudSitrep is started (run.sh, run.cmd, the menu or
    `python -m cloudsitrep scan`): ~/cloudsitrep-output, or CLOUDSITREP_OUTPUT_ROOT."""
    return Path(os.environ.get("CLOUDSITREP_OUTPUT_ROOT") or Path.home() / "cloudsitrep-output")

def _csv_list(value: str) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cloudsitrep",
                                description="Read-only AWS operations inventory and Patch Manager status (Commercial & GovCloud).")
    p.add_argument("--version", action="version", version=f"cloudsitrep {version_label()}")
    sub = p.add_subparsers(dest="command")

    s = sub.add_parser("scan", help="run an inventory scan")
    s.add_argument("-p", "--profile", default=os.environ.get("AWS_PROFILE"), help="AWS profile name")
    s.add_argument("-r", "--regions", type=_csv_list, default=["all"],
                   help="comma-separated regions; 'all' = every enabled region (default), "
                        "'us' = enabled US regions only. Can be mixed: us,eu-west-1")
    s.add_argument("-s", "--services", type=_csv_list, default=["all"],
                   help=f"comma-separated groups ({', '.join(GROUPS)}) and/or collector keys; default all")
    s.add_argument("-f", "--format", type=_csv_list, default=["xlsx", "html"],
                   help=f"comma-separated output formats: {', '.join(FORMATS)} (default xlsx,html)")
    s.add_argument("-o", "--output", type=Path, default=default_output(),
                   help=f"output directory (default {default_output()}; CLOUDSITREP_OUTPUT_ROOT changes it)")
    s.add_argument("-n", "--account-name", default="", help="friendly account name for the report")
    s.add_argument("-w", "--workers", type=int, default=8, help="parallel API workers (default 8)")
    fips = s.add_mutually_exclusive_group()
    fips.add_argument("--fips", dest="fips", action="store_true", default=None,
                      help="use FIPS endpoints - set this for any federal system, Commercial or GovCloud "
                           "(default: CLOUDSITREP_FIPS=on|off|auto; auto = on in GovCloud only)")
    fips.add_argument("--no-fips", dest="fips", action="store_false", help="never use FIPS endpoints")
    s.add_argument("--boundary", type=Path,
                   default=Path(os.environ["CLOUDSITREP_BOUNDARY"]) if os.environ.get("CLOUDSITREP_BOUNDARY") else None,
                   help="authorization-boundary file: the regions (and optionally accounts) in scope, "
                        "one per line; the scan is limited to them and refuses other accounts")
    s.add_argument("-q", "--quiet", action="store_true", help="no progress output")
    s.add_argument("--accounts", type=_csv_list, default=None,
                   help="scan exactly these account IDs (comma-separated), by assuming --role-name in each; your "
                        "own account is scanned only if listed")
    s.add_argument("--org", action="store_true",
                   help="scan every active account in the AWS Organization (run from the management or a "
                        "delegated administrator account) by assuming --role-name in each")
    s.add_argument("--role-name", default=os.environ.get("CLOUDSITREP_ROLE_NAME", "CloudSitrepReadOnly"),
                   help="read-only role to assume in each account (default CloudSitrepReadOnly)")
    s.add_argument("--marking", default=None,
                   help="handling banner on every report. Default: CUI in GovCloud (unclassified only: CONFIDENTIAL "
                        "or SECRET markings are refused there), FOR INTERNAL USE ONLY in commercial; required in other "
                        "partitions. Use 'CUI' in commercial when your organization treats the information as CUI. "
                        "'none' turns it off")
    s.add_argument("--jira-issues", type=Path, default=None,
                   help="your Jira CSV export of CloudSitrep issues (search labels = cloudsitrep, Export CSV), so "
                        "existing issues go to the Jira update file instead of being created again. "
                        "Default: <output>/jira-issues.csv if it exists")
    s.add_argument("--organization", default=os.environ.get("CLOUDSITREP_ORGANIZATION", ""),
                   help='company or organization name: with a CUI marking (the GovCloud default) it becomes the '
                        '"Controlled by" line unless --cui-designation is set')
    s.add_argument("--cui-designation", default=os.environ.get("CLOUDSITREP_CUI_DESIGNATION", ""),
                   help='CUI designation indicator printed under the banner, e.g. '
                        '"Controlled by: ACME IT | CUI Category: CTI | POC: ops@example.mil"')
    s.add_argument("--history", type=Path, default=None,
                   help="folder for sitrep history (changes since last run, patch aging). "
                        "Default: <output>/.cloudsitrep-history")
    s.add_argument("--no-history", dest="use_history", action="store_false", default=True,
                   help="don't read or write history")
    s.add_argument("--no-resume", dest="resume", action="store_false", default=True,
                   help="start over instead of resuming an interrupted scan of the same account and selection "
                        "(CloudShell ends idle sessions; finished tasks are kept 12 hours)")
    s.add_argument("--audit-log", type=Path, default=None,
                   help="append a JSON audit record of this run to this file")
    s.add_argument("--no-zip", dest="zip", action="store_false", default=True,
                   help="leave the reports as separate files instead of one zip "
                        "(default: one '<name> - AWS Situation Report - <D Mon YYYY>.zip')")
    s.add_argument("--no-cost", action="store_true",
                   help="never send a request AWS charges for: no Cost Explorer, CloudWatch metrics or alarms, "
                        "Secrets Manager, KMS, SQS or SNS. The report lists what that leaves out. S3 bucket "
                        "checks stay (about $0.0003 for 100 buckets), but not the account-wide Block Public "
                        "Access setting, so a bucket listed as public is not confirmed")

    sub.add_parser("list", help="list collectors and groups")
    pol = sub.add_parser("policy", help="print a least-privilege read-only IAM policy")
    pol.add_argument("-s", "--services", type=_csv_list, default=["all"])
    kind = pol.add_mutually_exclusive_group()
    kind.add_argument("--hub", action="store_true",
                      help="also allow assuming the read-only role in other accounts and listing the "
                           "Organization (for --accounts / --org scans); add it as an inline role policy")
    kind.add_argument("--part", type=int, choices=(1, 2),
                      help="print one of two smaller policies that together equal the full one")
    pol.add_argument("--role-name", default="CloudSitrepReadOnly")
    kind.add_argument("--member-role-template", action="store_true",
                     help="print a CloudFormation template (deployable as a StackSet) that creates the read-only "
                          "role in each member account, trusting your hub account")
    pre = sub.add_parser("preflight",
                         help="check that every AWS endpoint a scan needs can be reached from here "
                              "(for networks with no internet, using VPC endpoints)")
    pre.add_argument("-p", "--profile", default=os.environ.get("AWS_PROFILE"), help="AWS profile name")
    pre.add_argument("-r", "--regions", type=_csv_list, default=["default"],
                     help="regions to check: your default region (default), 'all', 'us', or a list")
    pre.add_argument("-s", "--services", type=_csv_list, default=["all"],
                     help="groups and/or collector keys, as for scan")
    pre.add_argument("--no-cost", action="store_true", help="only the endpoints a --no-cost scan calls")
    pfips = pre.add_mutually_exclusive_group()
    pfips.add_argument("--fips", dest="fips", action="store_true", default=None, help="check FIPS endpoints")
    pfips.add_argument("--no-fips", dest="fips", action="store_false", help="check non-FIPS endpoints")
    ex = sub.add_parser("export", help="export chosen sheets, filtered (e.g. stopped EC2 instances), as a "
                                       "small xlsx or CSV - from the last scan's data or a scan of just those")
    ex.add_argument("-s", "--services", "--sheets", dest="services", type=_csv_list, default=[],
                    help="sheets to export: keys (ec2_instances, operations_checks, ...), group names or titles. "
                         "--list shows them")
    ex.add_argument("--where", action="append", default=[], metavar="COLUMN=VALUE",
                    help="keep rows where COLUMN is VALUE (comma = any of). Also COLUMN!=VALUE, COLUMN~TEXT "
                         "(contains) and SHEET.COLUMN=VALUE for one sheet only. Repeat to combine (AND). "
                         "Dates and numbers: COLUMN<2025-01-01 (before; > is after), COLUMN>30d (more than 30 "
                         "days ago), COLUMN<30d (within the last 30 days), COLUMN>30 (a number column); also "
                         "<= and >=. Rows with no usable date are left out. Quote it in a shell: 'LaunchTime>30d'")
    ex.add_argument("--state", choices=["running", "stopped"], default=None,
                    help="only running or only stopped rows, on every chosen sheet that has a run state "
                         "(EC2 instances, RDS instances and clusters, ...)")
    ex.add_argument("--columns", type=_csv_list, default=[], help="only these columns, in this order")
    ex.add_argument("--from", dest="source", default=None, metavar="FILE",
                    help="saved scan data to export from (default: the newest saved scan that has the sheets)")
    ex.add_argument("--scan", action="store_true",
                    help="scan just what these sheets need now, instead of using saved data")
    ex.add_argument("--no-cost", action="store_true",
                    help="with --scan: send no request AWS charges for (S3 bucket reads excepted), as for scan")
    ex.add_argument("--list", action="store_true", help="list the sheets and the saved scans, then exit")
    ex.add_argument("-f", "--format", type=_csv_list, default=["xlsx"], help="xlsx and/or csv (default xlsx)")
    ex.add_argument("-o", "--output", type=Path, default=default_output(),
                    help="output root: saved data is read from it, exports go to <output>/exports")
    ex.add_argument("-p", "--profile", default=os.environ.get("AWS_PROFILE"), help="AWS profile (with --scan)")
    ex.add_argument("-r", "--regions", type=_csv_list, default=["all"], help="regions (with --scan), as for scan")
    ex.add_argument("-n", "--account-name", default="", help="friendly account name (with --scan)")
    exf = ex.add_mutually_exclusive_group()
    exf.add_argument("--fips", dest="fips", action="store_true", default=None, help="FIPS endpoints (with --scan)")
    exf.add_argument("--no-fips", dest="fips", action="store_false", help="no FIPS endpoints (with --scan)")
    ex.add_argument("--marking", default=None, help="handling banner (with --scan), as for scan")
    ex.add_argument("--organization", default=os.environ.get("CLOUDSITREP_ORGANIZATION", ""),
                    help="organization name for the CUI \"Controlled by\" line (with --scan)")
    ex.add_argument("--cui-designation", default=os.environ.get("CLOUDSITREP_CUI_DESIGNATION", ""),
                    help="CUI designation indicator (with --scan)")
    ex.add_argument("--audit-log", type=Path, default=None,
                    help="append a JSON audit record of this run to this file (with --scan)")
    ex.add_argument("-q", "--quiet", action="store_true", help="no progress output")
    up = sub.add_parser("update", help="check for a newer release on GitHub and update this copy "
                                       "(the only thing CloudSitrep contacts besides AWS)")
    up.add_argument("--check", action="store_true",
                    help="only report; change nothing. Exit codes: 0 up to date, 10 update available, "
                         "4 could not check")
    dg = sub.add_parser("diagnostics", help="what went wrong in the last scan (error codes and API names, no "
                                            "account data), to share when reporting a problem")
    dg.add_argument("-o", "--output", type=Path, default=default_output(),
                    help="output root the scan wrote to (its saved scan data is read)")
    dg.add_argument("--from", dest="source", default=None, metavar="FILE",
                    help="a saved scan data file (default: the newest)")
    cb = sub.add_parser("combine", help="one report from several single-account scans (their report zips), "
                                        "with no AWS access")
    cb.add_argument("inputs", nargs="+", type=Path, metavar="INPUT",
                    help="a report .zip (it holds the scan data) or a '... - Scan Data.json.gz' file, one per account")
    cb.add_argument("-o", "--output", type=Path, default=default_output(),
                    help=f"output directory (default {default_output()}; CLOUDSITREP_OUTPUT_ROOT changes it)")
    cb.add_argument("-n", "--account-name", default="", help="friendly name for the combined report")
    cb.add_argument("-f", "--format", type=_csv_list, default=["xlsx", "html"],
                    help=f"comma-separated output formats: {', '.join(FORMATS)} (default xlsx,html)")
    cb.add_argument("--marking", default=None,
                    help="handling banner for the combined report; required when the scans have different markings")
    cb.add_argument("--organization", default=os.environ.get("CLOUDSITREP_ORGANIZATION", ""),
                    help="company or organization name, as for scan")
    cb.add_argument("--cui-designation", default=os.environ.get("CLOUDSITREP_CUI_DESIGNATION", ""),
                    help="CUI designation indicator printed under the banner")
    cb.add_argument("--history", type=Path, default=None,
                    help="folder for sitrep history. Default: <output>/.cloudsitrep-history")
    cb.add_argument("--no-history", dest="use_history", action="store_false", default=True,
                    help="don't read or write history")
    cb.add_argument("--no-zip", dest="zip", action="store_false", default=True,
                    help="leave the reports as separate files instead of one zip")
    cb.add_argument("-q", "--quiet", action="store_true", help="no progress output")
    sub.add_parser("menu", help="interactive menu (same as no arguments)")
    return p


def run_export(views, filters, formats, output, *, columns=None, source=None, scan=False, profile=None,
               regions=None, account_name="", fips=None, marking=None, organization="", designation="",
               quiet=False, interactive=None, audit_log=None, no_cost=False) -> int:
    """Export chosen sheets. `interactive(snapshot) -> (filters, formats)` lets the menu pick filters
    from the real values once the data is there."""
    from . import export as ex
    out = Path(output).expanduser()
    log = None if quiet else (lambda m: print(m, file=sys.stderr))

    def finish(snap):
        nonlocal filters, formats
        if interactive is not None:
            filters, formats = interactive(snap)
        parts = ex.prepare(snap, views, filters, columns)
        paths = ex.write_export(snap, parts, out, formats)
        ex.report(parts, paths, snap)
        return paths

    if not scan:
        try:
            finish(ex.pick_snapshot(out, views, source))
        except ex.ExportError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        return 0

    if no_cost:
        dropped = [v for v in views if v in cost_mode.SKIPPED]
        views = [v for v in views if v not in dropped]
        if not views or not cost_mode.runnable(select(ex.scan_services(views))):
            print(f"error: {cost_mode.all_left_out_error()}", file=sys.stderr)
            return 2
        lost = [k for k in cost_mode.left_out(select(ex.scan_services([*views, *dropped])))]
        if lost:
            print("No-cost scan: left out " + ", ".join(lost), file=sys.stderr)

    failed: list[str] = []

    def on_result(result):
        ops = None
        if "patch_compliance" in result.rows:
            from .patching import enrich
            enrich(result)
        if "operations_checks" in views or "fix_commands" in views or "poam" in views:
            from .opschecks import run_ops_checks
            from .tickets import enrich_findings
            ops = run_ops_checks(result)
            enrich_findings(result, ops[0])
        built = ex.build_views(result, ops, log=log)
        saved = ex.save_snapshot(result, out, built, account_name)
        wrote = [saved] if saved else []
        try:
            wrote += finish(ex.from_result(result, built, account_name))
        except ex.ExportError as exc:
            failed.append(str(exc))
        return wrote                    # for the audit record

    b = os.environ.get("CLOUDSITREP_BOUNDARY")
    code = do_scan(profile, regions or ["all"], ex.scan_services(views), ["xlsx"], out, account_name,
                   fips=fips, quiet=quiet, boundary=Path(b) if b else None, marking=marking,
                   designation=designation, use_history=False, organization=organization, on_result=on_result,
                   audit_log=audit_log, no_cost=no_cost)
    if failed:
        print(f"error: {failed[0]}\n  The scan data was saved: fix the filter and run the same command "
              f"without --scan to export it.", file=sys.stderr)
        return 2
    return code


def cmd_export(args) -> int:
    from . import export as ex
    if args.no_cost and not args.scan:
        print("error: --no-cost only applies with --scan (saved data costs nothing to export)", file=sys.stderr)
        return 2
    if args.list:
        print(ex.list_text(Path(args.output).expanduser()))
        return 0
    try:
        views = ex.resolve_views(args.services)
        filters = [ex.parse_where(w) for w in args.where]
        if args.state:
            have = [v for v in views if v in ex.RUN_STATE_COLUMNS]
            if not have:
                raise ex.ExportError("--state: none of the chosen sheets has a running/stopped state. Sheets that "
                                     "do: " + ", ".join(ex.RUN_STATE_COLUMNS))
            filters += [ex.state_filter(v, args.state) for v in have]
        bad = [f for f in args.format if f not in ("xlsx", "csv")]
        if bad:
            raise ex.ExportError(f"export formats are xlsx and csv (got {', '.join(bad)})")
    except ex.ExportError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return run_export(views, filters, args.format, args.output, columns=args.columns, source=args.source,
                      scan=args.scan, profile=args.profile, regions=args.regions, account_name=args.account_name,
                      fips=args.fips, marking=args.marking, organization=args.organization,
                      designation=args.cui_designation, quiet=args.quiet, audit_log=args.audit_log, no_cost=args.no_cost)


def cmd_list() -> int:
    load_all()
    for g, desc in GROUPS.items():
        print(f"\n{g}: {desc}")
        for c in COLLECTORS.values():
            if c.group == g:
                print(f"  {c.key:<24} {c.title}{'  [global]' if c.is_global else ''}")
    return 0


# A customer managed policy holds 6,144 characters, white space not counted. The documents carry no optional
# Sids, and `policy --part 1|2` prints the same actions as two policies for when one no longer fits.
MANAGED_POLICY_LIMIT = 6144


def policy_size(policy: dict) -> int:
    return len(json.dumps(policy, separators=(",", ":")))


def split_policy(policy: dict) -> list[dict]:
    first, rest = policy["Statement"][0], policy["Statement"][1:]
    half = (len(first["Action"]) + 1) // 2
    return [dict(policy, Statement=[dict(first, Action=first["Action"][:half])]),
            dict(policy, Statement=[dict(first, Action=first["Action"][half:]), *rest])]


# Actions that would reach more than metadata on Resource "*" are scoped to the list calls used.
# apigateway:GET on "*" could read API key values (GET /apikeys?includeValues=true).
SCOPED_ACTIONS = {"apigateway:GET": ["arn:*:apigateway:*::/restapis", "arn:*:apigateway:*::/apis"]}


def iam_policy(services: list[str]) -> dict:
    actions = sorted({a for c in select(services) for a in c.actions} | {"ec2:DescribeRegions",
                                                                       "sts:GetCallerIdentity"})
    statements = [{"Effect": "Allow",
                   "Action": [a for a in actions if a not in SCOPED_ACTIONS], "Resource": "*"}]
    for action, resources in SCOPED_ACTIONS.items():
        if action in actions:
            statements.append({"Effect": "Allow", "Action": [action], "Resource": resources})
    return {"Version": "2012-10-17", "Statement": statements}


def member_role_template(policy: dict, role_name: str) -> dict:
    """CloudFormation for the read-only role CloudSitrep assumes in each member account."""
    return {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Description": "CloudSitrep read-only role (Describe/List/Get only) assumed from the hub account",
        "Parameters": {
            "HubAccountId": {"Type": "String", "AllowedPattern": "^[0-9]{12}$",
                             "Description": "Account that runs CloudSitrep"},
            "HubRoleName": {"Type": "String", "Default": "CloudSitrepHub",
                            # three literal letters or digits in a row, so a bare * can't match every role
                            "AllowedPattern": "^[A-Za-z0-9+=,.@_/*?-]*[A-Za-z0-9]{3}[A-Za-z0-9+=,.@_/*?-]*$",
                            "Description": "Only this role in the hub account can assume the read-only role. The "
                                           "role name, with at least three letters or digits in a row; * and ? match "
                                           "any characters (for example */AWSReservedSSO_Admin_*)"}},
        "Resources": {"CloudSitrepRole": {"Type": "AWS::IAM::Role", "Properties": {
            "RoleName": role_name,
            "MaxSessionDuration": 3600,
            "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Action": "sts:AssumeRole",
                "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${HubAccountId}:root"}},
                # the account root only names the account; without this any principal there that may call
                # sts:AssumeRole could read the whole member account
                "Condition": {"ArnLike": {"aws:PrincipalArn": {
                    "Fn::Sub": "arn:${AWS::Partition}:iam::${HubAccountId}:role/${HubRoleName}"}}}}]},
            "Policies": [{"PolicyName": "CloudSitrepReadOnly", "PolicyDocument": policy}]}}},
    }


ASSUMED_SCAN_MINUTES = 55     # under the one-hour role session that AwsContext.assume asks for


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
    """--fips/--no-fips wins; else CLOUDSITREP_FIPS=on|off|auto; auto (None) = on in GovCloud only."""
    if flag is not None:
        return flag
    env = os.environ.get("CLOUDSITREP_FIPS", "auto").strip().lower()
    if env in ("1", "on", "true", "yes"):
        return True
    if env in ("0", "off", "false", "no"):
        return False
    if env not in ("", "auto"):
        raise ValueError(f"CLOUDSITREP_FIPS must be on, off or auto (got {env!r})")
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
        if not value:       # "region:" would otherwise count as listed and then widen to every Region
            raise ValueError(f"{path}: no value in line {raw.strip()!r}")
        if kind == "account" or (not kind and value.isdigit() and len(value) == 12):
            accounts.append(value)
        elif kind in ("", "region") and (value in ("all", "us") or _REGION.fullmatch(value)):
            regions.append(value)
        elif kind in ("", "region"):
            raise ValueError(f"{path}: {value!r} is not a Region name")
        else:
            raise ValueError(f"{path}: unrecognised line {raw.strip()!r}")
    if not regions:
        raise ValueError(f"{path}: no regions listed")
    return list(dict.fromkeys(regions)), accounts


def target_accounts(aws, accounts: list[str] | None, org: bool) -> list[str]:
    """Accounts to scan besides (or instead of) the caller's: explicit list or the whole Organization."""
    if org:
        orgs = aws.client("organizations", aws.home_region)
        found = [a["Id"] for page in orgs.get_paginator("list_accounts").paginate()
                 for a in page["Accounts"] if (a.get("State") or a.get("Status")) == "ACTIVE"]
        return sorted(set(found))
    return sorted(set(accounts or []))


def _do_scan(profile, regions, services, formats, output, account_name="", workers=8, fips=None,
            quiet=False, audit_log=None, zip_output=True, boundary=None, accounts=None, org=False,
            role_name="CloudSitrepReadOnly", marking=None, designation="", history=None, use_history=True,
            organization="", on_result=None, no_cost=False) -> int:
    for f in formats:
        if f not in FORMATS:
            print(f"error: unknown format {f!r} (choose from {', '.join(FORMATS)})", file=sys.stderr)
            return 2
    try:
        collectors = select(services)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if no_cost and not cost_mode.runnable(collectors):
        print(f"error: {cost_mode.all_left_out_error()}", file=sys.stderr)
        return 2
    try:
        fips = fips_setting(fips)
        bregions, baccounts = read_boundary(boundary) if boundary else (None, [])
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        aws = AwsContext(profile=profile, fips=fips, no_cost=no_cost)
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

    try:
        from .marking import MarkingRequired, resolve
        mark = resolve(aws.partition, marking, organization)
    except MarkingRequired as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        others = target_accounts(aws, accounts, org)
    except (ClientError, BotoCoreError) as exc:
        print(f"error: could not list the Organization's accounts: {exc}", file=sys.stderr)
        return 2
    if org and not others:      # never fall back to scanning just the caller
        print("error: the Organization lists no active accounts; nothing was scanned", file=sys.stderr)
        return 2
    wanted = others or [aws.account]
    if baccounts:
        outside = [a for a in wanted if a not in baccounts]
        if outside:
            print(f"error: account(s) {', '.join(outside)} are not in the boundary file {boundary} "
                  f"({', '.join(baccounts)}); refusing to scan them", file=sys.stderr)
            return 2

    def regions_for(ctx):
        if bregions is not None:
            # The boundary decides the regions. -r can only narrow it, never widen it.
            in_scope = resolve_regions(ctx, bregions)
            asked = resolve_regions(ctx, regions) if regions not in (None, ["all"]) else in_scope
            outside = [r for r in asked if r not in in_scope]
            if outside:
                raise ValueError(f"region(s) {', '.join(outside)} are outside the boundary file {boundary}")
            ctx.scope = set(asked)        # global collectors (S3, Cost Optimization Hub) keep to it too
            return asked
        asked = resolve_regions(ctx, regions)
        every = not regions or "all" in [r.strip().lower() for r in regions]      # "us" is a selection
        ctx.scope = None if every else set(asked)
        return asked

    if not quiet:
        print(f"Report marking: {mark or '(none)'}", file=sys.stderr)
        from .marking import cui_hint
        if cui_hint(aws.partition, mark):
            print(f"  note: {cui_hint(aws.partition, mark)}", file=sys.stderr)
    from .runner import merge_results
    from . import resume
    checkpoints = []
    results, access_errors, contexts = [], [], []
    for acct in wanted:
        try:
            ctx = aws if acct == aws.account else aws.assume(acct, role_name)
        except (ClientError, BotoCoreError) as exc:
            access_errors.append({"Account": acct, "Collector": "account-access", "Region": "global",
                                  "Severity": "error", "Code": "AssumeRoleFailed",
                                  "Message": f"could not assume {role_name} in {acct}: {exc}"[:500]})
            print(f"  account {acct}: could not assume {role_name} - skipped", file=sys.stderr)
            continue
        try:
            scan_regions = regions_for(ctx)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        contexts.append(ctx)
        cp = resume.Checkpoint(output, ctx.account, ctx.partition, getattr(ctx, "fips", None), collectors,
                               scan_regions, getattr(ctx, "scope", None), no_cost) if resume.enabled() else None
        if cp is not None:
            checkpoints.append(cp)
        # a member account's role session lasts an hour: stop before it expires
        limit = {} if ctx is aws else {"timeout_minutes": ASSUMED_SCAN_MINUTES}
        results.append(run_scan(ctx, collectors, scan_regions, workers=workers, quiet=quiet, checkpoint=cp, **limit))
    if not results:
        for e in access_errors:
            print(f"  {e['Message']}", file=sys.stderr)
        print("error: no account could be scanned", file=sys.stderr)
        if audit_log:                   # the attempt is still on record
            from datetime import datetime, timezone
            from .audit import append_audit_record
            from .runner import ScanResult
            nothing = ScanResult(aws.account, aws.partition, aws.arn, [], started=datetime.now(timezone.utc),
                                 errors=access_errors, collectors=collectors, accounts=list(wanted))
            append_audit_record(Path(audit_log), aws, nothing, [], account_name)
        return 4
    result = merge_results(results, access_errors, arn=aws.arn)
    from .marking import clean_org
    if mark == "CUI" and not designation and clean_org(organization):
        designation = f"Controlled by: {clean_org(organization)}"
    result.marking, result.designation = mark, (designation if mark == "CUI" else "")
    n_regions = len(result.regions)
    result.boundary = f"{Path(boundary).name} ({n_regions} region{'' if n_regions == 1 else 's'})" if boundary else ""
    if use_history:
        from .history import apply_history
        apply_history(result, Path(history) if history else Path(output) / ".cloudsitrep-history")
    output = Path(output)
    if on_result is not None:
        # Export / drill-down: the caller writes what it needs from the data; no full report.
        from .runner import scan_status
        outputs = []
        try:
            outputs = on_result(result) or []
        finally:
            for cp in checkpoints:
                cp.clear()
            if audit_log:
                from .audit import append_audit_record
                append_audit_record(Path(audit_log), aws, result, outputs, account_name, contexts)
        status = scan_status(result)
        if not quiet and status != "Complete":
            print(f"WARNING: scan {status.upper()} - some data could not be read "
                  f"({len(result.errors)} error(s)); exported rows may be incomplete.", file=sys.stderr)
        return EXIT_CODES[status]
    return finish_scan(result, output, formats, account_name, zip_output=zip_output, audit_log=audit_log,
                       aws=aws, contexts=contexts, checkpoints=checkpoints, quiet=quiet)


def _write_scan_data(data: bytes | None, directory: Path, result, account_name: str, quiet: bool) -> Path | None:
    """Write the scan data file next to the reports. Never fails the scan."""
    if data is None:
        return None
    try:
        from . import scandata
        from .summarysheets import base_name
        base = base_name(result, account_name)
        path = Path(directory) / f"{base}{scandata.SUFFIX}"
        n = 2
        while path.exists():
            path = Path(directory) / f"{base} ({n}){scandata.SUFFIX}"
            n += 1
        return scandata.write(data, path)
    except Exception as exc:  # noqa: BLE001 - the reports matter more than this file
        if not quiet:
            print(f"  note: could not save the scan data for combining: {exc}", file=sys.stderr)
        return None


def finish_scan(result, output, formats, account_name="", *, zip_output=True, audit_log=None, aws=None,
                contexts=(), checkpoints=(), quiet=False, stamp=None) -> int:
    """Everything after the scan (or after the inputs of `combine` are merged): write the reports and the
    scan data into one zip (or plain files), save the export data, report the status. Returns the exit code."""
    from . import scandata
    output = Path(output)
    data = None
    if scandata.enabled():
        # Serialize first: writing the reports adds to the rows and extras.
        try:
            data = scandata.serialize(result, account_name)
        except Exception as exc:  # noqa: BLE001 - never fail the scan for this
            if not quiet:
                print(f"  note: could not save the scan data for combining: {exc}", file=sys.stderr)
    result.extras["output_root"] = str(output)   # where jira-issues.csv is; set after the scan data is serialized
    if zip_output:
        # Write into a private staging folder, then package everything into one zip in `output`.
        import shutil
        import tempfile
        from .package import contents, package
        from .summarysheets import zip_base_name
        output.mkdir(parents=True, exist_ok=True)
        stage = Path(tempfile.mkdtemp(prefix=".cloudsitrep-", dir=output))
        try:
            paths = write_all(result, stage, formats, account_name)
            dpath = _write_scan_data(data, stage, result, account_name, quiet)
            if dpath:
                paths.append(dpath)
                try:                        # how to take this zip to a workstation and combine it with others
                    from .combineguide import write_guide
                    paths.append(write_guide(stage))
                except OSError as exc:
                    if not quiet:
                        print(f"  note: could not add the combine guide: {exc}", file=sys.stderr)
            zpath = package(paths, output, zip_base_name(result, account_name))
            if audit_log:
                from .audit import append_audit_record
                append_audit_record(Path(audit_log), aws, result, paths + [zpath], account_name, contexts)
        finally:
            shutil.rmtree(stage, ignore_errors=True)
        zpath = Path(os.path.realpath(zpath))    # full path: what CloudShell's Download file needs
        print(zpath)
        result_file = os.environ.get("CLOUDSITREP_RESULT_FILE")
        if result_file:
            Path(result_file).write_text(str(zpath), encoding="utf-8")
    else:
        paths = [Path(os.path.realpath(p)) for p in write_all(result, output, formats, account_name)]
        dpath = _write_scan_data(data, output, result, account_name, quiet)
        if dpath:
            paths.append(Path(os.path.realpath(dpath)))
        if audit_log:
            from .audit import append_audit_record
            append_audit_record(Path(audit_log), aws, result, paths, account_name, contexts)
        for p in paths:
            print(p)
    save_export_data(result, output, account_name, quiet, stamp=stamp)
    for cp in checkpoints:            # the reports are written: nothing left to resume
        cp.clear()
    from .runner import scan_status
    status = scan_status(result)
    if not quiet and status != "Complete":
        print(f"WARNING: scan {status.upper()} - some data could not be read; see the Scan Errors workbook.",
              file=sys.stderr)
    if not quiet:
        print_download_banner(zpath if zip_output else None, [] if zip_output else paths, audit_log)
    return EXIT_CODES[status]



def save_export_data(result, output, account_name="", quiet=False, stamp=None) -> None:
    """Keep this scan's sheets (owner-only) so `cloudsitrep export` and the menu's Export choice can
    pull any of them later without scanning again. CLOUDSITREP_SNAPSHOTS=off turns it off."""
    from .export import build_views, save_snapshot, snapshots_enabled
    if not snapshots_enabled():
        return
    try:
        log = None if quiet else (lambda m: print(m, file=sys.stderr))
        views = build_views(result, result.extras.get("ops"), log=log)
        save_snapshot(result, Path(output), views, account_name, stamp=stamp)
    except Exception as exc:  # noqa: BLE001 - the report is already written; never fail the scan here
        if not quiet:
            print(f"  note: could not save the data for exports: {exc}", file=sys.stderr)


def do_scan(*args, **kwargs) -> int:
    """Run a scan with a private umask, so every file written (reports, CSV folder, zip, history,
    audit log) is owner-only even without the zip or run.sh."""
    import inspect
    bound = inspect.signature(_do_scan).bind(*args, **kwargs).arguments
    if bound.get("quiet"):
        os.environ["CLOUDSITREP_QUIET"] = "1"
    old = os.umask(0o077)
    # Progress also goes to <output>/last-run.log for this scan, so a dropped session (CloudShell) still
    # shows how far it got and what was slow. CLOUDSITREP_RUN_LOG set by the user wins.
    own_log = not os.environ.get("CLOUDSITREP_RUN_LOG")
    if own_log:
        try:
            out = Path(bound.get("output") or default_output()).expanduser()
            out.mkdir(parents=True, exist_ok=True)
            (out / "last-run.log").write_text("", encoding="utf-8")
            if os.name == "posix":                    # an existing file keeps its old mode otherwise
                os.chmod(out / "last-run.log", 0o600)
            os.environ["CLOUDSITREP_RUN_LOG"] = str(out / "last-run.log")
        except OSError:
            own_log = False
    try:
        return _do_scan(*args, **kwargs)
    finally:
        os.umask(old)
        if own_log:
            os.environ.pop("CLOUDSITREP_RUN_LOG", None)

def in_cloudshell() -> bool:
    return os.environ.get("AWS_EXECUTION_ENV", "").startswith("CloudShell")


def print_download_banner(zpath: Path | None, files: list[Path], audit_log) -> None:
    """Last thing on screen: the full path to download, and how to get it out of CloudShell."""
    sys.stdout.flush()   # the plain path (stdout) first, the banner last
    err = sys.stderr
    print("", file=err)
    print("=" * 72, file=err)
    if zpath is not None:
        print(f" Download:   {zpath}", file=err)
        from .package import contents
        for folder, item in contents(zpath):
            print(f"   {folder + '/':<18}{item}", file=err)
    else:
        print(" Files:", file=err)
        for p in files:
            print(f"   {p}", file=err)
    if audit_log:
        print(f" Audit log:  {os.path.realpath(audit_log)}", file=err)
    print("", file=err)
    if zpath is not None:
        if in_cloudshell():
            print(" CloudShell: Actions -> Download file -> paste the full path above", file=err)
            print(" (the name contains spaces - copy everything after 'Download:')", file=err)
        else:
            print(" Copy the file from the path above. In AWS CloudShell: Actions -> Download file", file=err)
            print(" -> paste the full path (everything after 'Download:').", file=err)
    print("=" * 72, file=err)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command in (None, "menu"):
        from .menu import run_menu
        return run_menu()
    if args.command == "list":
        return cmd_list()
    if args.command == "update":
        from .update import cmd_update
        return cmd_update(args.check)
    if args.command == "export":
        return cmd_export(args)
    if args.command == "combine":
        from .combine import cmd_combine
        return cmd_combine(args)
    if args.command == "diagnostics":
        from .diagnostics import cmd_diagnostics
        return cmd_diagnostics(args.output, args.source)
    if args.command == "preflight":
        from .preflight import run_preflight
        return run_preflight(args.profile, args.regions, args.services, fips_setting(args.fips),
                             no_cost=args.no_cost)
    if args.command == "policy":
        pol = iam_policy(args.services)
        if args.member_role_template:
            print(json.dumps(member_role_template(pol, args.role_name), indent=2))
            return 0
        if args.hub:
            pol["Statement"].append({"Effect": "Allow", "Action": ["sts:AssumeRole"],
                                     "Resource": f"arn:*:iam::*:role/{args.role_name}"})
            pol["Statement"].append({"Effect": "Allow", "Action": ["organizations:ListAccounts"], "Resource": "*"})
        elif args.part:
            pol = split_policy(pol)[args.part - 1]
        elif policy_size(pol) > MANAGED_POLICY_LIMIT:
            print(f"note: over the {MANAGED_POLICY_LIMIT:,} characters of a managed policy; use --part 1 and --part 2",
                  file=sys.stderr)
        print(json.dumps(pol, indent=2))
        return 0
    if getattr(args, "jira_issues", None):
        os.environ["CLOUDSITREP_JIRA_ISSUES"] = str(args.jira_issues)
    if not getattr(args, "resume", True):
        os.environ["CLOUDSITREP_RESUME"] = "off"
    return do_scan(args.profile, args.regions, args.services, args.format, args.output,
                   args.account_name, args.workers, args.fips, args.quiet, args.audit_log, args.zip,
                   args.boundary, args.accounts, args.org, args.role_name, args.marking, args.cui_designation,
                   args.history, args.use_history, args.organization, no_cost=args.no_cost)


if __name__ == "__main__":
    sys.exit(main())
