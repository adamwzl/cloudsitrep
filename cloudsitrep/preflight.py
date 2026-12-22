"""`cloudsitrep preflight`: can this machine reach every AWS endpoint a scan needs?

Made for networks with no internet, where AWS is reached only through VPC endpoints. It works out
the API endpoint of every service the selected collectors call, in every selected region (the
same FIPS setting the scan would use), tries one TCP connection to each, and lists the VPC
endpoints to create for the ones with no route. No AWS API is called except, when STS is
reachable, sts:GetCallerIdentity to confirm the credentials.
"""
from __future__ import annotations

import os
import sys
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from .cost_mode import SKIPPED_SERVICES, all_left_out_error, runnable
from .registry import select
from .session import FIPS_DUALSTACK, HOME_REGION, _Probe, _proxy_configured, vpc_endpoint_name

# IAM action prefix -> boto3 service names that the collector's actions are called through.
PREFIX_SERVICES = {
    "elasticfilesystem": ["efs"],
    "elasticloadbalancing": ["elbv2", "elb"],
    "es": ["opensearch"],
    "apigateway": ["apigateway", "apigatewayv2"],
    "servicequotas": ["service-quotas"],
}


def partition_of(region: str) -> str:
    if region.startswith("us-gov-"):
        return "aws-us-gov"
    if region.startswith("cn-"):
        return "aws-cn"
    if region.startswith("us-isob-"):
        return "aws-iso-b"
    if region.startswith("us-iso-"):
        return "aws-iso"
    return "aws"


GLOBAL = ("iam", "route53", "cloudfront", "organizations", "ce", "cost-optimization-hub", "savingsplans")
# the one Region with an endpoint, wherever the scan's home Region is
ONE_REGION = {"globalaccelerator": "us-west-2"}
# collectors the scan skips without calling anything
NOT_IN_GOVCLOUD = ("savings_plans", "macie", "cloudfront_distributions", "global_accelerators")
COMMERCIAL_ONLY = ("cost_by_service", "cost_forecast", "cost_optimization_hub")   # also skipped with FIPS


def scanned(collectors, partition: str, fips: bool) -> list:
    """The collectors a scan of this partition really calls."""
    gov = partition == "aws-us-gov"
    return [c for c in collectors
            if not (gov and (c.key in NOT_IN_GOVCLOUD or (fips and c.key == "imagebuilder")))
            and not (c.key in COMMERCIAL_ONLY and (partition != "aws" or fips))]


def needed(collectors, regions: list[str], home: str, offered, sts_region: str | None = None,
           no_cost: bool = False) -> list[tuple[str, str]]:
    """(service, region) pairs a scan of these collectors calls, STS first. Global services and
    global collectors are called in the partition's home region, as the scan does."""
    pairs: dict[tuple[str, str], None] = {("sts", sts_region or home): None}
    for col in collectors:
        services = {col.service}
        for action in col.actions:
            prefix = action.split(":")[0]
            services.update(PREFIX_SERVICES.get(prefix, [prefix]))
        if no_cost:
            services -= set(SKIPPED_SERVICES)
        where = [home] if col.is_global else regions
        for svc in sorted(services):
            for region in ([ONE_REGION[svc]] if svc in ONE_REGION else [home] if svc in GLOBAL else where):
                avail = offered(svc)
                if avail and region not in avail:
                    continue
                pairs[(svc, region)] = None
    return list(pairs)


def run_preflight(profile: str | None, regions: list[str], services: list[str], fips: bool | None,
                  workers: int = 16, no_cost: bool = False) -> int:
    try:
        collectors = select(services)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if no_cost:
        collectors = runnable(collectors)
        if not collectors:
            print(f"error: {all_left_out_error()}", file=sys.stderr)
            return 2
    session = boto3.Session(profile_name=profile)
    start = session.region_name or "us-east-1"
    partition = partition_of(start)
    home = HOME_REGION.get(partition, start)
    known = sorted(session.get_available_regions("ec2", partition_name=partition))
    if not regions or regions == ["default"]:
        chosen = [start]
    elif regions == ["all"]:
        chosen = known
    elif regions == ["us"]:
        chosen = [r for r in known if r.startswith(("us-", "us-gov-"))]
    else:
        chosen = regions
    use_fips = (partition == "aws-us-gov") if fips is None else fips

    def offered(svc: str) -> set[str]:
        try:
            return set(session.get_available_regions(svc, partition_name=partition))
        except Exception:  # noqa: BLE001 - unknown service in the SDK's endpoint data
            return set()

    pairs = needed(scanned(collectors, partition, use_fips), chosen, home, offered, sts_region=start, no_cost=no_cost)
    hosts: dict[str, list[str]] = {}
    urls: dict[str, str] = {}       # the endpoint as the scan would call it, port included
    for svc, region in pairs:
        cfg = Config(use_fips_endpoint=use_fips)
        if use_fips and (partition, svc) in FIPS_DUALSTACK:
            cfg = cfg.merge(Config(use_dualstack_endpoint=True))
        try:
            url = session.client(svc, region_name=region, config=cfg).meta.endpoint_url
        except (BotoCoreError, ValueError) as exc:   # e.g. no FIPS endpoint for this service here
            hosts.setdefault(f"(none: {type(exc).__name__})", []).append(f"{svc} {region}")
            continue
        parts = urlsplit(url)
        if parts.scheme != "https":
            hosts.setdefault(f"(none: {url} is not https)", []).append(f"{svc} {region}")
            continue
        name = parts.netloc
        urls[name] = url
        hosts.setdefault(name, []).append(f"{svc} {region}")
    unbuilt = [h for h in hosts if h.startswith("(none")]

    proxy = _proxy_configured()
    print(f"CloudSitrep preflight - partition {partition}, FIPS {'on' if use_fips else 'off'}, "
          f"{len(chosen)} region(s): {', '.join(chosen)}")
    if proxy:
        print("An HTTPS proxy is configured (HTTPS_PROXY): AWS is reached through it, so direct routes "
              "aren't tested. Run a scan with -r <one region> -s core to test through the proxy.")
        for host in unbuilt:
            print(f"Cannot be called at all {host}: {', '.join(sorted(set(hosts[host])))[:100]}")
        return 3 if unbuilt else 0
    if any(k == "AWS_ENDPOINT_URL" or k.startswith("AWS_ENDPOINT_URL_") for k in os.environ):
        print("Note: AWS_ENDPOINT_URL* overrides are set; the endpoints below include them, as the scan "
              "will use them.")

    probe = _Probe()
    testable = list(urls)
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        ok = dict(zip(testable, pool.map(lambda h: probe.reachable(urls[h]), testable)))

    missing = [h for h in testable if not ok[h]]
    width = max([len(h) for h in hosts] + [8])
    print()
    print(f"{'Endpoint':<{width}}  {'Route':<9}  Used for")
    for host in sorted(hosts, key=lambda h: (ok.get(h, False), h)):
        state = "OK" if ok.get(host) else ("no route" if host in ok else "n/a")
        uses = ", ".join(sorted(set(hosts[host])))
        print(f"{host:<{width}}  {state:<9}  {uses[:100]}")

    ident = None
    sts_host = next((h for h, u in hosts.items() if any(x.startswith("sts ") for x in u)), None)
    if sts_host and ok.get(sts_host):
        try:
            sts = session.client("sts", region_name=start, config=Config(
                use_fips_endpoint=use_fips, connect_timeout=10, retries={"max_attempts": 2}))
            ident = sts.get_caller_identity()
        except (ClientError, BotoCoreError) as exc:
            print(f"\nSTS is reachable but the credentials didn't work: {exc}")
    if ident:
        print(f"\nCredentials OK: {ident['Arn']}")

    print()
    if unbuilt:
        print(f"{len(unbuilt)} endpoint(s) can't be called at all, so a scan would fail there: "
              + "; ".join(f"{h} ({', '.join(sorted(set(hosts[h])))[:60]})" for h in unbuilt))
    if not missing and not unbuilt:
        print(f"All {len(testable)} endpoints are reachable. A scan of these regions and services can run here.")
        return 0
    if not missing:
        return 3
    print(f"{len(missing)} of {len(testable)} endpoints have no network route. Create these VPC endpoints "
          "(interface endpoints with private DNS on; S3 as a gateway endpoint) in the VPC you run from, or "
          "leave those regions/services out of the scan (-r / -s). A scan still runs: unreachable ones are "
          "skipped in seconds and listed.")
    by_name = sorted({vpc_endpoint_name(urlsplit(urls[h]).hostname, hosts[h][0].split(" ")[1]) for h in missing})
    for name in by_name:
        print(f"  {name}")
    if any(n.split(" ")[0] in ("com.amazonaws.iam", "com.amazonaws.route53", "com.amazonaws.cloudfront")
           for n in by_name):
        print("Global services (IAM, Route 53, CloudFront) have one endpoint, in us-east-1 (GovCloud: "
              "us-gov-west-1); a VPC elsewhere reaches it over Transit Gateway or peering with a shared "
              "private hosted zone.")
    return 3
