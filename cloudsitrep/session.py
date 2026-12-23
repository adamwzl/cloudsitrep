"""AWS session handling: partition detection, FIPS endpoints, region discovery."""
from __future__ import annotations

import os
import socket
import threading
import time
from typing import Any
from urllib.parse import urlsplit

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, EndpointConnectionError

from .cost_mode import NoCostRefused, refuse_priced

# Global services (IAM, S3 list, Route 53 ...) are called in the partition's home region. Partitions
# not listed here (including the isolated aws-iso* partitions) use the first region botocore knows.
HOME_REGION = {"aws": "us-east-1", "aws-us-gov": "us-gov-west-1", "aws-cn": "cn-north-1",
               "aws-iso": "us-iso-east-1", "aws-iso-b": "us-isob-east-1"}

# FIPS: when enabled, every client is created with use_fips_endpoint=True and the AWS SDK's
# own endpoint rules choose the FIPS endpoint for each service. In GovCloud that is often the
# standard hostname (e.g. ec2.us-gov-west-1.amazonaws.com, iam.us-gov.amazonaws.com, which are
# FIPS endpoints), and a separate "-fips" host where one exists (s3-fips, kms-fips, lambda-fips,
# es-fips, securityhub-fips). There is never a fallback to a non-FIPS endpoint.
#
# Where the SDK's rules name a FIPS host that doesn't exist, the service's documented FIPS endpoint is
# used instead (AWS General Reference, service endpoints): Redshift in GovCloud has only the dual-stack
# redshift-fips.<region>.api.aws, not redshift-fips.<region>.amazonaws.com.
FIPS_DUALSTACK = {("aws-us-gov", "redshift")}


def fips_off_note(ctx, what: str) -> bool:
    """True (and an info note) when FIPS is on in GovCloud for a service that has no FIPS endpoint there."""
    fips = ctx.aws.fips if getattr(ctx, "fips", None) is None else ctx.fips
    if ctx.partition == "aws-us-gov" and fips:
        ctx.note("NoFipsEndpoint", f"{what} has no FIPS endpoint in AWS GovCloud (US), and FIPS mode never "
                 "falls back to a non-FIPS one; skipped. Run with --no-fips to include it.", severity="info")
        return True
    return False


def not_in_govcloud_note(ctx, what: str) -> bool:
    """True (and an info note) in GovCloud for a service that isn't offered there."""
    if ctx.partition == "aws-us-gov":
        ctx.note("NotOffered", f"{what} is not offered in AWS GovCloud (US); skipped.", severity="info")
        return True
    return False


# Networks with no internet (AWS reached only through VPC endpoints): before the first call to an
# AWS host, one TCP connection to it is tried. A host that can't be resolved or reached gets a
# client whose calls fail at once with NoNetworkRoute, instead of each call retrying for minutes.
# Skipped when an HTTPS proxy is configured (the proxy, not this host, decides) or with
# CLOUDSITREP_PROBE=off. CLOUDSITREP_PROBE_TIMEOUT sets the wait in seconds (default 5).


class NoNetworkRoute(EndpointConnectionError):
    """No network route to an AWS endpoint (no internet and no VPC endpoint for it)."""

    fmt = ("No network route to {endpoint_url} ({reason}) - no internet access and no VPC endpoint "
           "({vpce}) for it. On a network that has internet access, rerun with CLOUDSITREP_PROBE=off")


class InsecureEndpoint(BotoCoreError):
    """A configured endpoint that isn't https: credentials and results would cross the network in the clear."""

    fmt = ("Refusing to use the endpoint {url}: it is not https. Check AWS_ENDPOINT_URL* and endpoint_url "
           "in your AWS configuration")


AWS_DOMAINS = (".amazonaws.com", ".amazonaws.com.cn", ".api.aws", ".c2s.ic.gov", ".sc2s.sgov.gov")
# Services whose VPC endpoint has no region in its name (one global endpoint per partition).
GLOBAL_VPCE = ("iam", "route53", "cloudfront")


def vpc_endpoint_name(host: str, region: str | None = None) -> str:
    """The VPC endpoint service to create for an AWS API host.

    ec2.us-west-2.amazonaws.com -> com.amazonaws.us-west-2.ec2; iam.amazonaws.com -> com.amazonaws.iam;
    ssm-fips.us-gov-west-1.amazonaws.com -> com.amazonaws.us-gov-west-1.ssm-fips; s3.amazonaws.com
    called for us-east-1 -> com.amazonaws.us-east-1.s3 (the SDK's legacy host for that region)."""
    host = host.lower()
    if ".vpce.amazonaws.com" in host or ".vpce.amazonaws.com.cn" in host:
        return (f"existing VPC endpoint {host} - not reachable from here: check that its security group "
                "allows HTTPS (443) from this machine and that this network can route to its subnets")
    if not host.endswith(AWS_DOMAINS):           # an AWS_ENDPOINT_URL* / endpoint_url override
        return f"custom endpoint {host} - check your endpoint_url / AWS_ENDPOINT_URL settings"
    labels = host.split(".")
    if len(labels) >= 4 and labels[1].count("-") >= 2:          # service.region.domain...
        name = f"com.amazonaws.{labels[1]}.{labels[0]}"
    elif region and labels[0] not in GLOBAL_VPCE:                # legacy global host of a regional service
        name = f"com.amazonaws.{region}.{labels[0]}"
    else:                                                         # global: service.amazonaws.com
        name = f"com.amazonaws.{labels[0]}"
    if labels[0] == "s3" or labels[0].startswith("s3-"):
        name += " (gateway endpoint)"
    return name


def _proxy_configured() -> bool:
    return any(os.environ.get(v) for v in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"))


# DNS answers that mean "try again" (resolver busy or throttled, e.g. the VPC resolver's per-ENI
# packet limit when hundreds of hosts are looked up at once) - not "no route".
_DNS_AGAIN = {getattr(socket, "EAI_AGAIN", -3), 11002}          # 11002 = WSATRY_AGAIN on Windows
_DNS_NONAME = {getattr(socket, "EAI_NONAME", -2), getattr(socket, "EAI_NODATA", -5), 11001, 11004}


class _Probe:
    """One TCP connection test per AWS host, remembered for the run.

    Only a definite answer marks a host unreachable: its DNS name doesn't exist, or the connection
    times out, is refused or has no route. A DNS lookup that keeps answering "try again" is retried
    with backoff; if it never settles it depends on whether the resolver works at all:
    - it has answered other lookups this run: a busy or throttled resolver (CloudShell, VPC resolver
      limits), so the host is treated as reachable and the SDK makes the call normally - a flaky
      resolver must never turn into a false "no network route";
    - it has never answered: there is no working DNS (a host with no network), so no route.
    At most CLOUDSITREP_PROBE_PARALLEL tests (default 8) run at once."""

    resolver_works = False   # any lookup answered this run (class-wide: one resolver per machine)

    def __init__(self):
        self._lock = threading.Lock()
        self._hosts: dict[tuple[str, int], threading.Event] = {}
        self._ok: dict[tuple[str, int], bool] = {}
        self.reasons: dict[str, str] = {}
        try:
            parallel = max(1, int(os.environ.get("CLOUDSITREP_PROBE_PARALLEL", "8")))
        except ValueError:
            parallel = 8
        self._slots = threading.BoundedSemaphore(parallel)

    @staticmethod
    def enabled() -> bool:
        return os.environ.get("CLOUDSITREP_PROBE", "on").lower() not in ("off", "0", "no", "false") \
            and not _proxy_configured()

    def reachable(self, url: str) -> bool:
        parts = urlsplit(url)
        key = (parts.hostname or "", parts.port or (443 if parts.scheme != "http" else 80))
        with self._lock:
            done = self._hosts.get(key)
            mine = done is None
            if mine:
                done = self._hosts[key] = threading.Event()
        if mine:
            try:
                with self._slots:
                    ok, reason = self._connect(*key)
            except Exception as exc:  # noqa: BLE001 - never let the test itself break a scan
                ok, reason = True, f"connection test error ({exc}); not used"
            self._ok[key] = ok
            if not ok:
                self.reasons[key[0]] = reason
            done.set()
        else:
            done.wait()
        return self._ok[key]

    def reason(self, host: str) -> str:
        return self.reasons.get(host, "")

    @staticmethod
    def _connect(host: str, port: int) -> tuple[bool, str]:
        try:
            timeout = float(os.environ.get("CLOUDSITREP_PROBE_TIMEOUT", "5"))
        except ValueError:
            timeout = 5.0
        delay = 0.5
        for attempt in range(5):
            try:
                addrs = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            except socket.gaierror as exc:
                if exc.errno in _DNS_NONAME:
                    _Probe.resolver_works = True          # an authoritative "no such name" is an answer
                    return False, "DNS name not found"
                if exc.errno in _DNS_AGAIN or exc.errno is None:
                    if attempt < 4:
                        time.sleep(delay)
                        delay *= 2
                        continue
                    if _Probe.resolver_works:
                        return True, ""                   # busy resolver: let the SDK make the call
                    return False, "DNS lookup failed: no DNS resolver answered"
                return False, f"DNS lookup failed ({exc})"
            _Probe.resolver_works = True
            try:
                with socket.create_connection((host, port), timeout=timeout):
                    return True, ""
            except socket.gaierror:
                continue
            except socket.timeout:
                return False, f"connection to port {port} timed out after {timeout:g}s"
            except ConnectionRefusedError:
                return False, f"connection to port {port} refused"
            except OSError as exc:      # network/host unreachable and the like
                return False, f"connection failed ({exc.strerror or exc})"
        return True, ""


class _Unreachable:
    """Stands in for a client whose endpoint has no route: every API call raises NoNetworkRoute
    at once (no retries); meta, exceptions and can_paginate still work."""

    def __init__(self, client, reason: str = ""):
        self._client = client
        url = client.meta.endpoint_url
        self._error = NoNetworkRoute(endpoint_url=url, reason=reason or "no route",
                                     vpce=vpc_endpoint_name(urlsplit(url).hostname or url, client.meta.region_name))

    def _fail(self, *_, **__):
        raise self._error

    def __getattr__(self, name):
        if name in ("meta", "exceptions", "can_paginate"):
            return getattr(self._client, name)
        if name in ("get_paginator", "get_waiter"):
            return lambda *_a, **_k: self
        if name in ("paginate", "wait"):
            return self._fail
        attr = getattr(self._client, name)
        return self._fail if callable(attr) else attr


# ---- per-task time limit --------------------------------------------------------------------------
# The runner gives each task (one collector, one region) a deadline in its worker thread. Every AWS call
# checks it first, so a task stuck behind a slow or throttled API stops at its next call instead of
# holding up the whole sitrep. Not a BotoCoreError: it ends the task (reported), it isn't a detail.

_TASK = threading.local()


class TaskTimeout(Exception):
    pass


def set_task_deadline(deadline: float | None) -> None:
    _TASK.deadline = deadline


def _check_deadline(**_kwargs) -> None:
    deadline = getattr(_TASK, "deadline", None)
    if deadline is not None and time.monotonic() > deadline:
        minutes = float(os.environ.get("CLOUDSITREP_TASK_MINUTES", "15") or 15)
        raise TaskTimeout(f"stopped after {minutes:g} minutes; the data read so far is not in the report. "
                          f"Raise the limit with CLOUDSITREP_TASK_MINUTES, or scan this service on its own")


class AwsContext:
    """Account-level context shared by every collector task."""

    def __init__(self, profile: str | None = None, region: str | None = None,
                 fips: bool | None = None, max_attempts: int = 10, session: boto3.Session | None = None,
                 no_cost: bool = False):
        self.no_cost = no_cost    # refuse priced requests on every client (cost_mode.py)
        self.session = session or boto3.Session(profile_name=profile, region_name=region)
        self.profile = profile
        self._clients: dict[tuple[str, str, bool], Any] = {}
        self._cache: dict[str, Any] = {}
        self._lock = threading.Lock()
        self._max_attempts = max_attempts
        self.endpoints: set[str] = set()   # every AWS host contacted during this run (audit)
        self.unreachable: set[str] = set() # AWS hosts with no network route (no internet / no VPC endpoint)
        self.scope: set[str] | None = None # the selected Regions (-r, boundary file); None = every Region
        self.region_problems: list[dict] = []   # what Region discovery could not tell (reported by run_scan)
        self._probe = _Probe()

        bootstrap_region = self.session.region_name or "us-east-1"
        # Use FIPS for the very first call too: forced on, or automatic for a GovCloud region.
        self._bootstrap_fips = fips if fips is not None else bootstrap_region.startswith("us-gov-")
        ident = self._sts_identity(bootstrap_region)
        self.arn: str = ident["Arn"]
        self.account: str = ident["Account"]
        self.partition: str = self.arn.split(":")[1]
        self.home_region: str = (
            self.session.region_name
            if self.session.region_name and self._region_in_partition(self.session.region_name)
            else self._default_home_region()
        )
        # FIPS is on by default in GovCloud, off elsewhere, unless forced.
        self.fips: bool = (self.partition == "aws-us-gov") if fips is None else fips

    def _default_home_region(self) -> str:
        if self.partition in HOME_REGION:
            return HOME_REGION[self.partition]
        known = sorted(self.session.get_available_regions("ec2", partition_name=self.partition))
        return known[0] if known else "us-east-1"

    def assume(self, account: str, role_name: str) -> "AwsContext":
        """Context for another account through a read-only role (same partition, same FIPS setting)."""
        role_arn = f"arn:{self.partition}:iam::{account}:role/{role_name}"
        creds = self.client("sts", self.home_region).assume_role(
            RoleArn=role_arn, RoleSessionName="cloudsitrep", DurationSeconds=3600)["Credentials"]
        session = boto3.Session(aws_access_key_id=creds["AccessKeyId"],
                                aws_secret_access_key=creds["SecretAccessKey"],
                                aws_session_token=creds["SessionToken"], region_name=self.home_region)
        return AwsContext(session=session, fips=self.fips, max_attempts=self._max_attempts, no_cost=self.no_cost)

    # ---- identity / regions -------------------------------------------------
    def _sts_client(self, region: str, fips: bool):
        client = self.session.client("sts", region_name=region,
                                     config=Config(use_fips_endpoint=fips, user_agent_extra="cloudsitrep",
                                                   connect_timeout=10, read_timeout=30,
                                                   retries={"max_attempts": 3, "mode": "standard"}))
        self._track(client)
        return self._routed(client)

    def _routed(self, client):
        """The client, or a stand-in that fails at once when its endpoint has no network route."""
        if not str(client.meta.endpoint_url).lower().startswith("https://"):
            raise InsecureEndpoint(url=client.meta.endpoint_url)
        if not _Probe.enabled() or self._probe.reachable(client.meta.endpoint_url):
            return client
        host = urlsplit(client.meta.endpoint_url).hostname or ""
        with self._lock:
            self.unreachable.add(host)
        return _Unreachable(client, self._probe.reason(host))

    def _sts_identity(self, region: str) -> dict:
        try:
            return self._sts_client(region, self._bootstrap_fips).get_caller_identity()
        except ClientError as exc:
            # A commercial default region with GovCloud keys (or vice versa) fails here;
            # retry against the other partition before giving up.
            if region.startswith("us-gov-") or exc.response.get("Error", {}).get("Code") != "InvalidClientTokenId":
                raise   # only a wrong-partition key is worth retrying (not ExpiredToken, AccessDenied, ...)
            try:
                return self._sts_client("us-gov-west-1", True).get_caller_identity()
            except (ClientError, BotoCoreError):
                raise exc

    def _track(self, client) -> None:
        """Record the host of every request (for the audit log)."""
        def hook(request, **_):
            host = request.url.split("/")[2] if "://" in request.url else request.url
            with self._lock:
                self.endpoints.add(host)
        client.meta.events.register("before-send", hook)
        client.meta.events.register("before-call", _check_deadline)
        if self.no_cost:
            client.meta.events.register("before-parameter-build", refuse_priced)

    def _region_in_partition(self, region: str) -> bool:
        return region in self.session.get_available_regions("ec2", partition_name=self.partition)

    def enabled_regions(self) -> list[str]:
        """Regions enabled for this account (falls back to the partition's region list)."""
        in_partition = set(self.session.get_available_regions("ec2", partition_name=self.partition))
        try:
            resp = self.client("ec2", self.home_region).describe_regions(AllRegions=False)
            regions = sorted(r["RegionName"] for r in resp["Regions"]
                             if not in_partition or r["RegionName"] in in_partition)
            if not resp["Regions"]:
                self._region_problem("partial", "EmptyRegionList", "ec2:DescribeRegions returned no Regions, so every "
                                     "Region the SDK knows was tried instead; enabled Regions may be missing")
            # a name the SDK files under another partition is not new to it (a simulator lists them all)
            known = {r for p in self.session.get_available_partitions()
                     for r in self.session.get_available_regions("ec2", partition_name=p)}
            for name in sorted({r["RegionName"] for r in resp["Regions"]} - known):
                self._region_problem("partial", "UnknownRegion", f"{name} is enabled but this AWS SDK does not know "
                                     "it, so it was not scanned; update boto3")
            if regions:
                return regions
        except (ClientError, BotoCoreError) as exc:
            code = exc.response.get("Error", {}).get("Code", "ClientError") if isinstance(exc, ClientError) \
                else type(exc).__name__
            self._region_problem("partial", code, "ec2:DescribeRegions failed, so every Region the SDK knows was "
                                 f"tried instead; enabled Regions may be missing: {exc}"[:500])
        return sorted(self.session.get_available_regions("ec2", partition_name=self.partition))

    def _region_problem(self, severity: str, code: str, message: str) -> None:
        p = {"Severity": severity, "Code": code, "Message": message}
        if p not in self.region_problems:
            self.region_problems.append(p)

    def service_regions(self, service: str) -> set[str]:
        """Regions where boto3's endpoint data says the service exists (empty = unknown)."""
        try:
            return set(self.session.get_available_regions(service, partition_name=self.partition))
        except Exception:  # noqa: BLE001 - unknown service in endpoint data
            return set()

    # ---- clients --------------------------------------------------------------
    def client(self, service: str, region: str, fips: bool | None = None):
        use_fips = self.fips if fips is None else fips
        key = (service, region, use_fips)
        with self._lock:
            if key not in self._clients:
                cfg = Config(
                    retries={"max_attempts": self._max_attempts, "mode": "adaptive"},
                    connect_timeout=10, read_timeout=60,   # a hung endpoint can't stall the scan
                    use_fips_endpoint=use_fips,
                    user_agent_extra="cloudsitrep",
                )
                if use_fips and (self.partition, service) in FIPS_DUALSTACK:
                    cfg = cfg.merge(Config(use_dualstack_endpoint=True))
                client = self.session.client(service, region_name=region, config=cfg)
                self._track(client)
                self._clients[key] = client
            client = self._clients[key]
        if isinstance(client, _Unreachable) or getattr(client, "_cloudsitrep_routed", False):
            return client
        routed = self._routed(client)    # probe outside the lock: other hosts don't wait on it
        with self._lock:
            if routed is client:
                try:
                    client._cloudsitrep_routed = True
                except AttributeError:
                    pass
            self._clients[key] = routed
        return routed

    def cached(self, key: str, factory):
        """Compute an account-wide value once (e.g. the IAM authorization details)."""
        with self._lock:
            if key in self._cache:
                return self._cache[key]
            lock = self._cache.setdefault(f"__lock__{key}", threading.Lock())
        with lock:
            if key not in self._cache:
                value = factory()
                with self._lock:
                    self._cache[key] = value
            return self._cache[key]


class RegionContext:
    """What a collector sees: the account context pinned to one region.

    Collectors never swallow a failed API call: `try_call` returns a default so the rest of
    the inventory continues, but records the failure in `problems`, which the runner reports
    (severity "partial") and the report uses to mark checks Partly checked."""

    def __init__(self, aws: AwsContext, region: str, fips: bool | None = None):
        self.aws = aws
        self.region = region
        self.fips = fips
        self.problems: list[dict] = []

    def note(self, code: str, message: str, severity: str = "partial", truncated: bool = False) -> None:
        self.problems.append({"Code": code, "Message": message[:500], "Severity": severity,
                              **({"truncated": True} if truncated else {})})

    def try_call(self, what: str, func, *args, default=None, **kwargs):
        """Call an API for a detail; on failure record it and return `default`."""
        try:
            return func(*args, **kwargs)
        except NoCostRefused as exc:    # skipped by choice: not an access problem, but not read either
            self.note("NoCostSkipped", f"{what}: {exc}", severity="info", truncated=True)
            return default
        except (ClientError, BotoCoreError) as exc:
            code = exc.response.get("Error", {}).get("Code", "ClientError") if isinstance(exc, ClientError) \
                else type(exc).__name__
            self.note(code, f"{what}: {exc}")
            return default

    @property
    def account(self) -> str:
        return self.aws.account

    @property
    def partition(self) -> str:
        return self.aws.partition

    def client(self, service: str, region: str | None = None):
        return self.aws.client(service, region or self.region, self.fips)

    def offers(self, service: str, region: str | None = None) -> bool:
        """True when the SDK's endpoint data lists `service` in the region (or doesn't know)."""
        known = self.aws.service_regions(service)
        return not known or (region or self.region) in known
