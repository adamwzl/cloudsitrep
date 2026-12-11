"""AWS session handling: partition detection, FIPS endpoints, region discovery."""
from __future__ import annotations

import threading
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

HOME_REGION = {"aws": "us-east-1", "aws-us-gov": "us-gov-west-1", "aws-cn": "cn-north-1"}

# Services without a FIPS endpoint in one or more GovCloud regions. Requests to these
# go to the standard (still TLS-encrypted, GovCloud-resident) endpoint.
NO_FIPS = {"route53", "iam", "es", "opensearch", "securityhub"}


class AwsContext:
    """Account-level context shared by every collector task."""

    def __init__(self, profile: str | None = None, region: str | None = None,
                 fips: bool | None = None, max_attempts: int = 10):
        self.session = boto3.Session(profile_name=profile, region_name=region)
        self.profile = profile
        self._clients: dict[tuple[str, str, bool], Any] = {}
        self._cache: dict[str, Any] = {}
        self._lock = threading.Lock()
        self._max_attempts = max_attempts

        bootstrap_region = self.session.region_name or "us-east-1"
        ident = self._sts_identity(bootstrap_region)
        self.arn: str = ident["Arn"]
        self.account: str = ident["Account"]
        self.partition: str = self.arn.split(":")[1]
        self.home_region: str = (
            self.session.region_name
            if self.session.region_name and self._region_in_partition(self.session.region_name)
            else HOME_REGION.get(self.partition, "us-east-1")
        )
        # FIPS is on by default in GovCloud, off elsewhere, unless forced.
        self.fips: bool = (self.partition == "aws-us-gov") if fips is None else fips

    # ---- identity / regions -------------------------------------------------
    def _sts_identity(self, region: str) -> dict:
        try:
            return self.session.client("sts", region_name=region).get_caller_identity()
        except ClientError as exc:
            # A commercial default region with GovCloud keys (or vice versa) fails here;
            # retry against the other partition before giving up.
            if region.startswith("us-gov-"):
                raise
            try:
                return self.session.client("sts", region_name="us-gov-west-1").get_caller_identity()
            except (ClientError, BotoCoreError):
                raise exc

    def _region_in_partition(self, region: str) -> bool:
        return region in self.session.get_available_regions("ec2", partition_name=self.partition)

    def enabled_regions(self) -> list[str]:
        """Regions enabled for this account (falls back to the partition's region list)."""
        in_partition = set(self.session.get_available_regions("ec2", partition_name=self.partition))
        try:
            resp = self.client("ec2", self.home_region).describe_regions(AllRegions=False)
            regions = sorted(r["RegionName"] for r in resp["Regions"]
                             if not in_partition or r["RegionName"] in in_partition)
            if regions:
                return regions
        except (ClientError, BotoCoreError):
            pass
        return sorted(self.session.get_available_regions("ec2", partition_name=self.partition))

    def service_regions(self, service: str) -> set[str]:
        """Regions where boto3's endpoint data says the service exists (empty = unknown)."""
        try:
            return set(self.session.get_available_regions(service, partition_name=self.partition))
        except Exception:  # noqa: BLE001 - unknown service in endpoint data
            return set()

    # ---- clients --------------------------------------------------------------
    def client(self, service: str, region: str, fips: bool | None = None):
        use_fips = (self.fips if fips is None else fips) and service not in NO_FIPS
        key = (service, region, use_fips)
        with self._lock:
            if key not in self._clients:
                cfg = Config(
                    retries={"max_attempts": self._max_attempts, "mode": "adaptive"},
                    use_fips_endpoint=use_fips,
                    user_agent_extra="cloudcensus",
                )
                self._clients[key] = self.session.client(service, region_name=region, config=cfg)
            return self._clients[key]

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
    """What a collector sees: the account context pinned to one region."""

    def __init__(self, aws: AwsContext, region: str, fips: bool | None = None):
        self.aws = aws
        self.region = region
        self.fips = fips

    @property
    def account(self) -> str:
        return self.aws.account

    @property
    def partition(self) -> str:
        return self.aws.partition

    def client(self, service: str, region: str | None = None):
        return self.aws.client(service, region or self.region, self.fips)
