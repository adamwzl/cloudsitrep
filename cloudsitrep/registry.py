"""Collector registry.

A collector is a function ``f(ctx) -> list[dict]`` that inventories one resource
type in one region (or once per account, for global services). Collectors
register themselves with the ``@collector`` decorator.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

GROUPS: dict[str, str] = {
    "core": "Core infrastructure (EC2 + OS + installed software + health and scheduled events, EBS, VPC, "
            "security groups, ELB, RDS and engine support dates, S3)",
    "ssm": "Systems Manager: which servers are managed by SSM, and which are not (and why)",
    "patching": "Patch Manager: per-instance patch compliance, patch details, baselines, patch schedules, image age, "
                "patch run results, maintenance window runs, Amazon Inspector findings, EC2 Image Builder pipelines",
    "ops": "IT operations (NAT/endpoints/TGW/EIPs, VPN/Direct Connect, network interfaces, Auto Scaling, ECS/ECR, "
           "DynamoDB, ElastiCache, EFS, FSx, WorkSpaces, AppStream, Directory Service, Amazon MQ, MSK, EMR, SageMaker notebooks, Redshift, Security Hub, IAM Access Analyzer, Macie, WAF, Network Firewall, Client VPN, Route 53 Resolver, Transfer Family, Global Accelerator, SQS/SNS, Secrets metadata, CloudFront, API Gateway, AWS Backup, CloudWatch "
           "alarms and log groups, pending maintenance, service quotas, KMS keys, CloudTrail/Config/GuardDuty status)",
    "iam": "IAM users, roles, policies and account settings",
    "stack": "Platform services (Elastic Beanstalk, OpenSearch, EKS and version support dates, Lambda, Route 53, ACM)",
    "cost": "Cost: spend by service, AWS forecast, Cost Optimization Hub and Compute Optimizer savings, "
            "Reserved Instances and Savings Plans (commercial billing; Compute Optimizer in GovCloud too)",
}


@dataclass(frozen=True)
class Collector:
    key: str
    title: str
    group: str
    service: str  # boto3 service name; used to skip regions where it isn't offered
    func: Callable
    is_global: bool = False
    actions: tuple[str, ...] = field(default_factory=tuple)
    dedupe: str | None = None  # row key that identifies one resource seen from several regions


COLLECTORS: dict[str, Collector] = {}


def collector(key: str, title: str, group: str, service: str, *, is_global: bool = False,
              actions: tuple[str, ...] | list[str] = (), dedupe: str | None = None):
    if group not in GROUPS:
        raise ValueError(f"unknown group {group!r}")

    def deco(func: Callable) -> Callable:
        if key in COLLECTORS:
            raise ValueError(f"duplicate collector {key!r}")
        COLLECTORS[key] = Collector(key, title, group, service, func, is_global, tuple(actions), dedupe)
        return func

    return deco


def load_all() -> dict[str, Collector]:
    """Import every collector module so they register themselves."""
    from .collectors import compute, network, storage, database, iam, platform, software, operations, cost  # noqa: F401
    from .collectors import patchops, health, lifecycle, endusers, datasvc, security, netextras, zombie, diskspace  # noqa: F401
    return COLLECTORS


def select(spec: list[str] | None) -> list[Collector]:
    """Resolve a list of group names and/or collector keys. Empty -> everything."""
    load_all()
    if not spec or spec == ["all"]:
        return list(COLLECTORS.values())
    chosen: dict[str, Collector] = {}
    for item in spec:
        item = item.strip()
        if item in GROUPS:
            chosen.update({c.key: c for c in COLLECTORS.values() if c.group == item})
        elif item in COLLECTORS:
            chosen[item] = COLLECTORS[item]
        else:
            valid = ", ".join(list(GROUPS) + sorted(COLLECTORS))
            raise ValueError(f"unknown service or group {item!r}. Valid: {valid}")
    return list(chosen.values())
