"""Health, maintenance, capacity and housekeeping collectors (all read-only metadata).

- ec2_health: status checks and scheduled events (retirement, required reboots) for running instances
- vpn_connections / direct_connect: hybrid links and whether their tunnels / interfaces are up
- network_interfaces: every ENI (feeds unattached-ENI and unused-security-group checks, and quotas)
- pending_maintenance: RDS pending maintenance actions and ElastiCache service updates not yet applied
- service_quotas: EC2 quotas that have a CloudWatch usage metric (vCPUs, ...) and the VPC/EIP/ENI quotas
- account_monitoring: per region, whether CloudTrail logs, AWS Config records, GuardDuty and Inspector run
- kms_keys: customer-managed keys (state, pending deletion)
- log_groups: CloudWatch Logs groups (retention, stored bytes)
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone


from ..registry import collector
from ..util import join, name_tag, paginate


@collector("ec2_health", "EC2 Health and Events", "core", "ec2", actions=["ec2:DescribeInstanceStatus"])
def ec2_health(ctx):
    """One row per running instance: system/instance/EBS status checks and scheduled events.
    Events whose description starts with [Completed] or [Canceled] are history, not upcoming."""
    rows = []
    for s in paginate(ctx.client("ec2"), "describe_instance_status", "InstanceStatuses"):
        events = [e for e in s.get("Events", [])
                  if not str(e.get("Description", "")).startswith(("[Completed]", "[Canceled]"))]
        events.sort(key=lambda e: e.get("NotBefore") or datetime.max.replace(tzinfo=timezone.utc))
        nxt = events[0] if events else {}
        impaired = [d.get("ImpairedSince") for part in ("SystemStatus", "InstanceStatus", "AttachedEbsStatus")
                    for d in (s.get(part) or {}).get("Details", []) if d.get("ImpairedSince")]
        rows.append({
            "InstanceId": s["InstanceId"], "AvailabilityZone": s.get("AvailabilityZone"),
            "State": (s.get("InstanceState") or {}).get("Name"),
            "SystemStatus": (s.get("SystemStatus") or {}).get("Status", ""),
            "InstanceStatus": (s.get("InstanceStatus") or {}).get("Status", ""),
            "EbsStatus": (s.get("AttachedEbsStatus") or {}).get("Status", ""),
            "ImpairedSince": min(impaired) if impaired else None,
            "ScheduledEvents": join(e.get("Code") for e in events),
            "NextEvent": nxt.get("Code", ""), "NextEventStart": nxt.get("NotBefore"),
            "NextEventDeadline": nxt.get("NotBeforeDeadline") or nxt.get("NotAfter"),
            "NextEventDescription": (nxt.get("Description") or "")[:200],
        })
    return rows


@collector("vpn_connections", "VPN Connections", "ops", "ec2", actions=["ec2:DescribeVpnConnections"])
def vpn_connections(ctx):
    rows = []
    for v in ctx.client("ec2").describe_vpn_connections().get("VpnConnections", []):
        if v.get("State") in ("deleted",):
            continue
        tel = v.get("VgwTelemetry", [])
        rows.append({
            "VpnConnectionId": v["VpnConnectionId"], "Name": name_tag(v.get("Tags")),
            "State": v.get("State"), "Type": v.get("Type"),
            "Gateway": v.get("TransitGatewayId") or v.get("VpnGatewayId") or "",
            "CustomerGatewayId": v.get("CustomerGatewayId"),
            "TunnelsUp": sum(t.get("Status") == "UP" for t in tel), "Tunnels": len(tel),
            "TunnelDetail": join(f"{t.get('OutsideIpAddress')} {t.get('Status')}"
                                 + (f" ({t.get('StatusMessage')})" if t.get("StatusMessage") else "") for t in tel),
            "StaticRoutesOnly": (v.get("Options") or {}).get("StaticRoutesOnly"),
            "LastStatusChange": max((t.get("LastStatusChange") for t in tel if t.get("LastStatusChange")),
                                    default=None),
        })
    return rows


def _dx_pages(call, key):
    token = None
    while True:
        resp = call(**({"nextToken": token} if token else {}))
        yield from resp.get(key, [])
        token = resp.get("nextToken")
        if not token:
            return


@collector("direct_connect", "Direct Connect", "ops", "directconnect",
           actions=["directconnect:DescribeConnections", "directconnect:DescribeVirtualInterfaces"])
def direct_connect(ctx):
    dx = ctx.client("directconnect")
    rows = []
    for c in _dx_pages(dx.describe_connections, "connections"):
        rows.append({"Kind": "Connection", "Id": c.get("connectionId"), "Name": c.get("connectionName", ""),
                     "State": c.get("connectionState"), "Location": c.get("location", ""),
                     "Bandwidth": c.get("bandwidth", ""), "Vlan": c.get("vlan"),
                     "ConnectionId": c.get("connectionId"), "Redundancy": c.get("hasLogicalRedundancy", "")})
    for v in _dx_pages(dx.describe_virtual_interfaces, "virtualInterfaces"):
        bgp = v.get("bgpPeers", [])
        rows.append({"Kind": f"Virtual interface ({v.get('virtualInterfaceType', '')})",
                     "Id": v.get("virtualInterfaceId"), "Name": v.get("virtualInterfaceName", ""),
                     "State": v.get("virtualInterfaceState"), "Location": v.get("location", ""),
                     "Bandwidth": "", "Vlan": v.get("vlan"), "ConnectionId": v.get("connectionId", ""),
                     "Redundancy": "",
                     "BgpPeers": join(f"{p.get('bgpPeerState')}/{p.get('bgpStatus')}" for p in bgp)})
    return rows


@collector("network_interfaces", "Network Interfaces", "ops", "ec2", actions=["ec2:DescribeNetworkInterfaces"])
def network_interfaces(ctx):
    rows = []
    for n in paginate(ctx.client("ec2"), "describe_network_interfaces", "NetworkInterfaces"):
        att = n.get("Attachment") or {}
        rows.append({
            "NetworkInterfaceId": n["NetworkInterfaceId"], "Status": n.get("Status"),
            "InterfaceType": n.get("InterfaceType", ""), "Description": (n.get("Description") or "")[:120],
            "RequesterManaged": n.get("RequesterManaged"), "RequesterId": n.get("RequesterId", ""),
            "AttachedTo": att.get("InstanceId") or att.get("InstanceOwnerId", ""),
            "SecurityGroups": join(g["GroupId"] for g in n.get("Groups", [])),
            "VpcId": n.get("VpcId"), "SubnetId": n.get("SubnetId"),
            "PrivateIp": n.get("PrivateIpAddress"),
            "PublicIp": (n.get("Association") or {}).get("PublicIp", ""),
        })
    return rows


# ElastiCache update actions still to do (complete, in-progress, stopping and not-applicable are left out)
OPEN_UPDATE_ACTIONS = ("not-applied", "waiting-to-start", "scheduling", "scheduled", "stopped")


@collector("pending_maintenance", "Pending Maintenance", "ops", "rds",
           actions=["rds:DescribePendingMaintenanceActions", "elasticache:DescribeUpdateActions"])
def pending_maintenance(ctx):
    """RDS/Aurora pending maintenance actions and ElastiCache service updates not yet applied.
    (OpenSearch service software updates are on OpenSearch Domains.)"""
    rows = []
    for p in paginate(ctx.client("rds"), "describe_pending_maintenance_actions", "PendingMaintenanceActions"):
        arn = p.get("ResourceIdentifier", "")
        for a in p.get("PendingMaintenanceActionDetails", []):
            dates = [d for d in (a.get("AutoAppliedAfterDate"), a.get("ForcedApplyDate")) if d]
            rows.append({
                "Service": "RDS", "Resource": arn.split(":")[-1], "Action": a.get("Action"),
                "Description": (a.get("Description") or "")[:200], "Severity": "",
                "AppliesBy": min(dates) if dates else None, "CurrentApplyDate": a.get("CurrentApplyDate"),
                "Status": a.get("OptInStatus", "") or "not scheduled", "_arn": arn,
            })
    # UpdateActionStatus is filtered here, not in the request: the API reference lists it as optional, but the
    # service rejects it without a ServiceUpdateName (InvalidParameterCombination, seen on a real account).
    ec = [] if not ctx.offers("elasticache") else ctx.try_call("elasticache:DescribeUpdateActions", lambda: list(paginate(
        ctx.client("elasticache"), "describe_update_actions", "UpdateActions",
        ServiceUpdateStatus=["available"])), default=[])
    for u in ec:
        if u.get("UpdateActionStatus") not in OPEN_UPDATE_ACTIONS:
            continue
        rows.append({
            "Service": "ElastiCache", "Resource": u.get("ReplicationGroupId") or u.get("CacheClusterId"),
            "Action": u.get("ServiceUpdateName"),
            "Description": f"{u.get('ServiceUpdateType', '')} ({u.get('Engine', '')})".strip(),
            "Severity": u.get("ServiceUpdateSeverity", ""),
            "AppliesBy": u.get("ServiceUpdateRecommendedApplyByDate"),
            "CurrentApplyDate": None, "Status": u.get("UpdateActionStatus", ""), "_arn": "",
        })
    return rows


# EC2/VPC quotas counted from the inventory (no CloudWatch usage metric): code -> (service, what)
COUNTED_QUOTAS = {
    "L-F678F1CE": ("vpc", "vpcs"),                 # VPCs per Region
    "L-DF5E4CA3": ("vpc", "network_interfaces"),   # Network interfaces per Region
    "L-0263D0A3": ("ec2", "elastic_ips"),          # EC2-VPC Elastic IPs
}


@collector("service_quotas", "Service Quotas", "ops", "service-quotas",
           actions=["servicequotas:ListServiceQuotas", "cloudwatch:GetMetricData"])
def service_quotas(ctx):
    """EC2 quotas with a CloudWatch usage metric (On-Demand/Spot vCPUs and others), with their peak
    usage over the last 24 hours, plus the VPC, network interface and Elastic IP quotas (their usage
    is counted from the inventory by the Operations Checks)."""
    sq = ctx.client("service-quotas")
    quotas = []
    for svc in ("ec2", "vpc"):
        for q in ctx.try_call(f"servicequotas:ListServiceQuotas {svc}", lambda: list(paginate(
                sq, "list_service_quotas", "Quotas", ServiceCode=svc)), default=[]):
            if q.get("UsageMetric", {}).get("MetricName") or q.get("QuotaCode") in COUNTED_QUOTAS:
                quotas.append(q)
    metric = [q for q in quotas if (q.get("UsageMetric") or {}).get("MetricName")]
    qid = {id(q): f"q{k}" for k, q in enumerate(metric)}   # GetMetricData ids must start with a letter
    usage: dict[str, float] = {}
    no_cost = getattr(getattr(ctx, "aws", None), "no_cost", False)
    if metric and no_cost:     # GetMetricData is priced: the quotas are listed, their use is not read
        ctx.note("NoCostSkipped", f"cloudwatch:GetMetricData (quota usage): {len(metric)} quota(s) not checked "
                 "in a no-cost scan", severity="info", truncated=True)
    elif metric:
        cw = ctx.client("cloudwatch")
        end = datetime.now(timezone.utc)
        for i in range(0, len(metric), 400):          # GetMetricData takes up to 500 queries
            queries = []
            for q in metric[i:i + 400]:
                um = q["UsageMetric"]
                queries.append({"Id": qid[id(q)], "ReturnData": True, "MetricStat": {
                    "Metric": {"Namespace": um.get("MetricNamespace", "AWS/Usage"), "MetricName": um["MetricName"],
                               "Dimensions": [{"Name": k, "Value": v} for k, v in
                                              (um.get("MetricDimensions") or {}).items()]},
                    "Period": 3600, "Stat": um.get("MetricStatisticRecommendation") or "Maximum"}})
            res = ctx.try_call("cloudwatch:GetMetricData (quota usage)", lambda: list(paginate(
                cw, "get_metric_data", "MetricDataResults", MetricDataQueries=queries,
                StartTime=end - timedelta(hours=24), EndTime=end)), default=[])
            status = {}
            for r in res:            # one query's values can span pages: keep the peak
                status[r["Id"]] = r.get("StatusCode") or "Complete"
                if r.get("Values"):
                    usage[r["Id"]] = max(max(r["Values"]), usage.get(r["Id"], 0))
            bad = [s for s in status.values() if s != "Complete"]
            if bad:
                ctx.note("MetricDataIncomplete", f"cloudwatch:GetMetricData (quota usage): {len(bad)} metric(s) not "
                         f"returned in full ({', '.join(sorted(set(bad)))})")
    rows = []
    for q in quotas:
        has_metric = id(q) in qid
        used = usage.get(qid[id(q)]) if has_metric else None
        value = q.get("Value")
        rows.append({
            "Service": q.get("ServiceCode"), "QuotaCode": q.get("QuotaCode"), "QuotaName": q.get("QuotaName"),
            "Value": value, "Usage": used,
            "UsagePct": round(100 * used / value, 1) if used is not None and value else None,
            "UsageSource": ("Not checked (no-cost scan)" if no_cost else "CloudWatch (24h peak)") if has_metric else
                           f"counted from {COUNTED_QUOTAS[q['QuotaCode']][1]}",
            "Adjustable": q.get("Adjustable"), "_counted": COUNTED_QUOTAS.get(q.get("QuotaCode"), ("", ""))[1],
        })
    return [r for r in rows if r["UsageSource"].startswith(("counted", "Not checked")) or (r["Usage"] or 0) > 0]


@collector("account_monitoring", "Account Monitoring", "ops", "cloudtrail",
           actions=["cloudtrail:DescribeTrails", "cloudtrail:GetTrailStatus",
                    "config:DescribeConfigurationRecorderStatus",
                    "guardduty:ListDetectors", "guardduty:GetDetector", "guardduty:GetFindingsStatistics",
                    "inspector2:BatchGetAccountStatus"])
def account_monitoring(ctx):
    """One row per region: is anyone watching? CloudTrail logging this region, AWS Config recording,
    GuardDuty running and how many high/medium severity findings it holds."""
    row = {"Region": ctx.region}
    ct = ctx.client("cloudtrail")
    trails = ct.describe_trails(includeShadowTrails=True).get("trailList", [])
    logging, unread = [], False
    for t in trails:
        st = ctx.try_call(f"cloudtrail:GetTrailStatus {t.get('Name')}",
                          lambda: ct.get_trail_status(Name=t.get("TrailARN") or t["Name"]), default=None)
        unread = unread or st is None
        if st and st.get("IsLogging"):
            logging.append(t.get("Name") + (" (multi-region)" if t.get("IsMultiRegionTrail") else "")
                           + (" (organization)" if t.get("IsOrganizationTrail") else ""))
    # nothing seen logging but a trail status unread: unknown, not "no"
    row.update({"CloudTrailLogging": True if logging else None if unread else False,
                "Trails": join(logging) or ("(trail status not readable)" if unread else "(none logging)"),
                "MultiRegionTrail": any(t.get("IsMultiRegionTrail") for t in trails)})

    rec = None if not ctx.offers("config") else ctx.try_call(
        "config:DescribeConfigurationRecorderStatus", lambda: ctx.client(
            "config").describe_configuration_recorder_status().get("ConfigurationRecordersStatus", []), default=None)
    row.update({"ConfigRecording": None if rec is None else any(r.get("recording") for r in rec),
                "ConfigLastStatus": "" if rec is None else join(r.get("lastStatus", "") for r in rec) or "(no recorder)"})

    gd = ctx.client("guardduty")
    offered = ctx.offers("guardduty")
    dets = None if not offered else ctx.try_call(
        "guardduty:ListDetectors", lambda: list(paginate(gd, "list_detectors", "DetectorIds")), default=None)
    status, high, medium = ("Not offered in this region" if not offered else "" if dets is None
                            else "Not enabled"), None, None
    for d in dets or []:
        info = ctx.try_call(f"guardduty:GetDetector {d}", lambda: gd.get_detector(DetectorId=d), default={}) or {}
        status = info.get("Status", "")
        stats = ctx.try_call("guardduty:GetFindingsStatistics", lambda: gd.get_findings_statistics(
            DetectorId=d, FindingStatisticTypes=["COUNT_BY_SEVERITY"],
            # an administrator account also sees its members' findings: count this account's only
            FindingCriteria={"Criterion": {"service.archived": {"Eq": ["false"]},
                                           "accountId": {"Eq": [ctx.account]}}}), default=None)
        if stats is not None:
            by = (stats.get("FindingStatistics") or {}).get("CountBySeverity") or {}
            high = sum(n for s, n in by.items() if float(s) >= 7)
            medium = sum(n for s, n in by.items() if 4 <= float(s) < 7)
    row.update({"GuardDuty": status, "GuardDutyHighFindings": high, "GuardDutyMediumFindings": medium})
    resp = None if not ctx.offers("inspector2") else ctx.try_call(
        "inspector2:BatchGetAccountStatus", lambda: ctx.client("inspector2").batch_get_account_status(
            accountIds=[ctx.account]), default=None)
    ins = None if resp is None else resp.get("accounts", [])
    failed = (resp or {}).get("failedAccounts") or []
    if not ins and failed:
        ctx.note(failed[0].get("errorCode") or "InspectorStatusFailed",
                 f"inspector2:BatchGetAccountStatus: {failed[0].get('errorMessage', '')}")
        ins = None
    if not ctx.offers("inspector2"):
        row["Inspector"] = "Not offered in this region"
    elif ins is None:
        row["Inspector"] = ""
    else:
        st = (ins[0].get("state") or {}).get("status", "") if ins else "Not enabled"
        rs = (ins[0].get("resourceState") or {}) if ins else {}
        on = [k.upper() for k in ("ec2", "ecr", "lambda") if (rs.get(k) or {}).get("status") == "ENABLED"]
        row["Inspector"] = f"{st} ({', '.join(on)})" if on else (st or "Not enabled")
    return [row]


@collector("kms_keys", "KMS Keys", "ops", "kms", actions=["kms:ListKeys", "kms:DescribeKey", "kms:ListAliases"])
def kms_keys(ctx):
    """Customer-managed KMS keys only (AWS-managed keys are AWS's to run)."""
    kms = ctx.client("kms")
    aliases: dict[str, list] = {}
    for a in ctx.try_call("kms:ListAliases", lambda: list(paginate(kms, "list_aliases", "Aliases")), default=[]):
        if a.get("TargetKeyId"):
            aliases.setdefault(a["TargetKeyId"], []).append(a.get("AliasName", ""))
    rows = []
    for k in paginate(kms, "list_keys", "Keys"):
        md = ctx.try_call(f"kms:DescribeKey {k['KeyId']}", lambda: kms.describe_key(KeyId=k["KeyId"])["KeyMetadata"],
                          default=None)
        if not md or md.get("KeyManager") != "CUSTOMER":
            continue
        rows.append({
            "KeyId": md["KeyId"], "Aliases": join(aliases.get(md["KeyId"], [])), "State": md.get("KeyState"),
            "Enabled": md.get("Enabled"), "DeletionDate": md.get("DeletionDate"), "Usage": md.get("KeyUsage"),
            "Spec": md.get("KeySpec"), "Origin": md.get("Origin"), "MultiRegion": md.get("MultiRegion"),
            "Created": md.get("CreationDate"), "Description": (md.get("Description") or "")[:120],
            "_arn": md.get("Arn", ""),
        })
    return rows


@collector("log_groups", "CloudWatch Log Groups", "ops", "logs", actions=["logs:DescribeLogGroups"])
def log_groups(ctx):
    return [{
        "LogGroupName": g["logGroupName"], "RetentionDays": g.get("retentionInDays") or "Never expire",
        "StoredGB": round((g.get("storedBytes") or 0) / 1024 ** 3, 2), "Class": g.get("logGroupClass", ""),
        "KmsKey": "yes" if g.get("kmsKeyId") else "", "MetricFilters": g.get("metricFilterCount"),
        "Created": datetime.fromtimestamp(g["creationTime"] / 1000, timezone.utc) if g.get("creationTime") else None,
        "_arn": g.get("arn", ""),
    } for g in paginate(ctx.client("logs"), "describe_log_groups", "logGroups")]
