from ..registry import collector
from botocore.exceptions import BotoCoreError, ClientError

from ..util import error_code, join, name_tag, paginate, tags_str

WORLD = {"0.0.0.0/0", "::/0"}


@collector("vpcs", "VPCs", "core", "ec2", actions=["ec2:DescribeVpcs", "ec2:DescribeFlowLogs"])
def vpcs(ctx):
    ec2 = ctx.client("ec2")
    flow = {f.get("ResourceId") for f in paginate(ec2, "describe_flow_logs", "FlowLogs")}
    rows = []
    for v in paginate(ec2, "describe_vpcs", "Vpcs"):
        rows.append({
            "VpcId": v["VpcId"],
            "Name": name_tag(v.get("Tags")),
            "CidrBlocks": join(c["CidrBlock"] for c in v.get("CidrBlockAssociationSet", [])) or v.get("CidrBlock"),
            "IsDefault": v.get("IsDefault"),
            "State": v.get("State"),
            "FlowLogsEnabled": v["VpcId"] in flow,
            "Tags": tags_str(v.get("Tags")),
        })
    return rows


@collector("subnets", "Subnets", "core", "ec2", actions=["ec2:DescribeSubnets"])
def subnets(ctx):
    rows = []
    for s in paginate(ctx.client("ec2"), "describe_subnets", "Subnets"):
        rows.append({
            "SubnetId": s["SubnetId"],
            "Name": name_tag(s.get("Tags")),
            "VpcId": s.get("VpcId"),
            "CidrBlock": s.get("CidrBlock"),
            "AvailabilityZone": s.get("AvailabilityZone"),
            "AvailableIps": s.get("AvailableIpAddressCount"),
            "MapPublicIpOnLaunch": s.get("MapPublicIpOnLaunch"),
            "DefaultForAz": s.get("DefaultForAz"),
            "Tags": tags_str(s.get("Tags")),
        })
    return rows


@collector("internet_gateways", "Internet Gateways", "core", "ec2", actions=["ec2:DescribeInternetGateways"])
def internet_gateways(ctx):
    rows = []
    for g in paginate(ctx.client("ec2"), "describe_internet_gateways", "InternetGateways"):
        att = g.get("Attachments", [])
        rows.append({
            "InternetGatewayId": g["InternetGatewayId"],
            "Name": name_tag(g.get("Tags")),
            "VpcId": join(a.get("VpcId") for a in att),
            "State": join(a.get("State") for a in att) or "detached",
            "Tags": tags_str(g.get("Tags")),
        })
    return rows


# Route targets in the order they are told apart (boto3 Route keys): a route has exactly one.
_ROUTE_TARGETS = ("GatewayId", "NatGatewayId", "TransitGatewayId", "VpcPeeringConnectionId",
                  "EgressOnlyInternetGatewayId", "InstanceId", "NetworkInterfaceId", "LocalGatewayId",
                  "CarrierGatewayId", "CoreNetworkArn")


def _route(r):
    dest = r.get("DestinationCidrBlock") or r.get("DestinationIpv6CidrBlock") or r.get("DestinationPrefixListId", "")
    target = next((r[k] for k in _ROUTE_TARGETS if r.get(k)), "")
    return [dest, target, r.get("State", "active")]


@collector("route_tables", "Route Tables", "core", "ec2", actions=["ec2:DescribeRouteTables"])
def route_tables(ctx):
    """One row per route table. The hidden `_routes` / `_subnets` / `_vgws` drive the network diagram's
    public / private classification (a subnet with no explicit association uses its VPC's main table)."""
    rows = []
    for t in paginate(ctx.client("ec2"), "describe_route_tables", "RouteTables"):
        assoc = t.get("Associations", [])
        routes = [_route(r) for r in t.get("Routes", []) if r.get("GatewayId") != "local"]
        rows.append({
            "RouteTableId": t["RouteTableId"],
            "Name": name_tag(t.get("Tags")),
            "VpcId": t.get("VpcId"),
            "Main": any(a.get("Main") for a in assoc),
            "Subnets": join(a["SubnetId"] for a in assoc if a.get("SubnetId")),
            "Routes": join(f"{d} -> {tg}" + (" (blackhole)" if st == "blackhole" else "") for d, tg, st in routes),
            "Tags": tags_str(t.get("Tags")),
            "_subnets": sorted(a["SubnetId"] for a in assoc if a.get("SubnetId")),
            "_routes": routes,
            "_vgws": sorted({g["GatewayId"] for g in t.get("PropagatingVgws", []) if g.get("GatewayId")}
                            | {tg for _, tg, _ in routes if tg.startswith("vgw-")}),
        })
    return rows


@collector("vpc_peering", "VPC Peering Connections", "core", "ec2", actions=["ec2:DescribeVpcPeeringConnections"])
def vpc_peering(ctx):
    rows = []
    for c in paginate(ctx.client("ec2"), "describe_vpc_peering_connections", "VpcPeeringConnections"):
        req, acc = c.get("RequesterVpcInfo") or {}, c.get("AccepterVpcInfo") or {}
        rows.append({
            "VpcPeeringConnectionId": c["VpcPeeringConnectionId"],
            "Name": name_tag(c.get("Tags")),
            "Status": (c.get("Status") or {}).get("Code"),
            "RequesterVpc": req.get("VpcId"), "RequesterAccount": req.get("OwnerId"),
            "RequesterRegion": req.get("Region"), "RequesterCidr": req.get("CidrBlock", ""),
            "AccepterVpc": acc.get("VpcId"), "AccepterAccount": acc.get("OwnerId"),
            "AccepterRegion": acc.get("Region"), "AccepterCidr": acc.get("CidrBlock", ""),
            "Tags": tags_str(c.get("Tags")),
        })
    return rows


def _ports(p):
    if p.get("IpProtocol") == "-1":
        return "all"
    lo, hi = p.get("FromPort"), p.get("ToPort")
    return str(lo) if lo == hi else f"{lo}-{hi}"


@collector("security_group_rules", "Security Group Rules", "core", "ec2",
           actions=["ec2:DescribeSecurityGroups"])
def security_group_rules(ctx):
    """One row per rule/source, which makes 'open to the world' easy to filter."""
    rows = []
    for g in paginate(ctx.client("ec2"), "describe_security_groups", "SecurityGroups"):
        base = {"GroupId": g["GroupId"], "GroupName": g.get("GroupName"), "VpcId": g.get("VpcId")}
        perms = [("Inbound", p) for p in g.get("IpPermissions", [])] + \
                [("Outbound", p) for p in g.get("IpPermissionsEgress", [])]
        if not perms:
            rows.append({**base, "Direction": "", "Protocol": "", "Ports": "", "Source": "(no rules)",
                         "OpenToWorld": False, "RuleDescription": ""})
        for direction, p in perms:
            proto = "all" if p.get("IpProtocol") == "-1" else p.get("IpProtocol")
            sources = (
                [(r["CidrIp"], r.get("Description", "")) for r in p.get("IpRanges", [])]
                + [(r["CidrIpv6"], r.get("Description", "")) for r in p.get("Ipv6Ranges", [])]
                + [(r.get("GroupId", ""), r.get("Description", "")) for r in p.get("UserIdGroupPairs", [])]
                + [(r.get("PrefixListId", ""), r.get("Description", "")) for r in p.get("PrefixListIds", [])]
            )
            for src, desc in sources:
                rows.append({**base, "Direction": direction, "Protocol": proto, "Ports": _ports(p),
                             "Source": src, "OpenToWorld": direction == "Inbound" and src in WORLD,
                             "RuleDescription": desc})
    return rows


@collector("load_balancers", "Load Balancers", "core", "elbv2",
           actions=["elasticloadbalancing:DescribeLoadBalancers", "elasticloadbalancing:DescribeListeners",
                    "elasticloadbalancing:DescribeTargetGroups", "elasticloadbalancing:DescribeTargetHealth"])
def load_balancers(ctx):
    """ALB/NLB/GWLB and Classic ELB. Each family is read independently: if one API is denied,
    the other's rows are still returned and the failure is recorded (never silently lost)."""
    rows, failures = [], []
    try:
        rows.extend(_elbv2_rows(ctx))
    except (ClientError, BotoCoreError) as exc:
        failures.append(exc)
        ctx.note(error_code(exc), f"ALB/NLB (elbv2) not read: {exc}")
    try:
        rows.extend(_classic_rows(ctx))
    except (ClientError, BotoCoreError) as exc:
        failures.append(exc)
        ctx.note(error_code(exc), f"Classic ELB (elb) not read: {exc}")
    if len(failures) == 2:
        raise failures[0]
    return rows


def _http_without_redirect(listeners) -> str:
    """HTTP listeners whose default action is NOT a redirect to HTTPS (plain-text service)."""
    bad = []
    for lst in listeners:
        if lst.get("Protocol") != "HTTP":
            continue
        actions = lst.get("DefaultActions") or []
        redirects = any(a.get("Type") == "redirect" and (a.get("RedirectConfig") or {}).get("Protocol") == "HTTPS"
                        for a in actions)
        if not redirects:
            bad.append(str(lst.get("Port")))
    return ", ".join(bad)


def _target_groups(elbv2, arn):
    try:
        return list(paginate(elbv2, "describe_target_groups", "TargetGroups", LoadBalancerArn=arn))
    except ClientError as exc:
        if error_code(exc) == "TargetGroupNotFound":  # a load balancer with no target groups
            return []
        raise


def _elbv2_rows(ctx):
    elbv2 = ctx.client("elbv2")
    rows = []
    for lb in paginate(elbv2, "describe_load_balancers", "LoadBalancers"):
        arn = lb["LoadBalancerArn"]
        listeners = ctx.try_call(f"DescribeListeners {lb['LoadBalancerName']}",
                                 lambda: list(paginate(elbv2, "describe_listeners", "Listeners",
                                                       LoadBalancerArn=arn)), default=None)
        tgs = ctx.try_call(f"DescribeTargetGroups {lb['LoadBalancerName']}", _target_groups, elbv2, arn,
                           default=None)
        healthy = total = None
        targets: set[str] = set()
        if tgs is not None:
            healthy = total = 0
            for tg in tgs:
                th = ctx.try_call(f"DescribeTargetHealth {tg.get('TargetGroupName')}",
                                  elbv2.describe_target_health, TargetGroupArn=tg["TargetGroupArn"], default=None)
                if th is None:
                    healthy = total = None
                    break
                for d in th.get("TargetHealthDescriptions", []):
                    if str((d.get("Target") or {}).get("Id", "")).startswith("i-"):
                        targets.add(d["Target"]["Id"])
                    total += 1
                    healthy += (d.get("TargetHealth") or {}).get("State") == "healthy"
        unread = "<not readable>"
        rows.append({
            "Name": lb["LoadBalancerName"],
            "Type": lb.get("Type"),
            "Scheme": lb.get("Scheme"),
            "State": (lb.get("State") or {}).get("Code"),
            "DNSName": lb.get("DNSName"),
            "VpcId": lb.get("VpcId"),
            "AvailabilityZones": join(z.get("ZoneName") for z in lb.get("AvailabilityZones", [])),
            "Listeners": unread if listeners is None else join(f"{x.get('Protocol')}:{x.get('Port')}" for x in listeners),
            "HTTPWithoutRedirect": unread if listeners is None else _http_without_redirect(listeners),
            "SslPolicies": "" if listeners is None else
            join(sorted({x.get("SslPolicy") for x in listeners if x.get("SslPolicy")})),
            "TargetGroups": unread if tgs is None else len(tgs),
            "HealthyTargets": unread if healthy is None else f"{healthy}/{total}",
            "SecurityGroups": join(lb.get("SecurityGroups", [])),
            "CreatedTime": lb.get("CreatedTime"),
            "_arn": arn,
            "_instances": sorted(targets),
            "_subnets": sorted(z["SubnetId"] for z in lb.get("AvailabilityZones", []) if z.get("SubnetId")),
        })
    return rows


def _classic_rows(ctx):
    elb = ctx.client("elb")
    rows = []
    for lb in paginate(elb, "describe_load_balancers", "LoadBalancerDescriptions"):
        ls = [d["Listener"] for d in lb.get("ListenerDescriptions", [])]
        rows.append({
            "Name": lb["LoadBalancerName"],
            "Type": "classic",
            "Scheme": lb.get("Scheme"),
            "State": "",
            "DNSName": lb.get("DNSName"),
            "VpcId": lb.get("VPCId"),
            "AvailabilityZones": join(lb.get("AvailabilityZones", [])),
            "Listeners": join(f"{x.get('Protocol')}:{x.get('LoadBalancerPort')}" for x in ls),
            "HTTPWithoutRedirect": join(str(x.get("LoadBalancerPort")) for x in ls if x.get("Protocol") == "HTTP"),
            "SslPolicies": "",
            "TargetGroups": "",
            "HealthyTargets": f"{len(lb.get('Instances', []))} registered",
            "SecurityGroups": join(lb.get("SecurityGroups", [])),
            "CreatedTime": lb.get("CreatedTime"),
            "_instances": sorted(i.get("InstanceId", "") for i in lb.get("Instances", []) if i.get("InstanceId")),
            "_subnets": sorted(lb.get("Subnets", [])),
        })
    return rows


@collector("route53_zones", "Route 53 Hosted Zones", "stack", "route53", is_global=True,
           actions=["route53:ListHostedZones", "route53:GetHostedZone"])
def route53_zones(ctx):
    r53 = ctx.client("route53")
    rows = []
    for z in paginate(r53, "list_hosted_zones", "HostedZones"):
        private = z.get("Config", {}).get("PrivateZone", False)
        vpcs = ""
        if private:
            detail = ctx.try_call(f"route53:GetHostedZone {z['Name']}", r53.get_hosted_zone, Id=z["Id"], default=None)
            if detail is None:
                vpcs = "<not readable>"
                detail = {"VPCs": []}
            vpcs = vpcs if vpcs else join(f"{v['VPCId']} ({v['VPCRegion']})" for v in detail.get("VPCs", []))
        rows.append({
            "Name": z["Name"],
            "ZoneId": z["Id"].split("/")[-1],
            "Private": private,
            "RecordCount": z.get("ResourceRecordSetCount"),
            "AssociatedVPCs": vpcs,
            "Comment": z.get("Config", {}).get("Comment", ""),
        })
    return rows
