from ..registry import collector
from ..util import join, name_tag, paginate, tags_str, try_call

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
           actions=["elasticloadbalancing:DescribeLoadBalancers", "elasticloadbalancing:DescribeListeners"])
def load_balancers(ctx):
    rows = []
    elbv2 = ctx.client("elbv2")
    for lb in paginate(elbv2, "describe_load_balancers", "LoadBalancers"):
        listeners = try_call(lambda: list(paginate(elbv2, "describe_listeners", "Listeners",
                                                   LoadBalancerArn=lb["LoadBalancerArn"])), default=[])
        rows.append({
            "Name": lb["LoadBalancerName"],
            "Type": lb.get("Type"),
            "Scheme": lb.get("Scheme"),
            "State": (lb.get("State") or {}).get("Code"),
            "DNSName": lb.get("DNSName"),
            "VpcId": lb.get("VpcId"),
            "AvailabilityZones": join(z.get("ZoneName") for z in lb.get("AvailabilityZones", [])),
            "Listeners": join(f"{lst.get('Protocol')}:{lst.get('Port')}" for lst in listeners),
            "SslPolicies": join(sorted({lst.get("SslPolicy") for lst in listeners if lst.get("SslPolicy")})),
            "SecurityGroups": join(lb.get("SecurityGroups", [])),
            "CreatedTime": lb.get("CreatedTime"),
            "_arn": lb.get("LoadBalancerArn", ""),
        })
    elb = ctx.client("elb")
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
            "SslPolicies": "",
            "SecurityGroups": join(lb.get("SecurityGroups", [])),
            "CreatedTime": lb.get("CreatedTime"),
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
            detail = try_call(r53.get_hosted_zone, Id=z["Id"], default={})
            vpcs = join(f"{v['VPCId']} ({v['VPCRegion']})" for v in detail.get("VPCs", []))
        rows.append({
            "Name": z["Name"],
            "ZoneId": z["Id"].split("/")[-1],
            "Private": private,
            "RecordCount": z.get("ResourceRecordSetCount"),
            "AssociatedVPCs": vpcs,
            "Comment": z.get("Config", {}).get("Comment", ""),
        })
    return rows
