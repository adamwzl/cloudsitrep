"""Network and file-transfer extras: Client VPN, Route 53 Resolver, Transfer Family and Global Accelerator.

Read-only. Client VPN, Resolver and Transfer Family are offered in both GovCloud regions. Global Accelerator
is a commercial-partition service whose API endpoint is only in us-west-2: it is collected once (a global
collector) and skipped, without an error, in GovCloud.
"""
from ..registry import collector
from ..util import join, name_tag, paginate, tags_str

NAME_CAP = 120


def _ports(ranges) -> str:
    return ",".join(str(r.get("FromPort")) if r.get("FromPort") == r.get("ToPort")
                    else f"{r.get('FromPort')}-{r.get('ToPort')}" for r in ranges or [])


# ---- EC2 Client VPN -----------------------------------------------------------------------------

AUTH_LABEL = {"certificate-authentication": "Certificate", "directory-service-authentication": "Active Directory",
              "federated-authentication": "SAML"}


@collector("client_vpn_endpoints", "Client VPN Endpoints", "ops", "ec2",
           actions=["ec2:DescribeClientVpnEndpoints", "ec2:DescribeClientVpnTargetNetworks"])
def client_vpn_endpoints(ctx):
    """One row per Client VPN endpoint (deleted ones are skipped) with the subnets it is associated with."""
    ec2 = ctx.client("ec2")
    rows = []
    for e in paginate(ec2, "describe_client_vpn_endpoints", "ClientVpnEndpoints"):
        state = (e.get("Status") or {}).get("Code", "")
        if state == "deleted":
            continue
        eid = e["ClientVpnEndpointId"]
        nets = ctx.try_call(f"ec2:DescribeClientVpnTargetNetworks {eid}", lambda i=eid: list(paginate(
            ec2, "describe_client_vpn_target_networks", "ClientVpnTargetNetworks", ClientVpnEndpointId=i)), default=None)
        live = [n for n in nets or [] if (n.get("Status") or {}).get("Code") in ("associated", "associating")]
        log = e.get("ConnectionLogOptions") or {}
        auth = [AUTH_LABEL.get(a.get("Type"), a.get("Type") or "?") for a in e.get("AuthenticationOptions") or []]
        rows.append({
            "ClientVpnEndpointId": eid,
            "Name": name_tag(e.get("Tags")),
            "Description": (e.get("Description") or "")[:NAME_CAP],
            "Status": state,
            "ClientCidr": e.get("ClientCidrBlock", ""),
            "VpcId": e.get("VpcId", ""),
            "AssociatedSubnets": "<not readable>" if nets is None else join(n.get("TargetNetworkId") for n in live),
            "SecurityGroups": join(e.get("SecurityGroupIds")),
            "SplitTunnel": e.get("SplitTunnel"),
            "Transport": f"{e.get('TransportProtocol', '')}/{e.get('VpnPort', '')}",
            "Authentication": join(auth),
            "ConnectionLogging": bool(log.get("Enabled")),
            "LogGroup": log.get("CloudwatchLogGroup", ""),
            "ServerCertificate": e.get("ServerCertificateArn", ""),
            "DnsServers": join(e.get("DnsServers")),
            "SessionTimeoutHours": e.get("SessionTimeoutHours"),
            "SelfServicePortal": bool(e.get("SelfServicePortalUrl")),
            "Created": e.get("CreationTime"),
            "Tags": tags_str(e.get("Tags")),
            "_vpc": e.get("VpcId", ""),                                  # for the network diagram
            "_subnets": [n["TargetNetworkId"] for n in live if n.get("TargetNetworkId")],
        })
    return sorted(rows, key=lambda r: r["ClientVpnEndpointId"])


# ---- Route 53 Resolver --------------------------------------------------------------------------

@collector("resolver_endpoints", "Route 53 Resolver Endpoints", "ops", "route53resolver",
           actions=["route53resolver:ListResolverEndpoints", "route53resolver:ListResolverEndpointIpAddresses"])
def resolver_endpoints(ctx):
    """One row per inbound / outbound Resolver endpoint: VPC, status, IP addresses and the subnets they sit in."""
    rr = ctx.client("route53resolver")
    rows = []
    for e in paginate(rr, "list_resolver_endpoints", "ResolverEndpoints"):
        eid = e["Id"]
        ips = ctx.try_call(f"route53resolver:ListResolverEndpointIpAddresses {eid}", lambda i=eid: list(paginate(
            rr, "list_resolver_endpoint_ip_addresses", "IpAddresses", ResolverEndpointId=i)), default=None)
        subnets = sorted({a["SubnetId"] for a in ips or [] if a.get("SubnetId")})
        rows.append({
            "ResolverEndpointId": eid,
            "Name": e.get("Name", ""),
            "Direction": e.get("Direction"),
            "Status": e.get("Status"),
            "StatusMessage": (e.get("StatusMessage") or "")[:NAME_CAP],
            "VpcId": e.get("HostVPCId", ""),
            "IpAddressCount": e.get("IpAddressCount"),
            "IpAddresses": "<not readable>" if ips is None else join(a.get("Ip") or a.get("Ipv6") for a in ips),
            "Subnets": "<not readable>" if ips is None else join(subnets),
            "SecurityGroups": join(e.get("SecurityGroupIds")),
            "Protocols": join(e.get("Protocols")),
            "Created": e.get("CreationTime", ""),
            "_arn": e.get("Arn", ""),
            "_vpc": e.get("HostVPCId", ""),
            "_subnets": subnets,
        })
    return sorted(rows, key=lambda r: (str(r["Direction"]), r["ResolverEndpointId"]))


@collector("resolver_rules", "Route 53 Resolver Rules", "ops", "route53resolver",
           actions=["route53resolver:ListResolverRules", "route53resolver:ListResolverRuleAssociations"])
def resolver_rules(ctx):
    """Forwarding (and other non-system) Resolver rules: domain, targets, endpoint, who shares it and the VPCs
    it is associated with. The built-in SYSTEM rules are not listed."""
    rr = ctx.client("route53resolver")
    rules = [r for r in paginate(rr, "list_resolver_rules", "ResolverRules") if r.get("RuleType") != "SYSTEM"]
    if not rules:
        return []
    assoc = ctx.try_call("route53resolver:ListResolverRuleAssociations", lambda: list(paginate(
        rr, "list_resolver_rule_associations", "ResolverRuleAssociations")), default=None)
    vpcs = {}
    for a in assoc or []:
        vpcs.setdefault(a.get("ResolverRuleId"), []).append(a.get("VPCId"))
    rows = []
    for r in rules:
        got = sorted(v for v in vpcs.get(r["Id"], []) if v)
        rows.append({
            "ResolverRuleId": r["Id"],
            "Name": r.get("Name", ""),
            "DomainName": r.get("DomainName", ""),
            "RuleType": r.get("RuleType"),
            "Status": r.get("Status"),
            "TargetIps": join(f"{t.get('Ip') or t.get('Ipv6')}:{t.get('Port', 53)}" for t in r.get("TargetIps") or []),
            "ResolverEndpointId": r.get("ResolverEndpointId", ""),
            "OwnerId": r.get("OwnerId", ""),
            "ShareStatus": r.get("ShareStatus", ""),
            "AssociatedVpcCount": "" if assoc is None else len(got),
            "AssociatedVpcs": "<not readable>" if assoc is None else join(got),
            "Created": r.get("CreationTime", ""),
            "_arn": r.get("Arn", ""),
        })
    return sorted(rows, key=lambda r: (str(r["DomainName"]).lower(), r["ResolverRuleId"]))


# ---- AWS Transfer Family ------------------------------------------------------------------------

@collector("transfer_servers", "Transfer Family Servers", "ops", "transfer",
           actions=["transfer:ListServers", "transfer:DescribeServer"])
def transfer_servers(ctx):
    """One row per Transfer Family server: protocols, endpoint type and VPC, identity provider, security policy,
    logging and user count (DescribeServer reports it, so no ListUsers call is made)."""
    tf = ctx.client("transfer")
    rows = []
    for s in paginate(tf, "list_servers", "Servers"):
        sid = s["ServerId"]
        d = ctx.try_call(f"transfer:DescribeServer {sid}", lambda i=sid: tf.describe_server(ServerId=i).get("Server"),
                         default=None)
        known = d is not None
        d = d or s
        ep = d.get("EndpointDetails") or {}
        rows.append({
            "ServerId": sid,
            "Name": name_tag(d.get("Tags")),
            "State": d.get("State", ""),
            "Protocols": "<not readable>" if not known else join(d.get("Protocols")),
            "EndpointType": d.get("EndpointType", ""),
            "VpcId": ep.get("VpcId", ""),
            "Subnets": join(ep.get("SubnetIds")),
            "SecurityGroups": join(ep.get("SecurityGroupIds")),
            "Domain": d.get("Domain", ""),
            "IdentityProvider": d.get("IdentityProviderType", ""),
            "SecurityPolicy": d.get("SecurityPolicyName", "") if known else "",
            "LoggingRole": bool(d.get("LoggingRole")),
            "StructuredLogging": bool(d.get("StructuredLogDestinations")) if known else "",
            "Logging": bool(d.get("LoggingRole") or d.get("StructuredLogDestinations")),
            "UserCount": d.get("UserCount"),
            "Certificate": d.get("Certificate", "") if known else "",
            "Tags": tags_str(d.get("Tags")),
            "_arn": d.get("Arn") or s.get("Arn", ""),
            "_known": known,
            "_protocols": list(d.get("Protocols") or []),
            "_vpc": ep.get("VpcId", ""),
            "_subnets": list(ep.get("SubnetIds") or []),
        })
    return sorted(rows, key=lambda r: r["ServerId"])


# ---- AWS Global Accelerator ---------------------------------------------------------------------

GA_REGION = "us-west-2"        # the only region with a Global Accelerator API endpoint


def _accelerators(ctx, ga, custom):
    """Rows for standard (custom=False) or custom routing accelerators."""
    p = "custom_routing_" if custom else ""
    attrs_op = getattr(ga, "describe_custom_routing_accelerator_attributes" if custom else "describe_accelerator_attributes")
    rows = []
    for a in paginate(ga, f"list_{p}accelerators", "Accelerators"):
        arn, name = a["AcceleratorArn"], a.get("Name")
        attrs = ctx.try_call(f"globalaccelerator:DescribeAcceleratorAttributes {name}", lambda x=arn: attrs_op(
            AcceleratorArn=x).get("AcceleratorAttributes") or {}, default=None)
        listeners = ctx.try_call(f"globalaccelerator:ListListeners {name}", lambda x=arn: list(paginate(
            ga, f"list_{p}listeners", "Listeners", AcceleratorArn=x)), default=None)
        regions = None
        if listeners is not None:
            regions = set()
            for ln in listeners:
                got = ctx.try_call(f"globalaccelerator:ListEndpointGroups {name}", lambda x=ln["ListenerArn"]: list(paginate(
                    ga, f"list_{p}endpoint_groups", "EndpointGroups", ListenerArn=x)), default=None)
                if got is None:
                    regions = None
                    break
                regions.update(g.get("EndpointGroupRegion") for g in got if g.get("EndpointGroupRegion"))
        ips = [ip for s in a.get("IpSets") or [] for ip in s.get("IpAddresses") or []]
        rows.append({
            "Name": name,
            "Type": "Custom routing" if custom else "Standard",
            "Status": a.get("Status"),
            "Enabled": a.get("Enabled"),
            "IpAddressType": a.get("IpAddressType", ""),
            "StaticIps": join(ips),
            "DnsName": a.get("DnsName", ""),
            "FlowLogs": "" if attrs is None else bool(attrs.get("FlowLogsEnabled")),
            "FlowLogsBucket": (attrs or {}).get("FlowLogsS3Bucket", ""),
            "Listeners": "" if listeners is None else len(listeners),
            "Ports": "<not readable>" if listeners is None else join(
                (f"{ln.get('Protocol')} " if ln.get("Protocol") else "") + _ports(ln.get("PortRanges")) for ln in listeners),
            "EndpointRegions": "<not readable>" if regions is None else join(sorted(regions)),
            "Created": a.get("CreatedTime"),
            "_arn": arn,
        })
    return rows


@collector("global_accelerators", "Global Accelerators", "ops", "globalaccelerator", is_global=True,
           actions=["globalaccelerator:ListAccelerators", "globalaccelerator:DescribeAcceleratorAttributes",
                    "globalaccelerator:ListListeners", "globalaccelerator:ListEndpointGroups",
                    "globalaccelerator:ListCustomRoutingAccelerators",
                    "globalaccelerator:DescribeCustomRoutingAcceleratorAttributes",
                    "globalaccelerator:ListCustomRoutingListeners", "globalaccelerator:ListCustomRoutingEndpointGroups"])
def global_accelerators(ctx):
    """Standard and custom routing accelerators with their static IPs, flow logs, listeners and endpoint regions.
    Called once, in us-west-2 (the only API endpoint); not offered in GovCloud, which is skipped without an error."""
    if ctx.partition != "aws":
        ctx.note("NotInPartition", "Global Accelerator is only offered in the AWS commercial partition; skipped.",
                 severity="info")
        return []
    ga = ctx.client("globalaccelerator", GA_REGION)
    rows = _accelerators(ctx, ga, False)
    custom = ctx.try_call("globalaccelerator:ListCustomRoutingAccelerators", _accelerators, ctx, ga, True, default=[])
    return sorted(rows + custom, key=lambda r: (str(r["Name"]).lower(), r["Type"]))
