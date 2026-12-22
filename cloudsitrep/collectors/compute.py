from ..osinfo import ami_details, classify, ssm_inventory
from ..registry import collector
from ..util import join, name_tag, paginate, tag_dict, tags_str


def _stopped_since(i) -> str:
    """'User initiated (2024-01-31 10:00:00 GMT)' -> '2024-01-31' for stopped instances."""
    import re
    if (i.get("State") or {}).get("Name") != "stopped":
        return ""
    m = re.search(r"\((\d{4}-\d{2}-\d{2})", i.get("StateTransitionReason") or "")
    return m.group(1) if m else ""


def instance_ips(i: dict) -> list[dict]:
    """Every IP address an instance holds now, as [{"ip", "type"}] with type Private, Public, Elastic IP
    or IPv6. Order: the primary private IP, other private IPs (primary interface first, by DeviceIndex),
    public / Elastic IPs, then IPv6; de-duplicated. Falls back to the instance-level addresses."""
    def device_index(n):
        idx = (n.get("Attachment") or {}).get("DeviceIndex")
        return idx if isinstance(idx, int) else 999

    nics = sorted(i.get("NetworkInterfaces") or [], key=device_index)
    private = [i.get("PrivateIpAddress")]
    public: list[tuple] = []
    v6 = []
    for n in nics:
        pips = sorted(n.get("PrivateIpAddresses") or [], key=lambda p: not p.get("Primary"))
        private += [p.get("PrivateIpAddress") for p in pips] + [n.get("PrivateIpAddress")]
        assoc = [p.get("Association") or {} for p in pips] + [n.get("Association") or {}]
        for a in assoc:
            if a.get("PublicIp"):
                public.append((a["PublicIp"], a.get("IpOwnerId") not in (None, "", "amazon")))
        v6 += [a.get("Ipv6Address") for a in n.get("Ipv6Addresses") or []]
    public.append((i.get("PublicIpAddress"), False))
    out: list[dict] = []
    seen: set = set()

    def add(ip, kind):
        if ip and ip not in seen:
            seen.add(ip)
            out.append({"ip": ip, "type": kind})

    for ip in private:
        add(ip, "Private")
    for ip, elastic in public:
        add(ip, "Elastic IP" if elastic else "Public")
    for ip in v6:
        add(ip, "IPv6")
    return out


@collector("ec2_instances", "EC2 Instances", "core", "ec2",
           actions=["ec2:DescribeInstances", "ec2:DescribeImages", "ssm:DescribeInstanceInformation"])
def ec2_instances(ctx):
    ec2 = ctx.client("ec2")
    instances = [i for res in paginate(ec2, "describe_instances", "Reservations") for i in res["Instances"]]
    if not instances:
        return []
    ssm, ssm_note = ssm_inventory(ctx)
    if ssm_note:
        ctx.note(ssm_note, "ssm:DescribeInstanceInformation failed - installed OS versions fall back to AMI names")
    amis = ami_details(ec2, {i.get("ImageId") for i in instances}, ctx)
    rows = []
    for i in instances:
        ips = instance_ips(i)
        os_cols = classify(i, ssm.get(i["InstanceId"]), amis.get(i.get("ImageId")), ssm_note)
        rows.append({
            "InstanceId": i["InstanceId"],
            "Name": name_tag(i.get("Tags")),
            "State": i.get("State", {}).get("Name"),
            "InstanceType": i.get("InstanceType"),
            "Platform": i.get("PlatformDetails") or i.get("Platform", "Linux/UNIX"),
            # internal ("_" keys never reach a report): what decides whether a type change is possible / priced
            "_tenancy": i.get("Placement", {}).get("Tenancy", "default"),
            "_lifecycle": i.get("InstanceLifecycle", ""),
            "_virt": i.get("VirtualizationType", ""),
            "_root": i.get("RootDeviceType", ""),
            "_ena": i.get("EnaSupport"),
            "_imds_endpoint": (i.get("MetadataOptions") or {}).get("HttpEndpoint"),
            "_delete_on_termination": [b["Ebs"]["VolumeId"] for b in i.get("BlockDeviceMappings", [])
                                       if (b.get("Ebs") or {}).get("DeleteOnTermination")],
            **os_cols,
            "AvailabilityZone": i.get("Placement", {}).get("AvailabilityZone"),
            "VpcId": i.get("VpcId"),
            "SubnetId": i.get("SubnetId"),
            "PrivateIp": i.get("PrivateIpAddress"),
            "PublicIp": i.get("PublicIpAddress"),
            "Ipv6": join(a.get("Ipv6Address") for n in i.get("NetworkInterfaces", [])
                         for a in n.get("Ipv6Addresses", [])),
            "CurrentIps": join(x["ip"] for x in ips),
            "LastKnownIps": "",       # filled from the run history (history.apply_history)
            "_ips": ips,
            "PrivateDnsName": i.get("PrivateDnsName", ""),
            "PublicDnsName": i.get("PublicDnsName", ""),
            "MacAddress": next((n.get("MacAddress") for n in i.get("NetworkInterfaces", [])
                                if (n.get("Attachment") or {}).get("DeviceIndex") == 0),
                               (i.get("NetworkInterfaces") or [{}])[0].get("MacAddress", "")),
            "ImageId": i.get("ImageId"),
            "KeyName": i.get("KeyName"),
            "IamInstanceProfile": (i.get("IamInstanceProfile") or {}).get("Arn", "").split("/")[-1],
            "IMDSv2Required": (i.get("MetadataOptions") or {}).get("HttpTokens") == "required",
            "SecurityGroups": join(g["GroupId"] for g in i.get("SecurityGroups", [])),
            "RootVolumes": join(b["Ebs"]["VolumeId"] for b in i.get("BlockDeviceMappings", [])
                                if "Ebs" in b and b.get("DeviceName") == i.get("RootDeviceName")),
            "OtherVolumes": join(b["Ebs"]["VolumeId"] for b in i.get("BlockDeviceMappings", [])
                                 if "Ebs" in b and b.get("DeviceName") != i.get("RootDeviceName")),
            "LaunchTime": i.get("LaunchTime"),
            "StoppedSince": _stopped_since(i),
            "Tags": tags_str(i.get("Tags")),
            "_tags": tag_dict(i.get("Tags")),
        })
    return rows


@collector("ebs_volumes", "EBS Volumes", "core", "ec2", actions=["ec2:DescribeVolumes"])
def ebs_volumes(ctx):
    rows = []
    for v in paginate(ctx.client("ec2"), "describe_volumes", "Volumes"):
        rows.append({
            "VolumeId": v["VolumeId"],
            "Name": name_tag(v.get("Tags")),
            "SizeGiB": v.get("Size"),
            "VolumeType": v.get("VolumeType"),
            "Iops": v.get("Iops"),
            "State": v.get("State"),
            "Encrypted": v.get("Encrypted"),
            "KmsKeyId": v.get("KmsKeyId", ""),
            "AttachedTo": join(a.get("InstanceId") for a in v.get("Attachments", [])),
            "AvailabilityZone": v.get("AvailabilityZone"),
            "CreateTime": v.get("CreateTime"),
            "Tags": tags_str(v.get("Tags")),
        })
    return rows


@collector("ebs_snapshots", "EBS Snapshots (owned)", "core", "ec2", actions=["ec2:DescribeSnapshots"])
def ebs_snapshots(ctx):
    rows = []
    for s in paginate(ctx.client("ec2"), "describe_snapshots", "Snapshots", OwnerIds=["self"]):
        rows.append({
            "SnapshotId": s["SnapshotId"],
            "Name": name_tag(s.get("Tags")),
            "VolumeId": s.get("VolumeId"),
            "SizeGiB": s.get("VolumeSize"),
            "Encrypted": s.get("Encrypted"),
            "State": s.get("State"),
            "StartTime": s.get("StartTime"),
            "Description": s.get("Description"),
            "Tags": tags_str(s.get("Tags")),
        })
    return rows


@collector("lambda_functions", "Lambda Functions", "stack", "lambda",
           actions=["lambda:ListFunctions", "lambda:ListFunctionUrlConfigs"])
def lambda_functions(ctx):
    lam = ctx.client("lambda")
    # Function URLs are not available in AWS GovCloud (US) (GovCloud User Guide, "AWS Lambda in AWS
    # GovCloud (US)"): the call fails there with AccessDeniedException, so it isn't made.
    urls_offered = ctx.partition != "aws-us-gov"
    rows = []
    for f in paginate(lam, "list_functions", "Functions"):
        vpc = f.get("VpcConfig") or {}
        if urls_offered:
            urls = ctx.try_call(f"lambda:ListFunctionUrlConfigs {f['FunctionName']}",
                                lambda: list(paginate(lam, "list_function_url_configs", "FunctionUrlConfigs",
                                                      FunctionName=f["FunctionName"])), default=None)
            url_auth = "<not readable>" if urls is None else ", ".join(sorted({u.get("AuthType", "") for u in urls}))
        else:
            url_auth = "Not offered in GovCloud"
        rows.append({
            "FunctionName": f["FunctionName"],
            "Runtime": f.get("Runtime", f.get("PackageType")),
            "Architectures": join(f.get("Architectures", [])),
            "MemoryMB": f.get("MemorySize"),
            "TimeoutSec": f.get("Timeout"),
            "CodeSizeBytes": f.get("CodeSize"),
            "Role": f.get("Role"),
            "VpcId": vpc.get("VpcId", ""),
            "Subnets": join(vpc.get("SubnetIds", [])),
            "KmsKeyArn": f.get("KMSKeyArn", ""),
            "TracingMode": (f.get("TracingConfig") or {}).get("Mode"),
            "FunctionUrlAuth": url_auth,   # NONE = public URL, no authentication
            "LastModified": f.get("LastModified"),
            "Description": f.get("Description"),
            "_arn": f.get("FunctionArn", ""),
        })
    return rows
