"""End-user computing and identity collectors: WorkSpaces, AppStream 2.0 and Directory Service.

Read-only metadata. None of these has an agent to patch through SSM, so the sheets show what
patching and housekeeping need to know: operating system, image age, last user connection, state.
Regions where boto3 has no endpoint for the service (some GovCloud and opt-in regions) are skipped by
the runner before a call is made, so a missing service is never an error.
"""
from ..osinfo import support_status
from ..registry import collector
from ..util import days_since, join, paginate

# WorkSpaces OperatingSystemName -> the names os_support.csv and the OS Summary use
WORKSPACE_OS = {
    "WINDOWS_7": "Windows 7", "WINDOWS_10": "Windows 10", "WINDOWS_11": "Windows 11",
    "WINDOWS_SERVER_2016": "Windows Server 2016", "WINDOWS_SERVER_2019": "Windows Server 2019",
    "WINDOWS_SERVER_2022": "Windows Server 2022", "WINDOWS_SERVER_2025": "Windows Server 2025",
    "AMAZON_LINUX_2": "Amazon Linux 2", "UBUNTU_18_04": "Ubuntu 18.04", "UBUNTU_20_04": "Ubuntu 20.04",
    "UBUNTU_22_04": "Ubuntu 22.04", "UBUNTU_24_04": "Ubuntu 24.04", "UBUNTU_26_04": "Ubuntu 26.04",
    "RHEL_8": "RHEL 8", "RHEL_9": "RHEL 9", "RHEL_10": "RHEL 10",
    "ROCKY_8": "Rocky Linux 8", "ROCKY_9": "Rocky Linux 9", "ROCKY_10": "Rocky Linux 10",
}
BATCH = 25   # WorkSpaces and AppStream accept at most 25 ids / names / ARNs per call


def _chunks(items, n=BATCH):
    items = sorted({i for i in items if i})
    for i in range(0, len(items), n):
        yield items[i:i + n]


# ---- WorkSpaces ---------------------------------------------------------------------------------

@collector("workspaces", "WorkSpaces", "ops", "workspaces",
           actions=["workspaces:DescribeWorkspaces", "workspaces:DescribeWorkspacesConnectionStatus",
                    "workspaces:DescribeWorkspaceBundles", "workspaces:DescribeWorkspaceDirectories"])
def workspaces(ctx):
    ws = ctx.client("workspaces")
    items = list(paginate(ws, "describe_workspaces", "Workspaces"))
    if not items:
        return []
    ids = [w["WorkspaceId"] for w in items]
    conn = {}
    for chunk in _chunks(ids):    # the last time a user connected tells whether a desktop is still used
        got = ctx.try_call("workspaces:DescribeWorkspacesConnectionStatus", lambda c=chunk: list(paginate(
            ws, "describe_workspaces_connection_status", "WorkspacesConnectionStatus", WorkspaceIds=c)), default=None)
        if got is None:
            conn = None
            break
        conn.update({c["WorkspaceId"]: c for c in got})
    bundles = {}
    for chunk in _chunks(w.get("BundleId") for w in items):
        for b in ctx.try_call("workspaces:DescribeWorkspaceBundles", lambda c=chunk: list(paginate(
                ws, "describe_workspace_bundles", "Bundles", BundleIds=c)), default=[]):
            bundles[b["BundleId"]] = b
    dirs = {d["DirectoryId"]: d for d in ctx.try_call("workspaces:DescribeWorkspaceDirectories", lambda: list(
        paginate(ws, "describe_workspace_directories", "Directories")), default=[])}
    rows = []
    for w in items:
        p = w.get("WorkspaceProperties") or {}
        c = (conn or {}).get(w["WorkspaceId"], {})
        b = bundles.get(w.get("BundleId"), {})
        d = dirs.get(w.get("DirectoryId"), {})
        os_name = WORKSPACE_OS.get(p.get("OperatingSystemName"), p.get("OperatingSystemName") or "")
        last = c.get("LastKnownUserConnectionTimestamp")
        rows.append({
            "WorkspaceId": w["WorkspaceId"],
            "UserName": w.get("UserName") or w.get("WorkspaceName", ""),
            "ComputerName": w.get("ComputerName", ""),
            "State": w.get("State"),
            "BundleId": w.get("BundleId", ""),
            "Bundle": b.get("Name", ""),
            "OS": os_name,
            "OSSupport": support_status(os_name) if os_name else "",
            "RunningMode": p.get("RunningMode"),
            "ComputeType": p.get("ComputeTypeName") or (b.get("ComputeType") or {}).get("Name", ""),
            "RootVolumeGiB": p.get("RootVolumeSizeGib"),
            "UserVolumeGiB": p.get("UserVolumeSizeGib"),
            "RootVolumeEncrypted": w.get("RootVolumeEncryptionEnabled"),
            "UserVolumeEncrypted": w.get("UserVolumeEncryptionEnabled"),
            "DirectoryId": w.get("DirectoryId", ""),
            "DirectoryName": d.get("DirectoryName", ""),
            "DirectoryRegistration": d.get("State", ""),
            "SubnetId": w.get("SubnetId", ""),
            "IpAddress": w.get("IpAddress", ""),
            "ConnectionState": "<not readable>" if conn is None else c.get("ConnectionState", ""),
            "LastUserConnection": last,
            "DaysSinceUserConnection": days_since(last),
            "ErrorCode": w.get("ErrorCode", ""),
            "ErrorMessage": w.get("ErrorMessage", ""),
            "_subnets": [w["SubnetId"]] if w.get("SubnetId") else [],   # for the network diagram later
        })
    return sorted(rows, key=lambda r: (str(r["UserName"]).lower(), r["WorkspaceId"]))


# ---- AppStream 2.0 ------------------------------------------------------------------------------

def _agent_current(v):
    return None if v in (None, "") else str(v).upper() == "TRUE"


@collector("appstream", "AppStream 2.0", "ops", "appstream",
           actions=["appstream:DescribeFleets", "appstream:DescribeImageBuilders", "appstream:DescribeImages"])
def appstream(ctx):
    """One row per fleet and per image builder. The image behind each is looked up by ARN (never the whole
    public image list) so the row shows its platform and how old the base image is: that is the patch level."""
    aps = ctx.client("appstream")
    fleets = list(paginate(aps, "describe_fleets", "Fleets"))
    builders = list(paginate(aps, "describe_image_builders", "ImageBuilders"))
    arns = [x.get("ImageArn") for x in fleets + builders]
    images = {}
    for chunk in _chunks(arns):
        for img in ctx.try_call("appstream:DescribeImages", lambda c=chunk: list(paginate(
                aps, "describe_images", "Images", Arns=c)), default=[]):
            images[img.get("Arn")] = img
    rows = []
    for kind, items in (("Fleet", fleets), ("Image builder", builders)):
        for x in items:
            img = images.get(x.get("ImageArn")) or {}
            # a private image keeps the release date of the public base image it was built from
            base = img.get("PublicBaseImageReleasedDate") or img.get("CreatedTime")
            vpc = x.get("VpcConfig") or {}
            rows.append({
                "Kind": kind,
                "Name": x["Name"],
                "State": x.get("State"),
                "FleetType": x.get("FleetType", "") if kind == "Fleet" else "",
                "InstanceType": x.get("InstanceType", ""),
                "Platform": x.get("Platform") or img.get("Platform", ""),
                "ImageName": x.get("ImageName") or img.get("Name", ""),
                "ImageCreated": img.get("CreatedTime"),
                "BaseImageReleased": img.get("PublicBaseImageReleasedDate"),
                "ImageAgeDays": days_since(base),
                "AgentVersion": x.get("AppstreamAgentVersion") or img.get("AppstreamAgentVersion", ""),
                "AgentLatest": _agent_current(x.get("LatestAppstreamAgentVersion") or img.get("LatestAppstreamAgentVersion")),
                "MaxUserDurationHours": round(x["MaxUserDurationInSeconds"] / 3600, 1)
                if x.get("MaxUserDurationInSeconds") else "",
                "DesiredInstances": (x.get("ComputeCapacityStatus") or {}).get("Desired", ""),
                "InternetAccess": x.get("EnableDefaultInternetAccess"),
                "Subnets": join(vpc.get("SubnetIds", [])),
                "SecurityGroups": join(vpc.get("SecurityGroupIds", [])),
                "Errors": join((e.get("ErrorCode") or "") for e in (x.get("FleetErrors") or x.get("ImageBuilderErrors") or [])),
                "ImageFound": bool(img),
                "_subnets": list(vpc.get("SubnetIds", [])),
            })
    return rows


# ---- Directory Service --------------------------------------------------------------------------

@collector("ds", "Directory Service", "ops", "ds",
           actions=["ds:DescribeDirectories", "ds:DescribeDomainControllers"])
def ds_directories(ctx):
    ds = ctx.client("ds")
    rows = []
    for d in paginate(ds, "describe_directories", "DirectoryDescriptions"):
        net = d.get("VpcSettings") or d.get("ConnectSettings") or {}   # AD Connector keeps it in ConnectSettings
        dcs = None
        if d.get("Type") == "MicrosoftAD":     # shared directories are managed in the owner account
            dcs = ctx.try_call(f"ds:DescribeDomainControllers {d['DirectoryId']}", lambda i=d["DirectoryId"]: list(
                paginate(ds, "describe_domain_controllers", "DomainControllers", DirectoryId=i)), default=None)
        rows.append({
            "DirectoryId": d["DirectoryId"],
            "Name": d.get("Name"),
            "ShortName": d.get("ShortName", ""),
            "Type": d.get("Type"),
            "Edition": d.get("Edition", ""),
            "Size": d.get("Size", ""),
            "Stage": d.get("Stage"),
            "StageReason": d.get("StageReason", ""),
            "StageLastUpdated": d.get("StageLastUpdatedDateTime"),
            "OsVersion": d.get("OsVersion", ""),
            "VpcId": net.get("VpcId", ""),
            "SubnetIds": join(net.get("SubnetIds", [])),
            "AvailabilityZones": join(net.get("AvailabilityZones", [])),
            "DnsIpAddrs": join(d.get("DnsIpAddrs", [])),
            "SsoEnabled": d.get("SsoEnabled"),
            "DesiredControllers": d.get("DesiredNumberOfDomainControllers", ""),
            "DomainControllers": "" if dcs is None else len(dcs),
            "ControllersActive": "" if dcs is None else sum(c.get("Status") == "Active" for c in dcs),
            "ShareStatus": d.get("ShareStatus", ""),
            "LaunchTime": d.get("LaunchTime"),
            "_subnets": list(net.get("SubnetIds", [])),
        })
    return rows
