"""Messaging, streaming and analytics collectors: Amazon MQ, MSK, EMR, SageMaker notebook instances, Redshift.

Read-only metadata, with the versions that reach end of support in front: an MQ engine version or MSK Kafka
version AWS no longer offers, an EMR release label, a SageMaker notebook platform identifier. Regions where
boto3 has no endpoint for a service (some GovCloud and opt-in regions) are skipped by the runner before a call
is made, so a missing service is never an error.
"""
from ..registry import collector
from ..util import days_since, join, paginate, tags_str


def _release(label) -> tuple:
    """(5, 36) from 'emr-5.36.2'; () when the label is not in that form."""
    try:
        return tuple(int(p) for p in str(label).replace("emr-", "").split(".")[:2])
    except ValueError:
        return ()


def _has_auto_termination(label) -> bool:
    """EMR auto-termination policies need release 5.30.0+ or 6.1.0+ (not 5.29 or older, not 6.0.x)."""
    rel = _release(label)
    return len(rel) == 2 and (rel >= (6, 1) or (5, 30) <= rel < (6, 0))


def _minor(version) -> str:
    return ".".join(str(version).split(".")[:2])


# ---- Amazon MQ ----------------------------------------------------------------------------------

def _mq_supported(version, listed) -> bool:
    """A broker version is supported when DescribeBrokerEngineTypes lists it, or lists its major.minor
    (RabbitMQ is created as '3.13', ActiveMQ 5.18+ as '5.18'; older ActiveMQ lists patch versions)."""
    v = str(version or "")
    return v in listed or _minor(v) in listed or any(x.startswith(_minor(v) + ".") for x in listed)


@collector("mq_brokers", "Amazon MQ Brokers", "ops", "mq",
           actions=["mq:ListBrokers", "mq:DescribeBroker", "mq:DescribeBrokerEngineTypes"])
def mq_brokers(ctx):
    mq = ctx.client("mq")
    brokers = list(paginate(mq, "list_brokers", "BrokerSummaries"))
    if not brokers:
        return []
    listed = {}      # engine type -> engine versions Amazon MQ currently lets you create in this region
    for t in ctx.try_call("mq:DescribeBrokerEngineTypes", lambda: list(paginate(
            mq, "describe_broker_engine_types", "BrokerEngineTypes")), default=[]):
        listed.setdefault(t.get("EngineType"), set()).update(v.get("Name") for v in t.get("EngineVersions", []))
    rows = []
    for s in brokers:
        d = ctx.try_call(f"mq:DescribeBroker {s.get('BrokerName')}", lambda i=s["BrokerId"]: mq.describe_broker(
            BrokerId=i), default=None) or s
        eng, ver = d.get("EngineType"), d.get("EngineVersion", "")
        known = listed.get(eng)
        rows.append({
            "BrokerName": d.get("BrokerName"),
            "BrokerId": d.get("BrokerId"),
            "Engine": eng,
            "EngineVersion": ver,
            "PendingEngineVersion": d.get("PendingEngineVersion", ""),
            "EngineSupported": (_mq_supported(ver, known) if known and ver else ""),   # "" = list unreadable or empty
            "AutoMinorVersionUpgrade": d.get("AutoMinorVersionUpgrade"),
            "DeploymentMode": d.get("DeploymentMode"),
            "HostInstanceType": d.get("HostInstanceType"),
            "State": d.get("BrokerState"),
            "PubliclyAccessible": d.get("PubliclyAccessible"),
            "MaintenanceWindow": ((d.get("MaintenanceWindowStartTime") or {}).get("DayOfWeek", "") + " "
                                  + (d.get("MaintenanceWindowStartTime") or {}).get("TimeOfDay", "")).strip(),
            "StorageType": d.get("StorageType", ""),
            "Created": d.get("Created"),
            "Tags": tags_str(d.get("Tags")),
            "_subnets": list(d.get("SubnetIds", [])),
            "_security_groups": list(d.get("SecurityGroups", [])),
            "_arn": d.get("BrokerArn", ""),
        })
    return sorted(rows, key=lambda r: str(r["BrokerName"]).lower())


# ---- Amazon MSK ---------------------------------------------------------------------------------

@collector("msk_clusters", "MSK Clusters", "ops", "kafka",
           actions=["kafka:ListClustersV2", "kafka:ListKafkaVersions"])
def msk_clusters(ctx):
    kc = ctx.client("kafka")
    clusters = list(paginate(kc, "list_clusters_v2", "ClusterInfoList"))
    if not clusters:
        return []
    status = {v.get("Version"): v.get("Status") for v in ctx.try_call("kafka:ListKafkaVersions", lambda: list(
        paginate(kc, "list_kafka_versions", "KafkaVersions")), default=[])}
    rows = []
    for c in clusters:
        p, sv = c.get("Provisioned") or {}, c.get("Serverless") or {}
        grp = p.get("BrokerNodeGroupInfo") or {}
        enc = p.get("EncryptionInfo") or {}
        transit = enc.get("EncryptionInTransit") or {}
        ver = (p.get("CurrentBrokerSoftwareInfo") or {}).get("KafkaVersion", "")
        serverless_vpc = (sv.get("VpcConfigs") or [{}])[0]
        rows.append({
            "ClusterName": c.get("ClusterName"),
            "Type": c.get("ClusterType"),
            "State": c.get("State"),
            "KafkaVersion": ver or ("serverless" if sv else ""),
            "VersionStatus": status.get(ver, "") if ver else "",       # ACTIVE / DEPRECATED, from ListKafkaVersions
            "Brokers": p.get("NumberOfBrokerNodes", ""),
            "InstanceType": grp.get("InstanceType", ""),
            "StorageMode": p.get("StorageMode", ""),
            "EnhancedMonitoring": p.get("EnhancedMonitoring", ""),
            "ClientBrokerEncryption": transit.get("ClientBroker", "TLS" if sv else ""),
            "InClusterEncryption": transit.get("InCluster", True if sv else ""),
            "EncryptionAtRestKey": (enc.get("EncryptionAtRest") or {}).get("DataVolumeKMSKeyId", "")
            or ("service-managed key" if p or sv else ""),
            "Created": c.get("CreationTime"),
            "Tags": tags_str(c.get("Tags")),
            "_subnets": list(grp.get("ClientSubnets") or serverless_vpc.get("SubnetIds") or []),
            "_security_groups": list(grp.get("SecurityGroups") or serverless_vpc.get("SecurityGroupIds") or []),
            "_arn": c.get("ClusterArn", ""),
        })
    return sorted(rows, key=lambda r: str(r["ClusterName"]).lower())


# ---- Amazon EMR ---------------------------------------------------------------------------------

@collector("emr_clusters", "EMR Clusters", "ops", "emr",
           actions=["elasticmapreduce:ListClusters", "elasticmapreduce:DescribeCluster",
                    "elasticmapreduce:ListInstanceGroups", "elasticmapreduce:ListInstanceFleets",
                    "elasticmapreduce:GetAutoTerminationPolicy"])
def emr_clusters(ctx):
    emr = ctx.client("emr")
    rows = []
    for s in paginate(emr, "list_clusters", "Clusters",
                      ClusterStates=["STARTING", "BOOTSTRAPPING", "RUNNING", "WAITING"]):
        d = ctx.try_call(f"emr:DescribeCluster {s.get('Id')}", lambda i=s["Id"]: emr.describe_cluster(
            ClusterId=i)["Cluster"], default=None) or s
        cid, label = d["Id"], d.get("ReleaseLabel", "")
        fleets = d.get("InstanceCollectionType") == "INSTANCE_FLEET"
        parts = ctx.try_call(f"emr:ListInstance{'Fleets' if fleets else 'Groups'} {cid}", lambda c=cid: list(paginate(
            emr, "list_instance_fleets" if fleets else "list_instance_groups",
            "InstanceFleets" if fleets else "InstanceGroups", ClusterId=c)), default=None)
        if parts is None:
            count, types = "", ""
        elif fleets:
            count = sum((x.get("ProvisionedOnDemandCapacity") or 0) + (x.get("ProvisionedSpotCapacity") or 0) for x in parts)
            types = join(sorted({t.get("InstanceType") for x in parts for t in x.get("InstanceTypeSpecifications", [])}))
        else:
            count = sum(x.get("RunningInstanceCount") or 0 for x in parts)
            types = join(sorted({x.get("InstanceType") for x in parts}))
        if not _has_auto_termination(label):
            policy = "n/a (release)"
        else:        # idle timeout in seconds, or "none" when the cluster has no policy
            got = ctx.try_call(f"emr:GetAutoTerminationPolicy {cid}", lambda c=cid: emr.get_auto_termination_policy(
                ClusterId=c), default=None)
            policy = "<not readable>" if got is None else (got.get("AutoTerminationPolicy") or {}).get("IdleTimeout", "none")
        tl = (d.get("Status") or {}).get("Timeline") or {}
        up = days_since(tl.get("CreationDateTime"))
        net = d.get("Ec2InstanceAttributes") or {}
        rows.append({
            "ClusterId": cid,
            "Name": d.get("Name"),
            "State": (d.get("Status") or {}).get("State"),
            "ReleaseLabel": label,
            "Applications": join(f"{a.get('Name')} {a.get('Version', '')}".strip() for a in d.get("Applications", [])),
            "InstanceCollection": "fleets" if fleets else "groups",
            "Instances": count,
            "InstanceTypes": types,
            "AutoTerminate": d.get("AutoTerminate"),                  # after its steps finish
            "IdleTimeoutSeconds": policy,
            "TerminationProtected": d.get("TerminationProtected"),
            "SecurityConfiguration": d.get("SecurityConfiguration", ""),
            "Created": tl.get("CreationDateTime"),
            "DaysRunning": up,
            "NormalizedInstanceHours": d.get("NormalizedInstanceHours"),
            "Tags": tags_str(d.get("Tags")),
            "_subnets": [net["Ec2SubnetId"]] if net.get("Ec2SubnetId") else [],
            "_arn": d.get("ClusterArn", ""),
        })
    return sorted(rows, key=lambda r: (str(r["Name"]).lower(), r["ClusterId"]))


# ---- SageMaker notebook instances ----------------------------------------------------------------

@collector("sagemaker_notebooks", "SageMaker Notebook Instances", "ops", "sagemaker",
           actions=["sagemaker:ListNotebookInstances", "sagemaker:DescribeNotebookInstance"])
def sagemaker_notebooks(ctx):
    sm = ctx.client("sagemaker")
    rows = []
    for s in paginate(sm, "list_notebook_instances", "NotebookInstances"):
        name = s["NotebookInstanceName"]
        d = ctx.try_call(f"sagemaker:DescribeNotebookInstance {name}", lambda n=name: sm.describe_notebook_instance(
            NotebookInstanceName=n), default=None) or s
        rows.append({
            "NotebookName": name,
            "State": d.get("NotebookInstanceStatus"),
            "InstanceType": d.get("InstanceType"),
            "PlatformIdentifier": d.get("PlatformIdentifier", "<not readable>" if d is s else ""),
            "DirectInternetAccess": d.get("DirectInternetAccess", ""),
            "RootAccess": d.get("RootAccess", ""),
            "KmsKey": d.get("KmsKeyId") or ("" if d is s else "none"),
            "VolumeGiB": d.get("VolumeSizeInGB", ""),
            "LifecycleConfig": d.get("NotebookInstanceLifecycleConfigName", ""),
            "Created": d.get("CreationTime"),
            "LastModified": d.get("LastModifiedTime"),
            "DaysSinceModified": days_since(d.get("LastModifiedTime")),
            "FailureReason": d.get("FailureReason", ""),
            "_subnets": [d["SubnetId"]] if d.get("SubnetId") else [],
            "_security_groups": list(d.get("SecurityGroups", [])),
            "_arn": d.get("NotebookInstanceArn", ""),
        })
    return sorted(rows, key=lambda r: r["NotebookName"].lower())


# ---- Redshift -----------------------------------------------------------------------------------

@collector("redshift_clusters", "Redshift Clusters", "ops", "redshift",
           actions=["redshift:DescribeClusters", "redshift:DescribeClusterSubnetGroups"])
def redshift_clusters(ctx):
    rows = []
    client = ctx.client("redshift")
    clusters = list(paginate(client, "describe_clusters", "Clusters"))
    groups = {}     # subnet group name -> subnet ids, for the network diagram; only read when there are clusters
    if any(c.get("ClusterSubnetGroupName") for c in clusters):
        for g in ctx.try_call("cluster subnet groups",
                              lambda: list(paginate(client, "describe_cluster_subnet_groups", "ClusterSubnetGroups")),
                              default=[]):
            groups[g.get("ClusterSubnetGroupName")] = [s["SubnetIdentifier"] for s in g.get("Subnets", [])
                                                       if s.get("SubnetIdentifier")]
    for c in clusters:
        pend = {k: v for k, v in (c.get("PendingModifiedValues") or {}).items() if v not in (None, "") and k != "MasterUserPassword"}
        rows.append({
            "ClusterIdentifier": c["ClusterIdentifier"],
            "State": c.get("ClusterStatus"),
            "Availability": c.get("ClusterAvailabilityStatus", ""),
            "NodeType": c.get("NodeType"),
            "Nodes": c.get("NumberOfNodes"),
            "ClusterVersion": c.get("ClusterVersion", ""),
            "MaintenanceTrack": c.get("MaintenanceTrackName", ""),
            "AllowVersionUpgrade": c.get("AllowVersionUpgrade"),
            "MaintenanceWindow": c.get("PreferredMaintenanceWindow", ""),
            "PendingChanges": join(f"{k}={v}" for k, v in sorted(pend.items())),
            "Encrypted": c.get("Encrypted"),
            "KmsKey": c.get("KmsKeyId", ""),
            "PubliclyAccessible": c.get("PubliclyAccessible"),
            "EnhancedVpcRouting": c.get("EnhancedVpcRouting"),
            "SnapshotRetentionDays": c.get("AutomatedSnapshotRetentionPeriod"),     # 0 = automated snapshots off
            "Created": c.get("ClusterCreateTime"),
            "Tags": tags_str(c.get("Tags")),
            "_vpc": c.get("VpcId", ""),
            "_subnet_group": c.get("ClusterSubnetGroupName", ""),
            "_subnets": groups.get(c.get("ClusterSubnetGroupName"), []),
            "_security_groups": [g.get("VpcSecurityGroupId") for g in c.get("VpcSecurityGroups", [])],
        })
    return sorted(rows, key=lambda r: r["ClusterIdentifier"])
