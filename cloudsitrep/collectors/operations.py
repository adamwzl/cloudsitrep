"""IT-operations collectors: the services an operations team runs day to day.

Everything here is read-only metadata. Secrets Manager rows carry names and rotation dates only,
never secret values (no GetSecretValue permission is requested).
"""
import json

from botocore.exceptions import ClientError

from ..registry import collector
from ..util import days_since, error_code, join, name_tag, paginate, tags_str


# ---- networking add-ons -------------------------------------------------------------------------

@collector("nat_gateways", "NAT Gateways", "ops", "ec2", actions=["ec2:DescribeNatGateways"])
def nat_gateways(ctx):
    return [{
        "NatGatewayId": n["NatGatewayId"],
        "Name": name_tag(n.get("Tags")),
        "State": n.get("State"),
        "ConnectivityType": n.get("ConnectivityType", "public"),
        "VpcId": n.get("VpcId"),
        "SubnetId": n.get("SubnetId"),
        "PublicIp": join(a.get("PublicIp") for a in n.get("NatGatewayAddresses", [])),
        "PrivateIp": join(a.get("PrivateIp") for a in n.get("NatGatewayAddresses", [])),
        "CreateTime": n.get("CreateTime"),
        "Tags": tags_str(n.get("Tags")),
    } for n in paginate(ctx.client("ec2"), "describe_nat_gateways", "NatGateways")
        if n.get("State") not in ("deleted",)]


@collector("vpc_endpoints", "VPC Endpoints", "ops", "ec2", actions=["ec2:DescribeVpcEndpoints"])
def vpc_endpoints(ctx):
    return [{
        "VpcEndpointId": e["VpcEndpointId"],
        "ServiceName": e.get("ServiceName"),
        "Type": e.get("VpcEndpointType"),
        "State": e.get("State"),
        "VpcId": e.get("VpcId"),
        "PrivateDnsEnabled": e.get("PrivateDnsEnabled"),
        "Subnets": join(e.get("SubnetIds", [])),
        "PolicyRestricted": '"*"' not in str(e.get("PolicyDocument", "")).replace(" ", "")
        if e.get("PolicyDocument") else False,
        "CreationTimestamp": e.get("CreationTimestamp"),
        "Tags": tags_str(e.get("Tags")),
    } for e in paginate(ctx.client("ec2"), "describe_vpc_endpoints", "VpcEndpoints")]


@collector("transit_gateways", "Transit Gateways", "ops", "ec2",
           actions=["ec2:DescribeTransitGateways", "ec2:DescribeTransitGatewayAttachments"])
def transit_gateways(ctx):
    ec2 = ctx.client("ec2")
    attachments = ctx.try_call("ec2:DescribeTransitGatewayAttachments",
                               lambda: list(paginate(ec2, "describe_transit_gateway_attachments",
                                                     "TransitGatewayAttachments")), default=None)
    rows = []
    for t in paginate(ec2, "describe_transit_gateways", "TransitGateways"):
        if t.get("State") == "deleted":
            continue
        mine = None if attachments is None else [a for a in attachments
                                                 if a.get("TransitGatewayId") == t["TransitGatewayId"]
                                                 and a.get("State") != "deleted"]
        rows.append({
            "TransitGatewayId": t["TransitGatewayId"],
            "Name": name_tag(t.get("Tags")),
            "State": t.get("State"),
            "OwnerId": t.get("OwnerId"),
            "AmazonSideAsn": (t.get("Options") or {}).get("AmazonSideAsn"),
            "Attachments": "<not readable>" if mine is None else len(mine),
            "AttachedResources": "" if mine is None else join(
                f"{a.get('ResourceType')}:{a.get('ResourceId')}" for a in mine),
            "Tags": tags_str(t.get("Tags")),
        })
    return rows


@collector("elastic_ips", "Elastic IPs", "ops", "ec2", actions=["ec2:DescribeAddresses"])
def elastic_ips(ctx):
    return [{
        "PublicIp": a.get("PublicIp"),
        "AllocationId": a.get("AllocationId"),
        "Name": name_tag(a.get("Tags")),
        "Associated": bool(a.get("AssociationId")),
        "InstanceId": a.get("InstanceId", ""),
        "NetworkInterfaceId": a.get("NetworkInterfaceId", ""),
        "PrivateIp": a.get("PrivateIpAddress", ""),
        "Domain": a.get("Domain"),
        "Tags": tags_str(a.get("Tags")),
    } for a in ctx.client("ec2").describe_addresses().get("Addresses", [])]


# ---- compute & containers -----------------------------------------------------------------------

@collector("autoscaling_groups", "Auto Scaling Groups", "ops", "autoscaling",
           actions=["autoscaling:DescribeAutoScalingGroups"])
def autoscaling_groups(ctx):
    rows = []
    for g in paginate(ctx.client("autoscaling"), "describe_auto_scaling_groups", "AutoScalingGroups"):
        inst = g.get("Instances", [])
        lt = g.get("LaunchTemplate") or (g.get("MixedInstancesPolicy") or {}).get(
            "LaunchTemplate", {}).get("LaunchTemplateSpecification") or {}
        rows.append({
            "AutoScalingGroupName": g["AutoScalingGroupName"],
            "Min": g.get("MinSize"), "Desired": g.get("DesiredCapacity"), "Max": g.get("MaxSize"),
            "InService": sum(i.get("LifecycleState") == "InService" for i in inst),
            "Unhealthy": sum(i.get("HealthStatus") != "Healthy" for i in inst),
            "HealthCheckType": g.get("HealthCheckType"),
            "LaunchTemplate": lt.get("LaunchTemplateName") or g.get("LaunchConfigurationName", ""),
            "UsesLaunchConfiguration": bool(g.get("LaunchConfigurationName")),
            "AvailabilityZones": join(g.get("AvailabilityZones", [])),
            "TargetGroups": len(g.get("TargetGroupARNs", [])),
            "Tags": tags_str(g.get("Tags")),
        })
    return rows


@collector("ecs_clusters", "ECS Clusters", "ops", "ecs",
           actions=["ecs:ListClusters", "ecs:DescribeClusters"])
def ecs_clusters(ctx):
    ecs = ctx.client("ecs")
    arns = list(paginate(ecs, "list_clusters", "clusterArns"))
    rows = []
    for i in range(0, len(arns), 100):
        resp = ctx.try_call(f"ecs:DescribeClusters ({len(arns[i:i + 100])} clusters)", ecs.describe_clusters,
                            clusters=arns[i:i + 100], default={})
        for f in resp.get("failures") or []:
            reason = f.get("reason") or "Failure"    # MISSING: deleted since it was listed
            ctx.note(reason, f"ecs:DescribeClusters {f.get('arn', '')}: {reason} {f.get('detail', '')}".strip(),
                     severity="info" if reason == "MISSING" else "partial")
        for c in resp.get("clusters", []):
            rows.append({
                "ClusterName": c.get("clusterName"),
                "Status": c.get("status"),
                "ActiveServices": c.get("activeServicesCount"),
                "RunningTasks": c.get("runningTasksCount"),
                "PendingTasks": c.get("pendingTasksCount"),
                "ContainerInstances": c.get("registeredContainerInstancesCount"),
                "CapacityProviders": join(c.get("capacityProviders", [])),
                "ClusterArn": c.get("clusterArn"),
            })
    return rows


@collector("ecr_repositories", "ECR Repositories", "ops", "ecr", actions=["ecr:DescribeRepositories"])
def ecr_repositories(ctx):
    return [{
        "RepositoryName": r["repositoryName"],
        "ScanOnPush": (r.get("imageScanningConfiguration") or {}).get("scanOnPush"),
        "TagMutability": r.get("imageTagMutability"),
        "Encryption": (r.get("encryptionConfiguration") or {}).get("encryptionType"),
        "CreatedAt": r.get("createdAt"),
        "RepositoryUri": r.get("repositoryUri"),
    } for r in paginate(ctx.client("ecr"), "describe_repositories", "repositories")]


# ---- data & messaging ---------------------------------------------------------------------------

@collector("dynamodb_tables", "DynamoDB Tables", "ops", "dynamodb",
           actions=["dynamodb:ListTables", "dynamodb:DescribeTable", "dynamodb:DescribeContinuousBackups"])
def dynamodb_tables(ctx):
    ddb = ctx.client("dynamodb")
    rows = []
    for name in paginate(ddb, "list_tables", "TableNames"):
        t = ctx.try_call(f"dynamodb:DescribeTable {name}", ddb.describe_table, TableName=name,
                         default={}).get("Table", {})
        cb = ctx.try_call(f"dynamodb:DescribeContinuousBackups {name}", ddb.describe_continuous_backups,
                          TableName=name, default=None)
        pitr = "<not readable>" if cb is None else (cb.get("ContinuousBackupsDescription", {})
                                                    .get("PointInTimeRecoveryDescription", {})
                                                    .get("PointInTimeRecoveryStatus") == "ENABLED")
        rows.append({
            "TableName": name,
            "Status": t.get("TableStatus"),
            "BillingMode": (t.get("BillingModeSummary") or {}).get("BillingMode", "PROVISIONED" if t else ""),
            "ItemCount": t.get("ItemCount"),
            "SizeBytes": t.get("TableSizeBytes"),
            "PointInTimeRecovery": pitr,
            "Encryption": (t.get("SSEDescription") or {}).get("SSEType", "AWS owned key" if t else ""),
            "DeletionProtection": t.get("DeletionProtectionEnabled"),
            "_arn": t.get("TableArn", ""),
        })
    return rows


@collector("elasticache_clusters", "ElastiCache Clusters", "ops", "elasticache",
           actions=["elasticache:DescribeCacheClusters"])
def elasticache_clusters(ctx):
    return [{
        "CacheClusterId": c["CacheClusterId"],
        "Engine": c.get("Engine"),
        "EngineVersion": c.get("EngineVersion"),
        "NodeType": c.get("CacheNodeType"),
        "Nodes": c.get("NumCacheNodes"),
        "Status": c.get("CacheClusterStatus"),
        "ReplicationGroup": c.get("ReplicationGroupId", ""),
        "AtRestEncryption": c.get("AtRestEncryptionEnabled"),
        "TransitEncryption": c.get("TransitEncryptionEnabled"),
        "SnapshotRetentionDays": c.get("SnapshotRetentionLimit"),
        "AvailabilityZone": c.get("PreferredAvailabilityZone"),
    } for c in paginate(ctx.client("elasticache"), "describe_cache_clusters", "CacheClusters")]


@collector("efs_filesystems", "EFS File Systems", "ops", "efs",
           actions=["elasticfilesystem:DescribeFileSystems", "elasticfilesystem:DescribeBackupPolicy"])
def efs_filesystems(ctx):
    efs = ctx.client("efs")
    rows = []
    for f in paginate(efs, "describe_file_systems", "FileSystems"):
        try:
            bp = efs.describe_backup_policy(FileSystemId=f["FileSystemId"])
        except ClientError as exc:
            if error_code(exc) == "PolicyNotFound":      # never configured == automatic backups off
                bp = {}
            else:
                ctx.note(error_code(exc), f"elasticfilesystem:DescribeBackupPolicy {f['FileSystemId']}: {exc}")
                bp = None
        rows.append({
            "FileSystemId": f["FileSystemId"],
            "Name": f.get("Name") or name_tag(f.get("Tags")),
            "State": f.get("LifeCycleState"),
            "SizeGiB": round((f.get("SizeInBytes") or {}).get("Value", 0) / 2**30, 2),
            "PerformanceMode": f.get("PerformanceMode"),
            "ThroughputMode": f.get("ThroughputMode"),
            "Encrypted": f.get("Encrypted"),
            "MountTargets": f.get("NumberOfMountTargets"),
            "AutomaticBackups": "<not readable>" if bp is None else
            (bp.get("BackupPolicy") or {}).get("Status", "DISABLED"),
            "_arn": f.get("FileSystemArn", ""),
        })
    return rows


@collector("sqs_queues", "SQS Queues", "ops", "sqs", actions=["sqs:ListQueues", "sqs:GetQueueAttributes"])
def sqs_queues(ctx):
    sqs = ctx.client("sqs")
    rows = []
    # MaxResults (the paginator's PageSize) must be set, or ListQueues returns no NextToken after 1,000
    for url in paginate(sqs, "list_queues", "QueueUrls", PaginationConfig={"PageSize": 1000}):
        a = ctx.try_call(f"sqs:GetQueueAttributes {url}", sqs.get_queue_attributes, QueueUrl=url,
                         AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible",
                                         "RedrivePolicy", "KmsMasterKeyId", "SqsManagedSseEnabled",
                                         "FifoQueue", "MessageRetentionPeriod", "QueueArn"],
                         default=None)
        unread = a is None
        a = (a or {}).get("Attributes", {})
        try:
            target = json.loads(a.get("RedrivePolicy") or "{}").get("deadLetterTargetArn", "")
        except (ValueError, AttributeError):
            target = ""
        rows.append({
            "QueueName": url.rsplit("/", 1)[-1],
            "Fifo": url.endswith(".fifo") if unread else a.get("FifoQueue") == "true",
            "MessagesVisible": a.get("ApproximateNumberOfMessages"),
            "MessagesInFlight": a.get("ApproximateNumberOfMessagesNotVisible"),
            "DeadLetterQueue": None if unread else bool(a.get("RedrivePolicy")),
            "_arn": a.get("QueueArn", ""),
            "_redrive_target": target,
            "Encryption": "KMS" if a.get("KmsMasterKeyId") else
            "SQS-managed" if a.get("SqsManagedSseEnabled") == "true" else ("none" if a else ""),
            "RetentionDays": round(int(a["MessageRetentionPeriod"]) / 86400, 1)
            if a.get("MessageRetentionPeriod") else "",
            "QueueUrl": url,
        })
    return rows


@collector("sns_topics", "SNS Topics", "ops", "sns", actions=["sns:ListTopics", "sns:GetTopicAttributes"])
def sns_topics(ctx):
    sns = ctx.client("sns")
    rows = []
    for t in paginate(sns, "list_topics", "Topics"):
        arn = t["TopicArn"]
        a = ctx.try_call(f"sns:GetTopicAttributes {arn}", sns.get_topic_attributes, TopicArn=arn,
                         default={}).get("Attributes", {})
        rows.append({
            "TopicName": arn.rsplit(":", 1)[-1],
            "SubscriptionsConfirmed": a.get("SubscriptionsConfirmed"),
            "SubscriptionsPending": a.get("SubscriptionsPending"),
            "Encrypted": bool(a.get("KmsMasterKeyId")) if a else "",
            "TopicArn": arn,
        })
    return rows


@collector("secrets", "Secrets Manager (metadata only)", "ops", "secretsmanager",
           actions=["secretsmanager:ListSecrets"])
def secrets(ctx):
    # ListSecrets returns metadata only. CloudSitrep never asks for GetSecretValue.
    return [{
        "Name": s.get("Name"),
        "RotationEnabled": bool(s.get("RotationEnabled")),
        "LastRotated": s.get("LastRotatedDate", ""),
        "LastAccessed": s.get("LastAccessedDate", ""),
        "DaysSinceAccess": days_since(s.get("LastAccessedDate")),
        "KmsKeyId": s.get("KmsKeyId", "aws/secretsmanager"),
        "Description": s.get("Description", ""),
        "Tags": tags_str(s.get("Tags")),
    } for s in paginate(ctx.client("secretsmanager"), "list_secrets", "SecretList")]


# ---- edge & APIs --------------------------------------------------------------------------------

@collector("cloudfront_distributions", "CloudFront Distributions", "ops", "cloudfront", is_global=True,
           actions=["cloudfront:ListDistributions"])
def cloudfront_distributions(ctx):
    if ctx.aws.partition == "aws-us-gov":
        ctx.note("NotOffered", "CloudFront is not offered in the GovCloud partition", severity="info")
        return []
    rows = []
    for page in ctx.client("cloudfront").get_paginator("list_distributions").paginate():
        for d in (page.get("DistributionList") or {}).get("Items", []):
            vc = d.get("ViewerCertificate") or {}
            rows.append({
                "Id": d["Id"],
                "DomainName": d.get("DomainName"),
                "Aliases": join((d.get("Aliases") or {}).get("Items", [])),
                "Enabled": d.get("Enabled"),
                "Status": d.get("Status"),
                "ViewerProtocol": (d.get("DefaultCacheBehavior") or {}).get("ViewerProtocolPolicy"),
                "MinimumTLS": vc.get("MinimumProtocolVersion"),
                "WebACL": bool(d.get("WebACLId")),
                "Origins": join(o.get("DomainName") for o in (d.get("Origins") or {}).get("Items", [])),
                "PriceClass": d.get("PriceClass"),
            })
    return rows


@collector("api_gateways", "API Gateway APIs", "ops", "apigateway",
           actions=["apigateway:GET"])
def api_gateways(ctx):
    rows = []
    for a in paginate(ctx.client("apigateway"), "get_rest_apis", "items"):
        rows.append({"Name": a.get("name"), "ApiId": a.get("id"), "Type": "REST",
                     "Endpoint": join((a.get("endpointConfiguration") or {}).get("types", [])),
                     "Created": a.get("createdDate"), "Description": a.get("description", ""),
                     "Tags": tags_str(a.get("tags"))})
    v2 = ctx.try_call("apigateway:GET /v2/apis", lambda: list(paginate(ctx.client("apigatewayv2"),
                                                                        "get_apis", "Items")), default=[])
    for a in v2:
        rows.append({"Name": a.get("Name"), "ApiId": a.get("ApiId"), "Type": a.get("ProtocolType"),
                     "Endpoint": a.get("ApiEndpoint"), "Created": a.get("CreatedDate"),
                     "Description": a.get("Description", ""), "Tags": tags_str(a.get("Tags"))})
    return rows


# ---- backup & monitoring ------------------------------------------------------------------------

@collector("backup_plans", "AWS Backup Plans", "ops", "backup",
           actions=["backup:ListBackupPlans", "backup:GetBackupPlan"])
def backup_plans(ctx):
    bk = ctx.client("backup")
    rows = []
    for p in paginate(bk, "list_backup_plans", "BackupPlansList"):
        plan = ctx.try_call(f"backup:GetBackupPlan {p['BackupPlanName']}", bk.get_backup_plan,
                            BackupPlanId=p["BackupPlanId"], default={}).get("BackupPlan", {})
        rules = plan.get("Rules", [])
        rows.append({
            "BackupPlanName": p["BackupPlanName"],
            "Rules": join(r.get("RuleName") for r in rules),
            "Schedules": join(r.get("ScheduleExpression") for r in rules),
            "RetentionDays": join((r.get("Lifecycle") or {}).get("DeleteAfterDays") for r in rules),
            "TargetVaults": join(sorted({r.get("TargetBackupVaultName") for r in rules})),
            "CrossRegionCopy": any(r.get("CopyActions") for r in rules),
            "LastExecution": p.get("LastExecutionDate", ""),
        })
    return rows


@collector("backup_protected_resources", "AWS Backup Protected Resources", "ops", "backup",
           actions=["backup:ListProtectedResources"])
def backup_protected_resources(ctx):
    return [{
        "ResourceArn": r.get("ResourceArn"),
        "ResourceType": r.get("ResourceType"),
        "ResourceName": r.get("ResourceName", ""),
        "LastBackup": r.get("LastBackupTime", ""),
        "DaysSinceBackup": days_since(r.get("LastBackupTime")),
    } for r in paginate(ctx.client("backup"), "list_protected_resources", "Results")]


@collector("cloudwatch_alarms", "CloudWatch Alarms", "ops", "cloudwatch", actions=["cloudwatch:DescribeAlarms"])
def cloudwatch_alarms(ctx):
    rows = []
    cw = ctx.client("cloudwatch")
    for page in cw.get_paginator("describe_alarms").paginate(AlarmTypes=["MetricAlarm", "CompositeAlarm"]):
        for kind, items in (("Metric", page.get("MetricAlarms", [])), ("Composite", page.get("CompositeAlarms", []))):
            for a in items:
                dims = join(f"{d['Name']}={d['Value']}" for d in a.get("Dimensions", []))
                rows.append({
                    "AlarmName": a["AlarmName"],
                    "Type": kind,
                    "State": a.get("StateValue"),
                    "Since": a.get("StateUpdatedTimestamp", ""),
                    "Metric": f"{a.get('Namespace', '')}/{a.get('MetricName', '')}".strip("/"),
                    "Dimensions": dims,
                    "ActionsEnabled": a.get("ActionsEnabled"),
                    "AlarmActions": len(a.get("AlarmActions", [])),
                })
    return rows



# ---- patching at the source: machine image age ---------------------------------------------------

AMI_MAX_DAYS = int(__import__("os").environ.get("CLOUDSITREP_AMI_MAX_DAYS", "90"))


@collector("image_age", "Image Age", "patching", "ec2",
           actions=["autoscaling:DescribeAutoScalingGroups", "autoscaling:DescribeLaunchConfigurations",
                    "ec2:DescribeLaunchTemplates", "ec2:DescribeLaunchTemplateVersions", "ec2:DescribeImages",
                    "ec2:DescribeInstances"])
def image_age(ctx):
    """How old the machine image (AMI) behind each Auto Scaling group, launch template, launch
    configuration and running instance is, and whether AWS has deprecated it. Auto Scaling replaces
    patched instances from that image, so a stale image brings them back unpatched.

    Launch template versions include user data; only the ImageId is read and nothing else is kept."""
    ec2, asg = ctx.client("ec2"), ctx.client("autoscaling")
    sources = []          # (type, name, version, image ref, instances, asg name)

    def lt_image(lt_id=None, lt_name=None, version="$Default"):
        kw = {"LaunchTemplateId": lt_id} if lt_id else {"LaunchTemplateName": lt_name}
        got = ctx.try_call(f"ec2:DescribeLaunchTemplateVersions {lt_id or lt_name}",
                           ec2.describe_launch_template_versions, Versions=[str(version)], **kw, default=None)
        if not got or not got.get("LaunchTemplateVersions"):
            return None, None
        v = got["LaunchTemplateVersions"][0]
        return (v.get("LaunchTemplateData") or {}).get("ImageId", ""), v.get("VersionNumber")

    lc_image = {}
    for lc in ctx.try_call("autoscaling:DescribeLaunchConfigurations", lambda: list(
            paginate(asg, "describe_launch_configurations", "LaunchConfigurations")), default=[]):
        lc_image[lc["LaunchConfigurationName"]] = lc.get("ImageId", "")
    used_templates = set()
    for g in paginate(asg, "describe_auto_scaling_groups", "AutoScalingGroups"):
        lt = g.get("LaunchTemplate") or (g.get("MixedInstancesPolicy") or {}).get(
            "LaunchTemplate", {}).get("LaunchTemplateSpecification") or {}
        n = len(g.get("Instances", []))
        if lt:
            ver = lt.get("Version") or "$Default"
            image, num = lt_image(lt.get("LaunchTemplateId"), lt.get("LaunchTemplateName"), ver)
            used_templates.add(lt.get("LaunchTemplateId") or lt.get("LaunchTemplateName"))
            sources.append(("Auto Scaling group", g["AutoScalingGroupName"],
                            f"{lt.get('LaunchTemplateName') or lt.get('LaunchTemplateId')} {ver}"
                            + (f" (v{num})" if num and str(num) != str(ver) else ""), image, n))
        elif g.get("LaunchConfigurationName"):
            sources.append(("Auto Scaling group", g["AutoScalingGroupName"],
                            f"launch configuration {g['LaunchConfigurationName']}",
                            lc_image.get(g["LaunchConfigurationName"]), n))
    for t in ctx.try_call("ec2:DescribeLaunchTemplates", lambda: list(
            paginate(ec2, "describe_launch_templates", "LaunchTemplates")), default=[]):
        if t["LaunchTemplateId"] in used_templates or t["LaunchTemplateName"] in used_templates:
            continue        # already shown through its Auto Scaling group
        image, num = lt_image(t["LaunchTemplateId"], version="$Default")
        sources.append(("Launch template", t["LaunchTemplateName"], f"$Default (v{num})" if num else "$Default",
                        image, ""))
    running: dict[str, list[str]] = {}
    for r in paginate(ec2, "describe_instances", "Reservations",
                      Filters=[{"Name": "instance-state-name", "Values": ["pending", "running", "stopped"]}]):
        for i in r.get("Instances", []):
            running.setdefault(i.get("ImageId", ""), []).append(name_tag(i.get("Tags")) or i["InstanceId"])
    for image, names in running.items():
        sources.append(("Running instances", ", ".join(sorted(names)[:5]) + (" ..." if len(names) > 5 else ""),
                        "", image, len(names)))

    ids = sorted({s[3] for s in sources if s[3] and str(s[3]).startswith("ami-")})
    images = {}
    gone = ("InvalidAMIID.NotFound", "InvalidAMIID.Unavailable", "InvalidAMIID.Malformed")

    def describe(batch):
        try:
            return ec2.describe_images(ImageIds=batch, IncludeDeprecated=True).get("Images", [])
        except ClientError as exc:
            if error_code(exc) in gone and len(batch) > 1:
                out = []        # one deregistered image fails the batch: ask one at a time
                for i in batch:
                    out += describe([i])
                return out
            if error_code(exc) in gone:
                return []       # deregistered or not shared: the row says so; not a scan error
            ctx.note(error_code(exc), f"ec2:DescribeImages: {exc}")
            return []
    for n in range(0, len(ids), 100):
        for img in describe(ids[n:n + 100]):
            images[img["ImageId"]] = img
    rows = []
    for typ, name, ver, image, n in sources:
        img = images.get(image or "", {})
        created = img.get("CreationDate", "")
        age = days_since(created) if created else None
        dep = img.get("DeprecationTime", "")
        deprecated = bool(dep) and str(dep)[:19] <= _now_iso()
        if str(image or "").startswith("resolve:ssm:"):
            status, note = "Dynamic", "resolved at launch from an SSM parameter (for example the latest AWS AMI)"
        elif not image:
            status, note = "Unknown", "image ID not readable"
        elif not img:
            status, note = "Unknown", "image not found: deregistered, or shared from another account and not visible"
        elif deprecated:
            status, note = "Deprecated", f"AWS deprecated it on {str(dep)[:10]}"
        elif age is not None and age > AMI_MAX_DAYS:
            status, note = "Stale", f"older than {AMI_MAX_DAYS} days: new instances start {age} days behind on patches"
        else:
            status, note = "OK", ""
        rows.append({"Status": status, "Source": typ, "Name": name, "Template": ver, "ImageId": image or "",
                     "ImageName": img.get("Name", ""), "ImageOwner": img.get("OwnerId", ""),
                     "Created": created, "AgeDays": age if age is not None else "",
                     "DeprecationTime": dep, "Instances": n, "Note": note})
    order = {"Deprecated": 0, "Stale": 1, "Unknown": 2, "Dynamic": 3, "OK": 4}
    kind = {"Auto Scaling group": 0, "Launch template": 1, "Running instances": 2}
    rows.sort(key=lambda r: (order.get(r["Status"], 9), kind.get(r["Source"], 9),
                             -(r["AgeDays"] if isinstance(r["AgeDays"], int) else 0)))
    return rows


def _now_iso() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
