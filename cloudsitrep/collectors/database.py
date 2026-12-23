from ..registry import collector
from ..util import join, paginate, tag_dict, tags_str


@collector("rds_instances", "RDS DB Instances", "core", "rds", actions=["rds:DescribeDBInstances"])
def rds_instances(ctx):
    rows = []
    for d in paginate(ctx.client("rds"), "describe_db_instances", "DBInstances"):
        rows.append({
            "DBInstanceIdentifier": d["DBInstanceIdentifier"],
            "Engine": d.get("Engine"),
            "EngineVersion": d.get("EngineVersion"),
            "InstanceClass": d.get("DBInstanceClass"),
            "Status": d.get("DBInstanceStatus"),
            "ClusterIdentifier": d.get("DBClusterIdentifier", ""),
            "MultiAZ": d.get("MultiAZ"),
            "StorageGiB": d.get("AllocatedStorage"),
            "StorageEncrypted": d.get("StorageEncrypted"),
            "PubliclyAccessible": d.get("PubliclyAccessible"),
            "IAMAuth": d.get("IAMDatabaseAuthenticationEnabled"),
            "DeletionProtection": d.get("DeletionProtection"),
            "BackupRetentionDays": d.get("BackupRetentionPeriod"),
            "CACertificate": d.get("CACertificateIdentifier"),
            "Endpoint": (d.get("Endpoint") or {}).get("Address", ""),
            "VpcId": (d.get("DBSubnetGroup") or {}).get("VpcId", ""),
            "Port": (d.get("Endpoint") or {}).get("Port", ""),
            "Tags": tags_str(d.get("TagList")),
            "_tags": tag_dict(d.get("TagList")),
            "_arn": d.get("DBInstanceArn", ""),
            # where the diagram draws it: the subnet group's subnets (and the zone the instance runs in)
            "_subnets": [s["SubnetIdentifier"] for s in (d.get("DBSubnetGroup") or {}).get("Subnets", [])
                         if s.get("SubnetIdentifier")],
            "_az": d.get("AvailabilityZone", ""),
        })
    return rows


@collector("rds_clusters", "RDS / Aurora Clusters", "core", "rds", actions=["rds:DescribeDBClusters"])
def rds_clusters(ctx):
    rows = []
    for c in paginate(ctx.client("rds"), "describe_db_clusters", "DBClusters"):
        rows.append({
            "DBClusterIdentifier": c["DBClusterIdentifier"],
            "Engine": c.get("Engine"),
            "EngineVersion": c.get("EngineVersion"),
            "Status": c.get("Status"),
            "Members": join(m["DBInstanceIdentifier"] for m in c.get("DBClusterMembers", [])),
            "MultiAZ": c.get("MultiAZ"),
            "StorageEncrypted": c.get("StorageEncrypted"),
            "IAMAuth": c.get("IAMDatabaseAuthenticationEnabled"),
            "DeletionProtection": c.get("DeletionProtection"),
            "BackupRetentionDays": c.get("BackupRetentionPeriod"),
            "Endpoint": c.get("Endpoint"),
            "ReaderEndpoint": c.get("ReaderEndpoint"),
            "Tags": tags_str(c.get("TagList")),
            "_arn": c.get("DBClusterArn", ""),
        })
    return rows
