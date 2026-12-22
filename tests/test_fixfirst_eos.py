"""Fix First ranks non-EC2 resources past end of support, and leaves EC2 scores alone."""
import datetime as dt

from cloudsitrep.fixfirst import POINTS, fix_first_rows
from cloudsitrep.runner import ScanResult

A, R = "123456789012", "us-east-1"
NOW = dt.datetime(2026, 12, 15, tzinfo=dt.timezone.utc)


def scan(**rows):
    return ScanResult(A, "aws", "arn", [R], started=NOW, finished=NOW, rows=rows)


def b(**kw):
    return {"Account": A, "Region": R, **kw}


def by_id(ff):
    return {r["InstanceId"]: r for r in ff}


def test_each_resource_type_is_ranked_with_its_points():
    res = scan(
        workspaces=[b(WorkspaceId="ws-1", UserName="ann", OS="Windows Server 2012 R2",
                      OSSupport="Past end of support 2023-10-10")],
        mq_brokers=[b(BrokerName="mq-old", Engine="ActiveMQ", EngineVersion="5.15.0", EngineSupported=False,
                      PubliclyAccessible=True),
                    b(BrokerName="mq-ok", Engine="ActiveMQ", EngineVersion="5.18", EngineSupported=True,
                      PubliclyAccessible=True)],
        msk_clusters=[b(ClusterName="kafka-old", KafkaVersion="2.2.1", VersionStatus="DEPRECATED")],
        sagemaker_notebooks=[b(NotebookName="nb-old", PlatformIdentifier="notebook-al2-v1",
                               DirectInternetAccess="Enabled"),
                             b(NotebookName="nb-private", PlatformIdentifier="notebook-al2-v1",
                               DirectInternetAccess="Disabled")],
        emr_clusters=[b(ClusterId="j-1", Name="etl", ReleaseLabel="emr-5.30.0")],
        rds_engine_lifecycle=[{"Engine": "mysql", "MajorVersion": "5.7", "StandardSupportEnds": "2024-02-29",
                               "ExtendedSupportEnds": "2027-03-01"}],
        rds_instances=[b(DBInstanceIdentifier="db-old", Engine="mysql", EngineVersion="5.7.44",
                         PubliclyAccessible=True)],
        eks_versions=[{"KubernetesVersion": "1.25", "StandardSupportEnds": "2024-05-01",
                       "ExtendedSupportEnds": "2025-05-01", "Status": "EXTENDED_SUPPORT"}],
        eks_clusters=[b(ClusterName="eks-gone", Version="1.19")])
    ff = by_id(fix_first_rows(res))
    assert ff["ws-1"]["Score"] == POINTS["eos_past"] and ff["ws-1"]["ResourceType"] == "WorkSpace"
    assert "past end of support" in ff["ws-1"]["Why"] and ff["ws-1"]["Exposure"] == "none found"
    assert ff["mq-old"]["Score"] == POINTS["eos_past"] + POINTS["public_ip"]
    assert "broker has public endpoints" in ff["mq-old"]["Why"] and ff["mq-old"]["ResourceType"] == "MQ Broker"
    assert "mq-ok" not in ff
    assert ff["kafka-old"]["Score"] == POINTS["eos_soon"] and "deprecated" in ff["kafka-old"]["Why"].lower()
    assert ff["nb-old"]["Score"] == POINTS["eos_past"] + POINTS["public_ip"]
    assert "direct internet access enabled" in ff["nb-old"]["Why"] and ff["nb-private"]["Score"] == POINTS["eos_past"]
    assert ff["j-1"]["Score"] == POINTS["eos_past"] and "EMR 5.30" in ff["j-1"]["Why"]
    assert ff["j-1"]["Name"] == "etl" and ff["j-1"]["OS"] == "emr-5.30.0"
    assert ff["eks-gone"]["Score"] == POINTS["eos_past"] and "no longer listed" in ff["eks-gone"]["Why"]
    assert "db-old" not in ff            # extended support still gets security fixes: not ranked
    ranks = fix_first_rows(res)
    assert [r["Rank"] for r in ranks] == list(range(1, len(ranks) + 1))
    assert [r["Score"] for r in ranks] == sorted((r["Score"] for r in ranks), reverse=True)


def test_rds_past_end_of_support_counts_exposure():
    res = scan(rds_engine_lifecycle=[{"Engine": "mysql", "MajorVersion": "5.6", "StandardSupportEnds": "2021-02-01",
                                      "ExtendedSupportEnds": ""}],
               rds_instances=[b(DBInstanceIdentifier="db-old", Engine="mysql", EngineVersion="5.6.51",
                                PubliclyAccessible=True)])
    (r,) = fix_first_rows(res)
    assert r["ResourceType"] == "RDS Instance" and r["Score"] == POINTS["eos_past"] + POINTS["public_ip"]
    assert "database is publicly accessible" in r["Why"]


def test_soon_is_scored_below_past_and_exposure_alone_ranks_nothing():
    res = scan(workspaces=[b(WorkspaceId="ws-2", UserName="bob", OS="Windows 10", OSSupport="Support ends 2027-01-31")])
    (r,) = fix_first_rows(res)
    assert r["Score"] == POINTS["eos_soon"] < POINTS["eos_past"] and "end of support in 47 days" in r["Why"]
    # public, supported resources: a Security finding, not a work order
    res = scan(mq_brokers=[b(BrokerName="mq", Engine="ActiveMQ", EngineVersion="5.18", EngineSupported=True,
                             PubliclyAccessible=True)],
               sagemaker_notebooks=[b(NotebookName="nb", PlatformIdentifier="notebook-al2-v9",
                                      DirectInternetAccess="Enabled")],
               rds_instances=[b(DBInstanceIdentifier="db", Engine="postgres", EngineVersion="16.1",
                                PubliclyAccessible=True)])
    assert fix_first_rows(res) == []


def test_empty_register_and_no_data():
    assert fix_first_rows(scan()) == []
    assert fix_first_rows(scan(workspaces=[], mq_brokers=[], emr_clusters=[])) == []


def test_ec2_scores_and_order_are_frozen():
    from cloudsitrep.kev import catalog
    from cloudsitrep.patching import enrich
    kev_cve = sorted(catalog())[0]

    def inst(iid, **kw):
        return b(**{"InstanceId": iid, "Name": iid, "State": "running", "SecurityGroups": "",
                    "IMDSv2Required": True, **kw})
    ids = ("i-exposed-kev", "i-internal-kev", "i-minor")
    pc = [b(InstanceId=i, PatchStatus="Non-compliant", MissingCount=m, FailedCount=0, CriticalMissing=c,
            SecurityMissing=0, LastOperationEnd=NOW) for i, m, c in (("i-internal-kev", 1, 1), ("i-exposed-kev", 1, 1),
                                                                     ("i-minor", 2, 0))]
    pd = [b(InstanceId=i, State="Missing", Title="openssl", KBId="openssl", Severity="Critical", CVEs=kev_cve)
          for i in ids[:2]]
    res = scan(ec2_instances=[inst("i-exposed-kev", PublicIp="3.3.3.3", SecurityGroups="sg-open", IMDSv2Required=False),
                              inst("i-internal-kev"), inst("i-minor")],
               patch_compliance=pc, patch_details=pd,
               security_group_rules=[b(GroupId="sg-open", Direction="Inbound", Ports="22", Source="0.0.0.0/0",
                                       OpenToWorld=True)],
               mq_brokers=[b(BrokerName="mq-old", Engine="ActiveMQ", EngineVersion="5.15", EngineSupported=False)])
    enrich(res)
    ff = fix_first_rows(res)
    ec2 = [r for r in ff if r["ResourceType"] == "EC2 Instance"]
    assert [(r["InstanceId"], r["Score"]) for r in ec2] == [("i-exposed-kev", 40 + 15 + 15 + 20 + 5),
                                                            ("i-internal-kev", 40 + 15), ("i-minor", 5)]
    assert [r["InstanceId"] for r in ff] == ["i-exposed-kev", "i-internal-kev", "mq-old", "i-minor"]   # 95, 55, 30, 5
    assert ff[2]["Rank"] == 3
