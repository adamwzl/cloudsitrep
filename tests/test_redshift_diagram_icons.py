"""Redshift in the network diagram (CSR-020) and per-service draw.io icons (CSR-021)."""
import re

import boto3
from moto import mock_aws

from cloudsitrep.drawio import AWS4_NAMES, to_drawio
from cloudsitrep.netdiagram import Box, build
from cloudsitrep.registry import select
from cloudsitrep.runner import run_scan
from cloudsitrep.session import AwsContext
from test_netdiagram_services import BASE, _result, _services

REGION = "us-east-1"


@mock_aws
def test_redshift_collector_resolves_subnet_group():
    ec2 = boto3.client("ec2", region_name=REGION)
    vpc = ec2.create_vpc(CidrBlock="10.1.0.0/16")["Vpc"]["VpcId"]
    subs = [ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.1.{n}.0/24")["Subnet"]["SubnetId"] for n in (1, 2)]
    rs = boto3.client("redshift", region_name=REGION)
    rs.create_cluster_subnet_group(ClusterSubnetGroupName="rs-group", Description="d", SubnetIds=subs)
    rs.create_cluster(ClusterIdentifier="rs1", NodeType="ra3.xlplus", MasterUsername="admin",
                      MasterUserPassword="Passw0rdpass1", ClusterType="single-node",
                      ClusterSubnetGroupName="rs-group")
    res = run_scan(AwsContext(), select(["redshift_clusters"]), [REGION], quiet=True)
    assert not res.errors, res.errors
    c = res.rows["redshift_clusters"][0]
    assert c["_subnet_group"] == "rs-group" and sorted(c["_subnets"]) == sorted(subs)


def test_redshift_drawn_once_in_first_subnet():
    res = _result({"redshift_clusters": [{**BASE, "ClusterIdentifier": "dw", "State": "available",
                                          "_subnets": ["subnet-2", "subnet-1"]}]})
    (d,) = build(res)
    boxes = [b for b in d.shapes if isinstance(b, Box) and b.label.startswith("Redshift")]
    assert len(boxes) == 1 and boxes[0].label == "Redshift dw" and boxes[0].icon == "redshift"


def test_every_service_box_gets_a_known_drawio_icon():
    # two diagrams, so no subnet passes the 8-box limit (the rest would be counted, not drawn)
    first = _services()
    extra = {}
    extra["redshift_clusters"] = [{**BASE, "ClusterIdentifier": "dw", "State": "available", "_subnets": ["subnet-1"]}]
    extra["client_vpn_endpoints"] = [{**BASE, "ClientVpnEndpointId": "cvpn-1", "Status": "available",
                                      "_subnets": ["subnet-2"]}]
    extra["resolver_endpoints"] = [{**BASE, "ResolverEndpointId": "rslvr-in-1", "Direction": "INBOUND",
                                    "Status": "OPERATIONAL", "_subnets": ["subnet-2"]}]
    (d,) = build(_result(first))
    (d2,) = build(_result(extra))
    icons = {b.icon for x in (d, d2) for b in x.shapes if isinstance(b, Box) and b.icon}
    assert icons >= {"mq", "managed_streaming_for_kafka", "emr", "sagemaker", "desktop_and_app_streaming",
                     "directory_service", "fsx", "network_firewall", "transfer_family", "redshift", "workspaces",
                     "client_vpn", "route_53"}
    assert icons <= AWS4_NAMES
    xml = to_drawio([d, d2])
    used = set(re.findall(r"resIcon=mxgraph\.aws4\.([a-z0-9_]+);", xml))
    assert {"mq", "redshift", "workspaces", "client_vpn"} <= used
    assert used <= AWS4_NAMES
