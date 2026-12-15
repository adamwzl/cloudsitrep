"""Systems Manager coverage: which servers SSM manages, and which EC2 instances it doesn't (and why).

Built from the scan (no AWS calls): the ssm_managed_nodes collector joined with the EC2 sheet.
An instance is only called "not managed" where the SSM list was actually read; where it couldn't
be read, the instance is listed as Unknown so a permissions gap never looks like a missing agent.
"""
from __future__ import annotations

from .runner import ScanResult
from .util import days_since

OFFLINE = ("ConnectionLost", "Inactive")


def _unreadable(res: ScanResult) -> set[tuple[str, str]]:
    return {(e.get("Account", res.account), e.get("Region", "")) for e in res.errors
            if e.get("Collector") == "ssm_managed_nodes" and e.get("Severity") == "error"}


def _ec2(res: ScanResult) -> dict[tuple[str, str], dict]:
    return {(i.get("Account") or res.account, i["InstanceId"]): i for i in res.rows.get("ec2_instances", [])
            if i.get("State") != "terminated"}


def managed_rows(res: ScanResult) -> list[dict]:
    ec2 = _ec2(res)
    rows = []
    for n in res.rows.get("ssm_managed_nodes", []):
        acct = n.get("Account") or res.account
        i = ec2.get((acct, n["InstanceId"]), {})
        ping = n.get("PingStatus", "")
        health = ("Offline - agent not checking in" if ping in OFFLINE else
                  "Agent out of date" if n.get("AgentLatest") is False else "Healthy")
        last = days_since(n.get("LastPing")) if n.get("LastPing") else None
        rows.append({
            "Health": health,
            "InstanceId": n["InstanceId"],
            "Name": i.get("Name") or n.get("ComputerName", ""),
            "Account": acct,
            "Region": n.get("Region", ""),
            "NodeType": n.get("NodeType", ""),
            "EC2State": i.get("State", "" if n.get("NodeType") != "EC2" else "(not in EC2 scan)"),
            "OS": i.get("OS") or n.get("Platform", ""),
            "PingStatus": ping,
            "LastPing": n.get("LastPing", ""),
            "DaysSincePing": last if last is not None else "",
            "AgentVersion": n.get("AgentVersion", ""),
            "AgentLatest": n.get("AgentLatest"),
            "IamInstanceProfile": i.get("IamInstanceProfile", "") if i else "",
            "IamRole": n.get("IamRole", ""),
            "AssociationStatus": n.get("AssociationStatus", ""),
            "IPAddress": n.get("IPAddress", ""),
            "InstanceType": i.get("InstanceType", ""),
        })
    order = {"Offline - agent not checking in": 0, "Agent out of date": 1, "Healthy": 2}
    rows.sort(key=lambda r: (order.get(r["Health"], 9), str(r["Account"]), str(r["Region"]),
                             (r["Name"] or "~").lower(), r["InstanceId"]))
    return rows


def unmanaged_rows(res: ScanResult) -> list[dict]:
    """EC2 instances that Systems Manager doesn't know about, with the likely cause and the fix."""
    if "ssm_managed_nodes" not in res.rows:
        return []
    known = {(n.get("Account") or res.account, n["InstanceId"]) for n in res.rows.get("ssm_managed_nodes", [])}
    unreadable = _unreadable(res)
    rows = []
    for (acct, iid), i in _ec2(res).items():
        if (acct, iid) in known:
            continue
        region = i.get("Region", "")
        if (acct, region) in unreadable:
            status, cause, fix = ("Unknown (SSM data unreadable)",
                                  "ssm:DescribeInstanceInformation failed in this region - see Scan Errors",
                                  "Fix the scan role's permissions and re-run.")
        elif i.get("State") != "running":
            status, cause, fix = ("Not managed", f"Instance is {i.get('State')}: the agent can't check in",
                                  "Start it to confirm it registers, or leave it if it's meant to be off.")
        elif not i.get("IamInstanceProfile"):
            status, cause, fix = ("Not managed", "No IAM instance profile",
                                  "Attach a profile with AmazonSSMManagedInstanceCore, or turn on Default Host "
                                  "Management Configuration (Systems Manager > Fleet Manager > Settings).")
        else:
            status, cause, fix = ("Not managed",
                                  f"Has instance profile {i.get('IamInstanceProfile')}, but the agent isn't "
                                  "registered",
                                  "Check the profile includes AmazonSSMManagedInstanceCore, the SSM agent is "
                                  "installed and running, and the subnet can reach the ssm, ssmmessages and "
                                  "ec2messages endpoints (NAT or VPC endpoints).")
        rows.append({
            "Status": status, "InstanceId": iid, "Name": i.get("Name", ""), "Account": acct, "Region": region,
            "State": i.get("State", ""), "OS": i.get("OS", ""), "InstanceType": i.get("InstanceType", ""),
            "IamInstanceProfile": i.get("IamInstanceProfile", ""), "LikelyCause": cause, "Fix": fix,
            "VpcId": i.get("VpcId", ""), "SubnetId": i.get("SubnetId", ""), "PrivateIp": i.get("PrivateIp", ""),
            "LaunchTime": i.get("LaunchTime", ""),
        })
    rows.sort(key=lambda r: (r["Status"] != "Not managed", r["State"] != "running", str(r["Account"]),
                             str(r["Region"]), (r["Name"] or "~").lower(), r["InstanceId"]))
    return rows


def coverage(res: ScanResult) -> dict:
    m, u = managed_rows(res), unmanaged_rows(res)
    running_unmanaged = sum(1 for r in u if r["Status"] == "Not managed" and r["State"] == "running")
    return {"managed": len(m), "offline": sum(r["Health"].startswith("Offline") for r in m),
            "not_managed": sum(r["Status"] == "Not managed" for r in u), "running_not_managed": running_unmanaged,
            "unknown": sum(r["Status"].startswith("Unknown") for r in u)}
