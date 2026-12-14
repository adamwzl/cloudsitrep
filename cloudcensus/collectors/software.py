"""Installed software (SSM Inventory) and patch compliance (SSM Patch Manager).

Both depend on the SSM agent running on the instance:
  * Software inventory needs SSM Inventory collection enabled (a State Manager association
    running AWS-GatherSoftwareInventory - set up from Systems Manager > Inventory, or Quick Setup).
  * Patch compliance needs Patch Manager scans (AWS-RunPatchBaseline, Operation=Scan or Install).
Instances without that data simply produce no rows; the reports show coverage.
"""
from ..registry import collector
from ..util import name_tag, paginate


def _instance_names(ctx) -> dict:
    names = {}
    for res in paginate(ctx.client("ec2"), "describe_instances", "Reservations"):
        for i in res["Instances"]:
            names[i["InstanceId"]] = name_tag(i.get("Tags"))
    return names


@collector("software_inventory", "Software Inventory", "core", "ssm",
           actions=["ssm:GetInventory", "ec2:DescribeInstances"])
def software_inventory(ctx):
    ssm = ctx.client("ssm")
    names = None
    rows = []
    entities = paginate(ssm, "get_inventory", "Entities",
                        ResultAttributes=[{"TypeName": "AWS:Application"}])
    for ent in entities:
        iid = ent.get("Id", "")
        app = (ent.get("Data") or {}).get("AWS:Application") or {}
        content = app.get("Content") or []
        if not content:
            continue
        if names is None:
            names = _instance_names(ctx)
        for a in content:
            rows.append({
                "InstanceId": iid,
                "InstanceName": names.get(iid, ""),
                "Software": a.get("Name", ""),
                "Version": a.get("Version", ""),
                "Release": a.get("Release", ""),
                "Publisher": a.get("Publisher", ""),
                "Architecture": a.get("Architecture", ""),
                "Type": a.get("ApplicationType", ""),
                "InstalledTime": a.get("InstalledTime", ""),
                "PackageId": a.get("PackageId", ""),
                "InventoryCaptured": app.get("CaptureTime", ""),
            })
    return rows


@collector("patch_compliance", "Patch Compliance", "security", "ssm",
           actions=["ssm:DescribeInstanceInformation", "ssm:DescribeInstancePatchStates",
                    "ec2:DescribeInstances"])
def patch_compliance(ctx):
    ssm = ctx.client("ssm")
    managed = [i["InstanceId"] for i in paginate(ssm, "describe_instance_information", "InstanceInformationList")
               if i.get("InstanceId", "").startswith(("i-", "mi-"))]
    if not managed:
        return []
    names = _instance_names(ctx)
    states = {}
    for n in range(0, len(managed), 50):
        for s in paginate(ssm, "describe_instance_patch_states", "InstancePatchStates",
                          InstanceIds=managed[n:n + 50]):
            states[s["InstanceId"]] = s
    rows = []
    for iid in managed:
        s = states.get(iid)
        if not s:
            rows.append({"InstanceId": iid, "InstanceName": names.get(iid, ""),
                         "PatchStatus": "Never scanned by Patch Manager"})
            continue
        missing = s.get("MissingCount", 0) or 0
        failed = s.get("FailedCount", 0) or 0
        pending = s.get("InstalledPendingRebootCount", 0) or 0
        status = "Compliant" if not (missing or failed) else "Non-compliant"
        rows.append({
            "InstanceId": iid,
            "InstanceName": names.get(iid, ""),
            "PatchStatus": status,
            "MissingCount": missing,
            "FailedCount": failed,
            "CriticalNonCompliant": s.get("CriticalNonCompliantCount", ""),
            "SecurityNonCompliant": s.get("SecurityNonCompliantCount", ""),
            "AvailableSecurityUpdates": s.get("AvailableSecurityUpdateCount", ""),
            "InstalledCount": s.get("InstalledCount", 0),
            "InstalledPendingReboot": pending,
            "LastOperation": s.get("Operation", ""),
            "LastOperationEnd": s.get("OperationEndTime", ""),
            "BaselineId": s.get("BaselineId", ""),
            "PatchGroup": s.get("PatchGroup", ""),
        })
    return rows
