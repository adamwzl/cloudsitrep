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
           actions=["ssm:DescribeInstanceInformation", "ssm:ListInventoryEntries", "ec2:DescribeInstances"])
def software_inventory(ctx):
    """Installed applications per managed instance (SSM Inventory type AWS:Application).

    Uses ListInventoryEntries per instance: GetInventory's ResultAttributes only accepts
    AWS:InstanceInformation, so it cannot return applications."""
    ssm = ctx.client("ssm")
    managed = [i["InstanceId"] for i in paginate(ssm, "describe_instance_information", "InstanceInformationList")
               if i.get("InstanceId", "").startswith(("i-", "mi-"))]
    if not managed:
        return []
    names = _instance_names(ctx)
    rows = []
    for iid in managed:
        captured = ""
        token = None
        while True:
            resp = ctx.try_call(f"ssm:ListInventoryEntries {iid}", ssm.list_inventory_entries,
                                InstanceId=iid, TypeName="AWS:Application", MaxResults=50,
                                **({"NextToken": token} if token else {}))
            if resp is None:  # recorded; move on to the next instance
                break
            captured = resp.get("CaptureTime", captured)
            for a in resp.get("Entries", []):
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
                    "InventoryCaptured": captured,
                })
            token = resp.get("NextToken")
            if not token:
                break
    return rows


@collector("patch_compliance", "Patch Compliance", "patching", "ssm",
           actions=["ssm:DescribeInstanceInformation", "ssm:DescribeInstancePatchStates",
                    "ec2:DescribeInstances"])
def patch_compliance(ctx):
    """One row per SSM-managed instance: agent health plus Patch Manager's latest result.
    Instances without the SSM agent are added by the report (from the EC2 sheet), not here."""
    ssm = ctx.client("ssm")
    info = {i["InstanceId"]: i for i in paginate(ssm, "describe_instance_information", "InstanceInformationList")
            if i.get("InstanceId", "").startswith(("i-", "mi-"))}
    if not info:
        return []
    names = _instance_names(ctx)
    managed = list(info)
    states = {}
    for n in range(0, len(managed), 50):
        for s in paginate(ssm, "describe_instance_patch_states", "InstancePatchStates",
                          InstanceIds=managed[n:n + 50]):
            states[s["InstanceId"]] = s
    rows = []
    for iid in managed:
        i, s = info[iid], states.get(iid) or {}
        row = {
            "InstanceId": iid,
            "InstanceName": names.get(iid) or i.get("ComputerName", ""),
            "Platform": f"{i.get('PlatformName', '')} {i.get('PlatformVersion', '')}".strip(),
            "SSMAgent": i.get("PingStatus", ""),
            "AgentVersion": i.get("AgentVersion", ""),
            "AgentLatest": i.get("IsLatestVersion"),
            "LastPing": i.get("LastPingDateTime", ""),
        }
        if not s:
            row["PatchStatus"] = "Never scanned"
            rows.append(row)
            continue
        missing = s.get("MissingCount", 0) or 0
        failed = s.get("FailedCount", 0) or 0
        pending = s.get("InstalledPendingRebootCount", 0) or 0
        rejected = s.get("InstalledRejectedCount", 0) or 0
        crit = s.get("CriticalNonCompliantCount", 0) or 0
        sec = s.get("SecurityNonCompliantCount", 0) or 0
        other = s.get("OtherNonCompliantCount", 0) or 0
        row.update({
            # AWS's own states: rejected-installed and pending-reboot are NON_COMPLIANT too
            "PatchStatus": "Non-compliant" if (missing or failed or pending or rejected or crit or sec or other)
            else "Compliant",
            "CriticalMissing": crit,
            "SecurityMissing": sec,
            "OtherNonCompliant": other,
            "MissingCount": missing,
            "FailedCount": failed,
            "InstalledPendingReboot": pending,
            "InstalledRejected": rejected,
            "InstalledCount": s.get("InstalledCount", 0) or 0,
            "AvailableSecurityUpdates": s.get("AvailableSecurityUpdateCount", ""),
            "LastOperation": s.get("Operation", ""),
            "LastOperationEnd": s.get("OperationEndTime", ""),
            "RebootOption": s.get("RebootOption", ""),
            "BaselineId": s.get("BaselineId", ""),
            "PatchGroup": s.get("PatchGroup", ""),
        })
        rows.append(row)
    return rows


def _rule_text(rule: dict) -> str:
    filters = "; ".join(f"{f.get('Key')}={','.join(f.get('Values', []))}"
                        for f in (rule.get("PatchFilterGroup") or {}).get("PatchFilters", []))
    when = (f"after {rule['ApproveAfterDays']} days" if rule.get("ApproveAfterDays") is not None
            else f"until {rule.get('ApproveUntilDate')}" if rule.get("ApproveUntilDate") else "")
    return f"{filters or 'all patches'} -> approve {when}".strip() + (
        f" ({rule['ComplianceLevel']})" if rule.get("ComplianceLevel") not in (None, "UNSPECIFIED") else "")


@collector("patch_baselines", "Patch Baselines", "patching", "ssm",
           actions=["ssm:DescribePatchBaselines", "ssm:DescribePatchGroups", "ssm:GetPatchBaseline"])
def patch_baselines(ctx):
    """Your own baselines, the default baseline per OS, and any AWS baseline mapped to a patch group."""
    ssm = ctx.client("ssm")
    groups = ctx.try_call("ssm:DescribePatchGroups",
                          lambda: list(paginate(ssm, "describe_patch_groups", "Mappings")), default=None)
    by_baseline: dict[str, list[str]] = {}
    for g in groups or []:
        bid = (g.get("BaselineIdentity") or {}).get("BaselineId", "")
        by_baseline.setdefault(bid, []).append(g.get("PatchGroup", ""))
    rows = []
    for b in paginate(ssm, "describe_patch_baselines", "BaselineIdentities"):
        bid = b.get("BaselineId", "")
        aws_owned = bid.startswith("arn:")
        if aws_owned and not b.get("DefaultBaseline") and bid not in by_baseline:
            continue   # the many unused AWS-provided baselines
        detail = ctx.try_call(f"ssm:GetPatchBaseline {b.get('BaselineName')}", ssm.get_patch_baseline,
                              BaselineId=bid, default=None)
        rules = "<not readable>" if detail is None else " | ".join(
            _rule_text(r) for r in (detail.get("ApprovalRules") or {}).get("PatchRules", []))
        rows.append({
            "BaselineName": b.get("BaselineName"),
            "OperatingSystem": b.get("OperatingSystem"),
            "Owner": "AWS" if aws_owned else "Custom",
            "DefaultForOS": bool(b.get("DefaultBaseline")),
            "PatchGroups": ", ".join(sorted(by_baseline.get(bid, []))),
            "ApprovalRules": rules,
            "ApprovedPatches": "" if detail is None else len(detail.get("ApprovedPatches", [])),
            "RejectedPatches": "" if detail is None else len(detail.get("RejectedPatches", [])),
            "BaselineId": bid,
            # for the baseline-quality checks: each rule's delay / cutoff, and whether the detail was read
            "_readable": detail is not None,
            "_rules": [] if detail is None else [
                {"text": _rule_text(r), "days": r.get("ApproveAfterDays"), "until": r.get("ApproveUntilDate") or ""}
                for r in (detail.get("ApprovalRules") or {}).get("PatchRules", [])],
        })
    return rows


_PATCH_DOCS = ("AWS-RunPatchBaseline", "AWS-RunPatchBaselineAssociation", "AWS-RunPatchBaselineWithHooks",
               "AWS-InstallWindowsUpdates", "AWS-ApplyPatchBaseline", "AWS-PatchInstanceWithRollback")


def _is_patch_doc(name: str) -> bool:
    return any(name.split("/")[-1].startswith(d) for d in _PATCH_DOCS) or "PatchPolicy" in name


# Quick Setup's placeholder target: an association aimed only at it runs an Automation runbook (for example
# AWSQuickSetup-PatchPolicy-Remediation-*), not a patch run on instances. Seen on a real account.
NOOP_TARGET_KEYS = ("aws:NoOpAutomationTag", "tag:aws:NoOpAutomationTag")


def _noop_only(targets) -> bool:
    return bool(targets) and all(t.get("Key") in NOOP_TARGET_KEYS for t in targets)


def _targets(targets) -> str:
    return "; ".join(f"{t.get('Key')}={','.join(t.get('Values', []))}" for t in targets or [])


@collector("patch_schedules", "Patch Schedules", "patching", "ssm",
           actions=["ssm:DescribeMaintenanceWindows", "ssm:DescribeMaintenanceWindowTasks",
                    "ssm:DescribeMaintenanceWindowTargets", "ssm:GetMaintenanceWindowTask",
                    "ssm:ListAssociations", "ssm:DescribeAssociation",
                    "resource-groups:ListGroupResources"])
def patch_schedules(ctx):
    """What runs Patch Manager: maintenance windows with a patching task, and State Manager
    associations (including Quick Setup patch policies) that run a patching document.

    Internal "_runs" keeps, per patching task, the machine-readable targets, operation and reboot
    option, so the report can work out which instances each schedule actually patches."""
    ssm = ctx.client("ssm")
    rows = []
    groups: dict[str, list[str] | None] = {}

    def group_members(name: str):
        """Instance IDs in a resource group (None when it can't be read)."""
        if name not in groups:
            rg = ctx.client("resource-groups")
            got = ctx.try_call(f"resource-groups:ListGroupResources {name}", lambda: [
                r.get("Identifier", {}).get("ResourceArn", "") for r in
                paginate(rg, "list_group_resources", "Resources", Group=name)], default=None)
            groups[name] = None if got is None else [a.split("/")[-1] for a in got if ":instance/" in a]
        return groups[name]

    def machine(targets):
        out = []
        for t in targets or []:
            key, vals = t.get("Key", ""), list(t.get("Values", []))
            if key == "resource-groups:Name":
                out.append({"Key": "InstanceIds", "Values": group_members(vals[0]) if vals else []}
                           if group_members(vals[0] if vals else "") is not None else {"Key": key, "Values": vals})
            else:
                out.append({"Key": key, "Values": vals})
        return out
    for w in paginate(ssm, "describe_maintenance_windows", "WindowIdentities"):
        wid = w["WindowId"]
        tasks = ctx.try_call(f"ssm:DescribeMaintenanceWindowTasks {wid}", lambda: list(
            paginate(ssm, "describe_maintenance_window_tasks", "Tasks", WindowId=wid)), default=None)
        targets = ctx.try_call(f"ssm:DescribeMaintenanceWindowTargets {wid}", lambda: list(
            paginate(ssm, "describe_maintenance_window_targets", "Targets", WindowId=wid)), default=None)
        patch_tasks = [t for t in tasks or [] if _is_patch_doc(str(t.get("TaskArn", "")))]
        by_target_id = {t.get("WindowTargetId"): t.get("Targets") for t in targets or []}
        ops, runs = [], []
        for t in patch_tasks:
            full = ctx.try_call(f"ssm:GetMaintenanceWindowTask {wid}", ssm.get_maintenance_window_task,
                                WindowId=wid, WindowTaskId=t["WindowTaskId"], default={})
            params = (((full.get("TaskInvocationParameters") or {}).get("RunCommand") or {}).get("Parameters")
                      or {})
            ops += params.get("Operation", [])
            # a task targets window-target IDs (each its own OR'd target set) or instances directly
            sets = []
            for tt in t.get("Targets") or []:
                if tt.get("Key") == "WindowTargetIds":
                    sets += [machine(by_target_id.get(x)) if x in by_target_id else None for x in tt.get("Values", [])]
            if not sets:
                direct = [tt for tt in t.get("Targets") or [] if tt.get("Key") != "WindowTargetIds"]
                sets = [machine(direct)] if direct else ([machine(v) for v in by_target_id.values()]
                                                         if targets is not None else [None])
            runs.append({"targets": sets,
                         # task parameters unreadable -> the operation is unknown, not the Scan default
                         "operation": (params.get("Operation") or ["Scan" if full else "Unknown"])[0],
                         "reboot": (params.get("RebootOption") or ["RebootIfNeeded" if full else ""])[0],
                         "readable": bool(full) and targets is not None})
        rows.append({
            "Type": "Maintenance window",
            "Name": w.get("Name"),
            "Enabled": w.get("Enabled"),
            "Schedule": w.get("Schedule", ""),
            "Timezone": w.get("ScheduleTimezone", "UTC"),
            "DurationHours": w.get("Duration"),
            "NextRun": w.get("NextExecutionTime", ""),
            "Patching": bool(patch_tasks),
            "Operation": ", ".join(sorted(set(ops))) or ("Scan (default)" if patch_tasks else ""),
            "RebootOption": ", ".join(sorted({r["reboot"] for r in runs})),
            "Document": ", ".join(sorted({str(t.get("TaskArn")) for t in tasks or []})) if tasks is not None
            else "<not readable>",
            "Targets": "<not readable>" if targets is None else
            " | ".join(_targets(t.get("Targets")) for t in targets) or "(none)",
            "LastStatus": "",
            "Id": wid,
            "_runs": runs,
        })
    assocs = ctx.try_call("ssm:ListAssociations", lambda: list(paginate(ssm, "list_associations", "Associations")),
                          default=[])
    for a in assocs:
        doc = a.get("Name", "")
        if not _is_patch_doc(doc):
            continue
        detail = ctx.try_call(f"ssm:DescribeAssociation {a.get('AssociationId')}", ssm.describe_association,
                              AssociationId=a["AssociationId"], default={}).get("AssociationDescription", {})
        overview = a.get("Overview") or {}
        params = detail.get("Parameters") or {}
        noop = _noop_only(a.get("Targets"))
        runs = [{"targets": [[] if noop else machine(a.get("Targets"))],
                 "operation": (params.get("Operation") or ["Scan"])[0],
                 "reboot": (params.get("RebootOption") or ["RebootIfNeeded"])[0],
                 "readable": bool(detail), "last": a.get("LastExecutionDate")}]
        rows.append({
            "Type": "State Manager association",
            "Name": a.get("AssociationName") or doc,
            "Enabled": True,
            "Schedule": a.get("ScheduleExpression", ""),
            "Timezone": "UTC",
            "DurationHours": "",
            "NextRun": "",
            "Patching": True,
            "Operation": ("Automation (targets no instances)" if noop
                          else ", ".join((detail.get("Parameters") or {}).get("Operation", []))),
            "Document": doc,
            "Targets": _targets(a.get("Targets")),
            "LastStatus": f"{overview.get('Status', '')} {a.get('LastExecutionDate', '')}".strip(),
            "Id": a.get("AssociationId"),
            "RebootOption": runs[0]["reboot"],
            "_runs": runs,
        })
    return rows


# Order patches so what needs attention comes first within each instance.
_STATE_ORDER = {"MISSING": 0, "FAILED": 1, "AVAILABLE_SECURITY_UPDATE": 2, "INSTALLED_PENDING_REBOOT": 3,
                "INSTALLED_REJECTED": 4, "INSTALLED": 5, "INSTALLED_OTHER": 6}
_STATE_LABEL = {"MISSING": "Missing", "FAILED": "Failed", "AVAILABLE_SECURITY_UPDATE": "Security update available",
                "INSTALLED_PENDING_REBOOT": "Installed (reboot pending)", "INSTALLED_REJECTED": "Installed (rejected)",
                "INSTALLED": "Installed", "INSTALLED_OTHER": "Installed (other)"}


@collector("patch_details", "Patch Details", "patching", "ssm",
           actions=["ssm:DescribeInstanceInformation", "ssm:DescribeInstancePatches", "ec2:DescribeInstances"])
def patch_details(ctx):
    """Every patch Patch Manager knows about per instance (installed, missing, failed...).
    NOT_APPLICABLE patches are skipped - they are usually thousands per instance and not installed."""
    ssm = ctx.client("ssm")
    managed = [i["InstanceId"] for i in paginate(ssm, "describe_instance_information", "InstanceInformationList")
               if i.get("InstanceId", "").startswith(("i-", "mi-"))]
    if not managed:
        return []
    names = _instance_names(ctx)
    rows = []
    for iid in managed:
        patches = ctx.try_call(f"ssm:DescribeInstancePatches {iid}",
                               lambda: list(paginate(ssm, "describe_instance_patches", "Patches", InstanceId=iid)),
                               default=None)
        if patches is None:
            continue
        patches = [p for p in patches if p.get("State") != "NOT_APPLICABLE"]
        patches.sort(key=lambda p: (_STATE_ORDER.get(p.get("State"), 9), str(p.get("Title", "")).lower()))
        for p in patches:
            rows.append({
                "InstanceId": iid,
                "InstanceName": names.get(iid, ""),
                "State": _STATE_LABEL.get(p.get("State"), p.get("State", "")),
                "Title": p.get("Title", ""),
                "KBId": p.get("KBId", ""),
                "Classification": p.get("Classification", ""),
                "Severity": p.get("Severity", ""),
                "CVEs": p.get("CVEIds", ""),
                "InstalledTime": p.get("InstalledTime", ""),
            })
    return rows


@collector("ssm_managed_nodes", "SSM Managed", "ssm", "ssm", actions=["ssm:DescribeInstanceInformation"])
def ssm_managed_nodes(ctx):
    """Every node registered with Systems Manager in the region: EC2 instances and hybrid (mi-) servers."""
    rows = []
    for i in paginate(ctx.client("ssm"), "describe_instance_information", "InstanceInformationList"):
        iid = i.get("InstanceId", "")
        rows.append({
            "InstanceId": iid,
            "ComputerName": i.get("ComputerName", ""),
            "NodeType": "EC2" if iid.startswith("i-") else "Hybrid / on-premises",
            "PingStatus": i.get("PingStatus", ""),
            "LastPing": i.get("LastPingDateTime", ""),
            "AgentVersion": i.get("AgentVersion", ""),
            "AgentLatest": i.get("IsLatestVersion"),
            "PlatformType": i.get("PlatformType", ""),
            "Platform": f"{i.get('PlatformName', '')} {i.get('PlatformVersion', '')}".strip(),
            "IPAddress": i.get("IPAddress", ""),
            "IamRole": i.get("IamRole", ""),
            "RegistrationDate": i.get("RegistrationDate", ""),
            "AssociationStatus": i.get("AssociationStatus", ""),
            "LastAssociationRun": i.get("LastSuccessfulAssociationExecutionDate", ""),
            "SourceType": i.get("SourceType", ""),
        })
    return rows
