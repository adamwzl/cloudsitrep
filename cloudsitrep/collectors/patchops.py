"""Did patching actually run, and what does a second opinion (Amazon Inspector) say?

Patch Coverage shows what is scheduled. These collectors show what happened:

- patch_runs: failed AWS-RunPatchBaseline runs of the last 30 days, per instance. Only the runs
  (commands) that had errors are opened, by command ID, so a big fleet costs a few calls; run
  history is never paged through. Plus State Manager association compliance. Run Command keeps 30 days of history. Patch policies and associations don't create
  Run Command invocations; their result shows as association compliance.
- maintenance_window_runs: the last 35 days of executions of every maintenance window.
- inspector: Amazon Inspector coverage and findings per scanned resource. Inspector finds CVEs from
  the packages actually installed, independently of Patch Manager's baseline, so where it reports
  critical/high vulnerabilities on an instance Patch Manager calls compliant, the baseline has a gap.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone


from ..registry import collector
from ..util import days_since, join, paginate, tags_str

RUN_DAYS = 30            # Run Command keeps 30 days of command history
WINDOW_DAYS = 35         # a monthly window has run at least once in 35 days
PATCH_DOCUMENTS = ("AWS-RunPatchBaseline", "AWS-RunPatchBaselineWithHooks")
FAILED = {"Failed", "TimedOut", "DeliveryTimedOut", "ExecutionTimedOut", "Undeliverable", "InvalidPlatform",
          "Terminated", "Cancelled", "AccessDenied"}
MAX_FAILED_COMMANDS = 25   # newest patch runs with errors whose per-instance results are read
INSPECTOR_FINDINGS_CAP = 5000   # critical/high findings read per region (CVE lists per resource)


def _iso(dt) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if isinstance(dt, datetime) else str(dt or "")


@collector("patch_runs", "Patch Run Failures", "patching", "ssm",
           actions=["ssm:ListCommandInvocations", "ssm:ListCommands", "ssm:ListResourceComplianceSummaries"])
def patch_runs(ctx):
    """One row per instance with a failed AWS-RunPatchBaseline run in the last 30 days, or with State
    Manager association compliance (patch policies run as associations).

    Cheap on any fleet size: ListCommands returns one record per patch run (a few dozen a month), each
    with its own error counts, so only the runs that had errors are opened (ListCommandInvocations
    by CommandId - a direct lookup, newest first, at most MAX_FAILED_COMMANDS). Run Command history is
    never paged through: filters on ListCommandInvocations are applied while SSM pages through the
    whole history, which takes many minutes on a large account. Each instance's last successful
    operation comes from Patch Manager's compliance data; the Operations Checks compare the two."""
    ssm = ctx.client("ssm")
    since = _iso(datetime.now(timezone.utc) - timedelta(days=RUN_DAYS))
    failing = []
    for doc in PATCH_DOCUMENTS:
        for c in paginate(ssm, "list_commands", "Commands",
                          Filters=[{"key": "DocumentName", "value": doc}, {"key": "InvokedAfter", "value": since}]):
            if c.get("Status") in ("Pending", "InProgress", "Cancelling"):
                continue
            if c.get("Status") != "Success" or c.get("ErrorCount") or c.get("DeliveryTimedOutCount"):
                failing.append((c, doc))
    failing.sort(key=lambda cd: cd[0].get("RequestedDateTime") or datetime.min.replace(tzinfo=timezone.utc),
                 reverse=True)
    if len(failing) > MAX_FAILED_COMMANDS:
        ctx.note("PatchRunsCapped", f"{len(failing)} patch runs with errors in {RUN_DAYS} days in {ctx.region}; "
                 f"the newest {MAX_FAILED_COMMANDS} are shown", severity="info", truncated=True)
    inst: dict[str, dict] = {}
    for c, doc in failing[:MAX_FAILED_COMMANDS]:
        op = (c.get("Parameters", {}).get("Operation") or ["?"])[0]
        invs = ctx.try_call(f"ssm:ListCommandInvocations {c['CommandId']}", lambda: list(paginate(
            ssm, "list_command_invocations", "CommandInvocations", CommandId=c["CommandId"])), default=[])
        for inv in invs:
            if inv.get("Status") not in FAILED or not inv.get("InstanceId"):
                continue
            iid = inv["InstanceId"]
            r = inst.setdefault(iid, {"InstanceId": iid, "InstanceName": inv.get("InstanceName", ""),
                                      "Failed30d": 0, "_fail": None})
            r["Failed30d"] += 1
            when = inv.get("RequestedDateTime") or c.get("RequestedDateTime")
            if r["_fail"] is None or (when and when > r["_fail"][0]):
                r["_fail"] = (when, inv.get("Status"), op, (inv.get("StatusDetails") or "")[:200],
                              c["CommandId"], doc)

    assoc = ctx.try_call("ssm:ListResourceComplianceSummaries (Association)", lambda: list(paginate(
        ssm, "list_resource_compliance_summaries", "ResourceComplianceSummaryItems",
        Filters=[{"Key": "ComplianceType", "Values": ["Association"], "Type": "EQUAL"}])), default=[])
    for a in assoc:
        iid = a.get("ResourceId")
        if not iid or a.get("ResourceType") not in ("ManagedInstance", None):
            continue
        r = inst.setdefault(iid, {"InstanceId": iid, "InstanceName": "", "Failed30d": 0, "_fail": None})
        r["AssociationStatus"] = a.get("Status", "")
        r["AssociationsFailing"] = (a.get("NonCompliantSummary") or {}).get("NonCompliantCount", 0)
        r["AssociationLastRun"] = (a.get("ExecutionSummary") or {}).get("ExecutionTime")

    rows = []
    for iid, r in sorted(inst.items()):
        fail = r.pop("_fail")
        rows.append({
            "InstanceId": iid, "InstanceName": r.get("InstanceName", ""),
            "LastFailure": fail[0] if fail else None, "LastFailureStatus": fail[1] if fail else "",
            "LastFailureOperation": fail[2] if fail else "", "LastFailureDetail": fail[3] if fail else "",
            "LastFailureCommandId": fail[4] if fail else "", "Document": fail[5] if fail else "",
            "Failed30d": r["Failed30d"],
            "AssociationStatus": r.get("AssociationStatus", ""),
            "AssociationsFailing": r.get("AssociationsFailing", ""),
            "AssociationLastRun": r.get("AssociationLastRun"),
        })
    return rows


@collector("maintenance_window_runs", "Maintenance Window Runs", "patching", "ssm",
           actions=["ssm:DescribeMaintenanceWindows", "ssm:DescribeMaintenanceWindowExecutions"])
def maintenance_window_runs(ctx):
    """One row per maintenance window: its runs in the last 35 days, the last result and last success."""
    ssm = ctx.client("ssm")
    since = _iso(datetime.now(timezone.utc) - timedelta(days=WINDOW_DAYS))
    rows = []
    for w in paginate(ssm, "describe_maintenance_windows", "WindowIdentities"):
        wid = w["WindowId"]
        runs = ctx.try_call(f"ssm:DescribeMaintenanceWindowExecutions {wid}", lambda: list(paginate(
            ssm, "describe_maintenance_window_executions", "WindowExecutions", WindowId=wid,
            Filters=[{"Key": "ExecutedAfter", "Values": [since]}])), default=None)
        if runs is None:
            continue
        runs.sort(key=lambda e: e.get("StartTime") or datetime.min.replace(tzinfo=timezone.utc), reverse=True)
        last = runs[0] if runs else {}
        ok = next((e for e in runs if e.get("Status") == "SUCCESS"), {})
        rows.append({
            "WindowId": wid, "Name": w.get("Name", ""), "Enabled": w.get("Enabled"),
            "Schedule": w.get("Schedule", ""), "Runs35d": len(runs),
            "Failed35d": sum(e.get("Status") in ("FAILED", "TIMED_OUT") for e in runs),
            "LastRunStart": last.get("StartTime"), "LastRunStatus": last.get("Status", ""),
            "LastRunDetail": (last.get("StatusDetails") or "")[:200],
            "LastRunExecutionId": last.get("WindowExecutionId", ""),
            "LastSuccess": ok.get("StartTime"),
            "NextRun": w.get("NextExecutionTime", ""),
        })
    return rows


def _inspector_enabled(ctx, insp) -> dict | None:
    """{'ec2': bool, 'ecr': bool, 'lambda': bool} for this account, None when Inspector is off here, or {}
    (noted) when the status call failed for this account, so it is unknown.
    Off is a state, not an error: CloudTrail, Config and GuardDuty shows it per region (Inspector column)."""
    resp = insp.batch_get_account_status(accountIds=[ctx.account])
    st = resp.get("accounts", [])
    failed = resp.get("failedAccounts") or []
    if not st and failed:
        ctx.note(failed[0].get("errorCode") or "InspectorStatusFailed",
                 f"inspector2:BatchGetAccountStatus {ctx.region}: {failed[0].get('errorMessage', '')}")
        return {}
    if not st or (st[0].get("state") or {}).get("status") not in ("ENABLED", "ENABLING"):
        return None
    rs = st[0].get("resourceState") or {}
    return {k: (rs.get(k) or {}).get("status") == "ENABLED" for k in ("ec2", "ecr", "lambda")}


_FINDING_TYPES = {"AWS_EC2_INSTANCE": "EC2 Instance", "AWS_LAMBDA_FUNCTION": "Lambda Function",
                  "AWS_ECR_CONTAINER_IMAGE": "ECR Repository", "AWS_ECR_REPOSITORY": "ECR Repository"}


@collector("inspector", "Inspector Findings", "patching", "inspector2",
           actions=["inspector2:BatchGetAccountStatus", "inspector2:ListCoverage",
                    "inspector2:ListFindingAggregations", "inspector2:ListFindings"])
def inspector(ctx):
    """One row per resource Inspector covers (EC2 instances, Lambda functions, ECR repositories):
    scan status, severity counts and the critical/high CVEs with a fix available."""
    insp = ctx.client("inspector2")
    enabled = _inspector_enabled(ctx, insp)
    if not enabled:
        return []
    # a delegated administrator sees every member's data: ask for this account only
    mine = [{"comparison": "EQUALS", "value": ctx.account}]
    rows: dict[tuple, dict] = {}     # (resource type, resource ID): a function and a repository may share a name
    for c in paginate(insp, "list_coverage", "coveredResources",
                      filterCriteria={"accountId": mine,
                                      "resourceType": [{"comparison": "EQUALS", "value": "AWS_EC2_INSTANCE"}]}):
        rid = c.get("resourceId", "")
        st = c.get("scanStatus") or {}
        rows["EC2 Instance", rid] = {"ResourceType": "EC2 Instance", "ResourceId": rid, "ScanStatus": st.get("statusCode", ""),
                     "ScanReason": st.get("reason", ""), "ScanMode": c.get("scanMode", ""),
                     "LastScanned": c.get("lastScannedAt"), "Critical": 0, "High": 0, "Medium": 0,
                     "CriticalHighCVEs": "", "FixAvailable": 0, "ExploitAvailable": 0, "_cves": set()}
    for agg_type, key, label in (("AWS_EC2_INSTANCE", "ec2InstanceAggregation", "EC2 Instance"),
                                 ("AWS_LAMBDA_FUNCTION", "lambdaFunctionAggregation", "Lambda Function"),
                                 ("REPOSITORY", "repositoryAggregation", "ECR Repository")):
        for resp in ctx.try_call(f"inspector2:ListFindingAggregations {agg_type}", lambda: list(paginate(
                insp, "list_finding_aggregations", "responses", aggregationType=agg_type,
                accountIds=mine)), default=[]):
            a = next(iter(resp.values()), {}) if key not in resp else resp[key]
            rid = a.get("instanceId") or a.get("functionName") or a.get("repository") or a.get("resourceId", "")
            if not rid:
                continue
            sc = a.get("severityCounts") or {}
            r = rows.setdefault((label, rid), {"ResourceType": label, "ResourceId": rid, "ScanStatus": "", "ScanReason": "",
                                      "ScanMode": "", "LastScanned": None, "Critical": 0, "High": 0, "Medium": 0,
                                      "CriticalHighCVEs": "", "FixAvailable": 0, "ExploitAvailable": 0,
                                      "_cves": set()})
            r.update({"Critical": sc.get("critical", 0), "High": sc.get("high", 0), "Medium": sc.get("medium", 0)})
            if label == "EC2 Instance":
                r["OperatingSystem"] = a.get("operatingSystem", "")
    flt = {"awsAccountId": mine,
           "findingStatus": [{"comparison": "EQUALS", "value": "ACTIVE"}],
           "findingType": [{"comparison": "EQUALS", "value": "PACKAGE_VULNERABILITY"}],
           "severity": [{"comparison": "EQUALS", "value": "CRITICAL"}, {"comparison": "EQUALS", "value": "HIGH"}]}
    seen = 0
    for f in paginate(insp, "list_findings", "findings", filterCriteria=flt):
        seen += 1
        if seen > INSPECTOR_FINDINGS_CAP:
            ctx.note("InspectorFindingsCapped", f"more than {INSPECTOR_FINDINGS_CAP} critical/high Inspector findings "
                     f"in {ctx.region}; CVE lists show the first {INSPECTOR_FINDINGS_CAP}", severity="info", truncated=True)
            break
        cve = (f.get("packageVulnerabilityDetails") or {}).get("vulnerabilityId", "")
        for res in f.get("resources", []):
            rid = res.get("id", "")
            if res.get("type") == "AWS_LAMBDA_FUNCTION":
                rid = rid.split(":function:")[-1].split(":")[0]
            elif res.get("type") in ("AWS_ECR_CONTAINER_IMAGE",):
                rid = ((res.get("details") or {}).get("awsEcrContainerImage") or {}).get("repositoryName", rid)
            r = rows.get((_FINDING_TYPES.get(res.get("type")), rid))
            if r is None:
                continue
            if cve:
                r["_cves"].add(cve)
            r["FixAvailable"] += f.get("fixAvailable") in ("YES", "PARTIAL")
            r["ExploitAvailable"] += f.get("exploitAvailable") == "YES"
    out = []
    for r in rows.values():
        cves = sorted(r.pop("_cves"))
        r["CriticalHighCVEs"] = join(cves[:40]) + (f" (+{len(cves) - 40} more)" if len(cves) > 40 else "")
        r["_cve_list"] = cves
        out.append(r)
    return sorted(out, key=lambda r: (-(r["Critical"] or 0), -(r["High"] or 0), r["ResourceId"]))


def _reachable_from(steps: list[dict]) -> str:
    """Where the open path starts, from the component types along it (the first step is the entry point;
    an Internet gateway in front of a load balancer is still the Internet)."""
    # The API documents no fixed componentType values, so match loosely on the type and on the ID prefix
    # (igw-, vgw-, pcx-), which EC2 always uses for these gateways.
    types = [str(s.get("componentType", "")).lower().replace(" ", "").replace("_", "") for s in steps]
    ids = [str(s.get("componentId", "")).lower() for s in steps]
    for word, prefix, label in (("internetgateway", "igw-", "Internet"), ("virtualprivategateway", "vgw-", "VPN"),
                                ("vpn", "vpn-", "VPN"), ("peering", "pcx-", "VPC peering")):
        if any(word in t for t in types) or any(i.startswith(prefix) for i in ids):
            return label
    return (steps[0].get("componentType", "") if steps else "").split("::")[-1]


@collector("inspector_reachability", "Open Ports (Inspector)", "patching", "inspector2",
           actions=["inspector2:BatchGetAccountStatus", "inspector2:ListFindings"])
def inspector_reachability(ctx):
    """One row per Inspector network reachability finding: a port range of an EC2 instance that can be
    reached through AWS networking (security groups, network ACLs, route tables, gateways, load balancers).
    This is NOT the host firewall (iptables, Windows Firewall): a port can be reachable here and still be
    blocked on the instance. Inspector evaluates every 12 hours and only when EC2 scanning is on."""
    insp = ctx.client("inspector2")
    enabled = _inspector_enabled(ctx, insp)
    if enabled is None:             # noted so the empty Open Ports sheet can say why
        ctx.note("InspectorOff", f"Amazon Inspector is not activated in {ctx.region}", severity="info")
    if not enabled:
        return []
    if not enabled["ec2"]:
        ctx.note("InspectorEc2ScanningOff", f"Inspector EC2 scanning is not activated in {ctx.region}; "
                 "network reachability findings are only produced for EC2", severity="info")
        return []
    flt = {"awsAccountId": [{"comparison": "EQUALS", "value": ctx.account}],
           "findingStatus": [{"comparison": "EQUALS", "value": "ACTIVE"}],
           "findingType": [{"comparison": "EQUALS", "value": "NETWORK_REACHABILITY"}]}
    rows, seen = [], 0
    for f in paginate(insp, "list_findings", "findings", filterCriteria=flt):
        seen += 1
        if seen > INSPECTOR_FINDINGS_CAP:
            ctx.note("InspectorReachabilityCapped", f"more than {INSPECTOR_FINDINGS_CAP} network reachability "
                     f"findings in {ctx.region}; the first {INSPECTOR_FINDINGS_CAP} are shown", severity="info",
                     truncated=True)
            break
        d = f.get("networkReachabilityDetails") or {}
        pr = d.get("openPortRange") or {}
        lo, hi = pr.get("begin"), pr.get("end")
        steps = (d.get("networkPath") or {}).get("steps") or []
        for res in f.get("resources", []):
            if res.get("type") != "AWS_EC2_INSTANCE":
                continue
            rows.append({
                "InstanceId": res.get("id", ""), "Protocol": d.get("protocol", ""),
                "Ports": "" if lo is None else (str(lo) if lo == hi or hi is None else f"{lo}-{hi}"),
                "ReachableFrom": _reachable_from(steps),
                "Path": " > ".join(f"{str(s.get('componentType', '')).split('::')[-1]} {s.get('componentId', '')}".strip()
                                   for s in steps),
                "Severity": f.get("severity", ""), "Title": f.get("title", ""),
                "FirstSeen": f.get("firstObservedAt"), "LastSeen": f.get("lastObservedAt"),
            })
    return sorted(rows, key=lambda r: (r["InstanceId"], r["Protocol"], r["Ports"]))


# ---- EC2 Image Builder --------------------------------------------------------------------------
IMAGE_PIPELINE_BUILDS_CAP = 100   # newest-first order isn't promised, so read up to this many builds per pipeline


def _paged(client, op: str, key: str, **kwargs):
    """Items of a list call. Image Builder's token is lowercase `nextToken`, so the shared helper's
    NextToken fallback would cut an older SDK (no paginator) to its first page."""
    if client.can_paginate(op):
        for page in client.get_paginator(op).paginate(**kwargs):
            yield from page.get(key, [])
        return
    token = None
    for _ in range(1000):
        resp = getattr(client, op)(**kwargs, **({"nextToken": token} if token else {}))
        yield from resp.get(key, [])
        token = resp.get("nextToken")
        if not token:
            return


def _arn_name(arn) -> str:
    """'recipe-name' from .../image-recipe/recipe-name/1.0.0 (the name is the segment after the type)."""
    parts = str(arn or "").split(":")[-1].split("/")
    return parts[1] if len(parts) > 1 else ""


@collector("imagebuilder", "Image Builder Pipelines", "patching", "imagebuilder",
           actions=["imagebuilder:ListImagePipelines", "imagebuilder:ListImagePipelineImages"])
def imagebuilder_pipelines(ctx):
    """One row per image pipeline: is it enabled, on what schedule, and did it produce an image lately.
    Golden AMIs that are never rebuilt are patching debt, so the newest build and the newest successful
    build (state AVAILABLE) are read from the pipeline's images."""
    from ..session import fips_off_note
    if fips_off_note(ctx, "EC2 Image Builder"):
        return []
    ib = ctx.client("imagebuilder")
    rows = []
    for p in _paged(ib, "list_image_pipelines", "imagePipelineList"):
        sch = p.get("schedule") or {}
        builds = ctx.try_call(f"imagebuilder:ListImagePipelineImages {p.get('name')}", lambda a=p["arn"]: [
            x for _, x in zip(range(IMAGE_PIPELINE_BUILDS_CAP),
                              _paged(ib, "list_image_pipeline_images", "imageSummaryList", imagePipelineArn=a))],
            default=None)
        latest = ok = None
        if builds:     # dateCreated is ISO 8601 (Z), so the strings sort in time order
            latest = max(builds, key=lambda b: b.get("dateCreated", ""))
            good = [b for b in builds if (b.get("state") or {}).get("status") == "AVAILABLE"]
            ok = max(good, key=lambda b: b.get("dateCreated", "")) if good else None
        rows.append({
            "PipelineName": p.get("name"),
            "Status": p.get("status"),
            "Platform": p.get("platform", ""),
            "Schedule": sch.get("scheduleExpression", "") or "manual only",
            "StartCondition": sch.get("pipelineExecutionStartCondition", ""),
            "Timezone": sch.get("timezone", ""),
            "LastRun": p.get("dateLastRun"),
            "LastRunStatus": p.get("lastRunStatus", ""),
            "NextRun": p.get("dateNextRun"),
            "ConsecutiveFailures": p.get("consecutiveFailures", 0),
            "LatestBuild": "<not readable>" if builds is None else (latest or {}).get("dateCreated", ""),
            "LatestBuildStatus": "" if not latest else (latest.get("state") or {}).get("status", ""),
            "LastSuccessfulBuild": "" if not ok else ok.get("dateCreated", ""),
            "LastSuccessDays": days_since(ok["dateCreated"]) if ok and ok.get("dateCreated") else "",
            "ImageRecipe": _arn_name(p.get("imageRecipeArn") or p.get("containerRecipeArn")),
            "InfrastructureConfig": _arn_name(p.get("infrastructureConfigurationArn")),
            "DistributionConfig": _arn_name(p.get("distributionConfigurationArn")),
            "Created": p.get("dateCreated"),
            "Updated": p.get("dateUpdated"),
            "Tags": tags_str(p.get("tags")),
            "_arn": p.get("arn", ""),
            "_builds_read": builds is not None,
        })
    return rows
