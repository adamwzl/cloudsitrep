"""Security status collectors: Security Hub, IAM Access Analyzer, Macie, AWS WAF and Network Firewall.

Read-only. For the three "is it on, and what does it say" services a region where the service is off is a
row ("No", "Not enabled", "No analyzer"), never an error; only a failed call is recorded. Finding counts are
capped (a count call must stay cheap): the cap is in the row, and a capped number is shown as "300+".
Regions where boto3 has no endpoint for a service (Macie in GovCloud, for one) are skipped by the runner.
"""
from botocore.exceptions import ClientError

from ..registry import collector
from ..util import error_code, join, paginate, tags_str
from .patchops import _paged

SECURITYHUB_PAGES = 3          # GetFindings pages of 100 per severity: more than 300 shows as "300+"
ANALYZER_PAGES = 5             # ListFindingsV2 pages of 100 per analyzer
EXTERNAL_ANALYZERS = ("ACCOUNT", "ORGANIZATION")    # external-access analyzers; the other types are unused / internal access


def _error_says(exc, codes, text) -> bool:
    return isinstance(exc, ClientError) and error_code(exc) in codes and text in str(exc).lower()


# ---- AWS Security Hub ---------------------------------------------------------------------------

def _standard_name(arn) -> str:
    """'aws-foundational-security-best-practices v1.0.0' from the standard's ARN."""
    tail = str(arn).split("standards/")[-1].split("ruleset/")[-1]
    return tail.replace("/v/", " v")


def _hub_findings(sh, severity, account, region):
    """(count, capped): ACTIVE findings not yet resolved or suppressed (workflow NEW or NOTIFIED) of one severity
    label, for this account and region. GetFindings has no total, so pages of 100 are counted up to the cap.
    Passed controls are INFORMATIONAL, so CRITICAL and HIGH are the open problems from every integration."""
    eq = lambda v: {"Value": v, "Comparison": "EQUALS"}    # noqa: E731
    filters = {"AwsAccountId": [eq(account)], "Region": [eq(region)], "RecordState": [eq("ACTIVE")],
               "WorkflowStatus": [eq("NEW"), eq("NOTIFIED")], "SeverityLabel": [eq(severity)]}
    n, token = 0, None
    for _ in range(SECURITYHUB_PAGES):
        resp = sh.get_findings(Filters=filters, MaxResults=100, **({"NextToken": token} if token else {}))
        n += len(resp.get("Findings", []))
        token = resp.get("NextToken")
        if not token:
            return n, False
    return n, True


@collector("securityhub", "Security Hub", "ops", "securityhub",
           actions=["securityhub:DescribeHub", "securityhub:GetEnabledStandards", "securityhub:GetFindings"])
def securityhub(ctx):
    """One row per region: Security Hub enabled or not, its standards, and how many critical and high findings
    are open. Not subscribed is Enabled = False, not an error."""
    sh = ctx.client("securityhub")
    try:
        hub = sh.describe_hub()
    except ClientError as exc:
        if _error_says(exc, ("InvalidAccessException",), "not subscribed") or error_code(exc) == "ResourceNotFoundException":
            return [{"Enabled": False, "Standards": "", "StandardsActive": "", "CriticalFindings": "", "HighFindings": "",
                     "FindingsCapped": "", "Note": "Security Hub is not enabled in this region"}]
        raise
    stds = ctx.try_call("securityhub:GetEnabledStandards", lambda: list(paginate(
        sh, "get_enabled_standards", "StandardsSubscriptions")), default=None)
    counts = {}
    for sev in ("CRITICAL", "HIGH"):
        counts[sev] = ctx.try_call(f"securityhub:GetFindings {sev}", _hub_findings, sh, sev, ctx.account, ctx.region,
                                   default=None)
    row = {
        "Enabled": True,
        "SubscribedAt": hub.get("SubscribedAt", ""),
        "AutoEnableControls": hub.get("AutoEnableControls"),
        "ControlFindingGenerator": hub.get("ControlFindingGenerator", ""),
        "Standards": "<not readable>" if stds is None else join(
            f"{_standard_name(s.get('StandardsArn'))} ({s.get('StandardsStatus')})" for s in stds),
        "StandardsActive": "" if stds is None else sum(
            s.get("StandardsStatus") in ("READY", "PENDING", "INCOMPLETE") for s in stds),
        "CriticalFindings": "" if counts["CRITICAL"] is None else counts["CRITICAL"][0],
        "HighFindings": "" if counts["HIGH"] is None else counts["HIGH"][0],
        "FindingsCapped": "" if None in counts.values() else any(c[1] for c in counts.values()),
        "Note": "",
        "_arn": hub.get("HubArn", ""),
    }
    return [row]


# ---- IAM Access Analyzer ------------------------------------------------------------------------

def _analyzer_findings(aa, arn):
    """(findings, capped): ACTIVE findings of one analyzer, up to ANALYZER_PAGES pages of 100."""
    op = "list_findings_v2" if hasattr(aa, "list_findings_v2") else "list_findings"
    flt = {"status": {"eq": ["ACTIVE"]}}
    out, token = [], None
    for _ in range(ANALYZER_PAGES):
        resp = getattr(aa, op)(analyzerArn=arn, filter=flt, maxResults=100, **({"nextToken": token} if token else {}))
        out.extend(resp.get("findings", []))
        token = resp.get("nextToken")
        if not token:
            return out, False
    return out, True


@collector("access_analyzer", "IAM Access Analyzer", "ops", "accessanalyzer",
           actions=["access-analyzer:ListAnalyzers", "access-analyzer:ListFindings"])
def access_analyzer(ctx):
    """One row per analyzer with its active finding count, and a "No analyzer" row in a region that has no
    external-access (account or organization) analyzer. An organization analyzer in the delegated
    administrator account covers member accounts, which show no analyzer of their own."""
    aa = ctx.client("accessanalyzer")
    rows = []
    for a in _paged(aa, "list_analyzers", "analyzers"):
        found, capped = (None, False)
        if a.get("status") == "ACTIVE":
            got = ctx.try_call(f"access-analyzer:ListFindings {a.get('name')}", _analyzer_findings, aa, a["arn"],
                               default=None)
            found, capped = got if got else (None, False)
        by_type = {}
        for f in found or []:
            k = f.get("resourceType", "")
            by_type[k] = by_type.get(k, 0) + 1
        rows.append({
            "AnalyzerName": a.get("name"),
            "Type": a.get("type"),
            "Status": a.get("status"),
            "StatusReason": (a.get("statusReason") or {}).get("code", ""),
            "ExternalAccess": a.get("type") in EXTERNAL_ANALYZERS,
            "ActiveFindings": "" if found is None else len(found),
            "FindingsCapped": capped,
            "ActiveByResourceType": join(f"{k.replace('AWS::', '')}: {n}" for k, n in sorted(by_type.items())),
            "LastResourceAnalyzed": a.get("lastResourceAnalyzed", ""),
            "LastAnalyzedAt": a.get("lastResourceAnalyzedAt"),
            "Created": a.get("createdAt"),
            "Tags": tags_str(a.get("tags")),
            "_arn": a.get("arn", ""),
        })
    if not any(r["ExternalAccess"] and r["Status"] == "ACTIVE" for r in rows):
        rows.append({"AnalyzerName": "(none)", "Type": "", "Status": "No analyzer", "StatusReason": "",
                     "ExternalAccess": False, "ActiveFindings": "", "FindingsCapped": "", "ActiveByResourceType": "",
                     "LastResourceAnalyzed": "", "LastAnalyzedAt": None, "Created": None, "Tags": "", "_arn": ""})
    return sorted(rows, key=lambda r: str(r["AnalyzerName"]).lower())


# ---- Amazon Macie -------------------------------------------------------------------------------

@collector("macie", "Macie", "ops", "macie2",
           actions=["macie2:GetMacieSession", "macie2:GetFindingStatistics", "macie2:ListClassificationJobs"])
def macie(ctx):
    """One row per region: Macie status and its open findings by severity. Not enabled is a row."""
    from ..session import not_in_govcloud_note
    if not_in_govcloud_note(ctx, "Macie"):
        return []
    mc = ctx.client("macie2")
    try:
        s = mc.get_macie_session()
    except ClientError as exc:
        if _error_says(exc, ("AccessDeniedException",), "not enabled"):
            return [{"Status": "Not enabled", "FindingPublishingFrequency": "", "HighFindings": "", "MediumFindings": "",
                     "LowFindings": "", "ClassificationJobs": "", "LastJobCreated": None}]
        raise
    row = {"Status": s.get("status"), "FindingPublishingFrequency": s.get("findingPublishingFrequency", ""),
           "Enabled": s.get("createdAt"), "HighFindings": "", "MediumFindings": "", "LowFindings": "",
           "ClassificationJobs": "", "LastJobCreated": None}
    if s.get("status") != "ENABLED":      # PAUSED: Macie stops all activity, the old findings are not current
        return [row]
    stats = ctx.try_call("macie2:GetFindingStatistics", lambda: mc.get_finding_statistics(
        groupBy="severity.description", findingCriteria={"criterion": {     # not a member account's findings
            "archived": {"eq": ["false"]}, "accountId": {"eq": [ctx.account]}}}), default=None)
    if stats is not None:     # not archived (not suppressed) findings, by severity
        by = {g.get("groupKey"): g.get("count", 0) for g in stats.get("countsByGroup", [])}
        row.update({"HighFindings": by.get("High", 0), "MediumFindings": by.get("Medium", 0),
                    "LowFindings": by.get("Low", 0)})
    jobs = ctx.try_call("macie2:ListClassificationJobs", lambda: list(paginate(
        mc, "list_classification_jobs", "items")), default=None)
    if jobs is not None:
        row["ClassificationJobs"] = len(jobs)
        row["LastJobCreated"] = max((j.get("createdAt") for j in jobs if j.get("createdAt")), default=None)
    return [row]


# ---- AWS WAF ------------------------------------------------------------------------------------

REGIONAL_TARGETS = ("APPLICATION_LOAD_BALANCER", "API_GATEWAY", "APPSYNC", "COGNITO_USER_POOL",
                    "APP_RUNNER_SERVICE", "VERIFIED_ACCESS_INSTANCE")
TARGET_LABEL = {"APPLICATION_LOAD_BALANCER": "ALB", "API_GATEWAY": "API Gateway", "APPSYNC": "AppSync",
                "COGNITO_USER_POOL": "Cognito", "APP_RUNNER_SERVICE": "App Runner",
                "VERIFIED_ACCESS_INSTANCE": "Verified Access"}


def _waf_list(waf, scope):
    """Web ACL summaries. wafv2 pages with NextMarker and has no SDK paginator."""
    out, marker = [], None
    for _ in range(1000):
        resp = waf.list_web_acls(Scope=scope, Limit=100, **({"NextMarker": marker} if marker else {}))
        out.extend(resp.get("WebACLs", []))
        marker = resp.get("NextMarker")
        if not marker or not resp.get("WebACLs"):
            return out
    return out


def _managed_groups(rules) -> str:
    """Managed rule groups used as a rule's statement (or inside an AND / OR / NOT of one)."""
    found = []

    def walk(st):
        if not st:
            return
        if "ManagedRuleGroupStatement" in st:
            found.append(st["ManagedRuleGroupStatement"].get("Name", ""))
        for k in ("AndStatement", "OrStatement"):
            for sub in (st.get(k) or {}).get("Statements", []):
                walk(sub)
        walk((st.get("NotStatement") or {}).get("Statement"))
        walk((st.get("RateBasedStatement") or {}).get("ScopeDownStatement"))
    for r in rules or []:
        walk(r.get("Statement"))
    return join(sorted(set(found)))


@collector("waf_web_acls", "WAF Web ACLs", "ops", "wafv2",
           actions=["wafv2:ListWebACLs", "wafv2:GetWebACL", "wafv2:ListResourcesForWebACL",
                    "cloudfront:ListDistributionsByWebACLId"])
def waf_web_acls(ctx):
    """Regional web ACLs in every region, plus CloudFront-scope web ACLs once, from us-east-1 (CloudFront is
    not in GovCloud). Each ACL shows what it protects: ALBs, API Gateway stages, AppSync, Cognito and so on
    from ListResourcesForWebACL; CloudFront distributions from CloudFront's own call."""
    waf = ctx.client("wafv2")
    wanted = [t for t in REGIONAL_TARGETS if t in waf.meta.service_model.operation_model(
        "ListResourcesForWebACL").input_shape.members["ResourceType"].enum]
    scopes = ["REGIONAL"] + (["CLOUDFRONT"] if ctx.region == "us-east-1" and ctx.partition == "aws" else [])
    rows = []
    for scope in scopes:
        for s in _waf_list(waf, scope):
            acl = ctx.try_call(f"wafv2:GetWebACL {s.get('Name')}", lambda s=s: waf.get_web_acl(
                Name=s["Name"], Scope=scope, Id=s["Id"]).get("WebACL"), default=None) or {}
            targets, counts = [], {}
            if scope == "REGIONAL":
                for t in wanted:
                    try:
                        arns = waf.list_resources_for_web_acl(WebACLArn=s["ARN"], ResourceType=t).get("ResourceArns", [])
                    except ClientError as exc:
                        if error_code(exc) in ("WAFInvalidParameterException", "WAFInvalidOperationException"):
                            continue     # this resource type is not available in the region
                        ctx.note(error_code(exc), f"wafv2:ListResourcesForWebACL {s.get('Name')} {t}: {exc}")
                        targets = None
                        break
                    targets.extend(arns)
                    if arns:
                        counts[TARGET_LABEL[t]] = len(arns)
            else:
                ds = ctx.try_call(f"cloudfront:ListDistributionsByWebACLId {s.get('Name')}", lambda s=s: list(
                    _paged_cf(ctx.client("cloudfront"), s["ARN"])), default=None)
                targets = None if ds is None else ds
                counts = {} if not ds else {"CloudFront": len(ds)}
            rows.append({
                "Name": s.get("Name"),
                "Scope": scope,
                "DefaultAction": "Block" if "Block" in (acl.get("DefaultAction") or {}) else
                                 "Allow" if acl.get("DefaultAction") else "",
                "Rules": len(acl.get("Rules", [])) if acl else "",
                "ManagedRuleGroups": _managed_groups(acl.get("Rules")) if acl else "",
                "CapacityUnits": acl.get("Capacity", ""),
                "FirewallManager": bool(acl.get("ManagedByFirewallManager")),
                "ProtectedResources": "<not readable>" if targets is None else join(
                    f"{n} {k}" for k, n in counts.items()) or "(nothing associated)",
                "Description": (s.get("Description") or "")[:120],
                "_arn": s.get("ARN", ""),
                "_resources": [] if targets is None else list(targets),
                "_resources_read": targets is not None,
            })
    return sorted(rows, key=lambda r: (r["Scope"], str(r["Name"]).lower()))


def _paged_cf(cf, web_acl_arn):
    """CloudFront distribution IDs using a web ACL (the call pages with Marker / NextMarker)."""
    marker = None
    for _ in range(1000):
        resp = cf.list_distributions_by_web_acl_id(WebACLId=web_acl_arn, **({"Marker": marker} if marker else {}))
        dl = resp.get("DistributionList") or {}
        yield from (d.get("Id") for d in dl.get("Items", []))
        marker = dl.get("NextMarker")
        if not marker:
            return


# ---- AWS Network Firewall -----------------------------------------------------------------------

@collector("network_firewalls", "Network Firewalls", "ops", "network-firewall",
           actions=["network-firewall:ListFirewalls", "network-firewall:DescribeFirewall"])
def network_firewalls(ctx):
    nf = ctx.client("network-firewall")
    rows = []
    for item in paginate(nf, "list_firewalls", "Firewalls"):
        d = ctx.try_call(f"network-firewall:DescribeFirewall {item.get('FirewallName')}",
                         lambda a=item["FirewallArn"]: nf.describe_firewall(FirewallArn=a), default=None)
        if d is None:
            rows.append({"FirewallName": item.get("FirewallName"), "Status": "<not readable>", "_arn": item["FirewallArn"]})
            continue
        fw, st = d.get("Firewall") or {}, d.get("FirewallStatus") or {}
        syncs = st.get("SyncStates") or {}
        mappings = fw.get("SubnetMappings") or []
        rows.append({
            "FirewallName": fw.get("FirewallName") or item.get("FirewallName"),
            "Status": st.get("Status", ""),
            "ConfigSync": st.get("ConfigurationSyncStateSummary", ""),
            "VpcId": fw.get("VpcId", ""),
            "Subnets": join(m.get("SubnetId") for m in mappings),
            "AvailabilityZones": join(sorted(syncs)),
            "Endpoints": join(f"{az}: {(v.get('Attachment') or {}).get('Status', '?')}" for az, v in sorted(syncs.items())),
            "Policy": str(fw.get("FirewallPolicyArn", "")).split("/")[-1],
            "DeleteProtection": fw.get("DeleteProtection"),
            "SubnetChangeProtection": fw.get("SubnetChangeProtection"),
            "PolicyChangeProtection": fw.get("FirewallPolicyChangeProtection"),
            "Encryption": (fw.get("EncryptionConfiguration") or {}).get("Type", ""),
            "Description": (fw.get("Description") or "")[:120],
            "Tags": tags_str(fw.get("Tags")),
            "_arn": fw.get("FirewallArn") or item["FirewallArn"],
            "_vpc": fw.get("VpcId", ""),                                # for the network diagram later
            "_subnets": [m["SubnetId"] for m in mappings if m.get("SubnetId")],
        })
    return sorted(rows, key=lambda r: str(r["FirewallName"]).lower())
