from botocore.exceptions import ClientError

from ..registry import collector
from ..util import error_code, join, paginate


@collector("cloudtrail_trails", "CloudTrail Trails", "security", "cloudtrail", dedupe="TrailARN",
           actions=["cloudtrail:DescribeTrails", "cloudtrail:GetTrailStatus"])
def cloudtrail_trails(ctx):
    """Trails that apply to this region, including shadow copies of multi-region and
    organization trails (an organization trail is only visible this way from a member
    account). The runner keeps one row per trail ARN."""
    ct = ctx.client("cloudtrail")
    rows = []
    for t in ct.describe_trails(includeShadowTrails=True).get("trailList", []):
        home = t.get("HomeRegion") or ctx.region
        try:
            status = ctx.client("cloudtrail", home).get_trail_status(Name=t["TrailARN"])
            logging = status.get("IsLogging")
        except ClientError as exc:
            status, code = {}, error_code(exc)
            if t.get("IsOrganizationTrail"):
                # Member accounts usually can't read an organization trail's status: expected, not a gap.
                logging = "Managed by organization"
                ctx.note(code, f"GetTrailStatus {t['Name']}: organization trail status not readable here",
                         severity="info")
            else:
                logging = f"<{code}>"
                ctx.note(code, f"GetTrailStatus {t['Name']}: {exc}")
        rows.append({
            "Name": t["Name"],
            "HomeRegion": home,
            "IsLogging": logging,
            "MultiRegion": t.get("IsMultiRegionTrail"),
            "OrganizationTrail": t.get("IsOrganizationTrail"),
            "IncludeGlobalEvents": t.get("IncludeGlobalServiceEvents"),
            "LogFileValidation": t.get("LogFileValidationEnabled"),
            "KmsKeyId": t.get("KmsKeyId", ""),
            "S3Bucket": t.get("S3BucketName"),
            "CloudWatchLogGroup": (t.get("CloudWatchLogsLogGroupArn") or "").split(":log-group:")[-1].rstrip(":*"),
            "LatestDeliveryTime": status.get("LatestDeliveryTime", ""),
            "TrailARN": t["TrailARN"],
        })
    return rows


@collector("config_recorders", "AWS Config Recorders", "security", "config",
           actions=["config:DescribeConfigurationRecorders", "config:DescribeConfigurationRecorderStatus",
                    "config:DescribeDeliveryChannels"])
def config_recorders(ctx):
    cfg = ctx.client("config")
    recorders = cfg.describe_configuration_recorders().get("ConfigurationRecorders", [])
    if not recorders:
        return [{"Name": "(none)", "Recording": False, "AllSupported": "", "IncludeGlobalResources": "",
                 "LastStatus": "", "RoleArn": "", "DeliveryBucket": ""}]
    status = {s["name"]: s for s in cfg.describe_configuration_recorder_status()
              .get("ConfigurationRecordersStatus", [])}
    channels = cfg.describe_delivery_channels().get("DeliveryChannels", [])
    rows = []
    for r in recorders:
        group = r.get("recordingGroup", {})
        st = status.get(r["name"], {})
        rows.append({
            "Name": r["name"],
            "Recording": st.get("recording", False),
            "AllSupported": group.get("allSupported"),
            "IncludeGlobalResources": group.get("includeGlobalResourceTypes"),
            "LastStatus": st.get("lastStatus", ""),
            "RoleArn": r.get("roleARN"),
            "DeliveryBucket": join(c.get("s3BucketName") for c in channels),
        })
    return rows


@collector("guardduty_detectors", "GuardDuty", "security", "guardduty",
           actions=["guardduty:ListDetectors", "guardduty:GetDetector", "guardduty:GetFindingsStatistics"])
def guardduty_detectors(ctx):
    gd = ctx.client("guardduty")
    ids = list(paginate(gd, "list_detectors", "DetectorIds"))
    if not ids:
        return [{"DetectorId": "(none)", "Status": "NOT ENABLED"}]
    rows = []
    for did in ids:
        d = gd.get_detector(DetectorId=did)
        counts = {}
        try:
            stats = gd.get_findings_statistics(
                DetectorId=did, FindingStatisticTypes=["COUNT_BY_SEVERITY"],
                FindingCriteria={"Criterion": {"service.archived": {"Eq": ["false"]}}})
            for sev, n in stats.get("FindingStatistics", {}).get("CountBySeverity", {}).items():
                band = "High" if float(sev) >= 7 else "Medium" if float(sev) >= 4 else "Low"
                counts[band] = counts.get(band, 0) + n
        except ClientError as exc:
            counts = {"High": f"<{error_code(exc)}>"}
        rows.append({
            "DetectorId": did,
            "Status": d.get("Status"),
            "PublishingFrequency": d.get("FindingPublishingFrequency"),
            "ActiveFindingsHigh": counts.get("High", 0),
            "ActiveFindingsMedium": counts.get("Medium", 0),
            "ActiveFindingsLow": counts.get("Low", 0),
            "CreatedAt": d.get("CreatedAt"),
        })
    return rows


@collector("securityhub", "Security Hub", "security", "securityhub",
           actions=["securityhub:DescribeHub", "securityhub:GetEnabledStandards"])
def securityhub(ctx):
    sh = ctx.client("securityhub")
    try:
        hub = sh.describe_hub()
    except ClientError as exc:
        if error_code(exc) in ("InvalidAccessException", "ResourceNotFoundException"):
            return [{"Enabled": False, "Standards": "", "AutoEnableControls": "", "SubscribedAt": ""}]
        raise
    standards = [s["StandardsArn"].split("/standards/")[-1] + f" [{s.get('StandardsStatus')}]"
                 for s in paginate(sh, "get_enabled_standards", "StandardsSubscriptions")]
    return [{
        "Enabled": True,
        "Standards": join(standards),
        "AutoEnableControls": hub.get("AutoEnableControls"),
        "SubscribedAt": hub.get("SubscribedAt"),
    }]


@collector("kms_keys", "KMS Customer-Managed Keys", "security", "kms",
           actions=["kms:ListKeys", "kms:DescribeKey", "kms:ListAliases", "kms:GetKeyRotationStatus"])
def kms_keys(ctx):
    kms = ctx.client("kms")
    aliases: dict[str, list[str]] = {}
    for a in paginate(kms, "list_aliases", "Aliases"):
        if a.get("TargetKeyId"):
            aliases.setdefault(a["TargetKeyId"], []).append(a["AliasName"])
    rows = []
    for k in paginate(kms, "list_keys", "Keys"):
        names = aliases.get(k["KeyId"], [])
        md = ctx.try_call(f"kms:DescribeKey {k['KeyId']}", kms.describe_key, KeyId=k["KeyId"], default={}) \
            .get("KeyMetadata", {})
        if not md:
            # Unreadable key: keep it (flagged) unless its alias proves it is AWS-managed.
            if names and all(n.startswith("alias/aws/") for n in names):
                continue
            md = {"KeyState": "<DescribeKey denied>", "KeyManager": "unknown"}
        elif md.get("KeyManager") != "CUSTOMER":
            continue
        rotation = ""
        if md.get("KeySpec") == "SYMMETRIC_DEFAULT" and md.get("Origin") == "AWS_KMS" \
                and md.get("KeyState") == "Enabled":
            rotation = ctx.try_call(f"kms:GetKeyRotationStatus {k['KeyId']}", kms.get_key_rotation_status,
                                    KeyId=k["KeyId"], default={}).get("KeyRotationEnabled", "")
        rows.append({
            "KeyId": k["KeyId"],
            "KeyManager": md.get("KeyManager", ""),
            "Aliases": join(aliases.get(k["KeyId"], [])),
            "State": md.get("KeyState"),
            "KeySpec": md.get("KeySpec"),
            "KeyUsage": md.get("KeyUsage"),
            "Origin": md.get("Origin"),
            "RotationEnabled": rotation,
            "MultiRegion": md.get("MultiRegion"),
            "CreationDate": md.get("CreationDate"),
            "Description": md.get("Description"),
        })
    return rows
