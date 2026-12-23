"""Cost collectors: what the account costs, and what AWS itself recommends to cut it.

All read-only. Cost Explorer and Cost Optimization Hub exist only in the commercial partition
(us-east-1); in GovCloud, billing lives in the associated commercial account, so those two are
skipped with a note and the report says so. Compute Optimizer runs in both partitions (FIPS
endpoints in GovCloud); idle-resource recommendations are commercial only.

Cost Explorer bills $0.01 per API request: a run makes three (two cost queries, one forecast) per account,
more when a query spans pages.
"""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

from botocore.exceptions import ClientError

from ..registry import collector
from ..util import error_code


def _first_of_month(d: date) -> date:
    return d.replace(day=1)


def _add_month(d: date) -> date:
    return (d.replace(day=28) + timedelta(days=4)).replace(day=1)


def _today() -> date:
    return datetime.now(timezone.utc).date()     # Cost Explorer's days are UTC


def _account_filter(ctx) -> dict:
    return {"Dimensions": {"Key": "LINKED_ACCOUNT", "Values": [ctx.account]}}


def _not_commercial(ctx, what: str) -> bool:
    # the effective setting: the runner leaves ctx.fips unset (same rule as session.fips_off_note)
    fips = getattr(getattr(ctx, "aws", None), "fips", False) if getattr(ctx, "fips", None) is None else ctx.fips
    if ctx.partition == "aws" and fips:
        ctx.note("NoFipsEndpoint", f"{what} has no FIPS endpoint, and FIPS mode never falls back to a non-FIPS "
                 "one; run without --fips (or CLOUDSITREP_FIPS=off) to include costs.", severity="info")
        return True
    if ctx.partition != "aws":
        ctx.note("NotInPartition", f"{what} is only offered in the AWS commercial partition; in GovCloud, "
                 "costs and savings are reported by the associated commercial (billing) account. Run "
                 "the scan with -s cost there to see them.", severity="info")
        return True
    return False


def _ce_not_enabled(ctx, exc) -> bool:
    """Cost Explorer turned off, or billing data closed to IAM users: say how to enable it (info)."""
    msg = str(exc).lower()
    if "not enabled for cost explorer" in msg or "cost explorer has not been enabled" in msg \
            or "iam user access to billing" in msg:
        ctx.note(error_code(exc), "Cost Explorer isn't available to this identity: turn on Cost Explorer (Billing "
                 "and Cost Management > Cost Explorer) and, for IAM users and roles, 'IAM user and role access to "
                 "Billing information' in Account settings.", severity="info")
        return True
    return False


def _money(block) -> float | None:
    try:
        return round(float(block["Amount"]), 2)
    except (KeyError, TypeError, ValueError):
        return None


@collector("cost_by_service", "Cost by Service", "cost", "ce", is_global=True,
           actions=["ce:GetCostAndUsage"])
def cost_by_service(ctx):
    """Unblended cost per AWS service: last full month and this month so far (this account only)."""
    if _not_commercial(ctx, "Cost Explorer"):
        return []
    ce = ctx.client("ce")
    today = _today()
    this_month, last_month = _first_of_month(today), _first_of_month(_first_of_month(today) - timedelta(days=1))

    def by_service(start: date, end: date) -> dict[str, tuple[float, str]]:
        out, token = {}, None
        while True:
            kw = {"TimePeriod": {"Start": start.isoformat(), "End": end.isoformat()}, "Granularity": "MONTHLY",
                  "Metrics": ["UnblendedCost"], "GroupBy": [{"Type": "DIMENSION", "Key": "SERVICE"}],
                  "Filter": _account_filter(ctx)}
            if token:
                kw["NextPageToken"] = token
            resp = ce.get_cost_and_usage(**kw)
            for period in resp.get("ResultsByTime", []):
                for g in period.get("Groups", []):
                    m = g["Metrics"]["UnblendedCost"]
                    prev = out.get(g["Keys"][0], (0.0, m.get("Unit", "USD")))
                    out[g["Keys"][0]] = (round(prev[0] + float(m["Amount"]), 2), m.get("Unit", "USD"))
            token = resp.get("NextPageToken")
            if not token:
                return out

    try:
        last = by_service(last_month, this_month)
    except ClientError as exc:
        if _ce_not_enabled(ctx, exc):
            return []
        raise
    mtd = by_service(this_month, today) if today > this_month else {}   # the 1st: nothing billed yet
    # actuals stop at today's exclusive boundary, so the label ends yesterday
    so_far = (f"{this_month.strftime('%d %b')} - {(today - timedelta(days=1)).strftime('%d %b %Y')}"
              if today > this_month else "nothing yet (1st of the month)")
    rows = []
    for svc in sorted(set(last) | set(mtd)):
        lm, unit = last.get(svc, (0.0, "USD"))
        m, unit2 = mtd.get(svc, (0.0, unit))
        if not lm and not m:
            continue
        rows.append({"Service": svc, "LastMonth": lm, "MonthToDate": m, "Currency": unit2 or unit,
                     "LastMonthPeriod": last_month.strftime("%b %Y"), "MonthToDatePeriod": so_far})
    rows.sort(key=lambda r: -max(r["LastMonth"], r["MonthToDate"]))
    return rows


@collector("cost_forecast", "Cost Forecast", "cost", "ce", is_global=True,
           actions=["ce:GetCostForecast"])
def cost_forecast(ctx):
    """AWS's own forecast (80% interval) for the rest of this month and for next month."""
    if _not_commercial(ctx, "Cost Explorer"):
        return []
    ce = ctx.client("ce")
    today = _today()
    nxt = _add_month(_first_of_month(today))
    after = _add_month(nxt)
    # one request from today (the API accepts no later start date) to the end of next month, split by month
    try:
        r = ce.get_cost_forecast(TimePeriod={"Start": today.isoformat(), "End": after.isoformat()},
                                 Metric="UNBLENDED_COST", Granularity="MONTHLY", PredictionIntervalLevel=80,
                                 Filter=_account_filter(ctx))
    except ClientError as exc:
        if _ce_not_enabled(ctx, exc):
            return []
        if error_code(exc) == "DataUnavailableException":
            ctx.note("DataUnavailableException", "ce:GetCostForecast: not enough cost history yet", severity="info")
            return []
        raise
    unit = (r.get("Total") or {}).get("Unit", "USD")
    months = {str((x.get("TimePeriod") or {}).get("Start", ""))[:7]: x for x in r.get("ForecastResultsByTime", [])}
    rows = []
    for label, start, end in (("Rest of this month", today, nxt), ("Next month", nxt, after)):
        x = months.get(start.isoformat()[:7])
        if x is None:
            continue
        low, high = (_money({"Amount": x.get(f"PredictionInterval{k}Bound")}) for k in ("Lower", "Upper"))
        rows.append({"Period": label, "Start": start.isoformat(), "End": (end - timedelta(days=1)).isoformat(),
                     "Forecast": _money({"Amount": x.get("MeanValue")}), "Low": "" if low is None else low,
                     "High": "" if high is None else high, "Currency": unit})
    return rows


@collector("cost_optimization_hub", "Cost Optimization Hub", "cost", "cost-optimization-hub", is_global=True,
           actions=["cost-optimization-hub:ListRecommendations"])
def cost_optimization_hub(ctx):
    """AWS's consolidated savings recommendations for this account (rightsize, delete idle, stop,
    Graviton, upgrade, Savings Plans and Reserved Instances), one per resource, with monthly savings."""
    if _not_commercial(ctx, "Cost Optimization Hub"):
        return []
    hub = ctx.client("cost-optimization-hub", "us-east-1")      # its only endpoint, whatever the default Region
    scope = getattr(getattr(ctx, "aws", None), "scope", None)   # the selected Regions; None = every Region
    rows, outside = [], 0
    try:
        pages = hub.get_paginator("list_recommendations").paginate(filter={"accountIds": [ctx.account]})
        for page in pages:
            for r in page.get("items", []):
                # filtered here: the API's Region filter would also drop commitments, which have no Region
                if scope and r.get("region") not in (None, "", "global", *scope):
                    outside += 1
                    continue
                rows.append({
                    "Action": r.get("actionType", ""), "ResourceType": r.get("currentResourceType", ""),
                    "ResourceId": r.get("resourceId", ""), "Region": r.get("region", ""),
                    "Current": r.get("currentResourceSummary", ""), "Recommended": r.get("recommendedResourceSummary", ""),
                    "MonthlyCost": r.get("estimatedMonthlyCost"), "MonthlySavings": r.get("estimatedMonthlySavings"),
                    "SavingsPct": r.get("estimatedSavingsPercentage"), "Currency": r.get("currencyCode", "USD"),
                    "Effort": r.get("implementationEffort", ""), "RestartNeeded": r.get("restartNeeded"),
                    "RollbackPossible": r.get("rollbackPossible"), "Source": r.get("source", ""),
                    "RecommendationId": r.get("recommendationId", ""), "_arn": r.get("resourceArn", "")})
    except ClientError as exc:
        msg = str(exc).lower()
        if "enroll" in msg or "opt in" in msg or "opt-in" in msg:
            ctx.note(error_code(exc), "Cost Optimization Hub isn't turned on for this account (free): Billing and "
                     "Cost Management > Cost Optimization Hub > Enable.", severity="info")
            return []
        raise
    if outside:
        ctx.note("OutsideSelectedRegions", f"{outside} recommendation(s) left out: outside the selected Regions",
                 severity="info")
    return rows


def _co_savings(opt) -> float | None:
    s = ((opt or {}).get("savingsOpportunity") or {}).get("estimatedMonthlySavings") or {}
    try:
        return round(float(s.get("value")), 2) if s.get("value") is not None else None
    except (TypeError, ValueError):
        return None


def _paged(fetch, key: str):
    token = None
    while True:
        resp = fetch(**({"nextToken": token} if token else {}))
        yield from resp.get(key, [])
        token = resp.get("nextToken")
        if not token:
            return


@collector("compute_optimizer", "Compute Optimizer", "cost", "compute-optimizer",
           actions=["compute-optimizer:GetEC2InstanceRecommendations", "compute-optimizer:GetEBSVolumeRecommendations",
                    "compute-optimizer:GetLambdaFunctionRecommendations",
                    "compute-optimizer:GetAutoScalingGroupRecommendations", "compute-optimizer:GetIdleRecommendations",
                    "ec2:DescribeInstances", "autoscaling:DescribeAutoScalingGroups", "ec2:DescribeVolumes",
                    "lambda:ListFunctions"])
def compute_optimizer(ctx):
    """Right-sizing and idle-resource recommendations (EC2, Auto Scaling, EBS, Lambda) for this region.
    Needs Compute Optimizer opted in (free); recommendations appear about a day after opting in."""
    co = ctx.client("compute-optimizer")
    acct = {"accountIds": [ctx.account]}
    rows = []

    def add(rtype, rid, name, finding, current, opt, recommended, risk="", tags=()):
        from ..morechecks import replaced_by
        sav = _co_savings(opt)
        rows.append({"Finding": finding, "ResourceType": rtype, "ResourceId": rid, "Name": name,
                     "Current": current, "Recommended": recommended, "MonthlySavings": sav,
                     "SavingsPct": ((opt or {}).get("savingsOpportunity") or {}).get("savingsOpportunityPercentage"),
                     "PerformanceRisk": risk,
                     # owner from the recommendation's own tags: a cost-only scan has no inventory
                     "_replaced_by": replaced_by({"_tags": {t.get("key"): t.get("value") for t in tags or []}})})

    try:
        for r in _paged(lambda **k: co.get_ec2_instance_recommendations(**acct, **k), "instanceRecommendations"):
            if str(r.get("finding", "")).upper() == "OPTIMIZED":
                continue
            opts = sorted(r.get("recommendationOptions") or [], key=lambda o: o.get("rank", 99))
            best = opts[0] if opts else {}
            add("EC2 Instance", str(r.get("instanceArn", "")).split("/")[-1], r.get("instanceName", ""),
                r.get("finding", ""), r.get("currentInstanceType", ""), best, best.get("instanceType", ""),
                best.get("performanceRisk", ""), r.get("tags"))
    except ClientError as exc:
        if error_code(exc) in ("OptInRequiredException", "OptInRequired"):
            ctx.note(error_code(exc), "Compute Optimizer isn't opted in for this account (free): Compute Optimizer "
                     "console > Get started > Opt in. Right-sizing recommendations appear about a day later.",
                     severity="info")
            return []
        raise
    for fetch, key, kind in (
            (lambda **k: co.get_auto_scaling_group_recommendations(**acct, **k), "autoScalingGroupRecommendations",
             "asg"),
            (lambda **k: co.get_ebs_volume_recommendations(**acct, **k), "volumeRecommendations", "ebs"),
            (lambda **k: co.get_lambda_function_recommendations(**acct, **k), "lambdaFunctionRecommendations",
             "lambda")):
        got = ctx.try_call(f"compute-optimizer {key}", lambda: list(_paged(fetch, key)), default=[])
        for r in got:
            if str(r.get("finding", "")).upper() in ("OPTIMIZED", "UNAVAILABLE"):
                continue
            if kind == "asg":
                opts = sorted(r.get("recommendationOptions") or [], key=lambda o: o.get("rank", 99))
                best = opts[0] if opts else {}
                add("Auto Scaling group", r.get("autoScalingGroupName", ""), "", r.get("finding", ""),
                    ((r.get("currentConfiguration") or {}).get("instanceType", "")), best,
                    ((best.get("configuration") or {}).get("instanceType", "")), best.get("performanceRisk", ""))
            elif kind == "ebs":
                cur = r.get("currentConfiguration") or {}
                opts = sorted(r.get("volumeRecommendationOptions") or [], key=lambda o: o.get("rank", 99))
                best = opts[0] if opts else {}
                conf = best.get("configuration") or {}
                add("EBS Volume", str(r.get("volumeArn", "")).split("/")[-1], "", r.get("finding", ""),
                    f"{cur.get('volumeType', '')} {cur.get('volumeSize', '')} GiB".strip(), best,
                    f"{conf.get('volumeType', '')} {conf.get('volumeSize', '')} GiB".strip(),
                    best.get("performanceRisk", ""))
            else:
                opts = sorted(r.get("memorySizeRecommendationOptions") or [], key=lambda o: o.get("rank", 99))
                best = opts[0] if opts else {}
                add("Lambda function", str(r.get("functionArn", "")).split(":")[6] if
                    str(r.get("functionArn", "")).count(":") >= 6 else r.get("functionArn", ""), "",
                    r.get("finding", ""), f"{r.get('currentMemorySize', '')} MB", best,
                    f"{best.get('memorySize', '')} MB" if best else "")
    if ctx.partition == "aws":         # idle recommendations aren't offered in GovCloud
        idle = ctx.try_call("compute-optimizer GetIdleRecommendations", lambda: list(_paged(
            lambda **k: co.get_idle_recommendations(**acct, **k), "idleRecommendations")), default=[])
        for r in idle:
            add({"EC2Instance": "EC2 Instance", "EBSVolume": "EBS Volume", "AutoScalingGroup": "Auto Scaling group",
                 "RDSDBInstance": "RDS DB instance", "ECSService": "ECS service"}.get(r.get("resourceType"),
                                                                                       r.get("resourceType", "")),
                r.get("resourceId", ""), "", r.get("finding", "Idle"), "", r, "delete or stop (idle)")
    return rows

