import csv
import io
import json
import time
from datetime import datetime
from urllib.parse import unquote

from botocore.exceptions import ClientError

from ..registry import collector
from ..util import days_since, error_code, join

AUTH_ACTIONS = ["iam:GetAccountAuthorizationDetails"]


def _auth_details(ctx) -> dict:
    """GetAccountAuthorizationDetails once per run: users, groups, roles and policies."""
    def fetch():
        iam = ctx.client("iam")
        out = {"UserDetailList": [], "GroupDetailList": [], "RoleDetailList": [], "Policies": []}
        for page in iam.get_paginator("get_account_authorization_details").paginate():
            for k in out:
                out[k].extend(page.get(k, []))
        return out
    return ctx.aws.cached("iam_auth_details", fetch)


def _credential_report(ctx) -> dict[str, dict]:
    def fetch():
        iam = ctx.client("iam")
        for _ in range(20):
            if iam.generate_credential_report().get("State") == "COMPLETE":
                break
            time.sleep(1.5)
        content = iam.get_credential_report()["Content"]
        text = content.decode() if isinstance(content, bytes) else content
        return {r["user"]: r for r in csv.DictReader(io.StringIO(text))}
    return ctx.aws.cached("iam_cred_report", fetch)


def _doc(d):
    if isinstance(d, str):
        d = json.loads(unquote(d))
    return d or {}


def _as_list(x):
    return x if isinstance(x, list) else [x] if x is not None else []


# AWS-managed policies that grant administrative / privilege-escalation rights by name.
PRIVILEGED_AWS_POLICIES = {"AdministratorAccess", "IAMFullAccess", "AWSOrganizationsFullAccess"}


def _is_admin(doc) -> bool:
    """Broad administrative grant: Allow on Resource '*' of Action '*', 'iam:*', or any
    NotAction (allow-everything-except), which are equivalent to full admin in practice."""
    for st in _as_list(_doc(doc).get("Statement")):
        if st.get("Effect") != "Allow" or "*" not in _as_list(st.get("Resource", "*")):
            continue
        actions = [str(a).lower() for a in _as_list(st.get("Action"))]
        if "*" in actions or "iam:*" in actions or st.get("NotAction") is not None:
            return True
    return False


def _privilege(details: dict) -> dict:
    """User name -> human-readable reasons the user is privileged ('' if not)."""
    policy_docs = {}
    for p in details["Policies"]:
        default = next((v for v in p.get("PolicyVersionList", []) if v.get("IsDefaultVersion")), {})
        policy_docs[p["Arn"]] = default.get("Document")

    def managed_reasons(attached, via=""):
        out = []
        for a in attached:
            name, arn = a.get("PolicyName", ""), a.get("PolicyArn", "")
            if name in PRIVILEGED_AWS_POLICIES and ":aws:policy/" in arn or _is_admin(policy_docs.get(arn)):
                out.append(f"{name}{via}")
        return out

    groups = {g["GroupName"]: g for g in details["GroupDetailList"]}
    result = {}
    for u in details["UserDetailList"]:
        reasons = managed_reasons(u.get("AttachedManagedPolicies", []))
        reasons += [f"{p['PolicyName']} (inline)" for p in u.get("UserPolicyList", []) if _is_admin(p.get("PolicyDocument"))]
        for gname in u.get("GroupList", []):
            g = groups.get(gname, {})
            reasons += managed_reasons(g.get("AttachedManagedPolicies", []), f" via group {gname}")
            reasons += [f"{p['PolicyName']} (inline, group {gname})" for p in g.get("GroupPolicyList", [])
                        if _is_admin(p.get("PolicyDocument"))]
        result[u["UserName"]] = ", ".join(reasons)
    return result


def _same_time(reported, created) -> bool:
    """Does the report's user_creation_time match the user's CreateDate? True when either can't be read."""
    try:
        return abs((datetime.fromisoformat(str(reported).replace("Z", "+00:00")) - created).total_seconds()) < 2
    except (ValueError, TypeError):
        return True


def _val(v):
    return "" if v in (None, "N/A", "no_information", "not_supported") else v


@collector("iam_users", "IAM Users", "iam", "iam", is_global=True,
           actions=AUTH_ACTIONS + ["iam:GenerateCredentialReport", "iam:GetCredentialReport"])
def iam_users(ctx):
    try:
        report = _credential_report(ctx)
    except ClientError as exc:
        report, note = {}, f"<credential report: {error_code(exc)}>"
        ctx.note(error_code(exc), f"IAM credential report not readable - MFA, console and key data missing: {exc}")
    else:
        note = ""
    privileged = _privilege(_auth_details(ctx))
    rows = []
    absent = []
    for u in _auth_details(ctx)["UserDetailList"]:
        r = report.get(u["UserName"], {})
        unread = note
        # an older report can lack a new user, or hold a deleted user of the same name
        if report and (not r or not _same_time(r.get("user_creation_time"), u.get("CreateDate"))):
            r, unread = {}, "<not in credential report>"
            absent.append(u["UserName"])
        k1, k2 = r.get("access_key_1_active") == "true", r.get("access_key_2_active") == "true"
        key_ages = [days_since(_val(r.get(f"access_key_{n}_last_rotated")))
                    for n, active in ((1, k1), (2, k2)) if active]
        rows.append({
            "UserName": u["UserName"],
            "Arn": u["Arn"],
            "CreateDate": u.get("CreateDate"),
            "ConsoleAccess": r.get("password_enabled") == "true" if r else unread,
            "MFAEnabled": r.get("mfa_active") == "true" if r else "",
            "PasswordLastUsed": _val(r.get("password_last_used")),
            "ActiveAccessKeys": int(k1) + int(k2) if r else "",
            "OldestActiveKeyAgeDays": max((a for a in key_ages if a is not None), default=""),
            "AccessKey1LastUsed": _val(r.get("access_key_1_last_used_date")),
            "AccessKey2LastUsed": _val(r.get("access_key_2_last_used_date")),
            "Privileged": bool(privileged.get(u["UserName"])),
            "PrivilegedVia": privileged.get(u["UserName"], ""),
            "Groups": join(u.get("GroupList", [])),
            "AttachedPolicies": join(p["PolicyName"] for p in u.get("AttachedManagedPolicies", [])),
            "InlinePolicies": join(p["PolicyName"] for p in u.get("UserPolicyList", [])),
            "PermissionsBoundary": (u.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn", ""),
        })
    if absent:
        ctx.note("CredentialReportStale", f"{len(absent)} user(s) are not in the IAM credential report (it can be "
                 f"up to 4 hours old), so MFA and key data were not checked: {join(absent[:10])}",
                 severity="info", truncated=True)
    return rows


@collector("iam_roles", "IAM Roles", "iam", "iam", is_global=True, actions=AUTH_ACTIONS)
def iam_roles(ctx):
    rows = []
    for r in _auth_details(ctx)["RoleDetailList"]:
        principals = []
        for st in _as_list(_doc(r.get("AssumeRolePolicyDocument")).get("Statement")):
            p = st.get("Principal", {})
            if isinstance(p, str):
                principals.append(p)
            else:
                for v in p.values():
                    principals.extend(_as_list(v))
        last = r.get("RoleLastUsed") or {}
        rows.append({
            "RoleName": r["RoleName"],
            "Path": r.get("Path"),
            "ServiceLinked": r.get("Path", "").startswith("/aws-service-role/"),
            "CreateDate": r.get("CreateDate"),
            "LastUsed": last.get("LastUsedDate", ""),
            "LastUsedRegion": last.get("Region", ""),
            "TrustedPrincipals": join(sorted(set(principals))),
            "AttachedPolicies": join(p["PolicyName"] for p in r.get("AttachedManagedPolicies", [])),
            "InlinePolicies": join(p["PolicyName"] for p in r.get("RolePolicyList", [])),
            "InlineAdmin": any(_is_admin(p.get("PolicyDocument")) for p in r.get("RolePolicyList", [])),
            "Arn": r["Arn"],
        })
    return rows


@collector("iam_policies", "IAM Customer-Managed Policies", "iam", "iam", is_global=True,
           actions=AUTH_ACTIONS)
def iam_policies(ctx):
    rows = []
    for p in _auth_details(ctx)["Policies"]:
        if p["Arn"].split(":")[4] == "aws":  # AWS-managed (shows up only when attached)
            continue
        default = next((v for v in p.get("PolicyVersionList", []) if v.get("IsDefaultVersion")), {})
        rows.append({
            "PolicyName": p.get("PolicyName") or p["Arn"].split("/")[-1],
            "AttachmentCount": p.get("AttachmentCount"),
            "IsAttachable": p.get("IsAttachable"),
            "GrantsFullAdmin": _is_admin(default.get("Document")),
            "DefaultVersion": p.get("DefaultVersionId"),
            "CreateDate": p.get("CreateDate"),
            "UpdateDate": p.get("UpdateDate"),
            "Arn": p["Arn"],
        })
    return rows


@collector("iam_account_settings", "IAM Account Settings", "iam", "iam", is_global=True,
           actions=["iam:GetAccountPasswordPolicy", "iam:GetAccountSummary", "iam:ListAccountAliases"])
def iam_account_settings(ctx):
    iam = ctx.client("iam")
    rows = [{"Setting": "AccountAlias", "Value": join(iam.list_account_aliases().get("AccountAliases", []))}]
    try:
        for k, v in iam.get_account_password_policy()["PasswordPolicy"].items():
            rows.append({"Setting": f"PasswordPolicy.{k}", "Value": v})
    except ClientError as exc:
        if error_code(exc) != "NoSuchEntity":
            raise
        rows.append({"Setting": "PasswordPolicy", "Value": "NOT SET (AWS defaults apply)"})
    summary = iam.get_account_summary()["SummaryMap"]
    for k in ("AccountMFAEnabled", "AccountAccessKeysPresent", "Users", "Roles", "Groups", "Policies",
              "MFADevicesInUse"):
        if k in summary:
            rows.append({"Setting": f"Summary.{k}", "Value": summary[k]})
    return rows
