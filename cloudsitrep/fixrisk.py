"""Which fix commands are low risk and which need a review first.

The low-risk list is explicit; everything else is "review", so a command added later defaults to the
careful script. Low risk means it interrupts no one, deletes nothing and adds no AWS charges: a fix that
turns on something billed (backups, logging, Security Hub) is review first, with its cost as the impact. A command that replaces instances (Auto Scaling instance refresh, Elastic Beanstalk
platform update) or deletes something is "review" whatever its check is called.
"""
from __future__ import annotations

import re

LOW = "low"
REVIEW = "review"

# Nothing here interrupts users, deletes data or adds AWS charges.
LOW_CHECKS = frozenset({
    "Never scanned by Patch Manager",
    "SSM agent out of date",
    "Running instance not managed by Systems Manager",
    "Database without deletion protection",
    "Network Firewall without delete protection",
    "No IAM Access Analyzer in region",          # an external access analyzer has no charge
    "ECR repository without scan on push",       # basic scanning
})

# Fixes that add AWS charges: review first, with the cost spelled out (see the AWS pages in each).
_COST = {
    "DynamoDB point-in-time recovery off": {
        "impact": "Adds a charge: point-in-time recovery is billed for backup storage, by table size, for as "
                  "long as it is on. Nothing is interrupted.",
        "before": "Check the cost with the DynamoDB pricing page and confirm the table needs it.",
        "undo": "aws dynamodb update-continuous-backups --table-name <name> "
                "--point-in-time-recovery-specification PointInTimeRecoveryEnabled=false "
                "--region <region>"},
    "VPC without flow logs": {
        "impact": "Adds a charge: flow logs delivered to S3 are billed as vended logs (ingestion and archival), "
                  "plus S3 storage, growing with the VPC's traffic. Nothing is interrupted.",
        "before": "Fill in FLOW_LOG_BUCKET, give it a lifecycle rule, and estimate the volume first.",
        "undo": "aws ec2 delete-flow-logs --flow-log-ids <id> --region <region>"},
    "Client VPN endpoint without connection logging": {
        "impact": "Adds a charge: connection logs go to CloudWatch Logs, billed for ingestion and storage. "
                  "Existing VPN connections are not reset.",
        "before": "Set a retention period on the log group.",
        "undo": "aws ec2 modify-client-vpn-endpoint --client-vpn-endpoint-id <id> "
                "--connection-log-options Enabled=false --region <region>"},
    "Security Hub not enabled in region": {
        "impact": "Adds a charge after a 30-day free trial: Security Hub bills per security check and finding "
                  "in each Region where it is on, including Regions the account doesn't use.",
        "before": "Turn it on only in the Regions you use, or centrally from a delegated administrator account.",
        "undo": "aws securityhub disable-security-hub --region <region>"},
    "KMS key scheduled for deletion": {
        "impact": "Keeps a key that is billed monthly; it comes back Disabled, so nothing can use it until "
                  "it is enabled.",
        "before": "Confirm something still needs the key (data encrypted under it is lost once it is deleted).",
        "undo": "aws kms schedule-key-deletion --key-id <id> --pending-window-in-days 30 --region <region>"},
}

# A command with one of these is review first, whatever the check is called.
_REVIEW_MARKERS = ("start-instance-refresh", "apply-environment-managed-action", " delete-")


def risk_for(check: str, command: str) -> str:
    """"low" or "review" for one fix command."""
    cmd = command or ""
    if any(m in cmd for m in _REVIEW_MARKERS):
        return REVIEW
    return LOW if check in LOW_CHECKS else REVIEW


def risk_label(level: str) -> str:
    return "Low risk" if level == LOW else "Review first"


_PATCH = {
    "impact": "Installs patches and reboots the instance if a patch needs it: services on it stop during the "
              "reboot, and a patch can change how an application behaves.",
    "before": "Use a change window, take a snapshot or AMI first, take the instance out of its load balancer, "
              "and patch one test instance before the rest.",
    "undo": "This command can't uninstall patches; restore from the snapshot or AMI.",
}
_REBOOT = {
    "impact": "Reboots the instances now: users and services on them are cut off until they are back.",
    "before": "Use a change window and tell the owners.",
    "undo": "Nothing to undo; the reboot finishes the patch install.",
}
_ZOMBIE = {
    "impact": "Stops the instances: everything on them stops. Data in RAM and on instance store volumes is lost, "
              "and an auto-assigned public IPv4 address changes when it starts again (an Elastic IP stays). "
              "An instance in an Auto Scaling group is replaced.",
    "before": "Confirm with the owner (Owner column on the Zombie Instances sheet) and check for instance "
              "store volumes.",
    "undo": "aws ec2 start-instances --instance-ids <id> --region <region>",
}
_IMDS = {
    "impact": "Requires IMDSv2: anything on the instance still making IMDSv1 calls (old SDKs, scripts using "
              "plain curl to 169.254.169.254) gets errors.",
    "before": "Check that the instance's MetadataNoToken CloudWatch metric is 0.",
    "undo": "aws ec2 modify-instance-metadata-options --instance-id <id> --http-tokens optional "
            "--region <region>",
}
_ASG = {
    "impact": "Replaces every instance in the group: old instances are terminated, and data on them that isn't "
              "on shared storage is lost.",
    "before": "Publish the launch template version with the current AMI first, and check the group's minimum "
              "healthy percentage.",
    "undo": "aws autoscaling rollback-instance-refresh --auto-scaling-group-name <name> "
            "--region <region> (while the refresh is still running)",
}
_EB = {
    "impact": "Updates the environment's platform: its instances are updated or replaced.",
    "before": "Test the new platform version on a staging environment first.",
    "undo": "Deploy the previous platform version.",
}
_RDS = {
    "impact": "Changing backup retention from 0 to a nonzero value causes a brief I/O suspension (seconds to a few "
              "minutes). The change waits for the next maintenance window.",
    "before": "Check the maintenance window and PendingModifiedValues. Adding --apply-immediately makes it happen now "
              "and also applies every other pending change.",
    "undo": "Setting retention back to 0 causes another outage and deletes the automated backups.",
}
_GP2 = {
    "impact": "gp3 starts at 3,000 IOPS and 125 MiB/s. A gp2 volume of 334 GiB or more has 250 MiB/s, and one "
              "over 1,000 GiB has more than 3,000 IOPS, so those can get slower. A volume modification can't be "
              "cancelled once submitted.",
    "before": "For volumes of 334 GiB or more, add --iops and --throughput that match today's performance.",
    "undo": "Modify the volume again (the change can't be cancelled while it runs).",
}
_LOGS = {
    "impact": "Sets 365-day retention: log events older than 365 days are deleted permanently (CloudWatch Logs "
              "removes them within about 72 hours).",
    "before": "Check your records-retention requirement and export older events to S3 if you must keep them.",
    "undo": "None for deleted events; a longer retention only keeps future events.",
}
_EB_MANAGED = {
    "impact": "From now on Elastic Beanstalk applies minor platform updates every week (Sunday 03:00 UTC "
              "window), updating or replacing the environment's instances.",
    "before": "Confirm the application handles platform updates, and pick a window that suits it.",
    "undo": "Set ManagedActionsEnabled=false in aws:elasticbeanstalk:managedactions.",
}
_ENI = {
    "impact": "Deletes the network interfaces permanently; a new one gets a new ID and new addresses.",
    "before": "The script re-checks just before deleting that each one is still 'available' and skips it if not.",
    "undo": "None.",
}
_SG = {
    "impact": "Deletes the security groups permanently. AWS refuses if an instance or network interface uses "
              "one or another group in the same VPC references it.",
    "before": "Check launch templates and infrastructure code (CloudFormation, Terraform) that name these "
              "groups. The script re-checks just before deleting that no network interface uses each one.",
    "undo": "None; a re-created group gets a new ID.",
}
_OTHER = {
    "impact": "Changes a running resource; this command isn't on the low-risk list.",
    "before": "Read the command and test it on one resource first.",
    "undo": "Depends on the command.",
}


def notes_for(check: str, command: str) -> dict:
    """{"impact", "before", "undo"} for a review-first command; {} for a low-risk one.
    The undo line gets the command's own region."""
    notes = _notes(check, command)
    region = re.search(r"--region ([A-Za-z0-9-]+)", command or "")
    if notes and region:
        notes["undo"] = notes["undo"].replace("<region>", region.group(1))
    return notes


def _notes(check: str, command: str) -> dict:
    if risk_for(check, command) == LOW:
        return {}
    from .tickets import _INSPECTOR_PATCH, _PATCH_INSTALL
    cmd = command or ""
    if "start-instance-refresh" in cmd:
        return dict(_ASG)
    if "apply-environment-managed-action" in cmd or "--platform-arn" in cmd:
        return dict(_EB)
    if check in _PATCH_INSTALL or check in _INSPECTOR_PATCH or check.startswith("Critical or security patch missing over"):
        return dict(_PATCH)
    if check == "Patched but reboot pending":
        return dict(_REBOOT)
    if check.endswith("(zombie)"):
        return dict(_ZOMBIE)
    named = {
        "Instance allows IMDSv1": _IMDS,
        "Auto Scaling launches from a stale or deprecated image": _ASG,
        "RDS automated backups off": _RDS,
        "gp2 volume (gp3 is cheaper)": _GP2,
        "Elastic Beanstalk environment without managed platform updates": _EB_MANAGED,
        "Unattached network interface": _ENI,
        "Security group not used": _SG,
    }
    if check in named:
        return dict(named[check])
    if check in _COST:
        return dict(_COST[check])
    if check.startswith("Log group never expires"):
        return dict(_LOGS)
    return dict(_OTHER)
