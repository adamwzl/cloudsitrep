"""The documentation page behind each Operations Check: where to read how to fix it.

One table, keyed by the check name (a regex for names that carry a threshold, such as "Snapshot older than
365 days"), so every link can be audited in one place. Every AWS link is a docs.aws.amazon.com page (the same
documentation covers GovCloud); operating-system end of support links to the vendor's lifecycle page via the
End of Support sheet instead. tests/test_check_docs.py checks that every check has an entry.
"""
from __future__ import annotations

import re

D = "https://docs.aws.amazon.com/"

REFERENCES: tuple[tuple[str, str], ...] = (
    # ---- Patching and Systems Manager
    (r"Operating system past or near end of support", D + "systems-manager/latest/userguide/patch-manager-prerequisites.html"),
    (r"Running instance not managed by Systems Manager", D + "systems-manager/latest/userguide/fleet-manager-troubleshooting-managed-nodes.html"),
    (r"SSM agent offline", D + "systems-manager/latest/userguide/fleet-manager-troubleshooting-managed-nodes.html"),
    (r"Never scanned by Patch Manager", D + "systems-manager/latest/userguide/patch-manager-policies.html"),
    (r"Patch scan older than \d+ days", D + "systems-manager/latest/userguide/patch-manager-policies.html"),
    (r"Missing critical or security patches", D + "systems-manager/latest/userguide/patch-manager-compliance-states.html"),
    (r"Missing patch fixes a known-exploited CVE \(CISA KEV\)", D + "systems-manager/latest/userguide/patch-manager-compliance-states.html"),
    (r"Critical or security patch missing over \d+ days", D + "systems-manager/latest/userguide/patch-manager-compliance-states.html"),
    (r"Missing other patches", D + "systems-manager/latest/userguide/patch-manager-compliance-states.html"),
    (r"Failed patch installs", D + "systems-manager/latest/userguide/patch-manager-compliance-states.html"),
    (r"Patched but reboot pending", D + "systems-manager/latest/userguide/patch-manager-compliance-states.html"),
    (r"Rejected patch installed", D + "systems-manager/latest/userguide/patch-manager-approved-rejected-package-name-formats.html"),
    (r"Non-compliant patches not counted as missing", D + "systems-manager/latest/userguide/patch-manager-compliance-states.html"),
    (r"Auto Scaling launches from a stale or deprecated image", D + "autoscaling/ec2/userguide/instance-refresh-overview.html"),
    (r"Running instances on a deprecated image", D + "AWSEC2/latest/UserGuide/ami-deprecate.html"),
    (r"SSM agent out of date", D + "systems-manager/latest/userguide/ssm-agent-automatic-updates.html"),
    (r"Region with managed instances but no patch schedule", D + "systems-manager/latest/userguide/patch-manager-policies.html"),
    (r"Patch baseline (approval cutoff over \d+ days old|delays approval over \d+ days|approves no patches)",
     D + "systems-manager/latest/userguide/patch-manager-predefined-and-custom-patch-baselines.html"),
    (r"Patching maintenance window disabled or without targets", D + "systems-manager/latest/userguide/maintenance-windows.html"),
    (r"Missing patches and no schedule installs them", D + "systems-manager/latest/userguide/patch-manager-policies.html"),
    (r"Instance has no patching schedule", D + "systems-manager/latest/userguide/patch-manager-policies.html"),
    (r"Last patch run failed", D + "systems-manager/latest/userguide/patch-manager-troubleshooting.html"),
    (r"State Manager association failing", D + "systems-manager/latest/userguide/state-manager-associations-history.html"),
    (r"Maintenance window's last run failed", D + "systems-manager/latest/userguide/troubleshooting-maintenance-windows.html"),
    (r"Enabled maintenance window hasn't run in \d+ days", D + "systems-manager/latest/userguide/troubleshooting-maintenance-windows.html"),
    (r"Elastic Beanstalk environment without managed platform updates", D + "elasticbeanstalk/latest/dg/environment-platform-update-managed.html"),
    (r"Inspector finds critical/high CVEs that Patch Manager calls compliant", D + "inspector/latest/user/findings-understanding.html"),
    (r"Inspector: known-exploited CVE \(CISA KEV\) present", D + "inspector/latest/user/findings-understanding.html"),
    (r"Lambda function or container image with critical vulnerabilities", D + "inspector/latest/user/scanning-lambda.html"),
    (r"Running instance not scanned by Inspector", D + "inspector/latest/user/scanning-ec2.html"),
    (r"AppStream image older than \d+ days", D + "appstream2/latest/developerguide/keep-image-updated.html"),
    (r"Image Builder pipeline disabled or not building", D + "imagebuilder/latest/userguide/manage-pipelines.html"),
    (r"Amazon MQ broker auto minor version upgrade off", D + "amazon-mq/latest/developer-guide/upgrading-brokers.html"),
    # ---- Lifecycle
    (r"Previous-generation instance type", D + "ec2/latest/instancetypes/instance-types.html"),
    (r"Auto Scaling group uses a launch configuration", D + "autoscaling/ec2/userguide/migrate-to-launch-templates.html"),
    (r"WorkSpace operating system past or near end of support", D + "workspaces/latest/adminguide/migrate-workspaces.html"),
    (r"Amazon MQ engine version past end of support", D + "amazon-mq/latest/developer-guide/upgrading-brokers.html"),
    (r"MSK Kafka version deprecated", D + "msk/latest/developerguide/version-support.html"),
    (r"SageMaker notebook platform past end of support", D + "sagemaker/latest/dg/nbi-al2.html"),
    (r"EMR release past or near end of support", D + "emr/latest/ReleaseGuide/emr-standard-support.html"),
    (r"Lambda runtime deprecated or ending soon", D + "lambda/latest/dg/lambda-runtimes.html"),
    (r"Database engine past standard support \(Extended Support charges\)", D + "AmazonRDS/latest/UserGuide/extended-support.html"),
    (r"EKS version past or near end of standard support", D + "eks/latest/userguide/kubernetes-versions.html"),
    (r"Elastic Beanstalk platform branch deprecated or retired", D + "elasticbeanstalk/latest/dg/platforms-support-policy.html"),
    (r"ElastiCache engine past or near end of standard support", D + "AmazonElastiCache/latest/dg/engine-versions.html"),
    (r"OpenSearch version past or near end of standard support", D + "opensearch-service/latest/developerguide/version-migration.html"),
    (r"Redshift cluster on DC1 node type \(previous generation\)", D + "redshift/latest/mgmt/working-with-clusters.html"),
    # ---- Reliability & backup
    (r"RDS automated backups off", D + "AmazonRDS/latest/UserGuide/USER_WorkingWithAutomatedBackups.html"),
    (r"Database without deletion protection", D + "AmazonRDS/latest/UserGuide/USER_DeleteInstance.html"),
    (r"DynamoDB point-in-time recovery off", D + "amazondynamodb/latest/developerguide/Point-in-time-recovery.html"),
    (r"Resource not protected by AWS Backup", D + "aws-backup/latest/devguide/assigning-resources.html"),
    (r"AWS Backup recovery point is stale", D + "aws-backup/latest/devguide/troubleshooting.html"),
    (r"Load balancer with no healthy targets", D + "elasticloadbalancing/latest/application/target-group-health-checks.html"),
    (r"Auto Scaling group with unhealthy or missing instances", D + "autoscaling/ec2/userguide/ec2-auto-scaling-health-checks.html"),
    (r"Certificate expired or expiring soon", D + "acm/latest/userguide/managed-renewal.html"),
    (r"EC2 scheduled event \(retirement, reboot, maintenance\)", D + "AWSEC2/latest/UserGuide/monitoring-instances-status-check_sched.html"),
    (r"EC2 status check failing", D + "AWSEC2/latest/UserGuide/TroubleshootingInstances.html"),
    (r"Elastic Beanstalk environment unhealthy", D + "elasticbeanstalk/latest/dg/health-enhanced.html"),
    (r"VPN tunnel down", D + "vpn/latest/s2svpn/Troubleshooting.html"),
    (r"Direct Connect connection or virtual interface down", D + "directconnect/latest/UserGuide/Troubleshooting.html"),
    (r"Pending database maintenance", D + "AmazonRDS/latest/UserGuide/USER_UpgradeDBInstance.Maintenance.html"),
    (r"OpenSearch service software update available", D + "opensearch-service/latest/developerguide/service-software.html"),
    (r"KMS key scheduled for deletion", D + "kms/latest/developerguide/deleting-keys-scheduling-key-deletion.html"),
    (r"Service quota nearly used", D + "servicequotas/latest/userguide/request-quota-increase.html"),
    (r"Subnet running out of IP addresses", D + "vpc/latest/userguide/subnet-sizing.html"),
    (r"WorkSpace in an error or unhealthy state", D + "workspaces/latest/adminguide/amazon-workspaces-troubleshooting.html"),
    (r"FSx automatic backups off", D + "fsx/latest/WindowsGuide/using-backups.html"),
    (r"Directory Service directory not Active", D + "directoryservice/latest/admin-guide/ms_ad_directory_status.html"),
    (r"Redshift automated snapshots off", D + "redshift/latest/mgmt/working-with-snapshots.html"),
    (r"Network Firewall without delete protection", D + "network-firewall/latest/developerguide/firewall-settings.html"),
    (r"Route 53 Resolver endpoint with fewer than 2 IP addresses", D + "Route53/latest/DeveloperGuide/resolver-forwarding-inbound-queries-values.html"),
    # ---- Monitoring
    (r"CloudWatch alarm in ALARM state", D + "AmazonCloudWatch/latest/monitoring/CloudWatch_Alarms.html"),
    (r"CloudWatch alarm with no actions", D + "AmazonCloudWatch/latest/monitoring/CloudWatch_Alarms.html"),
    (r"CloudTrail not logging in region", D + "awscloudtrail/latest/userguide/cloudtrail-create-and-update-a-trail.html"),
    (r"AWS Config not recording", D + "config/latest/developerguide/stop-start-recorder.html"),
    (r"GuardDuty off or holding high-severity findings", D + "guardduty/latest/ug/guardduty_findings.html"),
    (r"VPC without flow logs", D + "vpc/latest/userguide/flow-logs.html"),
    (r"Security Hub not enabled in region", D + "securityhub/latest/userguide/securityhub-v2-enable.html"),
    (r"Security Hub enabled with no standards", D + "securityhub/latest/userguide/enable-standards.html"),
    (r"Client VPN endpoint without connection logging", D + "vpn/latest/clientvpn-admin/connection-logging.html"),
    (r"Transfer Family server without logging", D + "transfer/latest/userguide/structured-logging.html"),
    (r"Global Accelerator flow logs disabled", D + "global-accelerator/latest/dg/monitoring-global-accelerator.flow-logs.html"),
    # ---- Cost and housekeeping
    (r"Unattached EBS volume", D + "ebs/latest/userguide/ebs-deleting-volume.html"),
    (r"gp2 volume \(gp3 is cheaper\)", D + "ebs/latest/userguide/ebs-modify-volume.html"),
    (r"Snapshot older than \d+ days", D + "ebs/latest/userguide/ebs-deleting-snapshot.html"),
    (r"Elastic IP not attached", D + "AWSEC2/latest/UserGuide/working-with-eips.html"),
    (r"Instance stopped more than \d+ days", D + "AWSEC2/latest/UserGuide/terminating-instances.html"),
    (r"Reservation or Savings Plan ends within \d+ days", D + "savingsplans/latest/userguide/queue-sp-replace.html"),
    (r"Log group never expires \(\d+ GB or more\)", D + "AmazonCloudWatch/latest/logs/Working-with-log-groups-and-streams.html"),
    (r"EC2 instance idle for \d+ days \(zombie\)", D + "compute-optimizer/latest/ug/view-idle-recommendations.html"),
    (r"EC2 instance with low utilization \(zombie\)",
     D + "awssupport/latest/user/cost-optimization-checks.html#low-utilization-amazon-ec2-instances"),
    (r"WorkSpace not connected for \d+\+ days", D + "workspaces/latest/adminguide/running-mode.html"),
    (r"EMR cluster running \d+\+ days without auto-termination", D + "emr/latest/ManagementGuide/emr-auto-termination-policy.html"),
    (r"SageMaker notebook InService for \d+\+ days", D + "sagemaker/latest/dg/notebook-lifecycle-config.html"),
    (r"Secret not rotated", D + "secretsmanager/latest/userguide/rotating-secrets.html"),
    (r"Secret not read for \d+ days", D + "secretsmanager/latest/userguide/manage_delete-secret.html"),
    (r"ECR repository without scan on push", D + "AmazonECR/latest/userguide/image-scanning.html"),
    (r"SQS queue without a dead-letter queue", D + "AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-dead-letter-queues.html"),
    (r"EC2 disk 90% or more full", D + "ebs/latest/userguide/recognize-expanded-volume-linux.html"),
    (r"Unattached network interface", D + "AWSEC2/latest/UserGuide/delete_eni.html"),
    (r"Security group not used", D + "vpc/latest/userguide/deleting-security-groups.html"),
    # ---- Security
    (r"Security group open to the internet", D + "vpc/latest/userguide/security-group-rules.html"),
    (r"Publicly reachable data or endpoint", D + "AmazonS3/latest/userguide/access-control-block-public-access.html"),
    (r"Instance allows IMDSv1", D + "AWSEC2/latest/UserGuide/configuring-IMDS-existing-instances.html"),
    (r"IAM user with console access and no MFA", D + "IAM/latest/UserGuide/id_credentials_mfa_enable_virtual.html"),
    (r"Old or unused IAM credentials", D + "IAM/latest/UserGuide/id_credentials_finding-unused.html"),
    (r"Root account risk", D + "IAM/latest/UserGuide/root-user-best-practices.html"),
    (r"Unencrypted storage", D + "ebs/latest/userguide/encryption-by-default.html"),
    (r"Instance ports reachable from the Internet \(Inspector\)", D + "inspector/latest/user/findings-types.html"),
    (r"WorkSpace volume not encrypted", D + "workspaces/latest/adminguide/encrypt-workspaces.html"),
    (r"Amazon MQ broker publicly accessible", D + "amazon-mq/latest/developer-guide/using-amazon-mq-securely.html"),
    (r"MSK cluster without encryption in transit", D + "msk/latest/developerguide/msk-encryption.html"),
    (r"SageMaker notebook has direct internet access", D + "sagemaker/latest/dg/appendix-notebook-and-internet-access.html"),
    (r"Redshift cluster not encrypted", D + "redshift/latest/mgmt/working-with-db-encryption.html"),
    (r"Redshift cluster publicly accessible", D + "redshift/latest/mgmt/rs-security-group-public-private.html"),
    (r"Security Hub critical or high findings open", D + "securityhub/latest/userguide/securityhub-findings.html"),
    (r"No IAM Access Analyzer in region", D + "IAM/latest/UserGuide/access-analyzer-getting-started.html"),
    (r"IAM Access Analyzer has active external-access findings", D + "IAM/latest/UserGuide/access-analyzer-findings-remediate.html"),
    (r"Macie not enabled where S3 buckets exist", D + "macie/latest/user/getting-started.html"),
    (r"Macie high-severity findings open", D + "macie/latest/user/findings.html"),
    (r"Public-facing load balancer or API without a WAF web ACL", D + "waf/latest/developerguide/web-acl-associating-aws-resource.html"),
    (r"Transfer Family server using plaintext FTP", D + "transfer/latest/userguide/create-server-ftp.html"),
    (r"Transfer Family server with a public endpoint", D + "transfer/latest/userguide/create-server-in-vpc.html"),
)

_COMPILED = [(re.compile(f"^{p}$"), url) for p, url in REFERENCES]


def reference_for(check: str) -> str:
    """The documentation URL for a check name, or "" when none is listed."""
    for pat, url in _COMPILED:
        if pat.match(check):
            return url
    return ""
