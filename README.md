# CloudCensus

Read-only AWS inventory for IT operations and compliance, in the **AWS commercial and GovCloud (US) partitions**. It scans one account across regions and produces one zip containing:

- an **asset inventory** workbook: a sheet per resource type, OS and installed software per instance, plus an **Operations Checks** sheet listing what needs attention (end-of-support OS, unmanaged or unpatched instances, missing backups, expiring certificates, alarms firing, idle resources costing money)
- a **security evidence** workbook: configuration findings mapped to NIST SP 800-53 Rev. 5, kept separate from the inventory
- a **Scan Errors** workbook, only if something couldn't be read
- optionally, a **FedRAMP Integrated Inventory Workbook** (`--iiw`) for cloud service providers

**Running it in AWS CloudShell?** Build the self-contained bundle with `python3 tools/make_bundle.py dist/`, upload `dist/cloudcensus-cloudshell.zip` and follow [CLOUDSHELL.md](CLOUDSHELL.md). For regulated systems (FISMA/RMF, FedRAMP, DoD SRG, CMMC), see [COMPLIANCE.md](COMPLIANCE.md). Release history is in [CHANGELOG.md](CHANGELOG.md).

MIT licensed.

## Install

```bash
git clone https://github.com/adamwzl/cloudcensus.git
cd cloudcensus
pip install .            # or: pip install -e ".[dev]" for tests
```

Requires Python 3.9+, `boto3` and `openpyxl`.

## Use

```bash
cloudcensus                                   # interactive menu
cloudcensus scan                              # everything, all enabled regions, Excel output
cloudcensus scan --boundary boundary.txt --fips    # scope from your authorization boundary, FIPS endpoints
cloudcensus scan -s core,ops -r us-east-1,us-west-2  # infrastructure + operations only
cloudcensus scan -s iam,security -n "PROD-GOV"     # only some groups, with a friendly name
cloudcensus scan --iiw --iiw-template "FedRAMP IIW.xlsx"   # FedRAMP CSPs: fill the official IIW
cloudcensus list                              # show groups and collectors
cloudcensus policy > cloudcensus-readonly.json   # least-privilege IAM policy for the scan role
```

`python -m cloudcensus ...` works without installing.

Each scan writes **one zip** to the output folder, `<name> - AWS Reports - <Mon YYYY>.zip`, with separate folders: `Asset Inventory/` (inventory workbook, CSV/JSON, IIW if requested), `Security Evidence/` and, only if something couldn't be read, `Scan Errors/`. Use `--no-zip` to get the separate files instead.

| Option | Meaning |
|---|---|
| `-p/--profile` | AWS profile (defaults to `AWS_PROFILE` / the default credential chain, so SSO, env vars and instance roles all work) |
| `-r/--regions` | Comma-separated regions, `all` (default: every enabled region) or `us` (enabled US regions). Mixable, e.g. `us,eu-west-1` |
| `--boundary FILE` | Authorization-boundary file listing the in-scope regions (and optionally account IDs). The scan is limited to them and refuses unlisted accounts. Also `CLOUDCENSUS_BOUNDARY`. See COMPLIANCE.md |
| `-s/--services` | Groups (`core`, `ops`, `iam`, `security`, `stack`) and/or collector keys |
| `-f/--format` | `xlsx`, `csv`, `json` (comma-separated) |
| `-o/--output` | Output directory (default `./output`) |
| `-n/--account-name` | Friendly name shown in the report title and file names |
| `-w/--workers` | Parallel API workers (default 8; lower it if you hit throttling) |
| `--fips / --no-fips` | FIPS endpoints on/off. Default `CLOUDCENSUS_FIPS=auto`: on in GovCloud, off in commercial. **Use `--fips` for any federal system, in either partition.** With FIPS on there is never a fallback to a non-FIPS endpoint |
| `--iiw`, `--iiw-template PATH` | Also write the FedRAMP Integrated Inventory Workbook (CSPs; off by default) |
| `--no-evidence` | Skip the control analysis in the security evidence workbook |
| `--no-zip` | Leave the reports as separate files instead of one zip |
| `--audit-log PATH` | Append a JSON record of the run (`run.sh` always does, to `~/cloudcensus-output/audit.log`) |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Complete: everything requested was read |
| 3 | Partial: some collectors or detail calls failed (see the Scan Errors workbook); the reports are still written |
| 4 | Failed: nothing could be collected |
| 2 | Usage or credentials error |
| 5 | `run.sh` only: the bundle integrity check failed |

Scheduled jobs should alert on anything but 0. The Summary sheet shows the same status, and no scan is ever reported as clean when data was missing.

## What it collects

| Group | Resource types |
|---|---|
| `core` | EC2 instances (**OS and version**, end-of-support status, SSM agent state, **installed software**, IMDSv2), EBS volumes and owned snapshots, VPCs (flow logs), subnets, security group rules, ALB/NLB/classic load balancers (listeners, TLS policy, target health), RDS instances and clusters, S3 buckets |
| `ops` | NAT gateways, VPC endpoints, Transit Gateways and attachments, Elastic IPs, Auto Scaling groups, ECS clusters, ECR repositories, DynamoDB tables (PITR), ElastiCache clusters, EFS file systems, SQS queues (DLQ), SNS topics, Secrets Manager (**metadata only**: rotation and last access, never values), CloudFront, API Gateway (REST/HTTP/WebSocket), AWS Backup plans and protected resources, CloudWatch alarms |
| `iam` | Users (MFA, console access, key age and last use, **privileged** flag and why), roles, customer-managed policies, account password policy and summary |
| `security` | CloudTrail (including organization trails), AWS Config, GuardDuty, Security Hub, KMS keys, SSM patch compliance and patch details |
| `stack` | OpenSearch domains, EKS clusters, Lambda functions (function URL auth), Route 53 zones, ACM certificates |

Security-configuration data (security group rules, CloudTrail, Config, GuardDuty, Security Hub, KMS, patches) goes to the **Security Evidence** workbook, not the asset inventory. COMPLIANCE.md lists what is *not* covered.

## Operations Checks

The second sheet of the inventory workbook. Every finding has a severity, the resource, what was found and a suggested action. A check-status table underneath shows, for each check, how many resources were checked and whether the source data was complete.

| Category | Checks |
|---|---|
| Lifecycle & patching | OS past or near end of support · running instance not managed by SSM · missing or failed patches · patched but pending reboot · previous-generation instance type · Auto Scaling group still on a launch configuration |
| Reliability & backup | RDS automated backups off · databases without deletion protection · DynamoDB PITR off · EC2/RDS/EFS/DynamoDB not protected by AWS Backup · stale recovery points · load balancer with no or no healthy targets · ASG below desired capacity or unhealthy · certificate expired or expiring within 45 days (imported certificates flagged High because they never auto-renew) |
| Monitoring | CloudWatch alarm in ALARM · alarm with no actions |
| Cost | Unattached EBS volumes · gp2 volumes (gp3 is cheaper) · snapshots older than a year · unattached Elastic IPs · instances stopped for more than 30 days |
| Housekeeping | Secrets without rotation · secrets unread for 90 days · ECR without scan on push · SQS queues without a dead-letter queue |

A check only reports on data that was actually read. If, for example, `backup:ListProtectedResources` was denied in a region, no "not protected" findings are raised there, and the check is marked *Partly checked*. Thresholds are constants at the top of `cloudcensus/opschecks.py`. Not covered: right-sizing and utilisation (that needs metrics over time), costs in dollars, Savings Plans coverage and restore testing.

## Installed software and patch status

Instance-level data comes from **AWS Systems Manager**, so it covers instances where the SSM agent is running and registered (the `SSMAgent` column):

| Data | Where it appears | What must be enabled in AWS |
|---|---|---|
| Installed applications/packages | **Software Inventory** (grouped per instance, expandable) and **Software Summary** sheets. Each instance's `InstalledSoftware` cell on the EC2 sheet links to its software. | SSM **Inventory** (Systems Manager > Inventory > *Setup Inventory*, or Quick Setup Host Management) |
| Patches per instance | **Patch Compliance** and **Patch Details** in the security workbook; "missing/failed patches" and "pending reboot" in Operations Checks; SI-2 findings | **Patch Manager** scans (a patch policy, or `AWS-RunPatchBaseline` with Operation=Scan) |

## Operating system detection and end of support

Each EC2 instance gets `OS` (e.g. *Windows Server 2016*, *RHEL 7*), `OSVersion`, `OSSupport`, `OSSource` and `SSMAgent` columns, and the **OS Summary** sheet counts instances per OS. Sources, best first: the SSM agent (the OS actually installed), then the launch AMI name (the OS at launch), then the EC2 platform family.

End-of-support dates come from `cloudcensus/data/os_support.csv`, where each row carries the vendor lifecycle page it came from and the date it was checked. The OS Summary sheet shows that as-of date. Releases past their date are flagged, and so are releases ending within 12 months. To update the dates without a new release, point `CLOUDCENSUS_OS_SUPPORT_CSV` at your own copy.

## GovCloud and FIPS

- The partition comes from the caller ARN (`arn:aws-us-gov:...`), so GovCloud keys work even if your default region is a commercial one.
- FIPS endpoints are chosen by the AWS SDK's endpoint rules (e.g. `s3-fips`, `kms-fips`, `es-fips`; in GovCloud the standard EC2 and IAM hostnames are FIPS). There's no fallback to non-FIPS endpoints. The Summary sheet records which mode was used.
- Services not offered in a region (or partition, such as CloudFront in GovCloud) are skipped instead of being reported as errors.

## Permissions

Everything is read-only. Either attach the AWS-managed `ReadOnlyAccess` (or `SecurityAudit` + `ViewOnlyAccess`), or use the least-privilege policy in `policies/cloudcensus-readonly.json` (regenerate it with `cloudcensus policy`). The policy never grants secret values: `apigateway:GET` is limited to the API list resources, and there's no `GetSecretValue`, `GetParameter` or `Decrypt`. If a call is denied, the scan continues, records the failure in the Scan Errors workbook, and reports itself as Partial.

## Adding a resource type

Add a function to a module in `cloudcensus/collectors/`:

```python
from ..registry import collector
from ..util import paginate

@collector("fsx_filesystems", "FSx File Systems", "ops", "fsx", actions=["fsx:DescribeFileSystems"])
def fsx_filesystems(ctx):
    return [{"FileSystemId": f["FileSystemId"], "Type": f.get("FileSystemType")}
            for f in paginate(ctx.client("fsx"), "describe_file_systems", "FileSystems")]
```

It's picked up by the CLI, menu, outputs and IAM policy automatically. Pass `is_global=True` for account-wide services. Use `ctx.try_call(...)` or `ctx.note(...)` for per-resource detail calls, so failures are recorded rather than silently blank.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

The tests run against [moto](https://github.com/getmoto/moto), so no AWS account is needed.

> Scan output contains account data. `.gitignore` excludes `output/` and report files, so don't commit them.
