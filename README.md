# CloudSitrep

*Formerly CloudCensus. The `cloudcensus` command and `CLOUDCENSUS_*` settings still work for now.*

A read-only AWS **situation report** (sitrep) with **Patch Manager status front and centre**, for the **AWS commercial and GovCloud (US) partitions**. It scans one account across regions and writes **one Excel report** (plus CSV/JSON if you want them) that answers:

- **Is the fleet patched?** Fleet patch dashboard, per-instance patch compliance, every missing patch with the instances that need it, and gaps in your Patch Manager setup.
- **What needs doing?** An Operations Checks sheet: unpatched or unmanaged instances, end-of-support OSes, missing backups, alarms firing, expiring certificates, open security groups, idle resources costing money.
- **What do we have?** One sheet per resource type: EC2 with OS and installed software, EBS, VPCs, security groups, load balancers, RDS, S3, IAM, NAT/endpoints/TGW, Auto Scaling, containers, databases, queues, backups, alarms and more.

GovCloud is detected automatically and uses FIPS endpoints by default; `--fips` turns them on in commercial regions too. Nothing is ever changed: every call is Describe/List/Get.

**Running it in AWS CloudShell?** Build the self-contained bundle with `python3 tools/make_bundle.py dist/`, upload `dist/cloudsitrep-cloudshell.zip` and follow [CLOUDSHELL.md](CLOUDSHELL.md). Release history is in [CHANGELOG.md](CHANGELOG.md).

MIT licensed.

## Install

```bash
git clone https://github.com/adamwzl/cloudsitrep.git
cd cloudsitrep
pip install .            # or: pip install -e ".[dev]" for tests
```

Requires Python 3.9+, `boto3` and `openpyxl`.

## Use

```bash
cloudsitrep                                   # interactive menu
cloudsitrep scan                              # everything, all enabled regions
cloudsitrep scan -s patching,ec2_instances    # patch report only (fast)
cloudsitrep scan -r us-gov-west-1,us-gov-east-1 -n "PROD-GOV"
cloudsitrep scan --boundary regions.txt --fips      # regions (and account) from a file, FIPS endpoints
cloudsitrep list                              # show groups and collectors
sitrep scan                                   # short alias for cloudsitrep
cloudsitrep policy > cloudsitrep-readonly.json   # least-privilege IAM policy for the scan role
```

`python -m cloudsitrep ...` works without installing.

Each scan writes **one zip** to the output folder, `<name> - AWS Sitrep - <Mon YYYY>.zip`, containing `Report/` (the report workbook, plus CSV/JSON if asked for) and, only if something couldn't be read, `Scan Errors/`. Use `--no-zip` for the separate files.

| Option | Meaning |
|---|---|
| `-p/--profile` | AWS profile (defaults to `AWS_PROFILE` / the default credential chain, so SSO, env vars and instance roles all work) |
| `-r/--regions` | Comma-separated regions, `all` (default: every enabled region) or `us` (enabled US regions). Mixable, e.g. `us,eu-west-1` |
| `--boundary FILE` | A file listing the regions to scan (and optionally account IDs, one per line). The scan is limited to them and refuses unlisted accounts. Also `CLOUDSITREP_BOUNDARY` |
| `-s/--services` | Groups (`core`, `patching`, `ops`, `iam`, `stack`) and/or collector keys |
| `-f/--format` | `xlsx`, `csv`, `json` (comma-separated) |
| `-o/--output` | Output directory (default `./output`) |
| `-n/--account-name` | Friendly name shown in the report title and file names |
| `-w/--workers` | Parallel API workers (default 8; lower it if you hit throttling) |
| `--fips / --no-fips` | FIPS endpoints on/off. Default `CLOUDSITREP_FIPS=auto`: on in GovCloud, off in commercial. There's never a fallback to a non-FIPS endpoint |
| `--no-zip` | Leave the files separate instead of one zip |
| `--audit-log PATH` | Append a JSON record of the run (`run.sh` always does, to `~/cloudsitrep-output/audit.log`) |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Complete: everything requested was read |
| 3 | Partial: some calls failed (see the Scan Errors workbook); the report is still written |
| 4 | Failed: nothing could be collected |
| 2 | Usage or credentials error |
| 5 | `run.sh` only: the bundle integrity check failed |

## The report

Sheets, in order:

| Sheet | What it shows |
|---|---|
| **Summary** | Account, regions, scan status, patch compliance headline, resource counts with links |
| **Operations Checks** | Every finding with severity, resource, detail and suggested action, highest severity first (patching leads), then a status line per check |
| **Patch Dashboard** | Fleet patch status, key figures, breakdown by OS, region and patch group, most widespread missing patches |
| **Patch Compliance** | One row per instance, worst first |
| **Missing Patches** | Every missing or failed patch across the fleet: severity, classification, KB, CVEs, how many and which instances |
| OS Summary, Software Summary | Instances per OS (with end-of-support flags); installed software across the fleet |
| One sheet per resource type | EC2 Instances, Software Inventory, Patch Details, Patch Baselines, Patch Schedules, Security Group Rules, EBS, VPCs, ... |

## Patch Manager

CloudSitrep reads Patch Manager's own results. It never runs a scan or installs anything.

**Patch Compliance** lists **every** EC2 instance, not just the ones Patch Manager knows about, so gaps can't hide:

| PatchStatus | Meaning |
|---|---|
| Non-compliant | Missing or failed patches against its baseline |
| Reboot pending | Patched, but some patches aren't active until a reboot |
| Compliant | Nothing missing at the last scan |
| Never scanned | Has the SSM agent but Patch Manager has never scanned it |
| Not managed (no SSM agent) | Patch Manager can't see it at all |
| Unknown (patch data unreadable) | The patch data couldn't be read in that region (see Scan Errors); never counted as compliant or unmanaged |

Columns: critical, security, total missing and failed counts; patches pending reboot; last operation (Scan or Install) with its date and age (a scan older than 7 days is marked out of date; change it with `CLOUDSITREP_PATCH_SCAN_DAYS`); baseline name; patch group; SSM agent status and version; reboot option; and a **PatchDetails** link that jumps to that instance's patch list on **Patch Details** (missing and failed first, with KB, severity and CVEs; each instance is a collapsible group).

**Patch Baselines** shows your own baselines, the default baseline per OS and any AWS baseline mapped to a patch group, with their approval rules (for example `CLASSIFICATION=Security -> approve after 7 days`) and patch groups.

**Patch Schedules** shows what actually runs patching: maintenance windows with an `AWS-RunPatchBaseline` task (schedule, next run, targets, Scan or Install) and State Manager associations or Quick Setup patch policies running a patching document.

**Patch setup gaps** are raised in Operations Checks under *Patching*:

| Check | Severity |
|---|---|
| Running instance with no SSM agent | High |
| Never scanned by Patch Manager | High |
| Missing critical or security patches | High |
| Failed patch installs | High |
| Region with managed instances but no enabled patch schedule | High |
| Missing other patches | Medium |
| Patch scan older than 7 days | Medium |
| Patched but reboot pending | Medium |
| SSM agent offline | Medium |
| Patching maintenance window disabled or without targets | Medium |
| SSM agent out of date | Low |

What must be enabled in AWS: the **SSM agent** registered on each instance (an instance profile with `AmazonSSMManagedInstanceCore`, or Default Host Management Configuration), and **Patch Manager scans** (a Quick Setup patch policy, or a maintenance window or association running `AWS-RunPatchBaseline`). Installed-software lists also need **SSM Inventory** turned on.

## Other Operations Checks

| Category | Checks |
|---|---|
| Lifecycle | OS past or near end of support · previous-generation instance types · Auto Scaling group on a launch configuration |
| Reliability & backup | RDS backups off · no deletion protection · DynamoDB PITR off · EC2/RDS/EFS/DynamoDB not in AWS Backup · stale recovery points · load balancer with no healthy targets · unhealthy Auto Scaling group · certificates expired or expiring within 45 days |
| Security | Security groups open to the internet (SSH/RDP High) · public RDS, S3, Lambda URLs, OpenSearch, EKS endpoints · plain-HTTP load balancers · IMDSv1 allowed · IAM console users without MFA (admins High) · old or unused access keys · root without MFA or with keys · unencrypted EBS, RDS and S3 |
| Monitoring | CloudWatch alarms in ALARM · alarms with no actions |
| Cost | Unattached EBS volumes · gp2 volumes · snapshots over a year old · unattached Elastic IPs · instances stopped over 30 days |
| Housekeeping | Secrets without rotation or unread for 90 days · ECR without scan on push · SQS queues without a dead-letter queue |

A check only reports on data that was actually read. If a call was denied in a region, that check is marked *Partly checked* and raises no findings from the missing data. Thresholds are constants at the top of `cloudsitrep/opschecks.py` and `cloudsitrep/patching.py`.

## What it collects

| Group | Resource types |
|---|---|
| `core` | EC2 instances (OS and version, end-of-support status, SSM agent, installed software, IMDSv2), EBS volumes and snapshots, VPCs, subnets, security group rules, load balancers (listeners, TLS policy, target health), RDS instances and clusters, S3 buckets |
| `patching` | Patch compliance per instance, patch details, patch baselines, patch schedules (maintenance windows and associations) |
| `ops` | NAT gateways, VPC endpoints, Transit Gateways, Elastic IPs, Auto Scaling groups, ECS, ECR, DynamoDB, ElastiCache, EFS, SQS, SNS, Secrets Manager (names and rotation only, never values), CloudFront, API Gateway, AWS Backup plans and protected resources, CloudWatch alarms |
| `iam` | Users (MFA, console access, key age and last use, admin flag), roles, customer-managed policies, account settings |
| `stack` | OpenSearch, EKS, Lambda, Route 53, ACM certificates |

## Operating system detection and end of support

Each EC2 instance gets `OS`, `OSVersion`, `OSSupport`, `OSSource` and `SSMAgent` columns. Sources, best first: the SSM agent (the OS actually installed), the launch AMI name (the OS at launch), then the EC2 platform family. End-of-support dates come from `cloudsitrep/data/os_support.csv`, with the vendor page and check date for each row; point `CLOUDSITREP_OS_SUPPORT_CSV` at your own copy to update them.

## GovCloud and FIPS

- The partition comes from the caller ARN (`arn:aws-us-gov:...`), so GovCloud keys work even if your default region is a commercial one.
- FIPS endpoints are chosen by the AWS SDK's endpoint rules. There's no fallback to non-FIPS endpoints. The Summary sheet records which mode was used.
- Services not offered in a region or partition (such as CloudFront in GovCloud) are skipped, not reported as errors.

## Permissions

Everything is read-only. Attach `ReadOnlyAccess`, or use the least-privilege policy in `policies/cloudsitrep-readonly.json` (regenerate it with `cloudsitrep policy`). It never grants secret values: there's no `GetSecretValue`, `GetParameter` or `Decrypt`, and `apigateway:GET` is limited to the API list resources. If a call is denied, the scan carries on, records it in the Scan Errors workbook and reports itself as Partial.

## Adding a resource type

Add a function to a module in `cloudsitrep/collectors/`:

```python
from ..registry import collector
from ..util import paginate

@collector("fsx_filesystems", "FSx File Systems", "ops", "fsx", actions=["fsx:DescribeFileSystems"])
def fsx_filesystems(ctx):
    return [{"FileSystemId": f["FileSystemId"], "Type": f.get("FileSystemType")}
            for f in paginate(ctx.client("fsx"), "describe_file_systems", "FileSystems")]
```

It's picked up by the CLI, menu, outputs and IAM policy automatically. Use `ctx.try_call(...)` or `ctx.note(...)` for per-resource detail calls so failures are recorded rather than silently blank.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

The tests run against [moto](https://github.com/getmoto/moto) and botocore stubs, so no AWS account is needed.

> Reports contain account data. `.gitignore` excludes `output/` and report files, so don't commit them.
