# CloudCensus

Read-only AWS inventory for **AWS Commercial and GovCloud (US)**. It scans an account across regions and writes an asset inventory (Excel workbook with one sheet per resource type, CSV and/or JSON), a FedRAMP Integrated Inventory Workbook, and a separate NIST SP 800-53 security evidence workbook. It's built for infrastructure audits, FedRAMP continuous monitoring and NIST evidence collection.

**Running it in AWS CloudShell?** Build the self-contained bundle (pinned dependencies, SBOM, SHA-256 integrity manifest) with `python3 tools/make_bundle.py dist/`, upload `dist/cloudcensus-cloudshell.zip` to CloudShell and follow [CLOUDSHELL.md](CLOUDSHELL.md). See [FEDRAMP.md](FEDRAMP.md) for use inside a FedRAMP boundary and [CHANGELOG.md](CHANGELOG.md) for release history.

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
cloudcensus scan -r us                        # US regions only
cloudcensus scan -p govcloud-ro -r us-gov-west-1,us-gov-east-1 -f xlsx,json
cloudcensus scan -s iam,security -n "PROD-GOV"     # only some groups, with a friendly name
cloudcensus scan -s ec2_instances,security_group_rules -r us-east-1 -f csv
cloudcensus list                              # show groups and collectors
cloudcensus policy > cloudcensus-readonly.json   # least-privilege IAM policy for the scan role
```

`python -m cloudcensus ...` works without installing.

Each scan writes **one zip** to the output folder, `<name> - AWS Reports - <Mon YYYY>.zip`, with separate folders: `Asset Inventory/` (inventory workbook, FedRAMP IIW, CSV/JSON), `Security Evidence/` (NIST 800-53 workbook) and, only if something couldn't be read, `Scan Errors/`. Use `--no-zip` to get the separate files instead.

| Option | Meaning |
|---|---|
| `-p/--profile` | AWS profile (defaults to `AWS_PROFILE` / default credential chain, so SSO, env vars and instance roles all work) |
| `-r/--regions` | Comma-separated regions, `all` (default: every enabled region) or `us` (enabled US regions only; mixable, e.g. `us,eu-west-1`) |
| `-s/--services` | Groups (`core`, `iam`, `security`, `stack`) and/or collector keys |
| `-f/--format` | `xlsx`, `csv`, `json` (comma-separated) |
| `-o/--output` | Output directory (default `./output`) |
| `-n/--account-name` | Friendly name shown on the Summary sheet |
| `-w/--workers` | Parallel API workers (default 8; lower it if you hit throttling) |
| `--fips / --no-fips` | Force FIPS endpoints on/off. **Default: on in GovCloud, off elsewhere**. With FIPS on there is never a fallback to a non-FIPS endpoint |
| `--iiw-template PATH` | Fill your copy of the official FedRAMP Integrated Inventory Workbook template |
| `--no-iiw`, `--no-evidence` | Skip the IIW / NIST 800-53 evidence workbooks (both written by default) |
| `--no-zip` | Leave the reports as separate files instead of one zip |
| `--audit-log PATH` | Append a JSON audit record of the run (`run.sh` always does, to `~/cloudcensus-output/audit.log`) |

## What it collects

| Group | Resource types |
|---|---|
| `core` | EC2 instances (incl. **OS and version**, **installed software**, IMDSv2 status), EBS volumes and owned snapshots, VPCs (flow-log status), subnets, security group rules (one row per rule with an `OpenToWorld` flag), ALB/NLB/classic load balancers with listeners and TLS policies, RDS instances and clusters, S3 buckets (encryption, versioning, public-access block, public policy, logging) |
| `iam` | Users (MFA, console access, access-key age and last use, from the credential report), roles (trusted principals, last used, inline admin), customer-managed policies (flags `*:*` admin), account password policy and summary |
| `security` | CloudTrail trails (logging, multi-region, log validation, KMS), AWS Config recorders, GuardDuty detectors with active finding counts by severity, Security Hub standards, customer-managed KMS keys with rotation status |
| `stack` | OpenSearch domains (encryption, TLS policy, FGAC/SAML, VPC), EKS clusters (endpoint exposure, logging, secrets encryption, node groups), Lambda functions, Route 53 zones, ACM certificates with days to expiry |

Security-configuration data (security group rules, CloudTrail, AWS Config, GuardDuty, Security Hub, KMS keys) goes to the separate **NIST 800-53 Security Evidence** workbook, not to the asset inventory.

## Installed software and patch status

Instance-level data comes from **AWS Systems Manager**, so it covers instances where the SSM agent is running and registered (the `SSMAgent` column on the EC2 sheet shows this):

| Data | Where it appears | What must be enabled in AWS |
|---|---|---|
| Installed applications/packages | **Software Inventory** and **Software Summary** sheets (asset inventory). On the EC2 sheet, each instance's `InstalledSoftware` cell (e.g. "214 packages") **links to that instance's software**, and its first software row links back. | SSM **Inventory** collection: Systems Manager > Inventory > *Setup Inventory* (creates a State Manager association running `AWS-GatherSoftwareInventory`), or a Quick Setup Host Management configuration |
| Patches per instance | **Patch Compliance** (counts) and **Patch Details** (every installed, missing and failed patch, with KB, severity and CVEs) in the security evidence workbook. Each instance's `PatchDetails` cell (e.g. "125 patches") **links to its patch list**, missing and failed first. Also SI-2 findings and the IIW *Patch Level* column. | **Patch Manager** scans: a patch policy or scheduled `AWS-RunPatchBaseline` with Operation=Scan (or Install) |

The inventory Summary sheet shows coverage, for example "38 of 42 running instances inventoried". Running instances with no inventory are marked *Not collected* on the EC2 sheet, and instances without patch data are listed as SI-2 findings.

## Operating system detection

Each EC2 instance gets `OS` (e.g. *Windows Server 2016*, *RHEL 7*), `OSVersion` (*10.0.14393*, *7.9*), `OSSupport` (flags end-of-life releases such as Windows 2012 R2 and RHEL 6/7), `OSSource` and `SSMAgent` columns. An **OS Summary** sheet counts instances per OS. Sources, best first:

1. **SSM agent inventory**: the OS actually installed, including in-place upgrades. This needs the SSM agent running and registered.
2. **Launch AMI name**: e.g. `Windows_Server-2022-English-...`, `RHEL-8.6.0_HVM-...`. This is the OS at launch.
3. **EC2 platform**: family only, e.g. *RHEL (version unknown)*. This is used when the AMI was deleted or has a custom name.

## FedRAMP

Each scan also writes a **FedRAMP Integrated Inventory Workbook** (SSP Appendix M) and a **NIST SP 800-53 Rev. 5 evidence** workbook. The CloudShell bundle ships with an SBOM and a SHA-256 manifest that is verified before every run. See [FEDRAMP.md](FEDRAMP.md) for how this fits your ATO, and suggested SSP language.

## GovCloud notes

- The partition comes from the caller ARN (`arn:aws-us-gov:...`), so GovCloud keys work even if your default region is a commercial one.
- FIPS endpoints are used automatically for every service, chosen by the AWS SDK's endpoint rules (e.g. `s3-fips`, `kms-fips`, `es-fips`; for EC2, IAM and others the standard GovCloud hostname is the FIPS endpoint). There is no fallback to non-FIPS endpoints.
- Services that aren't offered in a region are skipped instead of being reported as errors.

## Permissions

Everything is read-only. Either attach the AWS-managed `ReadOnlyAccess` (or `SecurityAudit` + `ViewOnlyAccess`), or use the least-privilege policy in `policies/cloudcensus-readonly.json` (regenerate it with `cloudcensus policy`). If a call is denied, the scan continues. Failures are kept out of the report and written to a separate `<title> - Scan Errors.xlsx` workbook, which is only created when something failed.

## Adding a resource type

Add a function to a module in `cloudcensus/collectors/`:

```python
from ..registry import collector
from ..util import paginate

@collector("efs_filesystems", "EFS File Systems", "core", "efs",
           actions=["elasticfilesystem:DescribeFileSystems"])
def efs_filesystems(ctx):
    return [{"FileSystemId": f["FileSystemId"], "Encrypted": f.get("Encrypted")}
            for f in paginate(ctx.client("efs"), "describe_file_systems", "FileSystems")]
```

It's picked up by the CLI, menu, outputs and IAM policy automatically. Pass `is_global=True` for account-wide services.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

The tests run against [moto](https://github.com/getmoto/moto), so no AWS account is needed.

> Scan output contains account data. `.gitignore` excludes `output/` and report files, so don't commit them.
