# Using CloudCensus in regulated environments

There are two separate questions, and they are answered separately below:

1. **Where does the system run?** In the AWS commercial partition (`aws`) or AWS GovCloud (US) (`aws-us-gov`). CloudCensus works in both.
2. **Which rules apply?** For example an agency system under FISMA/RMF, a cloud service provider (CSP) under FedRAMP, a DoD mission owner under the Cloud Computing SRG, or a contractor under DFARS 7012/CMMC. CloudCensus produces the same inventory for all of them. The only output named after a single framework is the FedRAMP Integrated Inventory Workbook, and it's off unless you ask for it.

The two questions are independent. Federal systems run in us-east-1, and plenty of GovCloud tenants are contractors or regulated companies rather than agencies.

## Platform support (where)

| Setting | Behaviour |
|---|---|
| Partition | Detected from the caller ARN. Commercial and GovCloud are both supported. |
| FIPS endpoints | A **policy setting**, independent of partition: `--fips` / `--no-fips`, or `CLOUDCENSUS_FIPS=on|off|auto`. `auto` (the default) means on in GovCloud and off in commercial. **Set `--fips` for any federal system, including one in commercial US regions**, where FIPS endpoints exist for most services. The SDK's endpoint rules pick the FIPS host. There's no fallback: a service with no FIPS endpoint in a region is reported as an error, not called over a standard endpoint. The Summary sheet and the audit log record which mode was used. |
| Scope | Comes from your **authorization boundary**, not from geography: `--boundary boundary.txt` (or `CLOUDCENSUS_BOUNDARY`). The file lists the in-scope regions and, optionally, the account IDs. The scan is limited to those regions, `-r` can only narrow it, and the run refuses an account that isn't listed. `-r us` remains as a convenience, but it isn't a boundary. In GovCloud it selects both GovCloud regions, and in commercial it may include US regions outside your boundary. |

Example boundary file:

```
# Payroll system authorization boundary (SSP section 9)
account: 111122223333
us-east-1
us-west-2
```

## What CloudCensus is, and isn't

- **Not FedRAMP-authorized, and it can't be.** FedRAMP authorizes cloud service offerings, not tools run inside a tenant. CloudCensus is an administrative tool used inside your boundary under your own ATO, like any script your administrators run.
- **Read-only.** The IAM policy in `policies/cloudcensus-readonly.json` (regenerate with `cloudcensus policy`) contains only Describe/List/Get actions plus `iam:GenerateCredentialReport`. `apigateway:GET` is limited to the API list resources so it can't read API key values. It can't read secret values, parameters or Lambda environment variables.
- **Evidence, not assessment.** "No findings" means the automated checks found nothing in the data that could be read. It doesn't mean a control is satisfied.

## Compliance outputs, by audience

| You are | Use | Notes |
|---|---|---|
| **Any regulated system** | Asset inventory workbook (CM-8 input), Operations Checks, Security Evidence workbook (configuration findings mapped to NIST SP 800-53 Rev. 5) | Written by default. The control IDs are 800-53, which FISMA/RMF, FedRAMP, DoD SRG and CMMC (via 800-171) all trace back to. |
| **Agency system under RMF** | The same inventory, copied into your agency's own CM-8 template | You inherit AWS's FedRAMP authorization and follow your agency's ATO process. There's no FedRAMP Appendix M for you to file. |
| **FedRAMP cloud service provider** | `--iiw` adds the **Integrated Inventory Workbook** (SSP Appendix M, monthly ConMon inventory). `--iiw-template <file>` fills your copy of the official template. | Off by default. Appendix M and monthly ConMon are CSP obligations under a FedRAMP authorization. |
| **DoD mission owner / defense contractor** | The inventory and evidence workbooks | No FedRAMP terms are implied. Map to your SRG or CMMC artifacts as needed. |

### Security Evidence workbook
- 21 Rev. 5 controls with automated checks: AC-2(3), AC-6, AU-2, AU-9, AU-12, CA-7, CM-6, CM-8, CP-9, IA-2(1) (MFA for privileged users), IA-2(2), IA-5, IA-5(1), SA-22, SC-7, SC-8, SC-12, SC-17, SC-28, SI-2, SI-4. The Method sheet describes each check.
- **Missing data never reads as compliant.** A control whose source data couldn't be fully read shows **"Incomplete - N read errors"** instead of "No findings", and absence-type findings (for example "no CloudTrail") are suppressed when the source call itself failed.
- Privileged users (AdministratorAccess, IAMFullAccess, AWSOrganizationsFullAccess, or any policy that allows `*`/`iam:*` or uses `NotAction` on `*`, directly, inline or through a group) are checked under IA-2(1). Everyone else is checked under IA-2(2).
- There is no SC-13 check: a TLS policy isn't evidence of FIPS-validated cryptography.
- Organisation-defined parameters (90-day inactivity and key age, 30-day certificate expiry) are constants at the top of `cloudcensus/evidence.py`. Align them with your SSP.

### IIW notes (FedRAMP CSPs)
- Filled from AWS: asset ID, IPs, DNS, MAC, virtual/public, OS and version, location, asset type, hardware model, software/database name and version, VPC, patch level (from Patch Manager).
- *Public* is Yes for: instances with a public IP, internet-facing load balancers, public RDS instances and clusters with a public member, Lambda functions with an `AuthType NONE` function URL, S3 buckets that are public by policy **or ACL**, public EKS and OpenSearch endpoints.
- Fields only you know are read from tags: `Function`/`Role`, `Owner`/`SystemOwner`, `ApplicationOwner`/`AppOwner`, `BaselineConfiguration`, `AuthenticatedScan`, `InLatestScan`, `PatchLevel`, `DiagramLabel`.
- With `--iiw-template`, the header row is found by its "UNIQUE ASSET IDENTIFIER" column and the other columns are matched by name, so newer template revisions work. Columns it doesn't recognise are left alone.

## What the inventory covers, and what it doesn't

Covered (one sheet each): EC2 instances (with OS, installed software, patch state), EBS volumes and snapshots, VPCs, subnets, security group rules, NAT gateways, VPC endpoints, Transit Gateways, Elastic IPs, load balancers, Auto Scaling groups, RDS instances and clusters, DynamoDB, ElastiCache, EFS, S3, SQS, SNS, Secrets Manager (metadata only), ECS clusters, ECR repositories, EKS, Lambda, API Gateway (REST, HTTP and WebSocket), CloudFront, OpenSearch, Route 53, ACM, IAM users/roles/policies/account settings, CloudTrail, AWS Config, GuardDuty, Security Hub, KMS, AWS Backup plans and protected resources, CloudWatch alarms.

**Not covered**, so it must be inventoried another way if your system uses it: AWS Organizations and accounts other than the one scanned, WAF, Shield, Network Firewall, Direct Connect, Site-to-Site VPN, FSx, Storage Gateway, Redshift, DocumentDB, Neptune, Kinesis, MSK, EventBridge, Step Functions, Glue, Athena, EMR, SageMaker, Cognito, Directory Service, WorkSpaces, AppStream, Elastic Beanstalk, Lightsail, Transfer Family, IAM Identity Center, container images and Kubernetes objects inside EKS, and software on instances without the SSM agent. The Summary sheet's resource table is the authoritative list for each run.

## Suggested SSP language (CM-8 - edit to match your system)

> The <System> component inventory for the AWS resource types listed in Attachment X is produced monthly, and on demand, by CloudCensus <version>, a read-only inventory tool run from AWS CloudShell inside the <System> authorization boundary. The scan is scoped by the boundary file maintained with this SSP, runs under an IAM role limited to read-only actions, and uses FIPS endpoints (`--fips`). Resource types outside CloudCensus coverage (Attachment X, part 2) are inventoried by <other method>. Each report's Scan Errors workbook is reviewed and any incomplete collection is resolved or recorded. The approved CloudCensus release is identified by the SHA-256 digest recorded in the CM database. Each run is logged by AWS CloudTrail.

Replace `<version>` with the release you approved, and list in Attachment X exactly what's covered and what isn't. Don't claim CM-8 coverage for services in the not-covered list.

## Integrity, audit and supply chain: what each mechanism really does

| Mechanism | What it gives you | What it doesn't |
|---|---|---|
| `SHA256SUMS`, checked by `run.sh` before every run | Catches accidental corruption or a partial upload | Not tamper-proof on its own: the manifest ships inside the bundle it describes. **The control is comparing the bundle and manifest digests with the values in your CM record** (published in each GitHub Release, and printed by `./run.sh verify`). |
| Workbook properties | Each file names the producing application (`CloudCensus <version>`), the build manifest digest, scan status, who ran it and when | They aren't a signature, and anyone with the file can edit them |
| `audit.log` (JSON lines, `~/cloudcensus-output/`) | A convenient local record: who, when, account, regions, FIPS mode, endpoints contacted, output hashes | **Not an AU-9 protected audit record.** The user can edit it, and CloudShell deletes inactive home directories. CloudTrail is the authoritative record of every API call. Copy the log to protected storage if you need it. |
| SBOM (`sbom.cdx.json`) | Every bundled package, with version, licence and wheel hash (SR-3/SR-4/CM-10 input) | Bundled botocore freezes the AWS endpoint data at build time, so regions or FIPS hosts added later need a newer release |

## Your responsibilities

- Run it with a dedicated read-only role, and store reports in an approved location, because they describe your whole environment.
- Record the release digests when you approve a version, and compare them on each upgrade.
- Review the Scan Errors workbook on every run. The exit code is 0 only for a complete scan (3 = partial, 4 = failed), so scheduled jobs can alert on it.
- **Client-side cryptography:** FIPS endpoints cover the AWS side. Client TLS uses the host's OpenSSL. If your SSP needs a FIPS-validated module on the client, run on a host whose OpenSSL is in FIPS mode. The audit log records `host_kernel_fips_mode` and the OpenSSL version.
- **Python version:** CloudShell's built-in Python 3.9 works with nothing installed. Optionally install Python 3.11 once (`sudo dnf install -y python3.11`, a change to your CloudShell environment) so the fully patched urllib3 is used. See SECURITY.md.
