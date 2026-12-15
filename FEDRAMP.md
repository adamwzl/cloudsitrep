# Using CloudCensus in a FedRAMP environment

## What FedRAMP covers, and what it doesn't

FedRAMP certifies **cloud service offerings** (for example AWS GovCloud). It doesn't certify scripts or tools that you run inside your own tenant: independent software installed within an IaaS/PaaS tenant is out of FedRAMP's scope, and the host service is what's in scope. So CloudCensus can't be "FedRAMP certified", and no tool like it can. Instead it's used **inside your system's authorization boundary**, covered by your SSP and ATO, like any other administrative tool.

What makes that straightforward:

| Concern | How CloudCensus handles it |
|---|---|
| Where it runs | In AWS CloudShell, which AWS lists as in scope for FedRAMP Moderate (US East/West) and FedRAMP High (GovCloud). Nothing is installed and no data leaves AWS. |
| What it can change | Nothing. It's read-only; see `policies/cloudcensus-readonly.json` (55 Describe/List/Get actions plus `iam:GenerateCredentialReport`). |
| FIPS 140 endpoints (SC-13) | On by default in GovCloud. Every API call goes to the FIPS endpoint chosen by the AWS SDK's endpoint rules, with **no fallback** to non-FIPS endpoints. Every endpoint contacted is recorded in the audit log. |
| Integrity (SI-7) | `run.sh` re-hashes every file against `SHA256SUMS` before each run and refuses to run if anything was changed, removed or added. Run `./run.sh verify` to check by hand. |
| Supply chain (SR-3, SR-4, CM-10) | `sbom.cdx.json` is a CycloneDX 1.5 SBOM: every third-party package with its exact version, licence and the SHA-256 of its PyPI wheel. No packages are downloaded at runtime. |
| Audit (AU-2, AU-3) | Every run appends one JSON line to `~/cloudcensus-output/audit.log`: who ran it (caller ARN), when, which account and regions, FIPS mode, the endpoints contacted, and the SHA-256 of every output file. AWS CloudTrail independently logs every API call. |
| Data protection | Output files are created mode 600 (owner-only). Spreadsheet-formula injection from resource tags is neutralised. See SECURITY.md. |

## Outputs and the FedRAMP deliverables they support

| File | Supports |
|---|---|
| `<name> - AWS Asset Inventory - <Mon YYYY>.xlsx` | CM-8 component inventory, **including installed software per instance** (Software Inventory / Software Summary, from SSM Inventory); supporting evidence for CA-7 continuous monitoring |
| `... - Integrated Inventory Workbook.xlsx` | **SSP Appendix M (IIW)**, and the monthly ConMon inventory. Use `--iiw-template <path>` to fill your copy of the official FedRAMP template. |
| `<name> - NIST 800-53 Security Evidence - <Mon YYYY>.xlsx` | Automated configuration evidence mapped to 22 Rev. 5 controls; findings can feed POA&M items. Also holds the security-configuration sheets (Patch Compliance, Patch Details, Security Group Rules, CloudTrail, AWS Config, GuardDuty, Security Hub, KMS). Kept in its own `Security Evidence/` folder of the run's download, separate from the `Asset Inventory/` folder. |
| `... - Scan Errors.xlsx` | Shows the inventory's completeness: anything that couldn't be read |
| `audit.log` | AU-2/AU-3 record of the scan activity |

### IIW notes
- CloudCensus fills what AWS can tell it: asset ID, IPs, DNS, MAC, virtual/public, OS name and version, location, asset type, hardware model, software/database name and version, VLAN/VPC.
- Fields only your organisation knows are read from resource tags when present: `Function`/`Role`, `Owner`/`SystemOwner`, `ApplicationOwner`/`AppOwner`, `BaselineConfiguration`, `AuthenticatedScan`, `InLatestScan`, `PatchLevel`, `DiagramLabel`. Tagging resources with these makes the IIW complete with no manual edits.
- *Patch Level* is filled from Patch Manager results (e.g. "Non-compliant: 5 missing, 1 failed (Patch Manager scan 2026-12-10)") when available.
- *Authenticated Scan* and *In Latest Scan* come from your vulnerability scanner. Fill them from the scanner export if they aren't tagged.
- FedRAMP has revised the IIW template over time. With `--iiw-template`, CloudCensus finds the header row by its "UNIQUE ASSET IDENTIFIER" column and matches the other columns by name, so newer template versions work too. Columns it doesn't recognise are left untouched.

### Evidence notes
- This is evidence, not an assessment. "No findings" means these automated checks found nothing; it doesn't mean the control is satisfied. Procedural, personnel and OS-level parts of each control need their own evidence.
- The defaults are 90 days for inactive accounts (AC-2(3)), 90 days for access-key age (IA-5) and 30 days for certificate expiry (SC-17). Align them with the organisation-defined parameters in your SSP; they're constants at the top of `cloudcensus/evidence.py`.

## Suggested SSP language (CM-8, adapt to your system)

> The system component inventory is produced monthly, and on demand, by CloudCensus v0.3.3, a read-only inventory tool executed from AWS CloudShell within the <System> authorization boundary in AWS GovCloud (US). It enumerates EC2, EBS, VPC, ELB, RDS, S3, IAM, CloudTrail, AWS Config, GuardDuty, Security Hub, KMS, OpenSearch, EKS, Lambda, Route 53 and ACM resources in all in-scope regions using FIPS 140 validated endpoints, under an IAM role limited to read-only actions. Output is delivered as the FedRAMP Integrated Inventory Workbook (Appendix M). Tool integrity is verified against a SHA-256 manifest before each execution, and each run is recorded in an audit log and in AWS CloudTrail.

## Your responsibilities (customer side)

- Run it with a dedicated read-only role (`policies/cloudcensus-readonly.json`), and store reports in an approved location; they describe your whole environment.
- Record the `SHA256SUMS` digest (printed by `./run.sh verify`) in your CM records when you approve a version, and compare it on each upgrade.
- Review the Scan Errors workbook each run; an incomplete inventory is a CM-8 gap.
- Client-side TLS uses the host's OpenSSL. FIPS *endpoints* guarantee the AWS side. If your SSP also requires a FIPS-validated module on the client, run CloudCensus on a host with OpenSSL in FIPS mode. The audit log records `host_kernel_fips_mode` and the OpenSSL version for each run.
- Use Python 3.10+ in CloudShell (`sudo dnf install -y python3.11`) so the fully patched urllib3 is used; see SECURITY.md.
