# Changelog

All notable changes to CloudCensus. Dates are US Eastern. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

Builds delivered between 0.1.0 and 0.2.0 still reported version 0.1.0; they are grouped here as 0.1.1.

## [0.3.3] - 2026-12-14

### Added
- Software Inventory and Patch Details sheets are grouped by instance: a bold header row per instance ("web1 (i-0abc) - 214 packages") with its rows in a collapsible Excel outline group, collapsed by default. The EC2 sheet's link lands on that header row.

### Changed
- `cloudcensus scan` (pip-installed or from GitHub) now produces the same single download as the CloudShell bundle: `<name> - AWS Reports - <Mon YYYY>.zip` with `Asset Inventory/`, `Security Evidence/` and `Scan Errors/` folders, and nothing else left in the output folder. `--no-zip` keeps the separate files.
- `run.sh` uses this built-in packaging instead of its own copy.
- The Software Inventory sheet follows the EC2 Instances sheet in the asset inventory workbook.

## [0.3.2] - 2026-12-14

### Fixed
- Software Inventory failed with `InvalidResultAttributeException`: `ssm:GetInventory` only accepts `AWS:InstanceInformation` as a result attribute. Installed applications are now read per managed instance with `ssm:ListInventoryEntries` (type `AWS:Application`). The IAM policy swaps `ssm:GetInventory` for `ssm:ListInventoryEntries` (still 56 actions).
- Calls without an SDK paginator now follow `NextToken`, so results are never cut to the first page (`ListInventoryEntries` returns at most 50 entries per call).

## [0.3.1] - 2026-12-14

### Changed
- CloudShell: every export of a run is packaged into one download, `<name> - AWS Reports - <Mon YYYY>.zip`, with separate folders: `Asset Inventory/` (inventory workbook, IIW, CSVs, JSON), `Security Evidence/` (NIST 800-53 workbook) and `Scan Errors/` (only when something could not be read).
- Example names in the documentation use a generic `<System name>`.

## [0.3.0] - 2026-12-14

### Added
- Installed software inventory from SSM Inventory: a **Software Inventory** sheet (one row per package per instance) and a **Software Summary** sheet (each distinct software/version, with the number of instances and which ones).
- `InstalledSoftware` column on the EC2 sheet ("214 packages" / "Not collected"), linked to that instance's software block (and back), plus a coverage line on the Summary sheet.
- **Patch Compliance** sheet (status, missing/failed/critical counts, last scan) and **Patch Details** sheet (every installed, missing and failed patch with KB, severity and CVEs), with per-instance click-through links.
- SI-2 Flaw Remediation checks: missing or failed patches, instances never scanned, and instances not managed by Systems Manager.
- IIW *Patch Level* column filled from Patch Manager results.
- IAM permissions `ssm:GetInventory`, `ssm:DescribeInstancePatchStates` and `ssm:DescribeInstancePatches` (policy: 56 read-only actions).
- `CHANGELOG.md`.

### Changed
- Security-configuration sheets (Patch Compliance, Patch Details, Security Group Rules, CloudTrail, AWS Config, GuardDuty, Security Hub, KMS) moved out of the asset inventory into the security evidence workbook.
- The security evidence workbook is named `<name> - NIST 800-53 Security Evidence - <Mon YYYY>.xlsx` and is delivered as its own download, never inside the inventory zip.
- Installed packages are no longer counted in the inventory's resource totals.
- All in-workbook links are now true internal hyperlinks.

### Fixed
- Sheet names containing "/" produced a double space ("RDS  Aurora Clusters").

## [0.2.0] - 2026-12-14

### Added
- FedRAMP **Integrated Inventory Workbook** (SSP Appendix M) export; `--iiw-template` fills the agency's official template by matching column headers.
- **NIST SP 800-53 Rev. 5 evidence** workbook: control summary, findings with severity and recommendations, method sheet.
- Append-only JSON **audit log** per run (operator ARN, account, regions, FIPS endpoints contacted, SHA-256 of every output).
- CycloneDX 1.5 **SBOM** with wheel SHA-256 hashes for every bundled package.
- **SHA256SUMS** integrity check before every run (fails closed); `./run.sh verify`.
- `tools/make_bundle.py` to rebuild the CloudShell bundle reproducibly from pinned packages.
- `FEDRAMP.md`: authorization boundary, deliverables, suggested SSP language and customer responsibilities.
- CLI options `--no-iiw`, `--no-evidence`, `--audit-log`; matching menu prompts.

### Changed
- FIPS endpoints are used for every service when FIPS is on, with no fallback to non-FIPS endpoints; the first STS call also uses FIPS.

### Security
- Fixed: a hard-coded exception list sent OpenSearch and Security Hub to non-FIPS endpoints in GovCloud, and an unreachable FIPS endpoint fell back to a standard one.

## [0.1.1] - 2026-12-14

### Added
- EC2 OS name and version detection (SSM agent, then launch AMI name, then EC2 platform), end-of-support flags and an **OS Summary** sheet.
- Region shortcut `-r us` and an "All US regions" menu option (us-gov-* in GovCloud).
- Separate **Scan Errors** workbook; errors removed from the main report.
- Report title and file names built from the friendly account name, e.g. `<System name> - AWS Asset Inventory - Dec 2026`.
- Workbook author set to the scan's caller; Excel-standard document properties.

### Changed
- Summary sheet: region table instead of a single long line; Caller, Finished and Duration removed; "Date (UTC)".

### Security
- Fixed spreadsheet formula injection from resource tags (xlsx and CSV).
- Fixed module shadowing from the launch directory in `run.sh`.
- Patched urllib3 (2.8.0) on Python 3.10+; Python 3.9 uses 1.26.20, the last line botocore supports there.
- Output files are created readable only by the owner (mode 600).
- `SECURITY.md` with findings, fixes and residual risk.

## [0.1.0] - 2026-12-10

### Added
- Initial release: read-only AWS inventory for Commercial and GovCloud, written from scratch under the MIT licence.
- 25 collectors in four groups (core infrastructure, IAM, security, platform services).
- Excel, CSV and JSON output; non-interactive CLI and interactive menu.
- GovCloud partition detection with FIPS endpoints by default.
- Least-privilege IAM policy generator (`cloudcensus policy`).
- CloudShell bundle (`run.sh`) with bundled openpyxl and boto3; nothing is installed at runtime; Python 3.9 support.

### Fixed
- A single S3 bucket returning an unexpected response no longer drops the whole S3 sheet.
- `run.sh` no longer tries to `pip install` boto3 (CloudShell's Python 3.9 has no pip).
