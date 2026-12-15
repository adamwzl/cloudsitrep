# Running CloudCensus in AWS CloudShell

It works in both commercial and **GovCloud** CloudShell, and needs nothing installed: boto3, botocore and openpyxl are bundled, and `run.sh` uses CloudShell's built-in Python. (Optionally, installing Python 3.11 once with `sudo dnf install -y python3.11` gets you the fully patched urllib3; see SECURITY.md.)

## 1. Upload and unzip

1. Open CloudShell from the AWS console, in the account you want to scan.
2. **Actions -> Upload file** -> choose `cloudcensus-cloudshell.zip`.
3. Run:
   ```bash
   unzip -o cloudcensus-cloudshell.zip && cd cloudcensus
   ```

## 2. Run

```bash
./run.sh                                   # everything, all enabled regions, Excel + CSV
./run.sh menu                              # interactive menu
./run.sh --boundary boundary.txt --fips    # regions (and account) from your authorization boundary
./run.sh -r us-gov-west-1,us-gov-east-1    # only these regions
./run.sh -s core,ops                       # infrastructure + IT-operations services only
./run.sh -s iam,security -n "PROD-GOV"     # only some groups, with a friendly account name on the report
./run.sh -s ec2_instances,security_group_rules -f xlsx,json
./run.sh --iiw --iiw-template "FedRAMP IIW.xlsx"  # FedRAMP CSPs: fill the official IIW (upload it first)
./run.sh verify                            # check the bundle against SHA256SUMS
./run.sh list                              # every collector you can pass to -s
./run.sh help                              # all options
```

Groups for `-s`: `core`, `ops`, `iam`, `security`, `stack`. Formats for `-f`: `xlsx`, `csv`, `json`.

## 3. Download the results

When the run finishes it prints one path, for example:

```
 Download:   /home/cloudshell-user/cloudcensus-output/<System name> - AWS Reports - Dec 2026.zip
```

Go to **Actions -> Download file**, paste that path (it contains spaces; copy everything after "Download:"), and download it. That one zip holds every export, in separate folders:

| Folder | File(s) | Contains |
|---|---|---|
| `Asset Inventory/` | `<name> - AWS Asset Inventory - <Mon YYYY>.xlsx`, `... CSV/`, and `... - Integrated Inventory Workbook.xlsx` if `--iiw` was given | The inventory workbook (Summary, **Operations Checks**, OS Summary, **Software Summary**, then one sheet per resource type, including **Software Inventory**; click an instance's package count on the EC2 sheet to jump to its software), and a folder of CSVs |
| `Security Evidence/` | `<name> - NIST 800-53 Security Evidence - <Mon YYYY>.xlsx` | Security findings mapped to NIST 800-53 controls, plus the security-configuration sheets: **Patch Compliance**, **Patch Details**, Security Group Rules, CloudTrail, AWS Config, GuardDuty, Security Hub, KMS keys |
| `Scan Errors/` | `... - Scan Errors.xlsx` | Only present if something could not be read |

The folders keep the security results apart from the inventory, so you can share the `Asset Inventory` folder without the security findings.

## Notes

- **Integrity:** every run first checks all bundle files against `SHA256SUMS` and stops (exit 5) if anything was altered. That catches accidents. To catch tampering, compare the zip's SHA-256 and the manifest digest from `./run.sh verify` with the values in the GitHub Release notes and your CM record.
- **Exit codes:** 0 complete, 3 partial (see Scan Errors), 4 failed, 2 usage error, 5 integrity check failed.
- **Audit log:** each run appends a JSON record to `~/cloudcensus-output/audit.log` (who, when, account, regions, FIPS mode, endpoints, output hashes). It's a local convenience. CloudTrail is the authoritative record.
- **Regulated systems (FISMA/RMF, FedRAMP, DoD, CMMC):** see COMPLIANCE.md.
- **Installed software / patches:** these need SSM Inventory and Patch Manager to be enabled; see *Installed software and patch status* in README.md.

- **Permissions:** CloudShell runs with the permissions of the console role you're signed in with. A read-only role is enough, such as `ReadOnlyAccess` or `SecurityAudit` + `ViewOnlyAccess`, or the least-privilege policy in `policies/cloudcensus-readonly.json`. Anything that's denied goes into the separate Scan Errors workbook, and the scan continues.
- **GovCloud and FIPS:** the partition is detected automatically. FIPS endpoints are on by default in GovCloud. For a federal system in commercial regions, add `--fips` (or `export CLOUDCENSUS_FIPS=on`).
- **Throttling:** in large accounts, add `-w 4` to use fewer parallel API calls.
- **Storage:** CloudShell's home directory is 1 GB and persists between sessions. Clear old reports with `rm -rf ~/cloudcensus-output`. Reports contain account data, so delete them from CloudShell once you've downloaded them.
- **Long scans:** CloudShell disconnects after about 20-30 minutes of inactivity. A scan that's printing progress counts as activity, but keep the tab in the foreground for big accounts.
