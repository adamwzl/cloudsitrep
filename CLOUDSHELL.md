# Running CloudSitrep in AWS CloudShell

It works in both commercial and **GovCloud** CloudShell, and needs nothing installed: boto3, botocore, urllib3 and openpyxl are bundled and used, and `run.sh` uses CloudShell's built-in Python. It needs Python 3.10 or newer, which CloudShell has.

## 1. Upload and unzip

1. Open CloudShell from the AWS console, in the account you want to scan.
2. **Actions -> Upload file** -> choose `cloudsitrep-portable.zip` (the same zip runs on Linux and Windows; see [docs/PORTABLE.md](docs/PORTABLE.md)).
3. Run:
   ```bash
   unzip -o cloudsitrep-portable.zip && cd cloudsitrep
   ```

## 1 (or). Get it with git instead

If you get CloudSitrep onto CloudShell with git rather than by uploading the release zip, build the
bundle from the checkout. It is built exactly as a release is (pinned packages, SBOM, `SHA256SUMS`),
just locally and unsigned (the checkout is whatever `main` is today, so use this for trying it out or a lab, and the release zip in production; `git clone --branch v0.36.2 ...` pins it to a release):

```
cd ~ && git clone https://github.com/adamwzl/cloudsitrep.git          # first time
cd ~/cloudsitrep && git pull                                           # after that
./tools/from-git.sh                                                    # builds and unpacks into ~/cloudsitrep-bundle
cd ~/cloudsitrep-bundle && ./run.sh
```

To try a branch before it's merged: `git fetch && git checkout <branch>`, then `./tools/from-git.sh`
again. It replaces the previous build in `~/cloudsitrep-bundle` once the new one passes its check (and refuses to touch a folder that isn't one). If you added or changed files there, the old build is kept beside it (`~/cloudsitrep-bundle.old`) and the script says so;
reports and resume data stay in `~/cloudsitrep-output`. For production runs, prefer the signed release
zip (`curl -fsSLO https://github.com/adamwzl/cloudsitrep/releases/latest/download/cloudsitrep-portable.zip`).

**Check the version.** After `git pull` and `./tools/from-git.sh`:

```
cd ~/cloudsitrep-bundle && ./run.sh --version                           # the bundle you run: cloudsitrep 0.36.2 (0.36.2+git.<commit> if built from git)
cd ~/cloudsitrep && git fetch --tags && git describe --tags            # the checkout: v0.36.2 (or v0.36.2-2-g... if past it)
python3 -c "import cloudsitrep; print(cloudsitrep.__version__)"          # in ~/cloudsitrep, without building
```

`./run.sh` works only in a built bundle (the release zip, or `~/cloudsitrep-bundle` after `./tools/from-git.sh`). In the source checkout itself (`~/cloudsitrep`) it stops with `integrity: SHA256SUMS manifest is missing - refusing to run`: the checkout has no integrity manifest and no bundled packages, so the launcher won't start there. That is expected; run it from `~/cloudsitrep-bundle` instead.

**Update.** Menu choice **7. Check for updates** (or `./run.sh update`; `--check` only reports). A copy built with `./tools/from-git.sh` shows the incoming commits, asks, then fast-forwards the checkout (`~/cloudsitrep`) to exactly those commits and rebuilds `~/cloudsitrep-bundle` for you. A release-zip copy downloads the new zip and `DIGESTS.txt` from github.com/adamwzl/cloudsitrep, checks the SHA-256 and the bundle's `SHA256SUMS`, then swaps the folder (the old one stays as `~/cloudsitrep.old`; an earlier one is removed only if it is an unchanged CloudSitrep bundle). The program exits afterwards; start the menu again. Reports in `~/cloudsitrep-output` are not touched. The manual steps above still work, and the Sigstore signature check applies to a downloaded zip as before. A VPC-only CloudShell has no route to GitHub: the command says so and prints the manual steps.

## 2. Run

```bash
./run.sh                                   # menu: full / patching / repeat last / custom / network check / export / update / combine
./run.sh scan                              # everything, all enabled regions, Excel + HTML + CSV, no questions
./run.sh export -s ec2_instances --where State=stopped     # just stopped EC2 instances, as a small xlsx
./run.sh export -s ec2_instances,rds_instances --state stopped   # stopped rows on every sheet with a run state
./run.sh --boundary regions.txt --fips      # regions (and account) from a file, FIPS endpoints
./run.sh -r us-gov-west-1,us-gov-east-1    # only these regions
./run.sh -s core,ops                       # infrastructure + IT-operations services only
./run.sh -s patching,ec2_instances         # patch report only (fast)
./run.sh -n "PROD-GOV"                     # friendly account name on the report
./run.sh --org                             # every account in the Organization (see README: Several accounts)
./run.sh --organization "Acme Corp"       # GovCloud CUI reports: "Controlled by: ACME CORP"
./run.sh --marking CUI --cui-designation "Controlled by: ACME IT | POC: ops@example.mil"
./run.sh -s ec2_instances,security_group_rules -f xlsx,json
./run.sh preflight -r us-east-1           # can every AWS endpoint be reached? (private CloudShell in a VPC)
./run.sh verify                            # check the bundle against SHA256SUMS
./run.sh list                              # every collector you can pass to -s
./run.sh help                              # all options
```

Groups for `-s`: `core`, `ssm`, `patching`, `ops`, `iam`, `stack`, `cost`. Formats for `-f`: `xlsx`, `html`, `csv`, `json`.

## 3. Download the results

When the run finishes it prints one path, for example:

```
 Download:   /home/cloudshell-user/cloudsitrep-output/<System name> - AWS Situation Report - 17 Dec 2026.zip
```

Go to **Actions -> Download file**, paste that path (it contains spaces; copy everything after "Download:"), and download it. That one zip holds everything:

| Folder | File(s) | Contains |
|---|---|---|
| `Report/` | `<name> - AWS Situation Report - <Mon YYYY>.html` | The whole sitrep as one HTML page with dashboards: double-click it after downloading; it opens offline in any browser |
| `Report/` | `... - Fix Commands.txt` and `... Tickets/` | Ready-to-run fix commands (never run by CloudSitrep), and Jira / ServiceNow import files with a how-to for each |
| `Report/` | `<name> - AWS Situation Report - <Mon YYYY>.xlsx` and `... CSV/` | The report: **Briefing**, Summary, **Operations Checks**, **Patch Dashboard**, **Patch Compliance**, **Missing Patches**, OS and Software summaries, then one sheet per resource type (EC2 with OS and installed software, Patch Details, Patch Baselines, Patch Schedules, Security Group Rules, ...) |
| `Scan Errors/` | `... - Scan Errors.xlsx` | Only present if something could not be read |

## Notes

- **Integrity:** every run first checks all bundle files against `SHA256SUMS` and stops (exit 5) if anything was altered. That catches accidents. To catch tampering, compare the zip's SHA-256 and the manifest digest from `./run.sh verify` with the values in the GitHub Release notes or your own record.
- **Menu:** `./run.sh menu` starts with presets: **Full report**, **Patching report** (EC2, SSM and Patch Manager only, the quickest), **Repeat last scan**, **Custom scan** **Network check** (preflight), **Check for updates** (see *Update* above; the only choice that goes online) and **Export / drill-down**: any single sheet from the full report (EC2 instances, S3 buckets, volumes, findings...), filtered on their real values (EC2 and RDS sheets first ask All / Running only / Stopped only), from the last scan's saved data or a quick scan of just those - see README, *Export just what you need*. Exports land in `~/cloudsitrep-output/exports/`. Type `b` at any question to go back one step (at the first question it returns to the main menu); Ctrl+C cancels. It remembers your answers (profile, groups, regions, formats, report name, classification, organization and FIPS; never credentials) in `~/cloudsitrep-output/.cloudsitrep-menu.json`, so the next run is Enter, Enter. Before anything runs it shows a summary and the same scan as a `./run.sh` command line, for scheduled or repeat runs.
- **Marking:** GovCloud reports are marked CUI (AWS GovCloud (US) holds unclassified workloads only, up to FedRAMP High and DoD Impact Level 5; CONFIDENTIAL or SECRET markings are refused there). Commercial reports are marked FOR INTERNAL USE ONLY; the menu offers that or CUI, or use `--marking CUI`. Handle the download accordingly.
- **Cost:** the Cost section needs Cost Explorer turned on and billing access for your role; in GovCloud it shows right-sizing only (spend is in the commercial billing account: run `./run.sh -s cost` there). Cost Explorer charges $0.01 per request: three per account in a run, more when answers come in pages. `./run.sh --no-cost` (or NO COST in the menu) leaves this and the other charged requests out.
- **Jira:** before a run, save your Jira export of CloudSitrep issues as `~/cloudsitrep-output/jira-issues.csv` (upload it with Actions -> Upload file, then `mv`), so existing issues are updated instead of created again.
- **History:** `~/cloudsitrep-output/.cloudsitrep-history` keeps the last sitrep so the next one can show what changed and how long patches have been missing. Don't delete it between runs.
- **Exit codes:** 0 complete, 3 partial (see Scan Errors), 4 failed, 2 usage error, 5 integrity check failed.
- **Audit log:** each run appends a JSON record to `~/cloudsitrep-output/audit.log` (who, when, account, regions, FIPS mode, endpoints, output hashes). It's a local convenience. CloudTrail is the authoritative record.
- **Patch status and installed software:** these need the SSM agent on each instance, Patch Manager scans and (for software) SSM Inventory; see *Patch Manager* in README.md.

- **Permissions:** CloudShell runs with the permissions of the console role you're signed in with. A read-only role is enough, such as `ReadOnlyAccess` or `SecurityAudit` + `ViewOnlyAccess`, or the least-privilege policy (`policies/cloudsitrep-readonly-1.json` and `-2.json`; see [HOW-TO](docs/HOW-TO.md)). Anything that's denied goes into the separate Scan Errors workbook, and the scan continues.
- **AWS SDK:** The portable zip uses its own bundled copy of the AWS SDK (boto3, botocore, urllib3), so what runs is what was checked and signed, even where another boto3 is installed. A Region or endpoint AWS adds after a release needs a newer CloudSitrep release, or `CLOUDSITREP_BUNDLED_BOTO3=0` (for example in CloudShell, which keeps its own boto3 current). On a network that inspects HTTPS, set `AWS_CA_BUNDLE` to a PEM file holding its certificate authority: the bundled SDK has its own list of authorities and doesn't read the system's store. With `aws login` credentials on your own machine, see [docs/PORTABLE.md](docs/PORTABLE.md).
- **GovCloud and FIPS:** the partition is detected automatically. FIPS endpoints are on by default in GovCloud. For a federal system in commercial regions, add `--fips` (or `export CLOUDSITREP_FIPS=on`).
- **CloudShell in a VPC:** a VPC-environment CloudShell with no internet reaches AWS only through the VPC's endpoints. Run `./run.sh preflight` first; it lists any VPC endpoints still needed. See [docs/PORTABLE.md](docs/PORTABLE.md).
- **Session timeouts:** CloudShell ends a session after 20-30 minutes without keyboard or mouse input (10 minutes in GovCloud), and a running scan doesn't count as input - the scan is stopped with it. CloudSitrep saves every finished task as it goes (`~/cloudsitrep-output/.cloudsitrep-resume/`, owner-only, kept 12 hours), so after a timeout just run the **same scan again** (in the menu: *Repeat last scan*): it says `Resuming an interrupted scan: N task(s) already done` and only runs the rest. `--no-resume` starts over. Pressing a key now and then keeps the session alive; for very large accounts, run from an EC2 instance or with `-s` for fewer services.
- **Where it got to:** progress, including `... still running:` lines naming any slow task, is also written to `~/cloudsitrep-output/last-run.log`, so after a dropped session `cat ~/cloudsitrep-output/last-run.log` shows how far it got.
- **Slow tasks:** one task (one service in one region) may run 15 minutes (`CLOUDSITREP_TASK_MINUTES`); past that it is stopped at its next AWS call and listed in Scan Errors, so one slow or throttled API can't hold up the whole sitrep.
- **Throttling:** in large accounts, add `-w 4` to use fewer parallel API calls.
- **Storage:** CloudShell's home directory is 1 GB and persists between sessions. Reports contain account data, so delete the report zips from CloudShell once you've downloaded them (`rm ~/cloudsitrep-output/*.zip`). Don't delete the whole folder: it holds the history that the next run compares against.
