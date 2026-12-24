# CloudSitrep how-to

A step-by-step guide for the admin who runs the scan and acts on the report. It covers version 0.36.2 and later. Details live in the [README](../README.md), the [CloudShell guide](../CLOUDSHELL.md) and the [portable / offline guide](PORTABLE.md).

Contents:

1. [What you get](#1-what-you-get)
2. [Get CloudSitrep](#2-get-cloudsitrep)
3. [Set up access (IAM)](#3-set-up-access-iam)
4. [Quick start in AWS CloudShell](#4-quick-start-in-aws-cloudshell)
5. [Run a scan](#5-run-a-scan)
6. [Read the report, top down](#6-read-the-report-top-down)
7. [Act on findings](#7-act-on-findings)
8. [Export just what you need](#8-export-just-what-you-need)
9. [After an upgrade: update the role](#9-after-an-upgrade-update-the-role)
10. [Long scans and CloudShell timeouts](#10-long-scans-and-cloudshell-timeouts)
11. [Troubleshooting](#11-troubleshooting)
12. [Quick reference](#12-quick-reference)

## 1. What you get

CloudSitrep reads one account, or a whole AWS Organization, and writes one report that answers three questions: is the fleet patched, what do I fix first, and what needs doing. It only reads. Every AWS call is a Describe, List, Get or BatchGet, plus `iam:GenerateCredentialReport` (asks IAM to build its credential report), and nothing in your account is changed.

Each run produces one zip, `<Name> - AWS Situation Report - <D Mon YYYY>.zip` (the day the scan started, UTC; a second run the same day adds ` (2)`), in `~/cloudsitrep-output` (Windows: `%USERPROFILE%\cloudsitrep-output`). Inside:

| Item | What it is |
|---|---|
| Excel report | A one-page Briefing, Fix First, Operations Checks, patch status, End of Support, cost, a network diagram, and one sheet per resource type |
| HTML report | The same report as one web page with dashboards, search and sorting. It opens offline in any browser |
| Fix Commands | A sheet, and a `... - Fix Commands.txt` file, with ready-to-run fix commands (a Risk column marks the *Review first* ones), and two scripts, `... - Fix Script - Low Risk.sh` and `... - Fix Script - Review First.sh`, that preview them and run them check by check. CloudSitrep never runs them |
| Tickets | Import files for Jira and ServiceNow, when there is something to fix |
| Network Diagram | A `.drawio` file that opens in draw.io / diagrams.net (the free desktop app works offline) |
| Scan Errors workbook | Only when some data couldn't be read. Names the problem and, when the role is short of permissions, which ones |

It runs on **Linux (including AWS CloudShell) and Windows**, in AWS commercial and GovCloud (US). It needs Python 3.10 or newer; CloudShell already has it.

## 2. Get CloudSitrep

Pick one.

### Option A: the release zip (recommended, and the only option for production)

Download `cloudsitrep-portable.zip` from the [latest release](https://github.com/adamwzl/cloudsitrep/releases/latest). Nothing else is downloaded or installed when you run it: boto3, urllib3 and openpyxl are inside.

The portable zip uses its own bundled copy of the AWS SDK (boto3, botocore, urllib3), so what runs is what was checked and signed, even where another boto3 is installed. A Region or endpoint AWS adds after a release needs a newer CloudSitrep release, or `CLOUDSITREP_BUNDLED_BOTO3=0` (for example in CloudShell, which keeps its own boto3 current). On a network that inspects HTTPS, set `AWS_CA_BUNDLE` to a PEM file holding its certificate authority: the bundled SDK has its own list of authorities and doesn't read the system's store. See [PORTABLE.md](PORTABLE.md).

```bash
curl -fsSLO https://github.com/adamwzl/cloudsitrep/releases/latest/download/cloudsitrep-portable.zip
unzip -o cloudsitrep-portable.zip && cd cloudsitrep
```

On Windows, download the same zip, then extract it:

```powershell
tar -xf cloudsitrep-portable.zip
cd cloudsitrep
```

Extract the files as they are. Anything that converts line endings (`unzip -a`, some FTP transfers) changes `run.sh` or `run.cmd`, and the integrity check then refuses to run. On Windows, use `run.cmd` wherever this guide says `./run.sh`.

### Check the download

Every release lists two digests in `DIGESTS.txt`: the zip's SHA-256, and the digest of the bundle's manifest. Compare both with your own.

```bash
sha256sum cloudsitrep-portable.zip      # Windows: Get-FileHash cloudsitrep-portable.zip
./run.sh verify                          # prints the manifest digest
```

For a signature check, also download `cloudsitrep-portable.zip.sigstore.json` from the release, then run this on a connected machine:

```bash
python3 -m pip install sigstore
python3 -m sigstore verify github cloudsitrep-portable.zip \
  --bundle cloudsitrep-portable.zip.sigstore.json \
  --cert-identity https://github.com/adamwzl/cloudsitrep/.github/workflows/release.yml@refs/tags/v0.36.2
```

Replace `v0.36.2` with the release you downloaded. This pins the signature to the release workflow and that tag, not just to the repository.

Every run also checks each bundled file against its manifest and refuses to start if anything changed (exit code 5).

### Option B: git, in CloudShell or on Linux

**Note:** This path builds the current `main` branch (or the tag you clone). The packages are pinned and hashed, but nothing is signed and there is no immutable release behind it. Fine for trying it out or a lab; use the [release zip](#option-a-the-release-zip-recommended-and-the-only-option-for-production) in production. To pin to a release, clone it with `git clone --branch v0.36.2 https://github.com/adamwzl/cloudsitrep.git`.

This builds the same bundle a release holds (pinned packages, SBOM, integrity manifest), locally and unsigned. It takes about a minute and needs internet access to PyPI.

```bash
git clone https://github.com/adamwzl/cloudsitrep.git                    # first time
cd cloudsitrep && git pull                                             # every time after that
./tools/from-git.sh                                                    # builds and unpacks into ~/cloudsitrep-bundle
cd ~/cloudsitrep-bundle && ./run.sh
```

To try an unmerged branch, run `git fetch && git checkout <branch>`, then `./tools/from-git.sh` again. Reports and resume data stay in `~/cloudsitrep-output`. The clone is `~/cloudsitrep`; the built bundle is `~/cloudsitrep-bundle`.

### Option C: pip

```bash
git clone https://github.com/adamwzl/cloudsitrep.git && cd cloudsitrep
pip install .
cloudsitrep            # opens the menu
```

`python -m cloudsitrep ...` works without installing. Everywhere below, `./run.sh <command>` and `cloudsitrep <command>` are the same.

### Check which version you have

Where you check depends on how you got CloudSitrep:

| You have | Run | Prints |
|---|---|---|
| The release zip | `./run.sh --version` | `cloudsitrep 0.36.2` |
| `~/cloudsitrep-bundle` built by `./tools/from-git.sh` | `./run.sh --version` | `cloudsitrep 0.36.2+git.abc1234`: the last release, plus the commit it was built from |
| A pip install (Option C) | `cloudsitrep --version` | `cloudsitrep 0.36.2` |
| The git checkout, after `git pull` | `python3 -c "import cloudsitrep; print(cloudsitrep.__version__)"` | `0.36.2` |
| The git checkout, against release tags | `git describe --tags` | `v0.36.2`, or `v0.36.2-2-gabc1234` when you are 2 commits past it. If it names an older release, run `git fetch --tags` first |

`./run.sh` works only in a built bundle (the release zip, or `~/cloudsitrep-bundle` after `./tools/from-git.sh`). In the source checkout itself (`~/cloudsitrep`) it stops with `integrity: SHA256SUMS manifest is missing - refusing to run`: the checkout has no integrity manifest and no bundled packages, so the launcher won't start there. That is expected; run it from `~/cloudsitrep-bundle` instead.

After `git pull`, run `./tools/from-git.sh` again so `~/cloudsitrep-bundle` gets the new code, then `./run.sh --version` there.

### Update

Menu choice **7. Check for updates** (or `./run.sh update`; `./run.sh update --check` only reports, exit 10 = newer release exists, 4 = GitHub not reachable) does the manual steps for you:

- **A copy built from git** (`~/cloudsitrep-bundle` from `./tools/from-git.sh`): shows the incoming commits, asks, fast-forwards the checkout (`~/cloudsitrep`) to exactly those commits and rebuilds `~/cloudsitrep-bundle`. It won't pull a checkout with uncommitted changes or local commits.
- **The release zip**: downloads the new zip and `DIGESTS.txt` from github.com/adamwzl/cloudsitrep, checks the SHA-256, unpacks it beside the current folder, runs its integrity check, then swaps the folders and keeps the old one as `cloudsitrep.old`. On Windows, close the menu and other windows open in the folder, then run it from the folder above: `.\cloudsitrep\run.cmd update`. From inside the folder it changes nothing and prints these commands.
- **A pip install from a git clone** (Option C): pulls the clone the same way, then tells you to run `pip install .` again in it (`pip install -e .` if you installed it editable). pip runs its own copy of the code, so the update isn't used until you do. `cloudsitrep --version` then shows the new version.

Either way the program then exits; start the menu again. Reports and settings in `~/cloudsitrep-output` are not touched. With no internet (or a VPC with no route to GitHub) it prints the manual steps instead, which still work: download the zip and `DIGESTS.txt`, compare `sha256sum`, unzip. The full offline procedure, including which folders hold the run history to keep and how to carry it across CloudShell VPC environments, is in [Updating without internet](OFFLINE-UPDATE.md).

## 3. Set up access (IAM)

CloudSitrep uses whatever credentials the AWS SDK finds: CloudShell, `aws configure`, `aws sso login`, an instance role, environment variables, or `-p <profile>`.

The identity that runs the scan needs read access. There are two ways to give it:

- AWS's managed `ReadOnlyAccess` policy, or
- the least-privilege policy in `policies/` (189 actions, all reads apart from `iam:GenerateCredentialReport`). It never grants secret values: no `GetSecretValue`, `GetParameter` or `Decrypt`.

You can regenerate the policy from the installed version at any time:

```bash
./run.sh policy --part 1 > cloudsitrep-readonly-1.json
./run.sh policy --part 2 > cloudsitrep-readonly-2.json
```

`./run.sh policy` without `--part` prints the same list as one document, for an inline role policy.

The Cost sheets also need Cost Explorer turned on and billing access for the role.

### One account

In IAM, create two policies (**Policies > Create policy > JSON**), one from `cloudsitrep-readonly-1.json` and one from `cloudsitrep-readonly-2.json`, attach both to the user or role you scan with, and you are done. It comes in two because one managed policy holds 6,144 characters.

### Several accounts: a hub and a member role

One run can scan every account in an Organization and write one combined report. You run it from a **hub** account and it assumes a read-only role in each **member** account.

1. **Deploy the member role** to every member account. The template creates a role named `CloudSitrepReadOnly` that trusts only the hub-account roles whose name matches `HubRoleName`, not every principal there. Print it, then deploy it as a CloudFormation StackSet (or a stack per account) and set the `HubAccountId` parameter to the hub account's ID and `HubRoleName` to the name of the role that runs CloudSitrep (default `CloudSitrepHub`; it needs at least three letters or digits in a row; `*` and `?` match any characters, for example `*/AWSReservedSSO_Admin_*` for an SSO role, and then **every** role that matches can use it, so use the full name where you can). The trust policy is limited with `aws:PrincipalArn`, so run CloudSitrep from an IAM role, not an IAM user:

   ```bash
   ./run.sh policy --member-role-template > cloudsitrep-member-role.cfn.json
   ```

   The same file is in the repo as `policies/cloudsitrep-member-role.cfn.json`.

2. **Give the hub role the hub policy**: the read-only actions, plus permission to assume the member role and list the Organization's accounts. Add it as an inline policy: **IAM > Roles >** your hub role **> Add permissions > Create inline policy > JSON**, and paste the file. (It is too big for a managed policy; an inline role policy holds 10,240 characters.)

   ```bash
   ./run.sh policy --hub > cloudsitrep-hub.json
   ```

   The same file is in the repo as `policies/cloudsitrep-hub.json`.

3. **Scan**, from the management account or a delegated administrator:

   ```bash
   ./run.sh --org                                        # every active account in the Organization
   ./run.sh --accounts 111122223333,444455556666         # only these accounts
   ./run.sh --org --role-name OpsReadOnly                # if your member role has another name
   ```

If you use a different role name, create the member role template and the hub policy with the same name: `./run.sh policy --member-role-template --role-name OpsReadOnly` and `./run.sh policy --hub --role-name OpsReadOnly`.

An account whose role can't be assumed is listed in Scan Errors and the rest are still scanned.

### Several accounts without the member role: combine

If you can't create the member role, scan each account on its own and combine the results. This needs no AWS access, and on a Windows workstation no administrator rights (Python can be installed for your user only).

Every report zip has a **Combine All Reports** folder with a step-by-step guide (`How to Combine All Reports.txt`) for doing this on a workstation, so whoever receives the zips can follow it without this guide.

1. Scan each account as usual (`./run.sh -n ProdA`, then again with the credentials of the next account). Each scan zip holds its raw data in a `Data` folder.
2. Download each zip and put them all on any machine with CloudSitrep.
3. Combine them:

   ```bash
   ./run.sh combine a.zip b.zip c.zip -n "All accounts"      # Windows: run.cmd combine a.zip b.zip ...
   ```

   The result is one report in the same form as an `--accounts` run, written to the output folder.

The menu's **8. Combine scans** does the same and finds the zips for you (it lists the scans in your output folder, picks the newest of each account, and asks only what it needs), then offers a drill-down across every account, for example a master EC2 instance list.

For a master list of one kind of resource across all accounts, run the export after combining: `./run.sh export -s ec2_instances -o <same folder>`. Every row has its `Account` column.

`combine` takes report `.zip` files or the `... - Scan Data.json.gz` files inside them, and can combine its own output again. It refuses: fewer than two scans, scans of different partitions (aws and aws-us-gov), the same account in two scans, and scans with different markings unless you pass `--marking`. It warns when the scans came from different CloudSitrep versions. Costs are added up only when every account's figures are for the same month and currency; otherwise the Cost Dashboard lists each account on its own. With `--history`, a scan older than the saved history for its account closes nothing and changes no saved status or patch date. Only zips made by 0.36.0 or later can be combined, for every 1.x release. Scan an account again if its zip is older, or was made with `CLOUDSITREP_SCANDATA=off`.

### GovCloud

Do the same steps inside the GovCloud partition: policies, member roles and the hub are all per partition, and a commercial hub can't assume roles in GovCloud. CloudSitrep detects GovCloud on its own and uses FIPS endpoints there by default (`--fips` turns them on in commercial too). GovCloud spend data lives in the linked commercial account, so the Cost sheet shows right-sizing only. Run `./run.sh -s cost` in the commercial account for spend.

## 4. Quick start in AWS CloudShell

Open CloudShell from the console, in the account you want to scan (or in the hub account for several accounts).

**Primary: git.** Install from the source and run the `cloudsitrep` command:

```bash
git clone https://github.com/adamwzl/cloudsitrep.git
cd cloudsitrep
pip install .            # or: pip install -e ".[dev]" for tests
cloudsitrep              # menu
```

**Note:** This path installs the current `main` branch and takes boto3 and openpyxl from PyPI unpinned, so it has none of the release zip's checks (immutable signed release, SHA-256 manifest, pinned and hashed packages, launcher isolation). Fine for trying it out or a lab; use the [release zip](#option-a-the-release-zip-recommended-and-the-only-option-for-production) in production. To pin to a release, clone it with `git clone --branch v0.36.2 https://github.com/adamwzl/cloudsitrep.git`.

If `cloudsitrep` isn't found, use `python3 -m cloudsitrep`. If `pip` isn't found or refuses, use `python3 -m pip install --user .`. To update later: `cd cloudsitrep && git pull && pip install .` (menu **7** does the pull, then reminds you to reinstall). The commands you can give it instead of the menu are listed in the [README's quick start](../README.md#quick-start) and in [The command line](#the-command-line) below (`cloudsitrep <command>` and `./run.sh <command>` are the same).

**Second option: the portable release zip.** Nothing to install; pinned, signed and checksummed, and the build to use in production (see [Option A](#option-a-the-release-zip-recommended-and-the-only-option-for-production)):

```bash
curl -fsSLO https://github.com/adamwzl/cloudsitrep/releases/latest/download/cloudsitrep-portable.zip
unzip -o cloudsitrep-portable.zip && cd cloudsitrep
./run.sh verify
./run.sh                 # the menu
```

Or upload the zip with **Actions > Upload file** instead of using `curl`. `./run.sh` opens the menu; `./run.sh scan` starts a full scan with no questions.

Either way you get the same menu (every choice is described in [The menu](#the-menu)):

```
 1. Full report          5. Network check
 2. Patching report      6. Export / drill-down
 3. Repeat last scan     7. Check for updates
 4. Custom scan          8. Combine scans
                         q. Quit
```

Pick **1. Full report**, press Enter at each question (one asks NO COST or FULL (COST) and shows the estimate; Enter takes the full scan the first time), and confirm. When it finishes it prints a line like this:

```
 Download:   /home/cloudshell-user/cloudsitrep-output/<Name> - AWS Situation Report - 17 Dec 2026.zip
```

Go to **Actions > Download file**, paste the path (everything after "Download:"), and download it. Unzip it on your computer and open the `.html` or `.xlsx` file in `Report/`.

Keep using the same output folder from month to month. It holds the history that the next report compares against.

## 5. Run a scan

### The menu

```bash
./run.sh menu          # Windows: run.cmd menu
```

| Choice | What it does | Use it for |
|---|---|---|
| 1. Full report | Every service group | The complete monthly report |
| 2. Patching report | EC2, Systems Manager and Patch Manager only | The quickest patch status check |
| 3. Repeat last scan | Your previous answers, unchanged | Rerunning, or resuming after a dropped session |
| 4. Custom scan | Service groups, resource types, regions, formats and folder you choose | Anything else |
| 5. Network check | Scans nothing; tests that every AWS endpoint can be reached | Hosts with no internet |
| 6. Export / drill-down | One sheet on its own, filtered | See [section 8](#8-export-just-what-you-need) |
| 7. Check for updates | Compares this copy with the latest GitHub release and updates it if you say yes | Once a month, before the monthly report. See [Update](#update) |
| 8. Combine scans | One report from several accounts' scans (their report zips), then a drill-down across all of them | Accounts you scan one by one. See [combine](#several-accounts-without-the-member-role-combine) |
| q. Quit | | |

Type `b` at any question to go back one step (at the first question it returns to the main menu). Ctrl+C cancels.

The menu then asks, as needed:

- **Credentials**: the default credentials, or one of your AWS profiles.
- **Regions**: all US regions, all enabled regions, or a list you type.
- **Friendly account name**, used in the report title and file names.
- **Classification** of the report:
  - commercial account: FOR INTERNAL USE ONLY, or CUI. In commercial, CUI is your call: it depends on what the information is.
  - GovCloud account: always CUI, so it doesn't ask. AWS GovCloud (US) holds unclassified workloads only, up to FedRAMP High and DoD Impact Level 5. It then asks for the organization name for the "Controlled by" line.
- **FIPS endpoints**: say yes for any federal system, commercial or GovCloud.

It remembers every answer (never credentials) in `~/cloudsitrep-output/.cloudsitrep-menu.json`, so the next run is Enter, Enter. Before it starts, it shows a summary and the **same scan as a command line**, which you can reuse in a scheduled job.

### The command line

```bash
./run.sh scan                                     # everything, all enabled regions, Excel + HTML + CSV
./run.sh -s patching,ec2_instances                # patch report only (fast)
./run.sh -r us-gov-west-1,us-gov-east-1 -n "PROD-GOV"
./run.sh -r us,eu-west-1                          # all enabled US regions plus one more
./run.sh -p prod-readonly                         # a named AWS profile
./run.sh --boundary regions.txt --fips            # regions (and accounts) from a file, FIPS endpoints
./run.sh --no-cost                                # leave out everything AWS charges for
./run.sh --marking CUI --organization "Acme Corp" # report banner
./run.sh list                                     # every group and resource type you can pass to -s
```

The groups for `-s` are `core`, `ssm`, `patching`, `ops`, `iam`, `stack` and `cost`. You can also pass resource-type keys such as `ec2_instances`. Formats for `-f` are `xlsx`, `html`, `csv` and `json` (default `xlsx,html,csv` with `./run.sh` and `run.cmd`, `xlsx,html` with an installed `cloudsitrep`).

**What a scan costs.** AWS charges a little for some of the requests a full scan makes: one account costs roughly $0.03 to $0.12 in commercial AWS (10 to 1,000 servers) and up to $0.12 in GovCloud. The menu shows the estimate and asks **NO COST** or **FULL (COST)** before it scans; on the command line add `--no-cost`. The no-cost scan leaves out cost and forecast, disk space, zombie servers, CloudWatch alarms and CloudWatch-based quota usage, Secrets Manager, KMS, SQS and SNS, and the report lists them as not checked, never as OK. It keeps the S3 bucket checks, which cost a fraction of a cent (about $0.0003 for 100 buckets), but not the account-wide Block Public Access setting, so a bucket it lists as public is marked not confirmed. Services that bill by event (a second CloudTrail trail, GuardDuty) count a scan's calls like any other API calls.

`./run.sh` on its own opens the menu; with options (`./run.sh -s ...`) it scans, the same as `./run.sh scan -s ...`. With no terminal, as in cron or a scheduled task, a bare `./run.sh` runs a full scan, but a schedule should call `./run.sh scan` explicitly: a bare `./run.sh` opens the menu whenever it has a terminal (for example under `ssh -t` or tmux). See `./run.sh scan --help` for every option.

The exit code tells a scheduler how it went: 0 complete, 3 partial (some data couldn't be read; the report is still written), 4 failed (nothing could be read), 2 usage or credentials error, 5 integrity check failed.

### Marking

Reports carry a handling banner: CUI in GovCloud, FOR INTERNAL USE ONLY in commercial. GovCloud refuses markings that name a classification level (CONFIDENTIAL, SECRET), because it holds unclassified workloads only. In commercial, use `--marking CUI` if the information is CUI. `--organization` or `--cui-designation "Controlled by: ..."` adds the designation line under a CUI banner. `--marking none` turns it off. Handle the download accordingly.

## 6. Read the report, top down

Work from the top of the report and stop when you have what you need. Every figure on the Briefing links to the sheet behind it, and every sheet's top row links back. Read the Briefing first, then the Summary if a figure or status is unclear.

### 1. Briefing

One printable page. At the top: the scope (including the version that made the report, also on the Summary), then the **verdict** (*Needs action*, *Watch*, *Not fully checked* or *On track*) with a few plain sentences, patching first. Below it, the top instances to fix first, then the key figures in themed panels (patching, end of support, disk space, findings, cost, scan). An EC2 disk 90% or more full is *Act*; one 80% or more full is *Watch*. Each figure shows the last run and the change, a status (*Act*, *Watch* or *OK*) and one sentence on what it means. A figure whose data was not all read shows *at least N* or *not checked* and is never *OK*. Then the top 10 actions, each with a due date and whether a fix command or guide exists, and what changed since the last run. If the scan role is missing read-only permissions, a red line says how many and names the first few (see [section 9](#9-after-an-upgrade-update-the-role)).

The **Summary** explains the report: what was scanned, how complete it is, what is there, and how to read it. It lists the rules behind *Act*, *Watch* and *OK*, defines the terms (in patch scope, managed, compliant, overdue, end of support) and ends with a guide to every sheet.

### 2. Fix First

The instances to fix first, ranked by known-exploited CVEs (CISA KEV), internet exposure and patch age. Each row spells out why it is on the list.

### 3. Operations Checks

Every finding: severity, resource, detail, the action to take (the fix text), due date, fix command and a stable finding ID. It covers unpatched or unmanaged instances, missing backups, alarms firing, expiring certificates, open security groups, idle resources costing money, and more.

### 4. The sheets behind them

| Sheet | Open it to see |
|---|---|
| Patch Dashboard, Patch Compliance | Fleet patch status, then one row per instance, worst first |
| Missing Patches | Every missing patch, exploited CVEs first, and how long it has been missing |
| Patch Coverage | Which schedule patches each instance, and missing patches no schedule will install |
| Patch Run Failures, Maintenance Window Runs | Whether patching actually ran |
| POA&M | Every open security or compliance finding (not Cost or Housekeeping) as a plan-of-action item with detection date (the first scan that saw it; on a new install that is the scan date), scheduled completion and status, for your ISSO or assessor (also `... - POA&M.csv`). Fill in Point of Contact (pre-filled from an instance's `Owner` tag) and Milestones before handing it on |
| Patch Baselines | The approval rules compliance is measured against. A cutoff date more than 30 days old, a delay longer than the 30-day SLA, or a baseline that approves nothing is an Operations Check: compliant against a weak baseline means little |
| End of Support | Everything past, or within 180 days of, end of support: operating systems, Lambda runtimes, RDS and database engines, EKS, Elastic Beanstalk, ElastiCache, OpenSearch |
| Inspector Findings, Open Ports (Inspector) | In the Security & compliance section: Amazon Inspector CVEs and the ports reachable through AWS networking, where Inspector is on, next to Security Hub, Access Analyzer, Macie and the CloudTrail / Config / GuardDuty status |
| Changes | New, resolved and not re-checked findings since the last sitrep |
| SSM Not Managed | EC2 instances Systems Manager can't reach, with the likely cause and fix |
| Disk Space | Used and free space per disk on running EC2 instances, from the CloudWatch agent (it must be installed and sending disk metrics; read-only, tiny GetMetricData cost; not read in a no-cost scan). *Warning* at 80% used, *Critical* at 90%; instances without the agent show as *No agent data*. SSM Quick Setup's basic agent configuration is enough: it sends only the percentage, so Free GiB and Total GiB are then an *estimate* from the EBS volume size, and the `GiBSource` column says so. The same figures are on EC2 Instances as `DiskStatus`, `DiskUsedMaxPct` and `Disks`, and an EC2 Instances export from menu 6 reads them too. |
| IP Address History | Every IP address seen on an EC2 instance in the last year, current and past, with the instance that held it |
| Cost | Spend by service, AWS's forecast and savings recommendations |
| Zombie Instances | Running instances with little or no use, in a colour-filled *Level* column. **Red**: idle every day for 30 days (peak CPU under 5%, network under 5 MB a day; 25 days of data needed). **Yellow**: low use on 4 or more of the last 14 days (daily average CPU 10% or less and 5 MB or less of network; AWS Trusted Advisor's rule). Not a finding when there is not enough data or the instance is tagged `ZombieIgnore=true`. Launch time restarts on stop/start. |
| Network Diagram | One picture per account and region: VPCs, subnets coloured by what their route table does (public, private via NAT, private via transit / VPN, isolated), the instances, load balancers and databases in each, and the gateways and links between them |
| Everything else | One sheet per resource type, grouped by section and coloured by tab |

For the network diagram, the full scan (choice 1) gives the most complete picture, because NAT gateways, endpoints and transit gateways come from the `ops` group. The `.drawio` file next to the report opens in draw.io / diagrams.net for editing.

#### Zombie instances: how to read and exempt them

The Cost section lists *zombie* instances at two levels, worked out from CloudWatch (so it also works in GovCloud and without a Business or Enterprise Support plan):

- **Red**: running 30+ days, and on every one of the last 30 days the daily *peak* CPU stayed under 5% and network in plus out under 5 MB (25 days of data needed). Nobody is using it. A Medium Operations Check, *EC2 instance idle for 30 days (zombie)*. Stop it.
- **Yellow**: AWS Trusted Advisor's low-utilization rule. On 4 or more of the last 14 days (in any order) the daily *average* CPU was 10% or less and network was 5 MB or less. Often idle. A Low Operations Check, *EC2 instance with low utilization (zombie)*. Downsize it, stop it outside working hours, or stop it.

Each instance is listed once, at its worst level; red comes first. Only red zombies give the Briefing a *Watch*; yellow ones are listed and counted but don't change the verdict. *IdleDays30* and *LowDays14* say how many days met each rule. A red zombie has a stop command in Fix Commands (stop only; a stopped instance costs only its storage), unless it belongs to an Auto Scaling group or Elastic Beanstalk environment, which would only replace it: change the group instead. Verify with the owner first. To keep an instance, tag it `ZombieIgnore=true` (any case): it is then listed as *Exempt (tag)* and is not a finding. An instance running 30+ days with fewer than 25 days of metrics, and not yellow, is listed as *Not enough data*. With no zombies the sheet is still there (in the Cost section of the HTML menu), saying how many running instances were checked. Launch time restarts when an instance is stopped and started. CloudWatch charges $0.01 per 1,000 metrics requested (six per instance), about $0.06 per 1,000 instances per region scanned. The estimated monthly cost is the on-demand list price for the Region (shared tenancy; Linux, Windows, RHEL or SUSE), blank for Spot, dedicated hosts and other licences; Reserved Instances and Savings Plans make the real cost lower.

### Scan Errors

A separate workbook, present only when something couldn't be read. Each row names the service, region, error code and message. A finding whose data couldn't be read is carried forward as "not re-checked", never shown as resolved. If the scan role lacks permissions, it also has a **Missing permissions** table (see [section 9](#9-after-an-upgrade-update-the-role)).

## 7. Act on findings

Every finding has a stable ID (`CS-...`), a due date and, where one exists, a ready-to-run fix command. CloudSitrep never runs the commands and its read-only role couldn't: you review them and run them with an operator role.

**Fix text.** Start with Fix First and Operations Checks. The action column says what to do. Due dates follow CISA's deadline for exploited CVEs; otherwise they are 30, 90 and 180 days from first seen for High, Medium and Low (`CLOUDSITREP_DUE_DAYS` changes that). The POA&M sheet uses the same dates. The Patch Dashboard's *Time to patch* block, and the Briefing's *Median days to patch*, show how long patches stayed missing before a scan saw them fixed; they need a few runs of history.

**Fix Commands.** Run commands from the Fix Commands sheet (also `... - Fix Commands.txt` in the zip). They are batched per account and region, for example one `AWS-RunPatchBaseline` Install for exactly the affected instances. Read each one before you run it.

**Fix Scripts.** To avoid running commands one at a time, use the two scripts from the zip (bash: CloudShell, Linux or Git Bash). `... - Fix Script - Low Risk.sh` holds changes that don't interrupt anyone, delete anything or add AWS charges (delete protection, Access Analyzer, ECR scan on push, SSM setup). `... - Fix Script - Review First.sh` holds changes that can interrupt users, delete data or add charges: flow logs, VPN connection logs, point-in-time recovery, Security Hub and KMS key cancellations (cost), patch installs and reboots, stopping red (idle) zombie instances (yellow ones get no command: downsize or schedule them), IMDSv2, instance refreshes, RDS backups, gp3, log retention and deletes. `bash "<file>"` only previews: it lists every check, its resources and its commands, and runs nothing. `bash "<file>" --apply` runs them, asking before each check (Low Risk: `y` run, `n` skip, `a` run the rest, `q` quit). The Review First script shows each check's Impact, Before you run and Undo, needs `--apply --change <ticket>`, asks you to type the account ID, takes only the full word `yes` per check, and re-checks each network interface or security group just before deleting it; `--severity High` or `--only "flow logs"` narrows it. Use credentials for the account named on each check (other accounts are skipped). Fill in the settings at the top of the file (instance profile, flow-log bucket, VPN log group) for the checks that need them. Every run writes a log. Review the preview first, run it with an operator role, then re-run the scan to confirm.

**On Windows** the script needs a bash shell with the AWS CLI on its path: Git Bash (installed with Git for Windows) or WSL. Without one, run the fixes one at a time from the Fix Commands sheet or `... - Fix Commands.txt`. Those commands use bash quoting, so check the quoting of each one before you run it in PowerShell or `cmd`. The easiest place to run it is AWS CloudShell, which has bash and the AWS CLI already.

Instances in an Auto Scaling group or Elastic Beanstalk environment get a different fix: patch the image or platform (an instance refresh, or a Beanstalk platform update), because patching the instance itself is lost when it is replaced.

**Tickets.** The `Tickets` folder in the zip holds import files keyed on the finding ID, so a finding is never raised twice:

- ServiceNow: import `... - Tickets (ServiceNow).csv` using the included transform script and `ServiceNow - how to import.txt`.
- Jira: import `... - Jira 1 - new issues.csv`, then `... - Jira 2 - updates.csv`. Skip a file that holds only its heading row.

**Grouped under the report name.** Every ticket goes under one parent named after the report name you pass with `-n` (a Jira Epic, a ServiceNow parent incident). The same name gives the same parent every month. Jira: the first row of the new-issues file is the epic, and the Issue Id, Parent, Epic Name and Epic Link columns tie the issues to it; map the ones your Jira offers and import in file order. ServiceNow: the first row is the parent incident and the script links the rest to it. `CLOUDSITREP_JIRA_EPIC=off` and `CLOUDSITREP_SNOW_PARENT=off` switch it off. Not yet tested against a live Jira or ServiceNow: pilot with a few rows first and report problems.

**Keep tickets in step.** Before each run, export your Jira issues (search `labels = cloudsitrep`, Export > CSV with all fields, because issues are matched on the Labels column) to `jira-issues.csv` in the output folder, or pass `--jira-issues FILE`. Existing issues are then updated instead of created again. Resolved findings export as resolved. Findings that couldn't be re-checked are left out, so a throttled region never closes a ticket.

**Find the instance behind an IP address.** A vulnerability scanner that reports only an IP address can be traced back: open the **IP Address History** sheet and filter `IpAddress`, or run `cloudsitrep export -s ip_history --where IpAddress=10.0.12.34`. Each row names the instance and says whether it still holds the address (Current), no longer does (Not current), is gone (Instance gone) or could not be re-checked. The `LastKnownIps` column on EC2 Instances lists the addresses an instance used to hold. AWS keeps no list of past addresses, so this starts with your first run and needs the same output folder every time.

**Run again next month** into the same output folder. The Briefing and the Changes sheet compare against the last sitrep.

## 8. Export just what you need

To get one list without a full report, such as stopped EC2 instances only, use the menu or `./run.sh export`. The result is a small file with one sheet per choice, the report's marking, and filters on the header row. It is saved in `~/cloudsitrep-output/exports/`.

### From the menu

Choose **6. Export / drill-down**, then:

1. **Source.** "Data from the last scan" doesn't scan again: every scan saves its sheets for exports. "Scan only what I pick now" scans just what those sheets need; EC2 Instances alone takes seconds.
2. **Sheets.** Any resource type, or report sheets such as Operations Checks, Fix First, Patch Compliance, Missing Patches, SSM Not Managed or End of Support. From saved data only sheets that have rows are listed, each with its row count. Type numbers (`1,3` or `2-4`) or words to search the titles (`ec2`, `s3`, `iam users`, `findings`); `m` shows every sheet, including ones the last scan didn't cover (picking one offers to scan it fresh).
3. **Filters.** For sheets with a run state (EC2 and RDS instances, for example) it first asks **All / Running only / Stopped only**, with counts. Then it offers the columns that have a short list of values (State, Region, Severity, Engine), showing each value's count, for example `running (12), stopped (3)`. Pick the values and choose **Keep only these rows** or **Leave these rows out**. Columns that differ on every row (instance ids, IP addresses) are not offered; type a rule instead, such as `Name~web` (contains), `State!=stopped`, or `LaunchTime>30d` (more than 30 days ago) on sheets with a date column. Each screen shows examples from the sheet's own columns. `u` undoes the last filter, Enter finishes, `b` goes back.
4. **Format.** Excel, CSV, or both.
5. **Review.** Rows kept per sheet, the format, the folder and the same export as a command line, to reuse later. Answer `n` to `Export now?` and nothing is written.

### From the command line

```bash
./run.sh export --list                                           # every sheet, its row count, and the saved scans
./run.sh export -s ec2_instances --where State=stopped           # stopped EC2 instances
./run.sh export -s ec2_instances,rds_instances --state stopped   # stopped rows on every sheet with a run state
./run.sh export -s operations_checks --where Severity=High
./run.sh export -s poam --where "Asset Type=EC2 Instance"           # the POA&M for EC2 instances only
./run.sh export -s ec2_instances --where "Region~us-east" --where State!=terminated
./run.sh export -s ec2_instances --columns InstanceId,State,Region -f csv
./run.sh export -s ec2_instances --scan -r us-east-1             # scan just this now, instead of saved data
./run.sh export -s ec2_instances --where DiskStatus=Critical,Warning   # servers with a disk 80% or more full
```

`--where` takes `COLUMN=A,B` (any of the values), `COLUMN!=A` (leave out) or `COLUMN~text` (contains), and ignores case. Repeat it to combine filters (AND). Prefix a sheet key (`ec2_instances.State=stopped`) to limit a filter to one sheet. An empty sheet whose data was not part of the scan, or couldn't be read, says so; it does not mean there is none. A column that none of the chosen sheets has is an error, so a typo never exports every row. `--from FILE` picks a particular saved scan.

## 9. After an upgrade: update the role

Each version can add checks. A check whose permission the scan role doesn't have shows up as an access-denied error, the scan carries on, and the affected sheets are empty or incomplete.

CloudSitrep tells you when this happens. Look for this line on the Briefing, in the HTML dashboard and in the console:

> The scan role is missing N read-only permission(s), so M sheet(s) are empty or incomplete: ...

It names the first six actions. The **Scan Errors** workbook has a **Missing permissions** table with the full list: each action, the accounts it is missing in, and the sheets that are affected. A denial where AWS did not name the action is listed separately and is not counted as a missing permission.

To fix it:

1. Regenerate the policy from the version you now run: `./run.sh policy --part 1 > cloudsitrep-readonly-1.json` and `./run.sh policy --part 2 > cloudsitrep-readonly-2.json`. For a hub role, `./run.sh policy --hub > cloudsitrep-hub.json`.
2. Replace the two managed policies (or, on the hub role, the inline policy). Policy changes apply at once.
3. For several accounts, redeploy the member role stack (`./run.sh policy --member-role-template`) and the hub policy. The role in each member account carries the same permissions.
4. Run the scan again.

If you use AWS's managed `ReadOnlyAccess`, you may still see this line for a few services it doesn't cover; add those actions from the table to a small extra policy. Denials that come from an organization policy (SCP), a VPC endpoint policy or an explicit deny are not counted as missing permissions, because a role update can't fix them.

After any upgrade, check `./run.sh --version` matches the release you expect (see [Check which version you have](#check-which-version-you-have)).

## 10. Long scans and CloudShell timeouts

CloudShell ends a session after 20 to 30 minutes without keyboard input (10 minutes in GovCloud), and a running scan doesn't count as input.

- **Resume.** Each finished task is saved under `~/cloudsitrep-output/.cloudsitrep-resume/`. If your session drops, run the same scan again within 12 hours (in the menu: **Repeat last scan**). It prints `Resuming an interrupted scan: N task(s) already done`, and only the task that was running is lost. Use `--no-resume` to start over.
- **See how far it got:** `cat ~/cloudsitrep-output/last-run.log`. A `... still running:` line names a slow task.
- **Slow tasks are stopped.** A task still running after 15 minutes is stopped at its next AWS call and listed in Scan Errors as `TaskTimeout`, so the rest of the report still arrives. Change the limit with `CLOUDSITREP_TASK_MINUTES` (0 = no limit).
- **Keep the session alive** by pressing a key now and then. For very large accounts, scan fewer groups with `-s`, or run from an EC2 instance.

## 11. Troubleshooting

### No internet: VPC endpoints only

CloudSitrep calls nothing but the AWS APIs (except Check for updates, and only when you start it), so it runs on a host with no internet when the VPC has endpoints for the services it reads. Copy the release zip to the host however your site allows (S3 through a VPC endpoint, a file share, removable media).

Then check the network before the first scan. Use menu choice **5. Network check**, or:

```bash
./run.sh preflight -r us-east-1                    # Windows: run.cmd preflight -r us-east-1
./run.sh preflight -r us-east-1,us-west-2 -s core,patching
./run.sh preflight -r all --fips
```

It works out the endpoint of every service the scan would call, tries one connection to each, confirms your credentials through STS, and lists the VPC endpoints to create, such as `com.amazonaws.us-east-1.ssm`. Exit code 0 means everything is reachable; 3 means something isn't.

- Create **interface endpoints with private DNS on**. S3 is a **gateway** endpoint.
- IAM, Route 53 and CloudFront have one global endpoint, in us-east-1 (GovCloud: us-gov-west-1).
- Run the scan. An endpoint with no route fails in seconds instead of retrying. A region with no route at all is listed separately and doesn't make the run Partial.
- On a host that does have internet, `CLOUDSITREP_PROBE=off` skips the endpoint test.

### SCP-denied regions

If an organization policy (SCP) blocks a region, every call there is denied. CloudSitrep lists such a region separately and doesn't count it against the run, so the status stays meaningful in organizations whose SCPs deny most regions. To stop scanning it, leave it out with `-r` or a `--boundary` file.

### Scan Errors

Open the Scan Errors workbook. Each row has a service, region, error code and message. To report a problem you can't fix, send the output of `./run.sh diagnostics` instead of the report: it lists each failed call's error code, API and region, and leaves out account IDs, ARNs, resource names and AWS error messages. To check a GovCloud account end to end and share only the result, see [GOVCLOUD-CHECK.md](GOVCLOUD-CHECK.md).

| Symptom | Cause and fix |
|---|---|
| Can't find the report | `find ~ -name "*AWS Situation Report*.zip"`. It goes to `~/cloudsitrep-output` unless you chose another folder. Nothing found means the scan didn't finish; rerun it and it resumes |
| Session dropped mid-scan | Rerun the same scan within 12 hours; it resumes. `cat ~/cloudsitrep-output/last-run.log` shows how far it got |
| Scan seems stuck near the end | Wait for the `... still running:` line, which names the task. A task past 15 minutes is stopped and listed as `TaskTimeout` |
| `AccessDenied` in Scan Errors | The role lacks a permission this version uses. See [section 9](#9-after-an-upgrade-update-the-role) |
| `NoNetworkRoute` in Scan Errors | The message gives the reason and the VPC endpoint to create. With internet access, rerun with `CLOUDSITREP_PROBE=off` |
| Region listed as denied by SCP | An organization policy blocks the region. It's shown separately and doesn't make the run Partial |
| Account can't be assumed (multi-account) | The member role is missing, has a different name (`--role-name`), or doesn't trust the hub account. The other accounts are still scanned |
| `integrity: SHA256SUMS manifest is missing`, exit code 5 | You ran `./run.sh` in the git source checkout. Build the bundle with `./tools/from-git.sh` and run it from `~/cloudsitrep-bundle`. See [Check which version you have](#check-which-version-you-have) |
| `integrity: CHECK FAILED`, exit code 5 | A bundle file changed. Unzip or rebuild it fresh, and extract it as-is (no line-ending conversion) |
| Throttling errors | Lower parallel calls with `-w 4`, or scan fewer groups with `-s` |
| Cost sheet empty | Turn on Cost Explorer and give the role billing access; in GovCloud only right-sizing is shown |

## 12. Quick reference

Commands (`./run.sh <command>`, or `run.cmd` on Windows):

| Command | Does |
|---|---|
| `menu` | Guided scan with presets, and export |
| `scan` (or nothing) | Scan with the options given |
| `export` | Export chosen sheets, filtered, as a small xlsx or CSV |
| `preflight` | Test that every AWS endpoint the scan needs is reachable |
| `list` | Show the groups and resource types |
| `policy` | Print the least-privilege IAM policy (`--hub`, `--member-role-template`, `--role-name`) |
| `verify` | Check the bundle's integrity and print its digest |
| `combine` | One report from several single-account scans (their zips), with no AWS access |
| `diagnostics` | What went wrong in the last scan: error codes and API names only, no account data. Safe to send when reporting a problem (read it first) |

Common scan options:

| Option | Meaning |
|---|---|
| `-r` | Regions: `us`, `all` (default) or a comma list, mixable (`us,eu-west-1`) |
| `-s` | Groups or resource-type keys |
| `-n` | Friendly account name in titles and file names |
| `-o` | Output folder (default `~/cloudsitrep-output`) |
| `-f` | Formats: `xlsx`, `html`, `csv`, `json` |
| `-p` | AWS profile |
| `-w` | Parallel AWS calls (default 8) |
| `--org`, `--accounts`, `--role-name` | Scan several accounts |
| `--boundary FILE` | Limit the scan to the regions and accounts listed in a file |
| `--no-cost` | Leave out everything AWS charges for, except the S3 bucket checks |
| `--fips`, `--no-fips` | FIPS endpoints (on by default in GovCloud) |
| `--marking`, `--organization`, `--cui-designation` | Handling banner on the report |
| `--jira-issues FILE` | Your Jira export, so existing issues are updated |
| `--no-resume`, `--no-history`, `--no-zip` | Start over; skip the history; leave files unzipped |

Environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `CLOUDSITREP_OUTPUT_ROOT` | `~/cloudsitrep-output` | Output folder |
| `CLOUDSITREP_TASK_MINUTES` | 15 | Stop a task after this many minutes; 0 = no limit |
| `CLOUDSITREP_RESUME`, `CLOUDSITREP_RESUME_HOURS` | on, 12 | Resume interrupted scans, and for how long |
| `CLOUDSITREP_PROBE` | on | `off` skips the endpoint reachability test |
| `CLOUDSITREP_PROBE_TIMEOUT` | 5 | Seconds per endpoint test |
| `CLOUDSITREP_FIPS` | auto | FIPS endpoints: `auto`, `on` or `off` |
| `CLOUDSITREP_DUE_DAYS` | 30/90/180 | Due days for High, Medium and Low findings |

Exit codes: 0 complete, 3 partial (preflight: some endpoints can't be reached or called), 4 failed, 2 usage or credentials error, 5 integrity check failed, 130 cancelled from the menu.

More detail: [README](../README.md), [CloudShell guide](../CLOUDSHELL.md), [portable / offline guide](PORTABLE.md), [CHANGELOG](../CHANGELOG.md).
