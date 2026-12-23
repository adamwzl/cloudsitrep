# CloudSitrep

**Know what's unpatched, what's out of support, and what to fix first, across every AWS account and region in scope, commercial or GovCloud. One read-only report: patch compliance first, then end of support, inventory and cost, with the fix for every finding.**

One run, from AWS CloudShell or a Linux or Windows machine, scans every account and region in scope and writes a single situation report. Admins get a ranked list of what to fix and the command or guide to fix it. Managers, ISSOs and auditors get a marked, dated report they can accept as it is, without console access and without anyone reworking it in a spreadsheet. Nothing is installed in the accounts and nothing is changed: every AWS call is a read-only Describe, List, Get or BatchGet, plus `iam:GenerateCredentialReport` (asks IAM to build its credential report).

## See a sample report

[Open the sample report](https://adamwzl.github.io/cloudsitrep/sample/sample-report.html) (HTML, opens in the browser) or [download the Excel workbook](https://adamwzl.github.io/cloudsitrep/sample/sample-report.xlsx). It covers a fictional organization and was made by the real report writer from invented data (`tools/make_sample.py`). **Sample data only: no real AWS account was scanned.**

<a href="https://adamwzl.github.io/cloudsitrep/sample/sample-report.html"><img src="site/img/sample-dashboard.jpg" alt="Dashboard of the sample report" width="32%"></a>
<a href="https://adamwzl.github.io/cloudsitrep/sample/sample-report.html#sheet=Briefing"><img src="site/img/sample-briefing.jpg" alt="Briefing sheet of the sample report" width="32%"></a>
<a href="https://adamwzl.github.io/cloudsitrep/sample/sample-report.html#sheet=Disk%20Space"><img src="site/img/sample-disk-space.jpg" alt="Disk Space sheet of the sample report" width="32%"></a>

## Who it's for

- **Cloud and system administrators and IT operations teams** who keep AWS workloads patched, supported and secure across many accounts, in commercial AWS and GovCloud (US).
- **Their managers, ISSOs and auditors**, who receive the report and need a clear, marked picture of compliance, risk and cost.

## What the report answers

- **Is the fleet patched?** Patch Manager compliance per instance, every missing patch with how long it has been missing, fixes for actively exploited CVEs (CISA's KEV catalog) first, instances that no schedule will patch, instances Systems Manager doesn't manage, and gaps in the Patch Manager setup. Amazon Inspector findings are cross-checked against Patch Manager.
- **What is past or near end of support?** Operating systems (dated from the vendors' own lifecycle pages) and managed services (RDS, Lambda, EKS, ElastiCache, OpenSearch, MQ, MSK, EMR, SageMaker, WorkSpaces, Beanstalk) in one End of Support register, counted on the front page.
- **What do I fix first?** **Fix First** ranks instances and other resources by a published score (exploited CVEs, internet exposure, patch age, end of support) and spells out the reason. The front page opens with the top 5.
- **How do I fix it?** Each of the 125 Operations Checks says why it matters and what to do, links to the AWS documentation page for the fix, and, where one command is safe, gives a ready-to-run CLI command. Every finding has a stable ID and a due date for Jira or ServiceNow.
- **What do we have?** Inventory of 91 resource types, infrastructure and managed services: EC2 with OS and installed software, networking (with a network diagram), storage, databases, containers, serverless, end-user computing, data and analytics, security services, IAM, backups and alarms.
- **What does it cost, and where can we save?** In commercial AWS: last month and this month by service, AWS's forecast, every right-sizing and savings recommendation (Cost Optimization Hub, Compute Optimizer and what the scan itself found), what to delete, and next month's cost if every recommendation were done. In GovCloud, where Cost Explorer isn't offered: Compute Optimizer, the scan's own estimates and a clearly labelled run-rate estimate, with a pointer to the commercial billing account.
- **Which instances is nobody using?** **Zombie instances** at two levels: **red**, idle every day for 30 days (peak CPU under 5% and under 5 MB of network a day), and **yellow**, low use on 4 or more of the last 14 days (AWS Trusted Advisor's low-utilization rule). Each with owner tag, estimated monthly cost and a stop command (never terminate). Tag `ZombieIgnore=true` to exempt one. Works in GovCloud too.
- **What's the bottom line, and is it getting better?** A one-page **Briefing**: a verdict (*Needs action* / *Watch* / *Not fully checked* / *On track*) in plain sentences, then patching, end of support, findings, cost and scan coverage, each with the change since the last run, a status from fixed, published rules and what it means. The **Summary** explains what was scanned, how complete it is and how to read the report. If the scan role is missing read-only permissions, it names them, so a partial scan is never mistaken for a clean one.

You get **one Excel workbook** and **the same report as a single HTML page** with dashboards that opens offline in any browser, plus optional CSV and JSON and a draw.io network diagram. Reports carry a handling banner (**CUI** in GovCloud, **FOR INTERNAL USE ONLY** in commercial, or **CUI** there when you choose it) and no tool branding, so they can be handed on as they are.

## What it is not

- **It never changes anything in AWS.** Read-only permissions only; fixes are text and commands for a person to review and run.
- **No agents, no SaaS, no server.** Nothing is installed in the accounts, there is no hosted service or database, and no data leaves the machine it runs on.
- **Not monitoring or alerting.** It is a point-in-time report; run it again after fixes to see the findings go down. Continuous watching is the job of Security Hub, CloudWatch and similar services.
- **Not a replacement for Patch Manager, Security Hub or Cost Explorer.** It reads and summarizes them.
- **AWS only.** Commercial and GovCloud (US) partitions; it runs on Linux (including AWS CloudShell) and Windows, with Python 3.10 or later, and declares three dependencies: boto3, openpyxl and urllib3 (used through boto3).

## Quick start

### 1. AWS CloudShell, with git (primary)

Open CloudShell in the account you want to scan, then:

```bash
git clone https://github.com/adamwzl/cloudsitrep.git
cd cloudsitrep
pip install .            # or: pip install -e ".[dev]" for tests
cloudsitrep              # menu
```

**Note:** This path installs the current `main` branch and takes boto3, openpyxl and urllib3 from PyPI unpinned, so it has none of the release zip's checks (immutable signed release, SHA-256 manifest, pinned and hashed packages, launcher isolation). Fine for trying it out or a lab; use the [release zip](#2-portable-release-zip-no-install-signed) in production. To pin to a release, clone it with `git clone --branch v0.36.1 https://github.com/adamwzl/cloudsitrep.git`.

Next time: `cd cloudsitrep && git pull && pip install .` (menu **7** does the pull and then reminds you to reinstall). If `cloudsitrep` isn't found, use `python3 -m cloudsitrep` instead. If `pip` isn't found or refuses, use `python3 -m pip install --user .`. The report zip lands in `~/cloudsitrep-output`; download it with **Actions > Download file**.

`cloudsitrep` with no arguments opens this menu:

| Choice | What it does |
|---|---|
| 1. Full report | Every service group: patching, end of support, security, inventory and cost. Asks NO COST or FULL (COST) first, with an estimate |
| 2. Patching report | EC2, Systems Manager and Patch Manager only; the quickest scan |
| 3. Repeat last scan | Your previous answers again; also resumes a scan a dropped session cut short |
| 4. Custom scan | You choose service groups, resource types, regions, formats and folder |
| 5. Network check | Scans nothing; tests that every AWS endpoint can be reached |
| 6. Export / drill-down | One sheet on its own, filtered (for example stopped instances) |
| 7. Check for updates | Compares with the latest release and updates if you say yes |
| 8. Combine scans | One report from several accounts' report zips |
| q. Quit | |

Or skip the menu and give a command:

| Command | What it does |
|---|---|
| `cloudsitrep` | Opens the menu above (same as `cloudsitrep menu`) |
| `cloudsitrep scan` | Full scan of every enabled region, no questions (Excel + HTML) |
| `cloudsitrep scan -s patching,ec2_instances` | Only some service groups or resource types (`cloudsitrep list` shows them all) |
| `cloudsitrep scan -r us-east-1,us-west-2` | Only these regions (`us` = all enabled US regions) |
| `cloudsitrep scan -n "PROD" -p prod-readonly` | Friendly account name on the report; a named AWS profile |
| `cloudsitrep scan --fips --marking CUI` | FIPS endpoints; handling banner on the report |
| `cloudsitrep scan --org` | Every account in the Organization (needs the member role; see [Several accounts](#several-accounts)) |
| `cloudsitrep export -s ec2_instances --state stopped` | One sheet, filtered, from the last scan |
| `cloudsitrep combine A.zip B.zip -n "All accounts"` | One report from several accounts' report zips |
| `cloudsitrep preflight` | Tests that every AWS endpoint can be reached; scans nothing |
| `cloudsitrep diagnostics` | What went wrong in the last scan (error codes and API names, nothing sensitive) |
| `cloudsitrep update` | Shows the new commits and pulls them if you say yes, then tells you to run the install again (`--check` only reports) |
| `cloudsitrep policy` | Prints the least-privilege read-only IAM policy |
| `cloudsitrep scan --help` | Every scan option |

### 2. Portable release zip (no install, signed)

For a locked-down machine, a CloudShell with no internet, or Windows: download `cloudsitrep-portable.zip` from the [latest release](https://github.com/adamwzl/cloudsitrep/releases/latest). It holds the whole tool and its dependencies (boto3, openpyxl, urllib3), pinned, signed and checksummed, and it is the build to use in production.

```bash
unzip -o cloudsitrep-portable.zip && cd cloudsitrep
./run.sh verify          # check every file against the bundle's SHA256SUMS
./run.sh                 # the menu (Windows: run.cmd)
```

The zip unpacks to a `cloudsitrep` folder, so if the git clone is already in that folder, unzip it somewhere else (for example `mkdir ~/zip && cd ~/zip` first).

`./run.sh` shows the same menu as above (1 Full report ... 8 Combine scans, q Quit). `./run.sh scan` starts a full scan with no questions, and every `cloudsitrep <command>` above works as `./run.sh <command>`. Run with no terminal (cron, a scheduled job), a bare `./run.sh` still does a full scan, but schedules should call `./run.sh scan` explicitly: a bare `./run.sh` opens the menu whenever it has a terminal (for example under `ssh -t` or tmux).

The portable zip uses its own bundled copy of the AWS SDK (boto3, botocore, urllib3), so what runs is what was checked and signed, even where another boto3 is installed. A Region or endpoint AWS adds after a release needs a newer CloudSitrep release, or `CLOUDSITREP_BUNDLED_BOTO3=0` (for example in CloudShell, which keeps its own boto3 current). On a network that inspects HTTPS, set `AWS_CA_BUNDLE` to a PEM file holding its certificate authority: the bundled SDK has its own list of authorities and doesn't read the system's store. Credentials from `aws login` need the AWS Common Runtime (`awscrt`), which isn't bundled: `python3 -m pip install --user "boto3[crt]"`, then run with `CLOUDSITREP_BUNDLED_BOTO3=0`. The `pip install` and git checkout ways of running use the installed boto3, as before.

It also runs on networks with no internet, through VPC endpoints (`./run.sh preflight` lists the ones you need). See [CLOUDSHELL.md](CLOUDSHELL.md) and [docs/PORTABLE.md](docs/PORTABLE.md); to update there, see [docs/OFFLINE-UPDATE.md](docs/OFFLINE-UPDATE.md).

**Permissions:** the scan identity needs read-only access: `ReadOnlyAccess`, or the least-privilege policy in [`policies/`](policies/) (see [Permissions](#permissions); several accounts: [Several accounts](#several-accounts)).

**New to it?** The step-by-step guide for admins covers setup, scanning, reading the report, acting on findings and troubleshooting: [docs/HOW-TO.md](docs/HOW-TO.md). Release history is in [CHANGELOG.md](CHANGELOG.md). MIT licensed.

## Use

```bash
cloudsitrep                                   # menu: presets, remembers answers, shows the command line
cloudsitrep scan                              # everything, all enabled regions
cloudsitrep scan -s patching,ec2_instances    # patch report only (fast)
cloudsitrep scan -s ssm,ec2_instances         # SSM coverage only: managed vs not managed
cloudsitrep scan -r us-gov-west-1,us-gov-east-1 -n "PROD-GOV"
cloudsitrep scan --boundary regions.txt --fips      # regions (and account) from a file, FIPS endpoints
cloudsitrep scan --no-cost                    # leave out everything AWS charges for (see below)
cloudsitrep scan --org                        # every account in the Organization (via CloudSitrepReadOnly)
cloudsitrep scan --accounts 111122223333,444455556666 --role-name OpsReadOnly
cloudsitrep export -s ec2_instances --where State=stopped   # just those rows, as a small xlsx
cloudsitrep combine a.zip b.zip                    # one report from separate single-account scans (no AWS access)
cloudsitrep list                              # show groups and collectors
sitrep scan                                   # short alias for cloudsitrep
cloudsitrep policy > cloudsitrep-readonly.json   # least-privilege IAM policy for the scan role
```

**What a scan costs.** AWS charges a little for some of the requests a full scan makes: one account costs roughly $0.03 to $0.12 in commercial AWS (10 to 1,000 servers) and up to $0.12 in GovCloud. The menu shows the estimate and asks **NO COST** or **FULL (COST)** before it scans; on the command line add `--no-cost`. The no-cost scan leaves out cost and forecast, disk space, zombie servers, CloudWatch alarms and CloudWatch-based quota usage, Secrets Manager, KMS, SQS and SNS, and the report lists them as not checked, never as OK. It keeps the S3 bucket checks, which cost a fraction of a cent (about $0.0003 for 100 buckets), but not the account-wide Block Public Access setting, so a bucket it lists as public is marked not confirmed. Services that bill by event (a second CloudTrail trail, GuardDuty) count a scan's calls like any other API calls.

`python -m cloudsitrep ...` works without installing.

Each scan ends with a banner showing the **full path** of the download and, in CloudShell, how to get it (Actions -> Download file -> paste the path). It writes **one zip** to the output folder, `<name> - AWS Situation Report - <D Mon YYYY>.zip` (the day the scan started, UTC; a second run the same day adds ` (2)`), containing `Report/` (the report workbook, plus CSV/JSON if asked for) and, only if something couldn't be read, `Scan Errors/`. Use `--no-zip` for the separate files.

| Option | Meaning |
|---|---|
| `-p/--profile` | AWS profile (defaults to `AWS_PROFILE` / the default credential chain, so SSO, env vars and instance roles all work) |
| `-r/--regions` | Comma-separated regions, `all` (default: every enabled region) or `us` (enabled US regions). Mixable, e.g. `us,eu-west-1`. S3 bucket details and Cost Optimization Hub recommendations keep to these regions too; bucket names, IAM, Route 53, CloudFront and the bill are account-wide and always read |
| `--boundary FILE` | A file listing the regions to scan (and optionally account IDs, one per line). The scan is limited to them and refuses unlisted accounts; S3 buckets in other regions are skipped and counted in Scan Errors. Also `CLOUDSITREP_BOUNDARY` |
| `--no-cost` | Send no request AWS charges for, except the S3 bucket checks (about $0.0003 for 100 buckets). The report lists what was left out. Also on `export --scan` and `preflight` |
| `-s/--services` | Groups (`core`, `ssm`, `patching`, `ops`, `iam`, `stack`, `cost`) and/or collector keys |
| `-f/--format` | `xlsx`, `html`, `csv`, `json` (comma-separated). Default `xlsx,html` |
| `--jira-issues FILE` | Your Jira export of CloudSitrep issues, so existing issues get updated instead of created again (default: `jira-issues.csv` in the output folder, if present) |
| `-o/--output` | Output directory (default `~/cloudsitrep-output`, or `CLOUDSITREP_OUTPUT_ROOT`) |
| `-n/--account-name` | Friendly name shown in the report title and file names |
| `-w/--workers` | Parallel API workers (default 8; lower it if you hit throttling) |
| `--fips / --no-fips` | FIPS endpoints on/off. Default `CLOUDSITREP_FIPS=auto`: on in GovCloud, off in commercial. There's never a fallback to a non-FIPS endpoint |
| `--accounts IDS`, `--org` | Scan exactly the accounts listed (comma-separated IDs; your own only if listed), or every active account in the Organization, by assuming `--role-name` in each. One combined report; every row and finding has an Account column |
| `--role-name NAME` | Read-only role assumed in each account (default `CloudSitrepReadOnly`) |
| `--marking TEXT` | Handling banner on every report. Default `CUI` in GovCloud (markings naming a classification level, such as CONFIDENTIAL or SECRET, are refused there) and `FOR INTERNAL USE ONLY` in commercial; required in other partitions (for example aws-iso). In commercial, `CUI` when your organization treats the information as CUI. `none` turns it off |
| `--organization NAME` | Company or organization name. With a CUI banner (the GovCloud default, or `--marking CUI`) it becomes the "Controlled by" line, unless `--cui-designation` is given; `FOR INTERNAL USE ONLY` takes no name. Also `CLOUDSITREP_ORGANIZATION`, and asked in the menu |
| `--cui-designation TEXT` | CUI designation indicator under the banner, e.g. `"Controlled by: ACME IT \| CUI Category: CRIT \| POC: ops@example.mil"` |
| `--history DIR`, `--no-history` | Where the sitrep history is kept (default `<output>/.cloudsitrep-history`), or turn it off |
| `--no-resume` | Start over instead of resuming an interrupted scan of the same account and selection (finished tasks are kept 12 hours, so a CloudShell session timeout loses only the task in progress; see CLOUDSHELL.md) |
| `--no-zip` | Leave the files separate instead of one zip |
| `--audit-log PATH` | Append a JSON record of the run, also for `export --scan` and when no account could be scanned (`run.sh` and `run.cmd` always do, to `~/cloudsitrep-output/audit.log`) |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Complete: everything requested was read |
| 3 | Partial: something could not be read in full (see the Scan Errors workbook); the report is still written |
| 4 | Failed: nothing could be read. An account that was read and is simply empty is Complete |
| 2 | Usage or credentials error |
| 5 | Portable zip only (`run.sh` / `run.cmd`): the bundle integrity check failed |

`cloudsitrep preflight` exits 0 when every AWS endpoint the scan needs is reachable and 3 when some have no network route or can't be called at all (no FIPS endpoint, or an endpoint that isn't `https`). `cloudsitrep update --check` exits 0 when this copy is the latest release, 10 when a newer one exists and 4 when GitHub could not be reached.

### Updating

Menu choice **7. Check for updates**, or `./run.sh update` (Windows: `run.cmd update`), compares this copy with the latest release on GitHub and, if you say yes, updates it. `./run.sh update --check` only reports and changes no program files (in a git checkout it runs `git fetch`, which updates remote-tracking refs and tags). It is the one thing CloudSitrep contacts besides AWS, and only when you start it (a read-only `GET` of the public release page; no account details are sent). What it does depends on how this copy was made:

- **Release zip** (CloudShell, Linux or Windows): downloads `cloudsitrep-portable.zip` and `DIGESTS.txt` from the GitHub release, checks the zip's SHA-256 against `DIGESTS.txt`, unpacks it next to this folder, runs the new copy's integrity check (`SHA256SUMS`) and only then swaps the folders. The old copy is kept as `cloudsitrep.old`. An earlier `cloudsitrep.old` is removed, after the new copy is in place, only if it is an unchanged CloudSitrep bundle; otherwise it is left alone, the old copy goes to `cloudsitrep.old-2` (and so on) and the update says which folder holds it. On Windows, run it from the folder that holds `cloudsitrep`, not from inside it: `.\cloudsitrep\run.cmd update`. Windows can't replace a folder that is open, so from inside it the update stops before downloading and prints the commands to use. If another window has the folder open, the verified new copy is left beside it for you to rename.
- **Built from git** (`tools/from-git.sh`, CloudShell): fetches in the checkout, shows the incoming commits, asks, then fast-forwards to exactly the commits it showed (never with uncommitted changes or a diverged branch) and rebuilds the bundle with `tools/from-git.sh`. If the bundle is older than the checkout (a rebuild failed, or you pulled by hand), it says so and offers to rebuild it.
- **`pip install .` from a git clone** ([HOW-TO Option C](docs/HOW-TO.md)): the clone is updated the same way, with the same safeguards, then it tells you to run `pip install .` again in the clone (`pip install -e .` for an editable install), because pip runs its own copy of the old code until you do.
- **Running from a source checkout** (`python -m cloudsitrep`): the checkout is pulled, nothing to rebuild. **Any other pip install**: it reports the latest release and the `pip install -U` command.

After an update the program exits; start it again. Reports and settings in `~/cloudsitrep-output` are never touched. On a host with no internet it says so and prints the manual steps (download, `sha256sum`, unzip). The signed release is still checkable with Sigstore as described in [docs/OFFLINE-UPDATE.md](docs/OFFLINE-UPDATE.md) and [docs/HOW-TO.md](docs/HOW-TO.md).

## The report

Sheets, in order. A resource type with nothing to report gets no sheet: the Summary lists it under *Nothing found*, and the guide on the Summary says how many were left out (set `CLOUDSITREP_KEEP_EMPTY_SHEETS=1` to keep a sheet for every type). Systems Manager, patching and lifecycle sheets are always written, empty or not. Tabs are grouped by section and coloured by it (Excel can't fold tabs themselves, so the guide at the foot of the Summary is the collapsible index). Every sheet's first row is a navigation bar: `< Briefing`, `< Previous`, `Next >` and where you are; it stays in view while you scroll and doesn't print. On data sheets the column headers are on row 2. Instance IDs on the patch, SSM and findings sheets link to the instance on EC2 Instances:

| Sheet | What it shows |
|---|---|
| **Briefing** | One printable page for managers and auditors. The scope (accounts, regions, partition, marking, date, scan status, and the version that made the report); a **verdict** (*Needs action*, *Watch*, *Not fully checked* or *On track*) with two to four plain sentences, patching first; a red line naming any read-only IAM actions the scan role is missing (full list in the Scan Errors workbook); the top 5 instances to fix first; the key figures in themed panels (Patching, End of support, Disk space, Security and findings, Cost, Scan), each with the last run, the change, a **status** (*Act*, *Watch* or *OK*, from fixed rules listed on the Summary) and one sentence on what it means; the top 10 actions with due date and whether a fix command or guide exists; what changed since the last run. A figure whose data was not all read shows *at least N* or *not checked* and is never *OK*. Figures and actions link to the sheet (or finding) behind them |
| **Summary** | What the report covers, in four blocks that each say what they tell you: *What was scanned* (accounts, regions, scope, partition, endpoints, marking, times), *How complete it is* (scan status explained, regions denied by organization SCPs, missing permissions, Systems Manager and patching coverage), *What is there* (resources by section and type with links, by region, by account, and what was not found), and *How to read this workbook* (the status rules, definitions of the terms used, and the guide: the tab-colour legend, and each section as a +/- group of links to its sheets with a line on what each shows and its size) |
| **Fix First** | The instances, and other resources past or near end of support (databases, brokers, clusters, functions), to fix first, ranked by a published score: missing fixes for exploited CVEs (CISA KEV), critical/security patches and how long they've been missing, a public IP, an internet-facing load balancer, security groups open to the internet, IMDSv1. Every point is spelled out in **Why**. If exposure data could not be read, the row says *not fully checked* and the score is a minimum (`N+`). The Briefing opens with the top 5 |
| **Operations Checks** | Every finding with severity, resource, detail, suggested action, **due date**, **fix command** and a stable **finding ID**, highest severity first (patching leads), then a status line per check. Several conditions on one resource under the same check are one finding |
| **Fix Commands** | The AWS CLI command that fixes each check, batched per account and region (for example one `AWS-RunPatchBaseline` Install for exactly the affected instances). A **Risk** column marks the ones that can interrupt users or delete data (*Review first*) and an **Impact** column says how. Also saved as `... - Fix Commands.txt` and as two bash scripts, `... - Fix Script - Low Risk.sh` and `... - Fix Script - Review First.sh`, that preview them and run them check by check. CloudSitrep never runs them |
| **Patch Dashboard** | Fleet patch status, key figures, **time to patch** (how many days missing patches stayed missing before a scan saw them fixed, median and 90th percentile by severity, last 90 days), breakdown by OS, region and patch group, most widespread missing patches |
| **POA&M** | First sheet of the Security & compliance section: every open security or compliance finding (Cost and Housekeeping findings stay on Operations Checks) as a plan-of-action item (POA&M ID = finding ID, weakness, asset, risk rating, original detection date (the first scan in this report's history that saw it, so the scan date on a new install), scheduled completion date and its basis, days open, Open / Overdue, remediation plan, whether a low-risk or review-first fix command or a guide exists, documentation link, and Point of Contact from an instance's `Owner` tag). Milestones and Comments are left for the system owner. Also saved as `... - POA&M.csv`, and available as `poam` in Export / drill-down |
| **Patch Compliance** | One row per instance, worst first |
| **Missing Patches** | Every missing or failed patch across the fleet, known-exploited first: severity, KEV CVEs and ransomware use, classification, KB, CVEs, oldest days missing, how many and which instances |
| **Patch Coverage** | Per instance: which maintenance window or association patches it, the next install and scan, whether it reboots, and the gap: **missing patches that no schedule will install** |
| **Image Age** | Patching at the source: the AMI behind each Auto Scaling group, launch template and set of running instances, its age and whether AWS deprecated it |
| **Patch Run Failures / Maintenance Window Runs** | Whether patching actually ran: failed runs per instance, and each window's last result and last success |
| **Inspector Findings** | Amazon Inspector per instance, function and repository: scan status, critical/high CVEs |
| **Open Ports (Inspector)** | Ports Amazon Inspector finds reachable on EC2 instances (needs Inspector EC2 scanning): protocol, port range, where from (Internet, VPN, VPC peering), the network path. This is reachability through AWS networking (security groups, network ACLs, routes, gateways, load balancers), **not the host firewall** (iptables, Windows Firewall); evaluated by Inspector every 12 hours. No setup on the servers |
| **End of Support** | Everything past, in paid extended support, or within 180 days of end of support, worst first: operating systems, Lambda runtimes, RDS/Aurora engines, EKS versions, Beanstalk platforms, ElastiCache and OpenSearch versions |
| **Changes** | New findings, resolved findings, findings **not re-checked** (their data couldn't be read this run, wasn't part of this scan, or is older than the saved history, so they're carried forward, never shown as resolved) and patch status changes since the last sitrep |
| OS Summary, Software Summary | Instances per OS (with end-of-support flags); installed software across the fleet |
| **SSM Managed / SSM Not Managed** | Every server registered with Systems Manager (problem nodes first), and every EC2 instance that isn't, with the likely cause and the fix |
| One sheet per resource type | Grouped by section with a tab colour each: Systems Manager, Patching (patch status, schedules, runs, pending database maintenance, image age), Lifecycle, Security & compliance (Amazon Inspector CVEs and open ports, Security Hub, Access Analyzer, Macie, CloudTrail / Config / GuardDuty status), Cost, Compute, Network, Storage & backup, Databases & messaging, Identity & secrets, Monitoring (alarms, log groups, quotas) |

## The HTML report

Every run also writes `<name> - AWS Situation Report - <Mon YYYY>.html` (`-f html`; on by default). It's one file that opens straight from disk in any modern browser - no server, no network, nothing to install - and it holds the whole sitrep:

- **Dashboard:** the bottom line; tiles for patch compliance, missing exploited-CVE fixes, overdue patching, instances nothing will patch, unmanaged instances, High findings and scan status, each with the change since the last sitrep; **Fix these 5 first** with the why; patch status, compliance by OS, schedule coverage, findings by category and severity, image age, the compliance trend, top actions, and changes since the last run. Every chart has a "Show data" table, and every tile and card links to the sheet behind it.
- **Every sheet of the workbook**, in the same sections and tab colours (the side menu is the legend, with each sheet's size): sortable columns, a filter box, paging for big sheets, the per-instance +/- groups on Patch Details and Software Inventory, the same status colours, and the same links (instance IDs to EC2 Instances, Briefing to findings, Previous / Next). Any filtered view downloads as CSV.
- **Network diagram** (below the dashboard, and in the side menu): one diagram per account and region, drawn from the scan, in a sideways-scrolling frame. VPCs hold a column per availability zone; subnets are coloured **Public** (default route to an internet gateway), **Private via NAT**, **Private via transit / virtual private gateway** or **Isolated** (no default route) from the **route tables**, not the public-IP setting; each subnet lists its instances (with a state dot), load balancers, databases and NAT gateways, and the other services that sit in subnets: Amazon MQ brokers, MSK clusters, EMR clusters, SageMaker notebooks, Redshift clusters, AppStream fleets, Directory Service directories, FSx file systems, Network Firewalls, Transfer Family servers, Client VPN and Resolver endpoints (in each subnet they use), and WorkSpaces as one box per subnet with a count ("WorkSpaces x12"). Internet gateways, VPC endpoints, transit gateways and their attachments, Site-to-Site VPN, Direct Connect and VPC peering are drawn too (NAT gateways, endpoints, transit gateways, VPN and Direct Connect come from the `ops` group, so run the Full scan for a complete picture). Big accounts stay readable: up to 30 VPCs, 12 subnets per zone and 8 resources per subnet are drawn and the rest counted. The same diagram is a **Network Diagram** sheet in the Excel report (one picture per region) and a separate `<name> - Network Diagram.drawio` file that opens in draw.io / diagrams.net (the free desktop app works offline) and uses draw.io's AWS icon set for VPCs, subnets, instances, gateways, load balancers, databases and each service in a subnet (MQ, MSK, EMR, SageMaker, Redshift, WorkSpaces, Directory Service, FSx, Network Firewall, Transfer Family, Client VPN, Route 53 Resolver; AppStream uses the End User Computing category icon, as draw.io has no AppStream tile); both carry the report marking. Needs `ec2:DescribeRouteTables`, `ec2:DescribeInternetGateways`, `ec2:DescribeVpcPeeringConnections` and, for Redshift, `redshift:DescribeClusterSubnetGroups` (in the policy files).
- **Search every sheet** from the top bar, light and dark themes, and a print layout.

It carries the report's marking as a banner fixed to the top and bottom of the window. It is built for sensitive environments: a Content-Security-Policy forbids loading anything from anywhere, and AWS data (names, tags, descriptions) is only ever shown as text, so a tag containing markup or a spreadsheet formula can't run. The HTML is built from the workbook itself, so the two never disagree.

## Patch Manager

CloudSitrep reads Patch Manager's own results. It never runs a scan or installs anything.

**Patch Compliance** lists **every** EC2 instance, not just the ones Patch Manager knows about, so gaps can't hide:

| PatchStatus | Meaning |
|---|---|
| Non-compliant | Missing or failed patches, a rejected patch installed, or patches Patch Manager reports non-compliant (critical, security or other) - the **Why** column says which |
| Reboot pending | Patched, but some patches aren't active until a reboot. AWS counts this as non-compliant, and so does the compliance % |
| Compliant | Nothing missing, failed, rejected or pending reboot at the last scan |
| Never scanned | Has the SSM agent but Patch Manager has never scanned it |
| Not managed (no SSM agent) | Patch Manager can't see it at all |
| Unknown (patch data unreadable) | The patch data couldn't be read in that region (see Scan Errors); never counted as compliant or unmanaged |

Columns: critical, security, total missing and failed counts; patches pending reboot; last operation (Scan or Install) with its date and age (a scan older than 7 days is marked out of date; change it with `CLOUDSITREP_PATCH_SCAN_DAYS`); baseline name; patch group; SSM agent status and version; reboot option; and a **PatchDetails** link that jumps to that instance's patch list on **Patch Details** (missing and failed first, with KB, severity and CVEs; each instance is a collapsible group).

**Patch Baselines** shows your own baselines, the default baseline per OS and any AWS baseline mapped to a patch group, with their approval rules (for example `CLASSIFICATION=Security -> approve after 7 days`) and patch groups. Compliance is measured against the patches a baseline approves, so three Operations Checks judge every baseline in use (a default, mapped to a patch group, or named by an instance's patch state): an approval **cutoff date** more than 30 days old (High: nothing released since is installed automatically, yet instances can still report compliant), an **auto-approval delay** longer than the 30-day patch SLA (Medium), and a baseline with **no approval rules and no approved patches** (High). The fix is an edit to the baseline's approval rules; each check links to the AWS page on patch baselines.

**Patch Schedules** shows what actually runs patching: maintenance windows with an `AWS-RunPatchBaseline` task (schedule, next run, targets, Scan or Install, reboot option) and State Manager associations or Quick Setup patch policies running a patching document.

**Patch Coverage** resolves every schedule's targets (instance IDs, tags, tag keys, resource groups, `*`) to the instances they match, then shows per instance: Installs / Scan only / Not scheduled / Schedule disabled / Unknown (schedule data unreadable), the next install and scan (the window's own next execution time; association `cron()`/`rate()` expressions are worked out), and whether it reboots. An instance that is missing patches while nothing will install them is a High finding.

**Image Age** follows patching back to the source: Auto Scaling replaces instances from its launch template's AMI, so an image older than 90 days (`CLOUDSITREP_AMI_MAX_DAYS`) or deprecated by AWS brings replacements back unpatched. Only the image ID is read from launch template versions.

**Image Builder Pipelines** answers "are golden AMIs rebuilt on schedule?": each EC2 Image Builder pipeline with its status, schedule, last run and the newest successful build (read from the pipeline's images, up to 100 per pipeline). A DISABLED pipeline, or one with no successful build for 30 days, is a Medium finding (*Image Builder pipeline disabled or not building*). **WorkSpaces** are usually not SSM-managed, so the WorkSpaces sheet carries each desktop's operating system and its end-of-support status (listed on End of Support as `WorkSpace`), and **AppStream 2.0** shows the age of the base image behind each fleet and image builder (older than the AMI threshold above is a Medium finding for fleets, Low for builders).

**End-of-support versions for messaging and analytics services** are on the End of Support sheet too: *MQ Broker* (a version missing from `mq:DescribeBrokerEngineTypes`, the list Amazon MQ currently offers, is past end of support; AWS auto-upgrades such brokers in the 45 days after the date), *MSK Cluster* (`kafka:ListKafkaVersions` status DEPRECATED), *SageMaker Notebook* (platform identifier: AL1 ended 2024-03-31, AL2 with JupyterLab 1 / 3 on 2025-06-30, `notebook-al2-v3` on 2026-06-30; from the SageMaker docs, kept in `lifecycle.py` because no API reports it) and *EMR Cluster* (release label against the EMR Support Lifecycle table: before 5.36 and 6.0-6.5 are past end of support, 5.36 and 6.6-6.15 are on free best-effort Extended Support; 7.x is not flagged). EMR clusters in a Waiting state count as running in the Export / drill-down running / stopped question, SageMaker InService as running and Redshift paused as stopped.

**Did it run?** Schedules say what should happen; two sheets show what did:

- **Patch Run Failures**: per instance, the failed `AWS-RunPatchBaseline` runs of the last 30 days (Run Command keeps 30 days; only the runs that had errors are opened, by command ID, so a large fleet costs a few calls), the latest failure's operation, status and detail, plus State Manager association compliance (patch policies run as associations). A failure newer than the instance's last successful Patch Manager operation is a High finding with the exact `get-command-invocation` command to read its output.
- **Maintenance Window Runs**: every window's runs in the last 35 days, the last result and the last success. A patching window whose last run failed is High; an enabled window that hasn't run in 35 days is Medium (wrong time zone, end date or cutoff).

**Amazon Inspector, as a second opinion.** Where Inspector is on, **Inspector Findings** lists every EC2 instance, Lambda function and ECR repository it covers: scan status, critical/high/medium counts and the critical/high CVEs. Inspector reads the packages actually installed, independently of your patch baseline, so an instance with critical/high CVEs that Patch Manager calls **Compliant** means the baseline doesn't approve those fixes: a High finding. Inspector CVEs in the CISA KEV catalog are High; running instances Inspector doesn't scan are Low. Inspector off isn't an error: the **Account Monitoring** sheet shows its status per region.

**Instances that are replaced, not patched.** Instances launched by an Auto Scaling group or an Elastic Beanstalk environment come back from their image at the next replacement, so patching them in place doesn't last. Their patching findings say so, and their fix command is the source's: `start-instance-refresh` for the group (after publishing a patched AMI), or a platform update for the Beanstalk environment, never `AWS-RunPatchBaseline` on the instance. Beanstalk environments without **managed platform updates** are a Medium finding with the command that turns them on.

**Patch setup gaps** are raised in Operations Checks under *Patching*:

| Check | Severity |
|---|---|
| Missing patch fixes a known-exploited CVE (CISA KEV) | High |
| Missing patches and no schedule installs them | High |
| Rejected patch installed | High |
| Auto Scaling launches from a deprecated image | High (Medium when stale, or a launch template) |
| Critical or security patch missing over 30 days | High |
| Running instance with no SSM agent | High |
| Last patch run failed | High |
| Maintenance window's last run failed | High |
| Inspector finds critical/high CVEs that Patch Manager calls compliant | High |
| Inspector: known-exploited CVE (CISA KEV) present | High |
| Never scanned by Patch Manager | High |
| Missing critical or security patches | High |
| Failed patch installs | High |
| Region with managed instances but no enabled patch schedule | High |
| Missing other patches | Medium |
| Non-compliant patches not counted as missing (for example available security updates) | Medium |
| Instance has no patching schedule | Medium |
| Patch scan older than 7 days | Medium |
| Patched but reboot pending | Medium |
| SSM agent offline | Medium |
| Patching maintenance window disabled or without targets | Medium |
| Image Builder pipeline disabled, or no successful build in 30 days | Medium |
| AppStream fleet image older than the image-age threshold (image builders: Low) | Medium |
| Enabled maintenance window hasn't run in 35 days | Medium |
| State Manager association failing | Medium |
| Elastic Beanstalk environment without managed platform updates | Medium |
| Lambda function or container image with critical vulnerabilities (Inspector) | Medium |
| Instance ports reachable from the Internet (Inspector) | High when 22, 3389, 1433, 1521, 3306, 5432, 5985/5986, 6379, 9200 or 27017 are open; Medium otherwise |
| Running instance not scanned by Inspector | Low |
| SSM agent out of date | Low |
| Amazon MQ broker auto minor version upgrade off | Low |
| Running instances on a deprecated image | Low |

What must be enabled in AWS: the **SSM agent** registered on each instance (an instance profile with `AmazonSSMManagedInstanceCore`, or Default Host Management Configuration), and **Patch Manager scans** (a Quick Setup patch policy, or a maintenance window or association running `AWS-RunPatchBaseline`). Installed-software lists also need **SSM Inventory** turned on.

## Known-exploited vulnerabilities and patch aging

Missing patches are matched against CISA's **Known Exploited Vulnerabilities** catalog, bundled as a dated file (`cloudsitrep/data/kev.csv`, catalog version shown on the Briefing). A missing patch that fixes a known-exploited CVE goes to the top of Missing Patches, is counted per instance on Patch Compliance (`KnownExploitedMissing`), and raises a High finding first in Operations Checks, noting ransomware use where CISA records it. Refresh the data with `tools/update_kev.py` (it reads a KEV JSON file you download), or point `CLOUDSITREP_KEV_FILE` at your own copy.

Patch Manager doesn't record when a patch went missing, so CloudSitrep keeps its own **history**: each missing patch gets a first-seen date, and `DaysMissing` counts from the first sitrep that saw it (the first run shows 0). A critical, security or known-exploited patch missing for more than 30 days (`CLOUDSITREP_PATCH_SLA_DAYS`) raises an overdue finding. Where patch data couldn't be read on a run (throttled, denied, timed out), first-seen dates are carried forward, so aging never restarts.

If the KEV file can't be read (for example a mistyped `CLOUDSITREP_KEV_FILE`), the run says so as a scan error and the KEV check is marked not checked; it never silently flags nothing.

## Fix-first score

| Signal | Points |
|---|---|
| Missing fix for a known-exploited CVE (+5 per extra KEV CVE, up to +15) | 40 |
| ... and CISA records ransomware use | 10 |
| Critical or security patch missing | 15 |
| Critical/security/KEV patch missing longer than the SLA (30 days) | 15 |
| Other patches missing or failed | 5 |
| Patch state unknown (no SSM agent, or never scanned) | 10 |
| Public IP address | 15 |
| Target of an internet-facing load balancer | 10 |
| Security group open to the internet on SSH, RDP or WinRM (any other port: 10) | 20 |
| IMDSv1 allowed | 5 |
| Other resource past end of support (End of Support register: RDS, Lambda, EKS, MQ, MSK, EMR, ...) | 30 |
| Other resource ending support within 180 days, or deprecated | 10 |
| ... and that MQ broker, RDS instance or SageMaker notebook is open to the internet | 15 |

Only running instances with something to patch (or whose patch state is unknown), and non-EC2 resources on the End of Support register, are ranked (the **ResourceType** column says which); exposure on its own is a Security finding.

## From report to action: finding IDs, due dates, fix commands and tickets

Every finding gets a **finding ID** (`CS-` + a hash of account, check, resource type, resource and region), so the same problem keeps the same ID from run to run, and a **first-seen** date from the history. Its **due date** is CISA's own `dueDate` for a missing fix to a known-exploited CVE (from the bundled KEV catalog), otherwise first seen + 30 / 90 / 180 days for High / Medium / Low (`CLOUDSITREP_DUE_DAYS="High=15,Medium=60,Low=120"`). Overdue findings say so. The same dates drive the **POA&M** sheet and `... - POA&M.csv`: a generic plan of action and milestones you can hand to an ISSO or assessor once Point of Contact and Milestones are filled in.

**Time to patch.** Patch Manager doesn't record when a patch first went missing, so the history does: a patch counts as fixed when the same instance's patch list is read again and the patch is no longer missing or failed (a terminated instance, or one Systems Manager lost, doesn't count, and neither does a region that couldn't be read). Days count from the first scan that saw it missing. The Patch Dashboard shows the median and 90th percentile for fixes in the last 90 days, by severity, and the Briefing's Patching panel shows the median as context (no status). It needs a few runs of history before it says anything.

Where a one-line fix exists, the finding carries the **fix command**, and the **Fix Commands** sheet and `... - Fix Commands.txt` batch them per account and region, for example:

```
aws ssm send-command --document-name AWS-RunPatchBaseline --parameters Operation=Install,RebootOption=RebootIfNeeded --targets Key=InstanceIds,Values=i-0abc,i-0def --region us-gov-west-1
```

CloudSitrep never runs them, and its role can't: review each command and run it with an operator role.

Going one command at a time is slow when a check covers many resources, so the same fixes are also written as two bash scripts (they work in AWS CloudShell, Linux and Git Bash), split by risk:

- **`... - Fix Script - Low Risk.sh`**: changes that don't interrupt anyone, delete anything or add AWS charges: deletion and delete protection, an external-access IAM Access Analyzer, ECR scan on push (basic scanning), a Patch Manager scan (no reboot), the SSM agent update and an instance profile for an instance that has none.
- **`... - Fix Script - Review First.sh`**: changes that can interrupt users, change running workloads or delete data. That covers patch installs (they reboot when a patch needs it), reboots, stopping red (idle) zombie instances (yellow ones get no command: downsize or schedule them), requiring IMDSv2, Auto Scaling instance refreshes, Beanstalk platform updates, turning on RDS backups (an outage when retention goes from 0), gp2 to gp3, log retention (older events are deleted), and deleting network interfaces and security groups. Fixes that add AWS charges are here too, with the cost as their Impact: VPC flow logs, Client VPN connection logs, DynamoDB point-in-time recovery, Security Hub (after its 30-day free trial) and cancelling a KMS key deletion (the key stays billed). A fix that isn't on the low-risk list always lands here.

Both do nothing until you ask:

- With no arguments it **previews**: for each check it prints the severity, account, region, due date, every resource ID and every command, and runs nothing.
- `--apply` runs the checks, **asking before each one**. In the Low Risk script: `y` run it, `n` skip, `a` run this and all the rest, `q` quit. `--only TEXT` (repeatable) limits it to checks whose name contains the text, and `--severity High|Medium|Low` to that severity and above.
- The **Review First** script adds safeguards:
  - every check shows its **Impact**, **Before you run** and **Undo**;
  - `--apply` needs `--change TEXT`, a change ticket or approval reference that goes into the log;
  - you type the account ID before anything runs;
  - each check needs the full word `yes` (`y` doesn't count, and there is no "run all the rest");
  - just before each delete it re-checks the resource (a network interface must still be `available`, a security group still unused by any network interface) and skips it if not.
- A check for another account than the credentials you are using is skipped, with a note naming the account to use.
- Values the script cannot know (the instance profile for Systems Manager, the flow-log bucket, the Client VPN log group) are variables in a **Settings** block at the top; a check that needs an empty one is skipped until you fill it in. Commands that still need a value found by hand (a Beanstalk action ID or platform ARN) are shown but never run.
- Every `--apply` run writes a log of each command and its exit status (`--log FILE`, default `fix-run-<date>.log`), and exits 1 if any command failed.

```
bash "Prod - AWS Situation Report - Dec 2026 - Fix Script - Low Risk.sh"                 # preview
bash "Prod - AWS Situation Report - Dec 2026 - Fix Script - Low Risk.sh" --apply --severity High
bash "Prod - AWS Situation Report - Dec 2026 - Fix Script - Review First.sh"             # preview: read every Impact line
bash "Prod - AWS Situation Report - Dec 2026 - Fix Script - Review First.sh" --apply --change CHG0012345 --only "reboot pending"
```

Run it with an operator role, and read the preview first. Re-run the scan afterwards to confirm.

**On Windows** the script needs a bash shell with the AWS CLI on its path: Git Bash (installed with Git for Windows) or WSL. Without one, run the fixes one at a time from the Fix Commands sheet or `... - Fix Commands.txt`. Those commands use bash quoting, so check the quoting of each one before you run it in PowerShell or `cmd`. The easiest place to run it is AWS CloudShell, which has bash and the AWS CLI already.

The **Tickets** folder holds two import files keyed on the finding ID:

- `... - Tickets (ServiceNow).csv`, `ServiceNow - transform script (onBefore).js` and `ServiceNow - how to import.txt`. The CSV's columns are Incident field names (`correlation_id`, `short_description`, `description`, `impact`, `urgency`, `due_date`, `assignment_group`, `caller_id`, `category`, `state`, `close_code`, `close_notes`), so after **Load Data** one click on **Auto Map Matching Fields** maps them. Tick **Coalesce** on `correlation_id` (the finding ID) and paste the script, and every later import updates the same incidents: new findings open one, fixed findings resolve theirs, findings that come back reopen a resolved incident, and on open incidents only the description and due date refresh (the analyst's state, assignment and priority are kept). Priority comes from impact and urgency (High -> 2-High, Medium -> 3-Moderate, Low -> 4-Low with the default matrix). Optional settings: `CLOUDSITREP_SNOW_ASSIGNMENT_GROUP`, `CLOUDSITREP_SNOW_CALLER`, `CLOUDSITREP_SNOW_CATEGORY` and `CLOUDSITREP_SNOW_CLOSE_CODE` (default `Solution provided`).
- `... - Jira 1 - new issues.csv`, `... - Jira 2 - updates.csv` and `Jira - how to import.txt`. Every issue carries the labels `cloudsitrep` and its finding ID. Before each run, export your CloudSitrep issues from Jira (search `labels = cloudsitrep`, Export > CSV with all fields: the Labels column is needed) to `jira-issues.csv` in the output folder (or `--jira-issues FILE`). CloudSitrep then splits the findings: ones that already have an issue go to the **updates** file keyed on **Issue Key** (Jira's admin CSV import - External System Import - updates an existing issue when Issue Key is mapped), keeping the issue's current status and priority, moving fixed findings to Done and reopening ones that came back; only genuinely new findings go to the **new issues** file. Columns are named after Jira fields, so they map to themselves. Settings: `CLOUDSITREP_JIRA_ISSUE_TYPE` (Task), `CLOUDSITREP_JIRA_DONE_STATUS` (Done), `CLOUDSITREP_JIRA_REOPEN_STATUS` (To Do).

**Grouped under the report name.** Every ticket goes under one parent named after the report you pass with `-n`/`--name` (`<name> - AWS findings`; with no name, the account ID or "N accounts"): a Jira Epic, or a ServiceNow parent incident. The parent is identified by a `CSG-` ID made from the name, so each month's run uses the same parent. The Jira new-issues file starts with the epic row (or points at the epic already in your `jira-issues.csv`) and adds `Issue Id`, `Parent`, `Epic Name` and `Epic Link` columns; the ServiceNow CSV starts with the parent incident and adds a `cloudsitrep_parent` column, and the transform script links each incident to it (paste the new script after upgrading). Set `CLOUDSITREP_JIRA_EPIC=off` or `CLOUDSITREP_SNOW_PARENT=off` for the old format with no grouping. **This is not yet tested against a live Jira or ServiceNow. Pilot with a few rows first and report problems.**

Findings resolved since the last sitrep are exported as Resolved. Findings whose data couldn't be read this run are left out, so a throttled or denied region never closes a ticket.

## Other Operations Checks

| Category | Checks |
|---|---|
| Lifecycle | OS past or near end of support · Amazon MQ engine version no longer offered · MSK Kafka version DEPRECATED · SageMaker notebook on an AL1 / AL2 platform · EMR release past end of support · Lambda runtime deprecated or ending · database engine past standard support (RDS Extended Support charges) · EKS version past or near end of standard support · Beanstalk platform branch deprecated or retired · ElastiCache and OpenSearch versions past or near end of standard support · WorkSpace operating system past or near end of support |
| Reliability & backup | RDS backups off · no deletion protection · DynamoDB PITR off · EC2/RDS/EFS/DynamoDB not in AWS Backup · stale recovery points · certificates expired or expiring within 45 days · pending RDS maintenance and ElastiCache service updates · OpenSearch software update · KMS key scheduled for deletion · FSx automatic backups off · Redshift automated snapshots off · Network Firewall without delete protection |
| Security | Security groups open to the internet (SSH/RDP High) · public RDS, S3, Lambda URLs, OpenSearch, EKS endpoints · plain-HTTP load balancers · IMDSv1 allowed · IAM console users without MFA (admins High) · old or unused access keys · root without MFA or with keys · unencrypted EBS, RDS and S3 · WorkSpace root or user volume not encrypted · Amazon MQ broker publicly accessible · MSK cluster without TLS · SageMaker notebook with direct internet access · Redshift cluster unencrypted or publicly accessible · internet-facing ALB or REST API with no WAF web ACL · no IAM Access Analyzer in a region · active external-access findings · Macie off where S3 buckets exist · open high-severity Macie findings · Security Hub critical or high findings open · Transfer Family server using plaintext FTP or with a public endpoint · Secrets without automatic rotation · ECR repositories without scan on push |
| Monitoring | CloudTrail not logging a region · AWS Config not recording · GuardDuty off or holding high-severity findings · VPC without flow logs · Security Hub not enabled in a region or enabled with no standard · Client VPN endpoint without connection logging · Transfer Family server without logging · Global Accelerator flow logs off |
| Cost | Unattached EBS volumes · gp2 volumes · snapshots over a year old · unattached Elastic IPs · instances stopped over 30 days · **EC2 instance idle for 30 days (zombie)** (Medium, red) · **EC2 instance with low utilization (zombie)** (Low, yellow) · Reserved Instance or Savings Plan ending within 60 days · log group kept forever (1 GB+) · WorkSpace not connected for 60+ days · EMR cluster up 7+ days without auto-termination · SageMaker notebook InService 30+ days |
| Housekeeping | Health, capacity and tidy-up items that are not a security or compliance weakness, so they stay off the POA&M: load balancer with no healthy targets · unhealthy Auto Scaling group · EC2 scheduled events (retirement, reboot) · EC2 status checks failing · unhealthy Beanstalk environment · VPN tunnel down · Direct Connect down · Directory Service directory Impaired or Failed · WorkSpace in an error or unhealthy state · service quota 80%+ used · subnet running out of IP addresses · Route 53 Resolver endpoint with fewer than 2 IP addresses · CloudWatch alarms in ALARM · alarms with no actions · previous-generation instance types · Redshift DC1 node type · Auto Scaling group on a launch configuration · Secrets unread for 90 days · SQS queues without a dead-letter queue · unattached network interfaces · security groups nothing uses |

**Security status services** (group `ops`, one row per region unless noted): **Security Hub** (enabled or not, subscription date, auto-enable controls, standards with their status, and open CRITICAL and HIGH findings: `GetFindings` filtered to this account and region, RecordState ACTIVE, workflow NEW or NOTIFIED, counted 100 per page up to 300 per severity and shown as `300+`; passed controls are INFORMATIONAL, so the counts are real open problems from every integration, not only failed controls), **IAM Access Analyzer** (one row per analyzer with type, status and active finding count by resource type, up to 500 per analyzer; a *No analyzer* row where a region has no active account or organization analyzer), **Macie** (status, finding publishing frequency, classification job count, and not-suppressed findings by severity from `GetFindingStatistics`; not enabled is a row, Macie has no GovCloud endpoint so those regions are skipped), **WAF Web ACLs** (regional ACLs in every region and CloudFront-scope ACLs from us-east-1 in the commercial partition: default action, rule count, managed rule groups, and what each ACL protects from `ListResourcesForWebACL` and, for CloudFront, `ListDistributionsByWebACLId`) and **Network Firewalls** (VPC, subnets, policy name, status, endpoint sync, delete / subnet / policy change protection). A service that is off is shown as such, never as an error. New Operations Checks: *Security Hub not enabled in region* (Medium), *Security Hub enabled with no standards* (Low), *Security Hub critical or high findings open* (High), *No IAM Access Analyzer in region* (Low), *IAM Access Analyzer has active external-access findings* (High), *Macie not enabled where S3 buckets exist* (Low), *Macie high-severity findings open* (High), *Public-facing load balancer or API without a WAF web ACL* (Medium: internet-facing ALBs and non-private REST APIs; HTTP APIs cannot have a web ACL) and *Network Firewall without delete protection* (Low).

**Network and file-transfer services** (group `ops`): **Client VPN endpoints** (`ec2` `DescribeClientVpnEndpoints` and `DescribeClientVpnTargetNetworks`: status, client CIDR, VPC, associated subnets, security groups, split tunnel, transport and port, authentication types, connection logging, server certificate, session timeout), **Route 53 Resolver** endpoints (direction, status, VPC, IP addresses and the subnets they sit in) and forwarding rules (the built-in SYSTEM rules are left out; domain, targets, endpoint, share status and associated VPCs; query logging configurations and DNS Firewall are not collected), **Transfer Family** servers (`ListServers` and `DescribeServer`: protocols, endpoint type, VPC and subnets, identity provider, security policy, logging, certificate, user count from `DescribeServer`, so no `ListUsers` call) and **Global Accelerator** (standard and custom routing accelerators: static IPs, flow logs, listener ports and endpoint regions; a global collector that calls the only API endpoint, us-west-2, and is skipped without an error in GovCloud, where the service is not offered). Client VPN, Resolver and Transfer Family are available in both GovCloud regions. Client VPN and Resolver endpoints are drawn as small boxes in their subnets in the network diagram. New Operations Checks: *Client VPN endpoint without connection logging* (Medium), *Route 53 Resolver endpoint with fewer than 2 IP addresses* (Medium; Route 53 requires two when an endpoint is created), *Transfer Family server using plaintext FTP* (High), *Transfer Family server with a public endpoint* (Low, informational), *Transfer Family server without logging* (Low; neither a logging role nor a structured log group) and *Global Accelerator flow logs disabled* (Low). Transfer Family security policies are not judged by age: AWS publishes no deprecated-policy list.

Lambda runtime, ElastiCache and OpenSearch dates have no AWS API: they're bundled in `cloudsitrep/data/lambda_runtimes.csv` and `engine_support.csv` with the AWS page and check date for each row (override with `CLOUDSITREP_LAMBDA_RUNTIMES_CSV` / `CLOUDSITREP_ENGINE_SUPPORT_CSV`). RDS, Aurora and EKS dates come live from AWS (`DescribeDBMajorEngineVersions`, `DescribeClusterVersions`), Beanstalk from the platform branch lifecycle.

A check only reports on data that was actually read. If a call was denied in a region, that check is marked *Partly checked* and raises no findings from the missing data. Thresholds are constants at the top of `cloudsitrep/opschecks.py` and `cloudsitrep/patching.py`.

## Operating system detection and end of support

Each EC2 instance gets `OS`, `OSVersion`, `OSSupport`, `OSSource` and `SSMAgent` columns. Sources, best first: the SSM agent (the OS actually installed), the launch AMI name (the OS at launch), then the EC2 platform family. End-of-support dates come from `cloudsitrep/data/os_support.csv`, with the vendor page and check date for each row; point `CLOUDSITREP_OS_SUPPORT_CSV` at your own copy to update them.

## Cost

The **Cost** section (orange-brown tabs, after Patching, Lifecycle and Security & compliance) answers four questions:

| Sheet | What it shows |
|---|---|
| **Cost Dashboard** | Last month, this month so far, this month's and next month's forecast (AWS's 80% range), savings found per month, **next month if every recommendation is done** (with and without Savings Plans / Reserved Instances), savings by action, and the top services |
| **Savings Recommendations** | Every way to cut cost, one per resource, biggest first: right-size, delete or stop idle resources, move to Graviton, upgrade generation, gp2 -> gp3, release idle IPs, buy Savings Plans or RIs. Each row has the monthly saving, where the figure came from, effort, and the CLI command where there is one (shown, never run) |
| **Delete Candidates** | The subset to delete or release - unattached volumes, idle Elastic IPs, snapshots over a year old, load balancers with no targets, long-stopped instances, idle resources AWS found - with the saving and the command, snapshot or AMI first where it matters |
| Cost by Service, Cost Forecast, Cost Optimization Hub, Compute Optimizer | The raw figures as AWS reports them |
| **Zombie Instances** | Running instances with little or no use, at two levels, red and yellow (see below), with the CloudWatch figures behind each, owner tag and estimated monthly cost |

**Zombie instances.** Two levels, each worked out from CloudWatch (so it also runs in GovCloud and needs no Business or Enterprise Support plan):

| Level | Rule | Operations Check | What to do |
|---|---|---|---|
| **Red** | Running 30+ days, and on **every** one of the last 30 full UTC days with data the daily **peak** CPU stayed under 5% and network in plus out under 5 MB. At least 25 of the 30 days need data. | *EC2 instance idle for 30 days (zombie)*, Medium | Nobody is using it: stop it |
| **Yellow** | On **4 or more of the last 14** full UTC days (in any order) the daily **average** CPU was 10% or less **and** network was 5 MB or less: AWS Trusted Advisor's *Low utilization Amazon EC2 instances* check | *EC2 instance with low utilization (zombie)*, Low | Often idle: downsize it, schedule it off outside working hours, or stop it |

Red uses the daily peak so that a server whose only work is a short nightly job is not called idle. Every red instance also meets the yellow rule, so each instance is listed once, at its worst level, in the colour-filled *Level* column (red first). The sheet shows the figures behind both: *LowDays14*, *AvgCPUPct14d* and *AvgNetMBPerDay14d* for yellow; *IdleDays30*, *DaysWithData30*, *PeakCPUPct30d* and *MaxNetMBPerDay30d* for red. An instance needs 4 days since launch to be judged; one running 30+ days with fewer than 25 days of metrics that is not yellow is listed as *Not enough data* and is not a finding. Launch time restarts when an instance is stopped and started. Tag an instance `ZombieIgnore=true` (any case) to list it as *Exempt (tag)* instead of a finding. Disk operations are shown for context only (Nitro instances only) and never change the verdict. Every zombie gets a `aws ec2 stop-instances` fix command (stop only, never terminate), and the Briefing's Cost panel shows the count, how many are red and their cost. Only red ones give it a *Watch* status; yellow ones alone leave it *OK* and don't change the verdict, because two quiet weekends are enough to meet the yellow rule. Instances in use are not listed. The sheet is always there when the Cost group was scanned, even with no zombies: it then says how many running instances were checked. The estimated monthly cost is the on-demand list price from bundled tables built from AWS's Price List bulk files (`commercial_prices.json` for every commercial Region, `govcloud_prices.json` for GovCloud): shared tenancy, Linux, Windows, RHEL or SUSE. It is blank for Spot, dedicated tenancy, other licences (SQL Server, BYOL) and types the tables don't have. Reserved Instances and Savings Plans make the real cost lower. Cost of the check: CloudWatch bills $0.01 per 1,000 metrics requested, six per instance, so about $0.06 per 1,000 instances per region scanned. Needs `ec2:DescribeInstances` and `cloudwatch:GetMetricData`, both in the bundled policies.

Where the numbers come from, best first, each resource counted once:

1. **Cost Optimization Hub** - AWS's consolidated recommendations with estimated monthly savings (turn it on, free, under Billing and Cost Management).
2. **Compute Optimizer** - right-sizing and idle findings for EC2, Auto Scaling, EBS and Lambda (opt in, free; recommendations appear about a day later).
3. **CloudSitrep's own estimates** for what the scan found, priced from a small bundled list-price table (`cloudsitrep/data/prices.json`, us-east-1). These are labelled as estimates; snapshots are an upper bound because snapshot storage is incremental. In GovCloud us-gov-west-1, running previous-generation instances also get a same-size move to the current Nitro family, priced from `cloudsitrep/data/instance_prices.json` (on-demand list prices from Vantage, checked against AWS's Price List on 2026-12-17).

**Next month if every recommendation is done** = AWS's forecast for next month (for an account with no forecast yet, last month's actual cost) minus the monthly savings found. Savings Plans and Reserved Instances need a commitment, so they're shown as a separate, second figure.

**GovCloud:** Cost Explorer and Cost Optimization Hub are only offered in the commercial partition - GovCloud usage is billed to the associated commercial account. In GovCloud the Cost section shows Compute Optimizer's right-sizing (FIPS endpoint) and CloudSitrep's estimates, and says so; run `cloudsitrep -s cost` in the commercial billing account for the spend and forecast. Idle-resource recommendations aren't offered in GovCloud.

So that a GovCloud report still shows an order of magnitude, the Cost Dashboard, the HTML dashboard and the Briefing show an **estimated monthly run rate**: running EC2 instances (on-demand, shared tenancy, Linux / Windows / RHEL / SLES) and EBS volumes, at AWS's public list prices for us-gov-west-1 and us-gov-east-1 (`cloudsitrep/data/govcloud_prices.json`, from the AWS Price List bulk files; maintainers rebuild it with `python -I tools/govcloud_prices.py WORKDIR`). It says how many instances were priced and which types weren't, and it is labelled as an estimate: RDS and other services, Reserved Instances, Savings Plans and discounts aren't in it. The bill itself is in the commercial billing account. Commercial reports never show it.

**Notes:** Cost Explorer charges $0.01 per API request; a run makes three requests per account, more when answers come in pages. With `--fips` in a commercial account, Cost Explorer and the Hub are skipped (they have no FIPS endpoint, and FIPS mode never falls back). If Cost Explorer isn't enabled, or billing data is closed to IAM roles, the run says how to turn it on instead of failing. `-s cost` runs just this section.

## What it collects

| Group | Resource types |
|---|---|
| `core` | EC2 instances (OS and version, end-of-support status, SSM agent, installed software, IMDSv2, every IP address they hold now and the ones they held before: the `CurrentIps` and `LastKnownIps` columns and the **IP Address History** sheet), EC2 status checks and scheduled events, EC2 disk space (the **Disk Space** sheet: used and free space per disk, warning at 80% and critical at 90%; needs the CloudWatch agent on the instance sending disk metrics, read-only, about $0.01 per 1,000 metrics read; instances without the agent show as *No agent data*), EBS volumes and snapshots, VPCs, subnets, route tables, internet gateways, VPC peering connections, security group rules, load balancers (listeners, TLS policy, target health), RDS instances and clusters, RDS/Aurora engine support dates, S3 buckets |
| `ssm` | Systems Manager nodes: the **SSM Managed** and **SSM Not Managed** sheets (with likely cause and fix for each unmanaged instance) |
| `patching` | Patch compliance per instance, patch details, patch baselines, patch schedules (maintenance windows and associations), patch run results, maintenance window runs, Amazon Inspector coverage and findings, Inspector open-port (network reachability) findings, image age, EC2 Image Builder pipelines (enabled, schedule, last successful build) |
| `ops` | NAT gateways, VPC endpoints, Transit Gateways, Site-to-Site VPN, Direct Connect, Elastic IPs, network interfaces, Auto Scaling groups, ECS, ECR, DynamoDB, ElastiCache, EFS, FSx (Windows, ONTAP, OpenZFS, Lustre: capacity, throughput, backup retention), WorkSpaces (state, OS, bundle, running mode, encryption, last user connection), AppStream 2.0 fleets and image builders (platform and image age), Directory Service (Microsoft AD, AD Connector, Simple AD: stage, VPC, domain controllers), Amazon MQ brokers (engine version and whether AWS still offers it), MSK clusters (Kafka version and its ACTIVE / DEPRECATED status), EMR clusters (release, auto-termination), SageMaker notebook instances (platform identifier), Redshift clusters (encryption, public access, snapshots), SQS, SNS, Secrets Manager (names and rotation only, never values), KMS keys (customer-managed), CloudFront, API Gateway, AWS Backup plans and protected resources, CloudWatch alarms and log groups, pending maintenance (RDS, ElastiCache), service quotas with usage, CloudTrail / Config / GuardDuty / Inspector status per region, Security Hub (enabled, standards, open critical and high findings), IAM Access Analyzer (analyzers and active findings), Macie (status and open findings by severity), AWS WAF web ACLs (what each protects), Network Firewall (VPC, subnets, policy, protection), Client VPN endpoints (subnets, authentication, connection logging), Route 53 Resolver endpoints and forwarding rules, Transfer Family servers (protocols, endpoint type, security policy, logging), Global Accelerator (commercial partition: static IPs, flow logs, listeners, endpoint regions) |
| `iam` | Users (MFA, console access, key age and last use, admin flag), roles, customer-managed policies, account settings |
| `stack` | Elastic Beanstalk environments (health, platform lifecycle, managed updates), OpenSearch (including service software updates), EKS and Kubernetes version support dates, Lambda, Route 53, ACM certificates |
| `cost` | Spend by service, AWS forecast, Cost Optimization Hub, Compute Optimizer, Reserved Instances (EC2, RDS), Savings Plans and zombie instances (red: idle for 30 days; yellow: low use on 4 of the last 14 days) |

## History and changes since the last sitrep

Each run saves a small snapshot per account set in `<output>/.cloudsitrep-history/` (owner-only): finding keys, each instance's patch status, missing-patch first-seen dates and the key figures. The next run compares against it for the Briefing's "Last sitrep" column and the **Changes** sheet. Keep the same output folder between runs (in CloudShell, `~/cloudsitrep-output` persists). Delete the folder to start fresh; `--no-history` skips it.

**IP addresses.** A vulnerability scanner that reports only an IP address needs a way back to the instance. The EC2 Instances sheet has `CurrentIps` (every private, public, Elastic and IPv6 address the instance holds now) and `LastKnownIps` (addresses it held in earlier runs, with the date last seen). The **IP Address History** sheet lists every address ever seen on an instance, one row per address and instance, with its status (Current, Not current, Instance gone, or Not re-checked when that region couldn't be read) and the first and last date seen. AWS keeps no list of past addresses, so this comes from the history snapshots: it starts recording with the first run of this version, keeps one year, and needs the same output folder between runs (CloudShell's `~/cloudsitrep-output` persists). It needs no extra permission. With `--no-history` the sheet shows only the addresses of the current run.

## Several accounts

`--org` (from the management or a delegated administrator account) or `--accounts` scans each account by assuming a read-only role and writes one combined sitrep. Set it up once:

1. Deploy `policies/cloudsitrep-member-role.cfn.json` to every member account, for example as a CloudFormation StackSet, with `HubAccountId` = the account you run CloudSitrep from and `HubRoleName` = the role you run it as (default `CloudSitrepHub`; it needs at least three letters or digits in a row, so `*` alone is refused). It creates `CloudSitrepReadOnly` with the same read-only policy, and only hub-account roles that match `HubRoleName` can assume it: one role when you give the full name.
2. Add `policies/cloudsitrep-hub.json` to the hub role as an **inline** policy (the read-only actions plus `sts:AssumeRole` on that role name and `organizations:ListAccounts`). It is over the size of a managed policy; an inline role policy holds more.

An account whose role can't be assumed is listed in Scan Errors and the rest are still scanned. Regions are resolved per account, and a `--boundary` file with account IDs refuses any account not listed.

**No member role?** Scan each account on its own, then run `./run.sh combine a.zip b.zip ...` (Windows: `run.cmd combine ...`) on any machine with CloudSitrep. It builds one combined report from the scans' saved data and needs no AWS access. See [docs/HOW-TO.md](docs/HOW-TO.md#several-accounts-without-the-member-role-combine).

## Report markings

AWS GovCloud (US) holds unclassified workloads only, up to FedRAMP High and DoD Impact Level 5, so a GovCloud report is marked CUI, and a marking that names a classification level (CONFIDENTIAL, SECRET, TOP SECRET) is refused there. In a commercial account CUI is your organization's decision, based on what the information is, so it is never applied automatically there.

| Partition | Default marking |
|---|---|
| AWS commercial | `FOR INTERNAL USE ONLY`. The menu offers that or CUI |
| AWS GovCloud (US) | `CUI`, with `Controlled by: <organization>` from `--organization` (or the full indicator from `--cui-designation`). The menu doesn't ask. Classification levels are refused; another unclassified banner or `none` is accepted, with a reminder that GovCloud reports are CUI by default |
| CUI in commercial (your choice) | `--marking CUI` (or CUI in the menu's classification question), with an optional designation indicator from `--cui-designation` (or `Controlled by: <organization>` from `--organization`) |
| Other partitions (aws-iso, aws-iso-b, ...) | None: `--marking` is required, because only you know the correct classification banner |

The marking appears as a banner at the top of the Briefing, Summary, Operations Checks, Patch Dashboard, Changes and Scan Errors sheets, in the print header and footer of every sheet, in the file properties, as `marking` in the JSON, and as a `_<MARKING> - READ FIRST.txt` file in the CSV folder.

## Commercial, GovCloud and other partitions

- The same bundle, collectors and checks run everywhere. The partition comes from the caller ARN (`arn:aws:`, `arn:aws-us-gov:`, `arn:aws-iso:` ...), so GovCloud keys work even if your default region is a commercial one. Partitions without a built-in home region use the first region botocore knows for them.
- FIPS endpoints are chosen by the AWS SDK's endpoint rules, except where those name a host that doesn't exist: Redshift in GovCloud uses its documented FIPS endpoint, `redshift-fips.<region>.api.aws`. There's no fallback to non-FIPS endpoints: EC2 Image Builder, which has no FIPS endpoint in GovCloud, is skipped with a note (run with `--no-fips` to include it). The Summary sheet records which mode was used.
- Services not offered in a region or partition (such as CloudFront, Macie and Savings Plans in GovCloud, and Lambda function URLs) are skipped, not reported as errors.
- To check a GovCloud account end to end and report problems without sharing the report, see [docs/GOVCLOUD-CHECK.md](docs/GOVCLOUD-CHECK.md).

## Permissions

Everything is read-only. Attach `ReadOnlyAccess`, or use the least-privilege policy. As managed policies, create and attach both `policies/cloudsitrep-readonly-1.json` and `-2.json` (a managed policy holds 6,144 characters, so it comes in two). As an inline role policy, `policies/cloudsitrep-readonly.json` is the same list in one document. Regenerate them with `cloudsitrep policy` (`--part 1`, `--part 2`; `--hub` and `--member-role-template` print the multi-account pieces). It never grants secret values: there's no `GetSecretValue`, `GetParameter` or `Decrypt`, and `apigateway:GET` is limited to the API list resources. If a call is denied, the scan carries on, records it in the Scan Errors workbook and reports itself as Partial.

## No internet: VPC endpoints only

CloudSitrep calls nothing but the AWS APIs (except Check for updates, and only when you start it), so it runs on a network with no internet when the VPC has
interface endpoints (private DNS on) for the services it reads. `cloudsitrep preflight` (or `./run.sh preflight`,
`run.cmd preflight`) tests every endpoint the chosen regions and services need and lists the VPC endpoints to
create, such as `com.amazonaws.us-east-1.ssm`. During a scan, each AWS host gets one quick connection test (a busy DNS resolver is retried, never
taken for "no route"; `CLOUDSITREP_PROBE=off` skips the test); a host with no route fails at once instead of
retrying for minutes, a region with no route at all is listed
separately (like a region denied by an SCP), and a single unreachable service is reported with the endpoint
to create. Custom endpoint URLs (`AWS_ENDPOINT_URL_<SERVICE>`, `endpoint_url` in `~/.aws/config`) and
`HTTPS_PROXY` are honored; custom endpoints must be `https`. Details: [docs/PORTABLE.md](docs/PORTABLE.md).

## Export just what you need (drill-down)

`cloudsitrep export` (or menu choice **6. Export / drill-down**) writes only the sheets you pick (the menu lists the sheets that have rows in the last scan with their row counts; type numbers or words such as `ec2` or `iam users` to pick, or `m` to show every sheet, including those the last scan didn't cover, which can be scanned just then; it ends with a review of the rows kept per sheet and the command line before anything is written; type `b` at any menu question to go back one step), filtered, as a small Excel workbook (one sheet per choice, with the report's marking, a title of "<friendly name> - <sheet>" and the account number above the columns; sheets with an OS column carry an `OSEndOfLife` date) or CSV files. No Briefing, history, tickets or zip.

```bash
cloudsitrep export -s ec2_instances --where State=stopped           # stopped EC2 instances, nothing else
cloudsitrep export -s ec2_instances,rds_instances --state stopped   # same, on every sheet that has a run state
cloudsitrep export -s ec2_instances,ebs_volumes --where ec2_instances.State=stopped --where ebs_volumes.State=available
cloudsitrep export -s operations_checks --where Severity=High --columns Severity,Check,Resource,Due
cloudsitrep export -s ec2_instances --where "LaunchTime<2025-01-01"   # launched before 2025
cloudsitrep export -s missing_patches --where "DaysMissing>30"      # missing more than 30 days
cloudsitrep export -s ip_history --where IpAddress=10.0.12.34   # which instance had this IP
cloudsitrep export -s rds_instances --scan -r us                    # scan just RDS now, then export
cloudsitrep export --list                                           # every sheet (incl. os_summary, software_summary, fix_commands), with row counts from the last scan
```

- **Where the data comes from:** every scan saves its sheets for this (`<output>/.cloudsitrep-data`, owner-only, the newest 10 kept; `CLOUDSITREP_SNAPSHOTS=N`, or `off`). Export uses the newest saved scan that has the sheets, or `--from FILE`. `--scan` instead scans only what those sheets need (EC2 Instances needs one API area; Operations Checks needs everything) and saves that too, so you can export it again with another filter.
- **Sheets:** any resource type (`-s` takes keys, group names or titles: `ec2_instances`, `stack`, `"EBS Volumes"`) and the report sheets built from several: `fix_first`, `operations_checks`, `patch_compliance`, `missing_patches`, `patch_coverage`, `ssm_managed_nodes`, `ssm_not_managed`, `end_of_support`, `ip_history`, `savings_recommendations`, `delete_candidates`.
- **Filters:** `--where COLUMN=VALUE[,VALUE]` (any of the values), `COLUMN!=VALUE` (leave out), `COLUMN~TEXT` (contains), `SHEET.COLUMN=VALUE` for one sheet only. Repeat `--where` to combine them. Matching ignores case. **Dates and numbers:** `<`, `>`, `<=`, `>=` with an ISO date (`LaunchTime<2025-01-01`: before that day, UTC), a number of days with a `d` (`LaunchTime>30d`: more than 30 days ago; `LaunchTime<30d`: within the last 30 days) or a plain number for number columns (`DaysMissing>30`). Rows with an empty or unreadable date are left out. Quote these in a shell (`<` and `>` are redirects). The menu takes the same filters at its column prompt. A column no chosen sheet has is an error, so a typo never exports everything.
- **Running or stopped:** `--state running|stopped` keeps only those rows on every chosen sheet that has a run state: EC2 Instances, EC2 Health and Events, RDS DB Instances, RDS / Aurora Clusters (`Status`; `available` counts as running), and the patching/SSM sheets that carry the instance state (SSM Managed, SSM Not Managed, Patch Compliance, Patch Coverage). Running = running, pending, starting, available, rebooting; stopped = stopped, stopping; other states (terminated, shutting-down) show only under All. It is an error if no chosen sheet has one.
- **The menu** lists the sheets with rows and their counts (search by word, `m` shows all), then for each sheet that has a run state asks first `1. All / 2. Running only / 3. Stopped only` (with counts; `--where` in the printed command line). Then it offers the columns with a short list of values (State, Region, Severity, Engine...) with each value's count, so you pick `stopped (3)` rather than type it (ids and names that differ on every row are left out), and accepts typed rules such as `Name~web` or `LaunchTime>30d`; `u` undoes the last filter. Each screen has an example. Before writing it shows the review and the same export as a command line, and asks `Export now?`.
- Exports go to `<output>/exports/<name> - Export - <sheet> - <filter> - <date time>.xlsx`, owner-only.

## What 1.0 means

From version 1.0, these stay the same for every 1.x release, so scripts, schedules and saved reports keep working. A change that would break one of them waits for 2.0 and is announced in the CHANGELOG first.

- **Commands and options**: every `cloudsitrep` / `./run.sh` / `run.cmd` command and flag, the menu's numbered choices, and the exit codes. New ones may be added.
- **Sheet names, and the columns `export --where` and `--columns` work on.** Columns and sheets may be added; none is renamed or removed.
- **Scan data**: only report zips made by 0.36.0 or later can be combined, and every 1.x release can combine them.
- **Permissions**: the tool never needs a write action. A new check may need a new read-only action; until your policy has it, that check shows as not checked and the rest of the report is unchanged.
- **Platforms**: Linux (including AWS CloudShell) and Windows, with Python 3.10 or newer. The Python minimum only rises when the AWS SDK requires it, and the CHANGELOG says so first.

Not covered, and free to improve in any 1.x release: the report's layout and wording, the HTML report, cost estimates and their price tables, fix-command text, the diagnostics output, and the **Jira and ServiceNow import files**. Those import files are experimental: they haven't been tested against a live Jira or ServiceNow yet, so their columns may change.

## Releases, signatures and DoD approval

CloudSitrep doesn't hold a DoD-wide approval of its own; it's approved for use within your system's authorization. To make that quick:

- Every GitHub Release is built by `.github/workflows/release.yml`: tests, bundle, CycloneDX SBOM, a `pip-audit` vulnerability report and a `DIGESTS.txt`. The zip, the SBOM and `DIGESTS.txt` are **signed with Sigstore** (keyless, tied to the release workflow); the vulnerability report isn't. Verify with `python -m sigstore verify github ...` as shown in the workflow file.
- `docs/ASD-STIG-SELF-ASSESSMENT.md` maps the tool to the Application Security and Development STIG topics, with evidence, ready to transfer into the official checklist.
- Three declared runtime dependencies (boto3, openpyxl, and urllib3, used through boto3). CI fails if another third-party import appears, if the IAM policy files drift from the code, or if bandit, shellcheck or pip-audit find a problem.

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

**Scope.** A new collector has to pass one test: does the data produce a finding, or a decision someone has to act on? If it only adds one more list of resources that nobody will do anything with, leave it out. A smaller report that people read beats a complete one that they skim.

## Reporting a problem

Simulated AWS in the tests doesn't behave exactly like real accounts, so real scans find problems the tests can't. If a scan is *Partial* or something looks wrong, run `./run.sh diagnostics` and include its output in a [GitHub issue](https://github.com/adamwzl/cloudsitrep/issues/new). It lists each failed call's error code, API and Region, and leaves out account IDs, ARNs, resource names and AWS error messages, so it can be shared from accounts whose reports can't. Read it before you send it. Never attach a report.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

The tests run against [moto](https://github.com/getmoto/moto) and botocore stubs, so no AWS account is needed.

> Reports contain account data. `.gitignore` excludes `output/` and report files, so don't commit them.

## Name

CloudSitrep was called CloudCensus before 0.6.0. The `cloudcensus` command and `CLOUDCENSUS_*` settings still work for now; `sitrep` is a short alias for `cloudsitrep`.
