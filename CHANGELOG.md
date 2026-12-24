# Changelog

All notable changes to CloudSitrep (named CloudCensus before 0.6.0). Dates are US Eastern. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

Builds delivered between 0.1.0 and 0.2.0 still reported version 0.1.0; they are grouped here as 0.1.1.

## [0.36.2] - 2026-12-24

Fixes from a third outside review. No new permissions.

### Fixed

- **Combining an older scan no longer closes newer findings.** With `combine --history`, a scan older than the saved history for its account now closes nothing, opens nothing as new and changes no saved status or patch date. Scan Errors notes it.
- **A scan of fewer regions keeps the saved patch status** of servers in the regions it didn't read. It used to drop them, so a later change of status went unreported.
- **Combined reports judge maintenance windows at each account's own scan time.** A window that had already ended could count as a schedule that installs patches.
- **Combined costs are added up only for the same month and currency.** Otherwise the Cost Dashboard and the HTML report list each account and say why there is no total. The figure and its month used to depend on the order of the files.
- **"Missing critical or security patches" counts patches that are really missing or failed**, from Patch Details. AWS's own totals also include patches waiting for a reboot. Where Patch Details weren't read, the report says "non-compliant" or "up to" instead of "missing".
- **An idle (Red) server needs proof on every metric.** High CPU or network on any day now rules it out even when another metric is missing that day.
- **`-r` also limits S3 bucket details and Cost Optimization Hub recommendations** to the regions you chose. Recommendations with no region (Savings Plans, Reserved Instances) stay.
- **Public S3 buckets in a no-cost scan** are listed as Medium, "not confirmed", because the account-wide Block Public Access setting costs money to read. The same applies when the role may not read it.
- **Exports no longer say "nothing found" for data that wasn't scanned**, for example Missing Patches from a scan without Patch Details.
- **More scans that missed data are now Partial, not Complete:** a service that answers with a code that can also mean bad credentials, a region AWS lists but the SDK doesn't know, and an empty region list.
- **Services AWS doesn't offer, or that FIPS mode skips, show as not checked**, not as zero.
- **A combined report of FIPS and non-FIPS scans says "mixed"** on the Briefing and in the HTML report too.
- **The same instance ID in two regions** is kept apart in patching, schedules, SSM, disks, software, costs and tickets.
- **Damaged saved data is refused with its sheet, row and column** instead of failing later in the report. A damaged resume file only reruns its own task, and a history file with nothing but a version in it is set aside as damaged.
- **The docs now say that a `HubRoleName` pattern trusts every matching role**, not one role.

### Changed

- A scan with `-r` that was interrupted on an earlier version starts over instead of resuming.

## [0.36.1] - 2026-12-23

### Fixed

- **Updating on Windows from inside the CloudSitrep folder** now stops before downloading and prints the commands to run from the folder above. Windows can't replace a folder that is open, so it used to download everything and then fail at the last step. The "Start again" line now works in PowerShell too.
- **`run.cmd update`** no longer ends with a stray "is not recognized" line and a wrong exit code after a successful update. This takes effect when updating from 0.36.0 or later.
- **Findings no longer count as fixed because OpenSearch, EKS or load balancers couldn't be read.** *Publicly reachable data or endpoint* didn't list those three as data it needs, so a denied read marked their old findings resolved and closed their tickets. It and *Resource not protected by AWS Backup* now say when they are only partly checked.
- **Aurora and RDS clusters are now checked for AWS Backup.** They were skipped without a word, so expect new Medium findings for clusters with no recovery point.
- **Regions blocked by your organization, or with no network route, are recognized in a full scan** and listed separately instead of making it Partial. One collector (Service Quotas) reports its failures differently and hid them.
- **A refused sign-in token is an error.** When AWS answers "The security token included in the request is invalid" for some services, the scan is now Partial, not Complete.
- **Public S3 buckets:** a public ACL or bucket policy that Block Public Access cancels, on the bucket or for the whole account, is no longer reported as public.
- **GuardDuty and Macie counts** in an administrator account cover that account only, not its members.
- **Cost Optimization Hub** is always read from us-east-1, its only endpoint, whatever your default region.
- **Inspector and patch run lists cut off at their cap** now mark the checks that use them as partly checked.
- **EKS clusters stay on End of Support**, as Unknown, when AWS returns no version support dates.
- **Scan Errors** has an Account column.

### Changed

- **One new read-only permission, `s3:GetAccountPublicAccessBlock`** (189 actions). It is used only when a bucket has a public ACL or policy that its own settings don't cancel. AWS's `SecurityAudit` policy already includes it; if you use the policy files in `policies/`, update your role. Without it the bucket is still reported as public and the scan lists the missing permission. A no-cost scan doesn't make this request.

## [0.36.0] - 2026-12-22

### Added

- **NO COST or FULL (COST) scan.** The menu now says what AWS charges for, what the no-cost scan leaves out and roughly what a full scan costs, then asks. On the command line use `--no-cost`. A no-cost scan can't send a request to a service AWS charges for: every AWS client refuses it first. S3 bucket checks stay in both (about $0.0003 for 100 buckets). What was left out is listed as not checked, never as OK, and never counts as fixed.

### Security

- **Release pipeline:** the vulnerability report made by the separate audit job can no longer replace the files being signed. It is fetched after signing, into its own folder, and only that one file is used. The published 0.35.0 zip was compared with its source tag and the pinned PyPI packages and matches.
- **Integrity check:** any file added inside the program folders (`cloudsitrep/`, `vendor*/`, `policies/`, `docs/`) now stops the portable zip from running (exit 5), not only added code. An added AWS SDK data file could redirect requests without being noticed. Files you save at the top of the folder are still fine.
- **"Same command" line on Windows:** it is shown only when every value is safe to paste into both cmd.exe and PowerShell; otherwise the menu says why. Filters using `~`, `<`, `>` or `!=` therefore show no command line on Windows.
- **`combine`** refuses a file holding rows for an account it doesn't cover, resource IDs that aren't shaped like AWS's, or far more values than a real scan. It also checks that the file's accounts, dates and record of what was read agree.
- **Custom AWS endpoints must be `https`**; anything else is refused.
- **`update` and `tools/from-git.sh` delete nothing until the new copy is in place**, and remove an earlier `cloudsitrep.old` only if it is an unchanged CloudSitrep bundle. When git can't compare versions, `update` says so instead of "up to date".
- **`HubRoleName`** in the member-role template needs at least three letters or digits in a row, so `*` alone can no longer trust every role in the hub account.
- Log, history and settings files are set to owner-only on Linux even when they already existed.
- **Fix commands:** a value starting with `-` is never put in a command, where it would be read as an option.
- **`update`** on Windows never runs `git` or `bash` from the current folder, and a git update takes exactly the commits it showed you.
- **SECURITY.md** lists more of the sensitive fields the scan role can read (VPN pre-shared keys, Direct Connect keys, CloudFront origin headers and others; none is kept), and the action count is now checked by a test.

### Fixed

From an outside review of 0.35.0 (77 findings, each checked against the code). Some counts and severities change on the first scan with this version.

- **Unread data no longer looks clean.** Every scan now records what it read, for each account, region and resource type. Data that could not be read is never reported as fixed, unmanaged, unscheduled or in order, and an export says when a sheet was not fully read. Briefing figures show "at least N" or "not checked" instead of 0 or OK, and a report with such gaps says *Not fully checked* instead of *On track*. Bucket settings that could not be read make the scan Partial.
- **Fix commands:** instance resizes stop at the first failed step; deletes and terminations that need a snapshot first are commented out as a second step; RDS backup changes wait for the maintenance window; instances in an Auto Scaling group or Beanstalk environment get no stop or resize command; load balancers with no targets are listed to check, never to delete.
- **Patching:** reboot-pending and rejected patches are no longer counted as missing; schedules that will not run again cover nothing; servers from two accounts are no longer mixed up; a server removed since its last patch report is dropped.
- **Security checks:** a port range that includes SSH or RDP is High; a security group rule for ICMP is not treated as an admin port; a CloudTrail or Inspector status that could not be read is Unknown, not off.
- **Cost:** forecasts are added up per account; the same saving is no longer counted twice; stopped-instance savings count only the disks that termination deletes.
- **Multi-account scans:** `--org` never falls back to scanning only your own account; `--accounts` scans exactly the accounts listed; member-account scans stop before their one-hour session ends.
- **Tickets (experimental):** each batch lists its own findings, dates and severity; a Jira export needs its Labels column; the last resolved finding still reaches the files.
- **Findings:** several conditions on one resource under the same check are now one finding, so counts can drop. Finding IDs change once with this version (they now include the resource type); first-seen dates carry over. Due dates for known-exploited CVEs use every CVE on the resource, not only those shown.
- **Missing permissions:** only an action AWS names, or that the failed call identifies, is reported as missing.
- **History:** a damaged history file is kept under a new name and reported, not overwritten; ages use each account's own scan day.
- A malformed patch schedule, Jira `Issue id`, history file or scan file no longer hangs or crashes a run.
- A network diagram too large to draw is left out of the workbook with a note, instead of using up memory; the draw.io file and the HTML report still have it.

### Changed

- **The portable zip uses its bundled AWS SDK by default**, so what runs is what was checked and signed. `CLOUDSITREP_BUNDLED_BOTO3=0` uses the boto3 installed for Python instead. `verify` prints which one a run would use, and the audit log records it. On a network that inspects HTTPS, set `AWS_CA_BUNDLE`.
- **`combine` needs zips made by this version or later.** Scan each account again; older zips are refused with a message saying so. Your scan history carries over.
- **The read-only policy comes in two parts** (`cloudsitrep-readonly-1.json` and `-2.json`, or `policy --part 1|2`), because one managed policy can't hold it. The single file still works as an inline role policy. The permissions are the same 188 actions.
- **Before updating from 0.35.0 with `update`:** move anything you want to keep out of `cloudsitrep.old`. The 0.35.0 updater deletes that folder.
- **Price tables refreshed (as of 2026-12-21)** from AWS's Price List bulk API: 82 new commercial instance types and the new G7 types in GovCloud (US-West); no existing price changed. The hand-kept US East storage, snapshot, public IPv4 and load balancer prices, and the old-generation GovCloud prices, were all checked against AWS's Price List and still match.
- **The git quick start is four lines:** `git clone https://github.com/adamwzl/cloudsitrep.git`, `cd cloudsitrep`, `pip install .`, `cloudsitrep`. The clone now lives in `~/cloudsitrep` (no more `~/cloudsitrep-src`), so `tools/from-git.sh` builds its bundle into `~/cloudsitrep-bundle` by default (pass a folder to choose another), and `tools/govcloud-check.sh` uses the same. An existing build in `~/cloudsitrep` keeps working and updates itself as before. The release zip still unpacks to a `cloudsitrep` folder: if the clone is already there, unzip it somewhere else.
- **README: "What 1.0 means"**, the compatibility promise for 1.x: what stays the same (commands and options, sheet names and filterable columns, combinable scan data, read-only permissions, platforms) and what may still change (layout, estimates, fix-command text, and the experimental Jira and ServiceNow import files).

## [0.35.0] - 2026-12-21

### Security

From a security review of 0.34.0 (no finding lets a scan change anything in AWS).

- **A resource name can no longer blow up the HTML report.** A VPC or subnet named `{{DATA}}` copied the whole report into every row of the network diagram's "Not drawn" table (a regression in 0.33.0; a test made a 1.6 GB file). The page is now filled in one pass, so text from AWS is never read as a placeholder, and diagram names are cleaned.
- **Fix commands are marked as bash-only.** They are quoted for bash (CloudShell, Linux); pasted into PowerShell or cmd.exe, a crafted name could break out of the quotes. The Fix Commands sheet and the .txt now say so, and a command holding a name with unusual characters is shown commented out (`# check first: ...`) so it can't be pasted by mistake. The bash fix scripts are unchanged.
- **`combine` checks more of what it reads.** Instance, volume, snapshot and Elastic IP IDs and Regions must look like AWS's, or the file is refused. Lone surrogates, C1 control characters and text-direction controls are removed. The size limit is 256 MiB (was 1 GiB). CSV header cells are made safe like the values. A marking taken from the input files is checked like `--marking` is.
- **The portable zip's integrity check covers `.pyw` files**, which Python on Windows imports like `.py`; the list now comes from Python itself.
- **Code in the folder you run from is never imported:** `python3 -m cloudsitrep`, the git build (`tools/from-git.sh`) and `update`'s rebuild no longer pick up a `boto3.py` or `pip/` lying there. The launcher puts the user site-packages after the standard library.
- **The release workflow runs pip-audit in its own read-only job**, not in the job that signs and uploads the release.
- Jira ticket text escapes Jira markup, so a resource name can't become a link or an image; a Jira export is matched on Labels (or the Summary), never on free text. Excel print headers show an `&` in the marking literally. Cells longer than Excel's 32,767-character limit are cut with a marker.

### Added

- **Tickets are grouped under the report name.** The Jira new-issues file starts with an epic named "<report name> - AWS findings" (the name from `-n`), and every new finding is its child; later runs find that epic in your Jira export and attach new findings to it. The ServiceNow file starts with a parent incident of the same name, and the transform script links each finding's incident to it (Parent Incident). Turn either off with `CLOUDSITREP_JIRA_EPIC=off` or `CLOUDSITREP_SNOW_PARENT=off`. **Not yet tested against a live Jira or ServiceNow: pilot with a few rows first; it may have bugs.** Re-paste the ServiceNow transform script after updating.

### Removed

- **Python 3.9 is no longer supported; CloudSitrep needs Python 3.10 or newer.** New AWS SDK releases need 3.10, and the Python 3.9 build had to carry urllib3 1.26.20 with seven accepted advisories; that copy and the separate 3.9 vulnerability report are gone (a release now has 7 files). AWS CloudShell, GovCloud included, has Python 3.13. On a machine with only 3.9 (RHEL 9, older Amazon Linux), `run.sh` says to run `sudo dnf install -y python3.11`. `update` run from 0.34.0 or older on Python 3.9 changes nothing: it reports that the new copy "failed its integrity check" (the old updater can't tell why) and ends with that `dnf` command; install Python 3.11, then run `update` again.
- The bundled AWS SDK moves to boto3/botocore 1.45.3 and urllib3 2.8.1.

### Changed

- The quick start and SECURITY.md say plainly that the git and pip install paths don't have the release zip's checks, and how to pin a release with `git clone --branch`. SECURITY.md lists three more Systems Manager reads the read-only role allows (CloudSitrep doesn't keep their contents). Schedules should call `./run.sh scan` explicitly.

## [0.34.0] - 2026-12-21

### Changed

- **`./run.sh` (and `run.cmd`) with no arguments now opens the menu.** It used to start a full scan straight away, which surprised people who expected the menu. `./run.sh scan` is the full scan with no questions, and options (`./run.sh -s patching`) still scan as before. Run with no terminal, as in cron or a scheduled task, a bare `./run.sh` still does a full scan, so existing schedules keep working.
- **The quick start leads with git in CloudShell** (`git clone`, `pip install --user .`, then `cloudsitrep`), lists every menu choice and the main commands, and gives the portable release zip second, as the build to use in production. The README wrongly said a bare `./run.sh` opened the menu; it now does.

### Fixed

- **A large environment's HTML report no longer crashes the browser.** Each Region's network diagram was one picture with no height limit (about 96,000 pixels tall for 30 VPCs), and the report drew it twice, once as soon as it opened. Firefox on Linux crashed on it. A Region too tall for one picture is now split into parts ("part 1 of 4") of at most 12,000 pixels each, in the HTML report, the Network Diagram sheet and the .drawio file; a peering between VPCs in different parts is named as a note. The HTML report now draws the diagrams only when you open the Network diagram view, once.

## [0.33.0] - 2026-12-21

### Changed

- **The network diagram lists what it could not draw.** A subnet shows up to 8 resources and an Availability Zone up to 12 subnets; the rest used to be only a "+43 more" box, so a printed report never named them. Each diagram now has a "Not drawn on the diagram" table under it (VPC, AZ, subnet, resource, type, state, detail) on the Network Diagram sheet and in the HTML report, the "+N" boxes say "(listed below)" and name the hidden items on hover, and the diagram's footer gives the count.

### Fixed

- **`update` works behind HTTPS inspection with Python 3.13 or newer.** Python 3.13 made the default certificate check stricter, and it rejects the certificate authority many company proxies and antivirus web shields install (*"Basic Constraints of CA cert not marked critical"*), even though Windows trusts it. `update` now clears only that extra rule, as Python 3.12 and the AWS library already do: the certificate chain must still end in a trusted root and match the host name, and every file is still checked against its SHA-256 and the release's immutable flag. A certificate failure now also says how to trust an inspecting proxy's certificate authority.

## [0.32.0] - 2026-12-21

### Security

- **`combine` now checks the scan data it is given.** A report zip someone sends you is no longer trusted as it is: the partition and every account ID must have the right shape, the data may not expand past a size limit, and control characters are removed from every text value. Before, a tampered zip could put shell commands into the generated fix script, which ran even in preview, and into the copy-paste cost commands, or make the history save write outside its folder. `diagnostics --from` and `export --from` get the same checks.
- **Every value in a generated command is quoted.** Resource IDs, names, Regions and ARNs in the fix script, the cost and right-sizing commands and the suggested actions are shell-quoted, and the fix-script preview prints IDs so a line break in a name cannot fake extra lines. File names for history and saved scans are built from letters, digits and `-` only. The ServiceNow and Jira files and the fix commands text file neutralise every data column.
- **A control character in AWS data no longer stops the report.** One such character (for example in an SSM inventory software name) used to abort the workbook; it is now dropped from the text.
- **`run.cmd` no longer runs a program planted in the current folder.** Windows looked there for `python.exe` and `py.exe` before anything was checked.
- **Compiled Python files next to the sources are never loaded.** A planted `.pyc` could run in place of a checked source file and get past `verify`. `verify` now notes any it finds.
- **The release workflow runs tests without the write token** and passes the tag as data.
- **`update` installs only releases GitHub marks immutable.** Published files and the tag of an immutable release can never be replaced, so the zip and its `DIGESTS.txt` can't both be swapped by someone who gained write access to the repository. A release without the flag is refused before anything is downloaded, with the `gh release verify` command to check it by hand. The release workflow now builds from a pushed version tag into a draft, and a person publishes it. The manual steps printed when GitHub can't be reached, and the success message, now name `gh release verify-asset`. Releases made before this change are not immutable: a copy older than this version still installs the next release without checking the flag, so update it with this version's updater or the manual steps.
- **The bundled packages are pinned by hash and fetched only from PyPI.** `tools/requirements/*.txt` hold each package's SHA-256, `make_bundle.py` runs pip with `--require-hashes`, the PyPI index named explicitly, and ignores `PIP_*` variables (an extra index can't supply a package), and Dependabot proposes new versions with their hashes.
- **The update's staging folder can't be redirected.** It is now a fresh folder with an unpredictable name made by the updater, not a fixed name another user could pre-create as a link; a link where a folder is expected is removed, never followed.
- **`verify` also fails on symlinks and an unlisted `build-info.json`.** A link inside the bundle could bring in code that was never hashed, and `build-info.json` decides what `update` does, so it must be listed in `SHA256SUMS` like the code.
- **The offline update guide compares against a digest written down on the connected side,** not against `DIGESTS.txt`, which travels on the same media as the zip. It also gives `gh release verify-asset` as the simpler check.
- **The member role trusts only the hub role, not the whole hub account.** The trust policy now has an `aws:PrincipalArn` condition. A new template parameter `HubRoleName` (default `CloudSitrepHub`) names the role that runs CloudSitrep; when you redeploy the stack, set it to your role's name. An IAM user is no longer accepted as the hub identity.
- **SECURITY.md says what the read-only role can read beyond the report** (Lambda environment variables, launch template and launch configuration user data, Elastic Beanstalk environment properties) and describes release integrity.

### Added

- **Sample report on the website and README.** A full HTML report and Excel workbook for a fictional organization, plus screenshots, at https://adamwzl.github.io/cloudsitrep/ (section *See a sample report*). `tools/make_sample.py OUTDIR` builds them with the real report writer from invented data in a mocked AWS (moto, from the dev extra); it never reaches real AWS, and a test checks the output stays unbranded and fictional.

### Changed

- **Open Ports (Inspector) always has a sheet, and says why it is empty.** It used to be left out when Inspector returned nothing, with no reason given. Now the sheet stays and names the Regions where Inspector EC2 scanning is off (open-port findings exist only for EC2, so an account where Inspector scans only container images has none) or where Inspector is not activated, and points to the Security Group Rules sheet's `OpenToWorld` column meanwhile.

## [0.31.2] - 2026-12-18

### Added

- **Disk space on the Briefing, Summary and HTML report.** The Briefing has a new **Disk space** panel: *EC2 disks 90% or more full* (status *Act*, so the verdict becomes *Needs action*) and *EC2 disks 80% to 90% full* (*Watch*), each saying how many instances they are on and how many running instances have no disk data (no CloudWatch agent), so a clean result isn't mistaken for full coverage. Disks 90% or more full also get a sentence in the verdict. The Summary has a **Disk space** line and lists the two new status rules; the HTML report has a tile and a bottom-line mention.

## [0.31.1] - 2026-12-18

### Added

- **Free GiB and Total GiB estimated from EBS when the agent doesn't send them.** SSM Quick Setup's basic CloudWatch agent configuration sends only the percentage used. The Disk Space sheet now fills Total GiB with the EBS volume size and Free GiB with size × free %, and a new `GiBSource` column says *Measured (CloudWatch agent)* or *Estimate (EBS volume vol-… size, N GiB)*. Estimates read slightly high, because the file system is a little smaller than the volume. A disk is matched only when the match is certain: the root disk (`/` or `C:`) to the root volume, and otherwise only when one other disk and one other volume remain. The Why text and the EC2 Instances `Disks` column mark estimates with `~` and "(estimate)". Uses `ec2:DescribeVolumes`, already in the scan policies and in AWS's managed read-only policies.
- **Disk space on the EC2 Instances sheet.** Three new columns, `DiskStatus` (the worst of the instance's disks: Critical, Warning, OK, No agent data, or Not checked), `DiskUsedMaxPct` (its fullest disk) and `Disks` (each disk with its used percentage and free GiB, fullest first), joined from the Disk Space sheet when the scan read it. They work in exports and combined reports too: `./run.sh export -s ec2_instances --where DiskStatus=Critical`.

### Changed

- An export that scans EC2 Instances (menu 6, or `export -s ec2_instances --scan`) now also reads Disk Space, so the disk columns are filled.

## [0.31.0] - 2026-12-18

### Added

- **Disk Space sheet (EC2 only).** New `disk_space` collector (Core group, Compute section): used and free space per disk on running EC2 instances, read from the metrics the CloudWatch agent sends (`CWAgent` namespace; `CLOUDSITREP_CWAGENT_NAMESPACE` changes it). Status is *Warning* at 80% used and *Critical* at 90%; instances with no disk metrics are listed as *No agent data* (or *Not checked* when the scan may not call `cloudwatch:ListMetrics`). SSM Quick Setup's basic agent configuration is enough; it sends only the used percentage, so Free GiB and Total GiB stay blank. A new Operations Check, *EC2 disk 90% or more full*, lists the critical disks. Read-only, works in GovCloud, costs about $0.01 per 1,000 metrics read. The scan policies now include `cloudwatch:ListMetrics`.

## [0.30.0] - 2026-12-18

### Added

- **`combine` command.** `./run.sh combine a.zip b.zip ...` builds one report from separate single-account scans, with no AWS access, for people who can't create the member role. Every scan now saves its raw data as `<report name> - Scan Data.json.gz`, in a new `Data` folder of the zip (`CLOUDSITREP_SCANDATA=off` turns it off). The combined report has the same form as an `--accounts` run, the combined data is saved for `export` (so `export -s ec2_instances` lists every account), and a combined zip can be combined again. It refuses scans of different partitions, the same account twice, and different markings unless `--marking` is given. Zips from earlier versions have no scan data and need a new scan. The menu has the same as choice 8, **Combine scans**: it lists the scans in the output folder (newest of each account preselected), combines the ones you pick, and then offers a drill-down across every account. Every report zip also has a **Combine All Reports** folder with a step-by-step guide to combining zips on a Windows or Linux workstation, with no administrator rights.

### Changed

- **One Asset Type for EC2 instances on the POA&M.** Findings from Inspector, Config and Security Hub named EC2 instances differently (`AWS_EC2_INSTANCE`, `AWS::EC2::Instance`, `AwsEc2Instance`); the POA&M now calls them all `EC2 Instance`, so `./run.sh export -s poam --where "Asset Type=EC2 Instance"` (or the menu's Export / drill-down) gives the whole POA&M for EC2 instances.

## [0.29.0] - 2026-12-18

### Added

- **`diagnostics` command.** `./run.sh diagnostics` prints what went wrong in the last scan, from its saved scan data and without calling AWS: one line per failed call with its collector, API, AWS error code and regions, plus the tool version, Python version, partition and scan status. It prints no account IDs, ARNs, resource names or IDs, IP addresses, counts or AWS error messages, so it can be sent when reporting a problem in an account whose report can't be shared. Saved scan data now records the version that made it.
- **GovCloud check.** `tools/govcloud-check.sh`, run from a git checkout, builds CloudSitrep, scans into its own folder and writes one shareable result: pass/fail for partition, scan status, permissions, Fix Script ARNs and Regions, and the update check, the checks to make in the report by hand, and the diagnostics. `--reuse` re-checks the last scan without scanning again. See [docs/GOVCLOUD-CHECK.md](docs/GOVCLOUD-CHECK.md).
- **Reporting a problem.** A README section and a GitHub issue template ask for `./run.sh diagnostics` output instead of a report.

### Fixed

- **A build from git says so.** A bundle built by `tools/from-git.sh` between releases reported the last release's version, so its report could pass for that release. It now shows the commit, such as `0.28.0+git.dcfe44b`, on the Briefing, Summary, HTML report, `--version`, menu, diagnostics, saved scan data and audit log. Release bundles are unchanged.

Found by the first scan of a real GovCloud account:

- **`./run.sh diagnostics` ran a scan instead.** The launcher didn't know the new command and passed it to `scan`, which rejected it. It is routed now, with the output folder filled in as for `export`, and a test checks that the launcher routes every command.
- **Redshift is read in GovCloud.** In FIPS mode (the GovCloud default) the SDK named `redshift-fips.<region>.amazonaws.com`, which doesn't exist; Redshift's documented GovCloud FIPS endpoint, `redshift-fips.<region>.api.aws`, is used instead.
- **No false *no network route* errors in GovCloud.** Macie and Savings Plans aren't offered in GovCloud, and EC2 Image Builder has no FIPS endpoint there. They were reported as errors saying the network had no route, which made the scan Partial. They are now *not available* notes; Image Builder is read with `--no-fips`.
- **No Lambda function URL errors in GovCloud.** Function URLs aren't available in GovCloud, where `lambda:ListFunctionUrlConfigs` fails with access denied, so it showed as a missing permission. The call isn't made there.
- **GovCloud check:** check J looks at the OS Summary sheet (End of Support lists only systems past or near their end date); the script builds into `~/cloudsitrep-bundle` when `~/cloudsitrep` is the git checkout.

## [0.28.0] - 2026-12-17

### Fixed

Found by the first scan of a real account (simulated AWS in the tests never showed them):

- **ElastiCache service updates are read again.** `elasticache:DescribeUpdateActions` failed in every region with *InvalidParameterCombination*: the service rejects an update-action status filter without a service update name, although the API reference lists both as optional. The status is now filtered after reading, so Pending Maintenance is complete and the scan is no longer *Partial* for this alone.
- **A Quick Setup patch policy no longer makes patch coverage Unknown.** Its remediation association targets only Quick Setup's placeholder tag (`aws:NoOpAutomationTag`) and runs an Automation runbook, not a patch run on instances. It is still listed on Patch Schedules, as *Automation (targets no instances)*, but no longer turns every instance in the Region to *Unknown (schedule data unreadable)*.
- **No fix command that can't work.** Patch installs, patch scans and SSM agent updates (Run Command) are left out for instances that are stopped, not managed by Systems Manager, or whose agent is offline; the finding keeps its guide. Where Systems Manager data couldn't be read, the command stays. *Running instance not managed by Systems Manager* no longer offers `associate-iam-instance-profile` for an instance that already has a profile (that call fails): add `AmazonSSMManagedInstanceCore` to its role instead. The POA&M's *Fix Available* follows the same rule.
- **Yellow zombies get no stop command.** The advice for low utilization is to downsize or schedule the instance; only red (idle every day for 30 days) gets `stop-instances` in the Review First script.

### Changed

- **The Low Risk Fix Script adds no AWS charges.** Fixes that turn on something billed moved to Review First, with the cost as their *Impact* and how to undo it: VPC flow logs (vended log delivery and S3 storage), Client VPN connection logging (CloudWatch Logs), DynamoDB point-in-time recovery (backup storage), Security Hub (charged after its 30-day free trial, in every Region it is turned on in) and cancelling a KMS key deletion (the key stays billed). Low Risk keeps delete protection, the external-access IAM Access Analyzer (no charge), ECR basic scan on push and Systems Manager setup.
- **POA&M lists only security and compliance weaknesses.** Cost findings (savings such as gp2 to gp3, idle instances, old snapshots, unattached Elastic IPs) and Housekeeping findings no longer appear on the POA&M sheet or in `... - POA&M.csv`; they stay on Operations Checks.
- **Housekeeping now holds health, capacity and tidy-up checks**, so a POA&M is not padded with items no control is deficient for. Moved in from Reliability & backup: load balancer with no healthy targets, unhealthy Auto Scaling group, EC2 scheduled events, EC2 status checks failing, unhealthy Beanstalk environment, VPN tunnel down, Direct Connect down, Directory Service directory not Active, WorkSpace in an error state, service quota nearly used, subnet running out of IP addresses, Route 53 Resolver endpoint with fewer than 2 IP addresses. From Monitoring: CloudWatch alarm in ALARM, alarm with no actions. From Lifecycle: previous-generation instance type, Redshift DC1 node type, Auto Scaling group on a launch configuration. Moved out to Security: *Secret not rotated* and *ECR repository without scan on push* (a credential not changed and images not checked for vulnerabilities are real weaknesses). Severities are unchanged.
- **POA&M detection date says what it is.** The column is now *Original Detection Date (first scan)*, and the sheet note explains that it is the first scan in this report's history that saw the finding, so on a new install it is the scan date and *Days Open* starts at 0.

### Added

- **[Updating without internet](docs/OFFLINE-UPDATE.md).** A how-to for updating where github.com can't be reached: what to download and check on a connected machine, the swap on the offline host (Linux, CloudShell and Windows), the role update, how to confirm the history carried over, rollback, and which folders in the output folder to keep (`.cloudsitrep-history` above all). It also covers moving hosts and keeping history in CloudShell, including VPC environments, which have no persistent storage.

## [0.27.0] - 2026-12-17

### Changed

- **The Fix Script is now two scripts, split by risk.** `... - Fix Script - Low Risk.sh` holds changes that don't interrupt anyone or delete anything: protection, logging and scanning. `... - Fix Script - Review First.sh` holds changes that can interrupt users, change running workloads or delete data: patch installs (they reboot when needed), reboots, stopping zombie instances, requiring IMDSv2, instance refreshes, Beanstalk platform updates, turning on RDS backups, gp2 to gp3, log retention, and deleting network interfaces and security groups. A fix that isn't on the low-risk list always goes to Review First. The Review First script shows each check's *Impact*, *Before you run* and *Undo* (from the AWS documentation), needs `--change TEXT` (a change ticket or approval reference, logged) with `--apply`, makes you type the account ID, takes only the full word `yes` per check with no "run all the rest", and re-checks each network interface (still `available`) and security group (no network interface uses it) just before deleting it. The Fix Commands sheet and `.txt` gain *Risk* and *Impact*, and so does the *fix_commands* source in Export / drill-down. The old `... - Fix Script.sh` name is gone.
- **Yellow zombies no longer change the Briefing verdict.** Only red zombie instances (idle every day for 30 days) give the Cost figure, and the verdict, a *Watch*. Yellow ones are still listed, counted and a Low Operations Check, but the Trusted Advisor rule (4 of 14 days) is met by any instance that is quiet on two weekends, so on its own it kept a fully patched account from ever being *On track*.

### Added

- **Patch baseline checks.** Compliance is measured against the patches a baseline approves, so a weak baseline makes instances look compliant. Three new Patching checks judge every baseline in use (a default, mapped to a patch group, or named by an instance's patch state): *Patch baseline approval cutoff over 30 days old* (High; an `ApproveUntilDate` that old means nothing released since is installed automatically), *Patch baseline delays approval over 30 days* (Medium; an `ApproveAfterDays` longer than the patch SLA), and *Patch baseline approves no patches* (High; no approval rules and no approved patches). The 30 days is the patch SLA (`CLOUDSITREP_PATCH_SLA_DAYS`). No new permissions: the baseline rules were already read. 124 Operations Checks.
- **POA&M.** A *POA&M* sheet (first in the Security & compliance section) and `... - POA&M.csv`: every open finding as a plan-of-action item with POA&M ID (the finding ID), weakness, asset, risk rating, original detection date, scheduled completion date and its basis (CISA KEV due date, or first detected + 30/90/180 days by risk rating, set with `CLOUDSITREP_DUE_DAYS`), days open, Open / Overdue, remediation plan, whether a low-risk or review-first fix command or a guide exists, the documentation link, and Point of Contact from an instance's `Owner` tag. Milestones and Comments are left for the system owner. Generic NIST-style columns, not a FedRAMP template (FedRAMP's 2026 rules no longer use fixed remediation days, and its POA&M template is marked legacy). Also `poam` in Export / drill-down.
- **Time to patch.** The history now records when a missing patch is fixed: the same instance's patch list read again without it (terminated instances, instances Systems Manager lost, and unread regions don't count). The Patch Dashboard shows the median and 90th percentile days for fixes in the last 90 days, overall and by severity; the Briefing's Patching panel shows *Median days to patch (last 90 days)* as context, with no status. Days count from the first scan that saw the patch missing, so it needs a few runs of history.
- **The report says which version made it**: on the Briefing's header line (*Version X.Y.Z*), as *Report version* on the Summary, and as a custom document property, so reports from different runs can be compared.

## [0.26.0] - 2026-12-17

### Changed

- **Zombie instances at two levels, red and yellow.** **Red** is the rule from 0.23.0, kept: running 30+ days, and on every one of the last 30 days the daily peak CPU under 5% and network under 5 MB (25 days of data needed). Nobody uses it; a Medium Operations Check, *EC2 instance idle for 30 days (zombie)* (renamed from *idle for 30+ days*). **Yellow** is new, AWS Trusted Advisor's *Low utilization Amazon EC2 instances* rule: daily average CPU 10% or less and 5 MB or less of network on at least 4 of the last 14 days, in any order. Often idle; a Low Operations Check, *EC2 instance with low utilization (zombie)*, linked to the Trusted Advisor check's documentation, suggesting downsizing or an off-hours schedule. Each instance is listed once at its worst level (every red instance also meets yellow). The sheet has a colour-filled *Level* column, red first, and the figures behind both rules (*LowDays14*, *AvgCPUPct14d*, *AvgNetMBPerDay14d*; *IdleDays30*, *DaysWithData30*, *PeakCPUPct30d*, *MaxNetMBPerDay30d*). An instance is judged from 4 days after launch (yellow); *Not enough data* now means 30+ days running, fewer than 25 days of metrics and not yellow. The Briefing's zombie figure says how many are red and their cost. Six CloudWatch metrics per instance instead of five (daily average and peak CPU), so about $0.06 per 1,000 instances per region, 83 instances per call.

## [0.25.0] - 2026-12-17

### Added

- **Check for updates.** Menu choice 7 and `./run.sh update` (`run.cmd update`) compare this copy with the latest release on GitHub and update it if you say yes; `update --check` only reports (exit 0 up to date, 10 update available, 4 could not check). A copy built with `tools/from-git.sh` shows the incoming commits, pulls (`--ff-only`, never over uncommitted changes) and rebuilds itself; a release-zip copy downloads the zip and `DIGESTS.txt` from github.com/adamwzl/cloudsitrep, checks the SHA-256 and the bundle's `SHA256SUMS`, unpacks beside the current folder and swaps it in, keeping the old one as `cloudsitrep.old`. A `pip install .` from a git clone pulls the clone, then says to run `pip install .` (or `-e .`) again there, since pip runs its own copy of the old code; it is found from pip's `direct_url.json`. A source checkout is pulled; any other pip install just gets the release number and the upgrade command. Reports and settings are never touched. It is the only thing CloudSitrep contacts besides AWS, and only when you start it; offline it prints the manual steps. `tools/make_bundle.py --source DIR` (used by `from-git.sh`) records the checkout in `build-info.json` inside the manifest.

## [0.24.0] - 2026-12-17

### Changed

- **Clearer interactive menu.** Every screen has a title, one line on what it does and an example, and long text wraps to the terminal with options lined up under themselves. The start screen names its options *Full report* and *Patching report* (not "sitrep"), with an example each. Service groups show their key and a short description (and the scan summary names them: *Core infrastructure, Patch Manager*), output formats say what each is, and the friendly name, FIPS, region and network-check questions explain themselves.
- **Export / drill-down is easier to follow.** It says what the last scan holds and what each source means. From saved data the sheet list shows only sheets that have rows, under their areas; type numbers or words to search the titles (`ec2`, `iam users`), or `m` to show every sheet. The filter screen lists only columns worth grouping by (not one value per row), shows the filters so far, takes typed rules (`Name~web`, `State!=stopped`, and `LaunchTime>30d` only on sheets with a date) with examples from the sheet's own columns, and `u` undoes the last filter. Values are kept or left out with a plain 1 / 2 choice. A review of rows kept per sheet, the format, the folder and the command line comes before anything is written, and `n` at *Export now?* writes nothing.

## [0.23.1] - 2026-12-17

### Changed

- The *Zombie Instances* sheet is always shown when the Cost group is scanned, like the Patching and Lifecycle sheets. With no zombies it says how many instances running 30+ days were checked and all showed use, instead of the sheet being left out.
- The download zip is named for the day the scan started (UTC), `<name> - AWS Situation Report - 17 Dec 2026.zip`, instead of the month, so runs on different days no longer pile up as ` (2)`, ` (3)`. A second run the same day still gets ` (2)`. The files inside keep the month in their names.

## [0.23.0] - 2026-12-17

### Added

- **Zombie instances.** New `zombie_instances` collector (Cost group), a *Zombie Instances* sheet, an Operations Check *EC2 instance idle for 30+ days (zombie)* (Cost, Medium, one finding per instance), a `aws ec2 stop-instances` fix command (stop only), and a *Zombie instances* figure in the Briefing's Cost panel (status *Watch* when above zero). A zombie is a running instance launched 30+ days ago whose daily peak CPU stayed under 5% and daily network in plus out under 5 MB on every one of the last 30 full UTC days (Compute Optimizer's idle rule with a 30-day lookback, from CloudWatch, so it works in GovCloud too). It needs data on 25 of the 30 days (otherwise *Not enough data*), restarts its clock when an instance is stopped and started (LaunchTime), and an instance tagged `ZombieIgnore=true` is listed as *Exempt (tag)*. Costs about $0.05 per 1,000 instances per region in CloudWatch GetMetricData charges. No new permissions.
- **Commercial instance prices.** A bundled on-demand price table for every commercial Region (`cloudsitrep/data/commercial_prices.json`, built from AWS's Price List bulk files by the new maintainer tool `tools/commercial_prices.py`), so zombie instances in commercial accounts show an estimated monthly cost, not only GovCloud and previous-generation types.
- The Briefing has a line, *Which instance had an IP address?*, that links to the IP Address History sheet when there is one.
- README and HOW-TO: how to run the Fix Script on Windows (Git Bash or WSL), and what to do without bash.

### Changed

- **Briefing and Summary redesigned.** The Briefing is one page for managers and auditors: scope, a coloured verdict (*Needs action* / *Watch* / *On track*) with a few plain sentences, then the key figures in themed panels (patching, end of support, findings, cost, scan), each with the last run, the change, a status (*Act* / *Watch* / *OK*, from fixed rules) and a one-sentence explanation, and top actions with due date and fix. Patch compliance that cannot be stated now says why. The workbook guide moved from the Briefing to the Summary, which now reads *What was scanned*, *How complete it is*, *What is there* and *How to read this workbook* (status rules, terms, sheet guide); resource types with nothing in them are left out of its table.
- The `... - Fix Commands.txt` header no longer names the tool, like the rest of the report.
- The HTML report no longer names the tool either: its footer, header line, dashboard labels and GovCloud cost notes now use neutral wording.

## [0.22.0] - 2026-12-17

### Added

- `... - Fix Script.sh` next to the Fix Commands file: the same fixes as a bash script (CloudShell, Linux, Git Bash) that previews by default, and with `--apply` asks before each check (`y`/`n`/`a`/`q`). `--only` and `--severity` filter, checks for another account are skipped, placeholders (instance profile, flow-log bucket, Client VPN log group) are settings at the top, the partition comes from your credentials, commands that need values by hand are shown but never run, and each run is logged. CloudSitrep still never runs a fix itself.

### Changed

- GovCloud reports are marked **CUI** by default (was COMPANY CONFIDENTIAL). AWS GovCloud (US) holds unclassified workloads only, up to FedRAMP High and DoD Impact Level 5, so the CONFIDENTIAL choice is gone from the menu, the menu no longer asks for a classification in GovCloud, and `--marking` values that name a classification level (CONFIDENTIAL, SECRET, TOP SECRET) are refused there (exit 2). `--organization` now fills the CUI "Controlled by" line in GovCloud. Commercial is unchanged: FOR INTERNAL USE ONLY, or CUI when you choose it.

### Fixed

- The fix command for Auto Scaling groups launching a stale or deprecated image, RDS automated backups off, databases without deletion protection, DynamoDB point-in-time recovery off and ECR repositories without scan on push covered only the first resource of a batch. Each now has one command per resource.

## [0.21.0] - 2026-12-17

### Added

- **Find the instance behind an IP address**: for vulnerability scanners that report only an IP address. The EC2 Instances sheet has two new columns after `Ipv6`: `CurrentIps` (every private, public, Elastic and IPv6 address the instance holds) and `LastKnownIps` (addresses it held in earlier runs, with the date last seen), and a new **IP Address History** sheet (also `export -s ip_history`) lists every address seen on an instance for one year, with first and last date seen and whether the instance still holds it, no longer holds it, is gone, or could not be re-checked. It is built from the run history (it starts with the first run of this version; same output folder between runs) and uses data the EC2 collector already reads: no new permission.

### Changed

- **New Security & compliance section.** Patching now holds only patching: patch status, schedules and runs, pending RDS maintenance (moved from Databases) and image age. Amazon Inspector findings, Open Ports (Inspector), Security Hub, Access Analyzer, Macie and Account Monitoring (CloudTrail, Config, GuardDuty) moved into the new section, after Lifecycle; Monitoring keeps alarms, log groups and quotas. The finding *Running instance not scanned by Inspector* is now a Security finding (its fix is turning on scanning); Inspector CVE findings stay under Patching, since their fix is a patch.

### Fixed

- **HTML report: the Network Diagram sheet was blank.** In the workbook that sheet is a picture, which the HTML page can't carry, so it showed only its note. It now shows the same diagram as the dashboard's Network diagram section.

## [0.20.0] - 2026-12-17

### Added

- **Date and number filters for exports**: `--where` takes `<`, `>`, `<=` and `>=` with an ISO date (`LaunchTime<2025-01-01`), a number of days (`LaunchTime>30d` = more than 30 days ago, `LaunchTime<30d` = within the last 30 days) or a plain number (`DaysMissing>30`). Rows with an empty or unreadable date are left out; filter wording in file names and titles reads "LaunchTime before 2025-01-01". The export menu takes the same filters at its column prompt.
- **More services on the network diagram**: Amazon MQ brokers, MSK clusters, EMR clusters, SageMaker notebooks, AppStream fleets, Directory Service directories, FSx file systems, Network Firewalls and Transfer Family servers are drawn as small boxes in their subnets (a multi-subnet service in each of them), and WorkSpaces as one box per subnet with a count. Same in the HTML report, the Excel picture and the .drawio file, with a legend entry "Other AWS service in a subnet". Redshift clusters are drawn too: the Redshift collector now resolves the cluster's subnet group (`DescribeClusterSubnetGroups`, called only when a cluster exists; new read-only IAM action `redshift:DescribeClusterSubnetGroups`, all three policy files updated).
- **Service icons in the .drawio file**: each service box uses draw.io's own AWS icon for it (MQ, MSK, EMR, SageMaker, Redshift, WorkSpaces, Directory Service, FSx, Network Firewall, Transfer Family, Client VPN, Route 53 Resolver; AppStream gets the End User Computing category icon, as draw.io has no AppStream tile), by name only, each checked against draw.io's AWS palette. The HTML and Excel pictures keep one colour for these boxes.
- **GovCloud estimated run rate**: where Cost Explorer isn't offered, the Cost Dashboard, the HTML dashboard and the Briefing show an estimated monthly on-demand run rate of the running EC2 instances and EBS volumes, from AWS's public Price List for us-gov-west-1 and us-gov-east-1 (bundled `govcloud_prices.json`, as of 2026-12-17; rebuilt with `tools/govcloud_prices.py`). It states how many instances were priced, lists the types it couldn't price, and is labelled as an estimate (no RDS or other services, no Reserved Instances, Savings Plans or discounts); the bill is in the associated commercial account. Commercial reports are unchanged.

### Changed

- **Price tables refreshed (2026-12-17)** from AWS's Price List bulk files: `govcloud_prices.json` had no price changes since 2026-12-16, and all 224 prices in `instance_prices.json` (the GovCloud move-to-current-generation estimates) match AWS's own list. `tools/govcloud_prices.py` now dates the table with the day it runs.
- The GovCloud Cost Dashboard note now says "run a cost scan in the commercial billing account" instead of naming the command, so the workbook stays unbranded.

## [0.19.0] - 2026-12-16

### Added

- **End of Support on the front page**: the Briefing and the HTML dashboard count resources past end of support and resources whose support ends within the register's 180-day window (key figures with the change since the last run, linked to the End of Support sheet), and the bottom line says "N resource(s) past end of support" after the patching figures. Only when the End of Support sources were scanned; a previous run without these figures simply shows no "last run" value.
- **Missing IAM permissions are named**: when collectors fail with access denied (other than organization-policy / SCP, VPC endpoint policy or explicit denies, which a role update cannot fix), the Briefing, the dashboard and the console say "The scan role is missing N read-only permission(s), so M sheet(s) are empty or incomplete: ..." with the first six actions, and the Scan Errors workbook gets a **Missing permissions** table (action, accounts, sheets). The action comes from the AWS message ("not authorized to perform: x:Y"), else the failed API call matched to the collector's registered actions, else all of that collector's registered actions.
- **Documentation link for every check**: the Operations Checks findings and check-status table, the findings CSV / JSON and the ticket descriptions carry a **Reference** column: the AWS documentation page that explains the fix, one per check (119 checks, all on docs.aws.amazon.com, each link checked to load without a redirect). The table is `cloudsitrep/checkdocs.py`; a test fails if a check has no link.
- More ready-to-run fix commands in the ticket export: patch install (`AWS-RunPatchBaseline`) for EC2 instances behind *Inspector: known-exploited CVE (CISA KEV) present* and *Inspector finds critical/high CVEs that Patch Manager calls compliant*, `securityhub enable-security-hub` for *Security Hub not enabled in region* and `accessanalyzer create-analyzer` for *No IAM Access Analyzer in region*.
- **Fix First ranks more than EC2**: non-EC2 resources on the End of Support register (RDS, Aurora, Lambda, EKS, ElastiCache, OpenSearch, MQ, MSK, EMR, SageMaker notebooks, WorkSpaces, Beanstalk) score 30 past end of support and 10 within 180 days or deprecated, +15 when the MQ broker, RDS instance or SageMaker notebook is open to the internet. A new **ResourceType** column (sheet, HTML card, export) says what each row is.
- **End of Support dates** for Rocky Linux 8, 9 and 10 (end of security support, from docs.rockylinux.org), SLES 15 SP4 to SP7 (end of general support, with the LTSS end date in the note, from suse.com/lifecycle) and Windows 11 22H2, 23H2, 24H2 and 25H2 (Enterprise and Education). Windows 11 is dated only when Systems Manager reports the build (10.0.22621 and so on), mapped to its feature version; LTSC and IoT editions are never matched to these rows. SLES 15 is matched per service pack (SSM reports 15.6 for SP6).
- **docs/HOW-TO.md**: a step-by-step guide for admins (set up the scan role, run a scan, read the report, act on findings, troubleshoot).

### Changed

- **Smaller workbook**: a resource type with nothing to report no longer gets an empty sheet. The Summary lists those types under *Nothing found* and the workbook guide counts them; links to a missing sheet become plain text. Systems Manager, patching and lifecycle sheets are always written, and types that failed to scan keep their sheet so the error is visible. `CLOUDSITREP_KEEP_EMPTY_SHEETS=1` restores every sheet. A small account goes from about 104 sheets to about 30.

## [0.18.0] - 2026-12-16

### Added

- **Security status** sheets, group `ops`: **Security Hub** (per region: enabled or not, standards, open critical and high findings, counted up to 300 per severity and shown as `300+`), **IAM Access Analyzer** (analyzers, status, active findings by resource type, and a *No analyzer* row for a region without an account or organization analyzer), **Macie** (status, publishing frequency, classification jobs, open findings by severity), **WAF Web ACLs** (regional in every region, CloudFront-scope from us-east-1 in the commercial partition; default action, rules, managed rule groups, and the ALBs, API Gateway stages, AppSync APIs, Cognito pools, App Runner services, Verified Access instances and CloudFront distributions each one protects) and **Network Firewalls** (VPC, subnets, policy, status, endpoint sync, delete / subnet / policy change protection). A service that is not enabled is a row, not an error. Security Hub, Access Analyzer, WAF and Network Firewall are available in both GovCloud regions; Macie has no GovCloud endpoint, so those regions are skipped. New read-only IAM actions: `securityhub:DescribeHub`, `securityhub:GetEnabledStandards`, `securityhub:GetFindings`, `access-analyzer:ListAnalyzers`, `access-analyzer:ListFindings`, `macie2:GetMacieSession`, `macie2:GetFindingStatistics`, `macie2:ListClassificationJobs`, `wafv2:ListWebACLs`, `wafv2:GetWebACL`, `wafv2:ListResourcesForWebACL`, `cloudfront:ListDistributionsByWebACLId`, `network-firewall:ListFirewalls`, `network-firewall:DescribeFirewall` (all three policy files updated).
- New Operations Checks: *Security Hub not enabled in region* (Medium), *Security Hub enabled with no standards* (Low), *Security Hub critical or high findings open* (High), *No IAM Access Analyzer in region* (Low), *IAM Access Analyzer has active external-access findings* (High), *Macie not enabled where S3 buckets exist* (Low), *Macie high-severity findings open* (High), *Public-facing load balancer or API without a WAF web ACL* (Medium; internet-facing ALBs and REST APIs that are not private) and *Network Firewall without delete protection* (Low, with the `update-firewall-delete-protection` command in the ticket export).
- **Client VPN, Route 53 Resolver, Transfer Family and Global Accelerator** sheets, group `ops`: **Client VPN Endpoints** (status, client CIDR, VPC and associated subnets, authentication types, split tunnel, connection logging, server certificate), **Route 53 Resolver Endpoints** (inbound / outbound, status, VPC, IP addresses and subnets) and **Route 53 Resolver Rules** (forwarding rules and the VPCs they are associated with; the system rules are left out), **Transfer Family Servers** (protocols, endpoint type, VPC, identity provider, security policy, logging, user count) and **Global Accelerators** (standard and custom routing: static IPs, flow logs, listeners, endpoint regions; one global collector that calls us-west-2, the only API endpoint, and is skipped without an error in GovCloud, where the service is not offered). Client VPN, Resolver and Transfer Family are available in both GovCloud regions. Client VPN and Resolver endpoints appear as small boxes in their subnets in the network diagram. New read-only IAM actions: `ec2:DescribeClientVpnEndpoints`, `ec2:DescribeClientVpnTargetNetworks`, `route53resolver:ListResolverEndpoints`, `route53resolver:ListResolverEndpointIpAddresses`, `route53resolver:ListResolverRules`, `route53resolver:ListResolverRuleAssociations`, `transfer:ListServers`, `transfer:DescribeServer`, and `globalaccelerator:` `ListAccelerators`, `DescribeAcceleratorAttributes`, `ListListeners`, `ListEndpointGroups` and the four matching custom-routing calls (all three policy files updated).
- New Operations Checks: *Client VPN endpoint without connection logging* (Medium, with the `modify-client-vpn-endpoint` command in the ticket export), *Route 53 Resolver endpoint with fewer than 2 IP addresses* (Medium), *Transfer Family server using plaintext FTP* (High), *Transfer Family server with a public endpoint* (Low), *Transfer Family server without logging* (Low) and *Global Accelerator flow logs disabled* (Low).

### Changed
- **End of Support dates** (`os_support.csv`) for Windows 10 (2025-10-14), Windows Server 2019, 2022 and 2025, RHEL 8, 9 and 10, Amazon Linux 2023, Ubuntu 24.04, AlmaLinux 8, 9 and 10 and SLES 12, each from the vendor's lifecycle page. There is no Windows 11 row: Microsoft ends support per feature version (23H2, 24H2, ...) and neither WorkSpaces nor EC2 reports the version, so one date would be wrong. Rocky Linux and SLES 15 are not listed yet (no vendor date that could be confirmed).

## [0.17.0] - 2026-12-16

### Added
- **Network diagram** in the HTML report (a "Network diagram" section on the dashboard and in the side menu): one diagram per account and region, drawn from the scan. VPCs, a column per availability zone, subnets coloured by what their route table does (public / private via NAT / private via transit or virtual private gateway / isolated), the instances, load balancers, databases and NAT gateways in each subnet, internet gateways, VPC endpoints, transit gateways with their VPC attachments, Site-to-Site VPN, Direct Connect and VPC peering. Wide or busy accounts stay readable: 30 VPCs, 12 subnets per zone and 8 resources per subnet are drawn, the rest are counted.
- The diagram is also a **Network Diagram sheet** in the Excel report (a picture per account and region, drawn in pure Python so nothing new is installed; the sheet is skipped when there is nothing to draw) and a **`<name> - Network Diagram.drawio`** file next to the reports. The .drawio opens in draw.io / diagrams.net (the free desktop app works offline), one page per region, and uses draw.io's own AWS icon set (VPC, subnet and availability-zone groups, EC2, internet / NAT / transit / virtual private gateways, Direct Connect, load balancers, RDS, VPC endpoints) by name, so no artwork is bundled. The report marking is on the picture and the .drawio too.
- New sheets **Route Tables**, **Internet Gateways** and **VPC Peering Connections** (group `core`; the diagram needs them). New read-only IAM actions: `ec2:DescribeRouteTables`, `ec2:DescribeInternetGateways`, `ec2:DescribeVpcPeeringConnections` (all three policy files updated).
- New sheets for services that were not scanned before: **WorkSpaces** (per desktop: user, state, operating system, bundle, running mode, volume encryption, directory, last user connection), **AppStream 2.0** (fleets and image builders: state, platform, instance type, and the age of the base image behind each), **Directory Service** (Microsoft AD, AD Connector, Simple AD: stage, VPC and subnets, DNS, domain controllers), **FSx File Systems** (Windows, ONTAP, OpenZFS, Lustre: capacity, throughput, deployment type, backup retention, KMS key) and **Image Builder Pipelines** (status, schedule, last run, latest and last successful build; group `patching`, the others `ops`). Regions where the SDK has no endpoint for a service (some GovCloud and opt-in regions) are skipped, not reported as errors. New read-only IAM actions: `workspaces:DescribeWorkspaces`, `workspaces:DescribeWorkspacesConnectionStatus`, `workspaces:DescribeWorkspaceBundles`, `workspaces:DescribeWorkspaceDirectories`, `appstream:DescribeFleets`, `appstream:DescribeImageBuilders`, `appstream:DescribeImages`, `ds:DescribeDirectories`, `ds:DescribeDomainControllers`, `fsx:DescribeFileSystems`, `imagebuilder:ListImagePipelines`, `imagebuilder:ListImagePipelineImages` (all three policy files updated).
- New Operations Checks: *WorkSpace not connected for 60+ days* (Low, cost), *WorkSpace in an error or unhealthy state* (Medium), *WorkSpace volume not encrypted* (Medium), *WorkSpace operating system past or near end of support*, *AppStream image older than 90 days* (Medium for fleets, Low for image builders; uses the same `CLOUDSITREP_AMI_MAX_DAYS` threshold as the EC2 image age check), *FSx automatic backups off* (High), *Directory Service directory not Active* (High) and *Image Builder pipeline disabled or not building* (Medium, no successful build in 30 days).
- WorkSpaces operating systems that appear in `os_support.csv` (Windows Server, Ubuntu, Amazon Linux 2, ...) are listed on **End of Support** as `WorkSpace`. The Export / drill-down running / stopped question covers WorkSpaces (AVAILABLE / STOPPED) and AppStream (RUNNING / STOPPED).
- Second batch of services, with end-of-support versions in front: **Amazon MQ Brokers** (engine, version, auto minor upgrades, public access, maintenance window; a version missing from `DescribeBrokerEngineTypes` is flagged), **MSK Clusters** (provisioned and serverless: Kafka version with its ACTIVE / DEPRECATED status from `ListKafkaVersions`, brokers, encryption), **EMR Clusters** (starting, running and waiting clusters: release, applications, instances, auto-termination idle timeout, days running), **SageMaker Notebook Instances** (platform identifier, direct internet access, root access, days since last change) and **Redshift Clusters** (node type, version, maintenance track, encryption, public access, snapshot retention); all group `ops`, all available in both GovCloud regions; regions without the service are skipped. New read-only IAM actions: `mq:ListBrokers`, `mq:DescribeBroker`, `mq:DescribeBrokerEngineTypes`, `kafka:ListClustersV2`, `kafka:ListKafkaVersions`, `elasticmapreduce:ListClusters`, `elasticmapreduce:DescribeCluster`, `elasticmapreduce:ListInstanceGroups`, `elasticmapreduce:ListInstanceFleets`, `elasticmapreduce:GetAutoTerminationPolicy`, `sagemaker:ListNotebookInstances`, `sagemaker:DescribeNotebookInstance`, `redshift:DescribeClusters` (all three policy files updated).
- **End of Support** now lists `MQ Broker`, `MSK Cluster`, `SageMaker Notebook` (AL1 / AL2 platforms, dates from the SageMaker docs) and `EMR Cluster` (release label against the EMR Support Lifecycle table). New Operations Checks: *Amazon MQ engine version past end of support* (High), *Amazon MQ broker publicly accessible* (High), *Amazon MQ broker auto minor version upgrade off* (Low), *MSK Kafka version deprecated* (Medium), *MSK cluster without encryption in transit* (Medium), *EMR release past or near end of support*, *EMR cluster running 7+ days without auto-termination* (Low, cost), *SageMaker notebook platform past end of support*, *SageMaker notebook has direct internet access* (Medium), *SageMaker notebook InService for 30+ days* (Low, cost), *Redshift cluster not encrypted* (High), *Redshift cluster publicly accessible* (High), *Redshift automated snapshots off* (High) and *Redshift cluster on DC1 node type* (Medium). The Export / drill-down running / stopped question covers EMR (Waiting counts as running), SageMaker (InService / Stopped) and Redshift (available / paused).

## [0.16.0] - 2026-12-16

### Added
- **Open Ports (Inspector)** sheet: which ports of an EC2 instance Amazon Inspector finds reachable (network reachability findings): protocol, port range, where from (Internet, VPN, VPC peering), the path and severity. This is reachability through AWS networking (security groups, network ACLs, routes, gateways, load balancers), not the host firewall. Needs Inspector with EC2 scanning on (it evaluates every 12 hours); nothing to install on the servers. Needs only `inspector2:ListFindings`, already in the policies.
- Check *Instance ports reachable from the Internet (Inspector)*: High when remote admin or database ports (22, 3389, 1433, 1521, 3306, 5432, 5985/5986, 6379, 9200, 27017) are open, Medium otherwise.

## [0.15.1] - 2026-12-16

### Added
- **Running or stopped in Export / drill-down.** Sheets with a run state (EC2 Instances, EC2 Health and Events, RDS DB Instances, RDS / Aurora Clusters, SSM Managed, SSM Not Managed, Patch Compliance, Patch Coverage) first ask `All / Running only / Stopped only` with counts, before the usual filter list (`b` there returns to this question). The choice is a normal filter, so the printed command line shows it as `--where`.
- `cloudsitrep export --state running|stopped` does the same on every chosen sheet that has a run state.

## [0.15.0] - 2026-12-16

### Added
- **Menu classification question** replaces the CUI yes/no. The menu reads the account's partition (STS GetCallerIdentity through the same session, FIPS and VPC-endpoint handling as a scan) and offers commercial accounts **FOR INTERNAL USE ONLY** or **CUI**, GovCloud accounts **CUI** or **Confidential** (`<ORGANIZATION> CONFIDENTIAL`, or COMPANY CONFIDENTIAL). If the partition can't be determined, all three are offered. The organization name is asked only where it's used (the Confidential banner, the CUI "Controlled by" line). The choice is remembered (earlier saved CUI answers carry over) and used by Repeat last scan and Export.
- **Back at every menu question.** Type `b` (or `back`) at any question to return to the previous one; at the first question it returns to the main menu. Ctrl+C still cancels everything. In Export / drill-down, once the scan has run you can go back between the filters and the format only.
- **Export / drill-down lists every sheet.** One numbered list under the usual area headings (no "Which areas?" step), also when exporting from saved data: each sheet shows its row count from the last scan, or "(not in last scan)". Picking sheets that scan did not collect offers to scan just those now.
- **New exportable sheets:** OS Summary, Software Summary and Fix Commands (`cloudsitrep export -s os_summary,software_summary,fix_commands`; shown by `export --list`).
- **OS end-of-life in exports.** Every export sheet with an OS column (EC2 Instances, SSM Managed, SSM Not Managed, Software Inventory, OS Summary) now has an `OSEndOfLife` column: the date vendor support ends, from the bundled OS support table (a real date in Excel, `yyyy-mm-dd` in CSV; blank when the OS is unknown or not in the table). It replaces `OSSupport` in exports only, works on older saved scans too, and can be filtered on.

### Changed
- **Default banner on commercial accounts is now FOR INTERNAL USE ONLY** (was COMPANY CONFIDENTIAL); GovCloud and China keep COMPANY CONFIDENTIAL / `<ORGANIZATION> CONFIDENTIAL`. `--marking` still takes any text. `--organization` no longer changes the commercial banner.
- **Export sheet header.** The title row reads "<friendly name> - <sheet title>" (for example "Prod - EC2 Instances"; just the sheet title when no name was entered) and the line under it is only "Account: 123456789012". The Filter, Rows and Scanned text is gone (the file name still shows the filter).
- The menu is a list of steps per choice, so going back keeps your earlier answers as the defaults.

### Fixed
- The menu no longer loops forever when its input ends (piped answers run out, terminal closed): it cancels like Ctrl+C.

## [0.14.0] - 2026-12-16

### Added
- **Move old instances to the current generation (GovCloud).** In us-gov-west-1, running previous-generation instances (t2, m3, m4, c3, c4, r3, r4) get an "Upgrade generation" estimate for the same size in the current Nitro family (t3, m5, c5, r5), priced from a bundled on-demand table (Vantage, 2026-12-16). Only moves that save money are listed (t2 to t3 Windows and RHEL can cost more), and an instance Compute Optimizer already covers keeps only its row. The Fix column lists the driver prerequisites (ENA, NVMe) and the stop / change type / start commands.

### Fixed
- **Resumed data is labelled, and each task's age is capped on its own.** The resume checkpoint used the folder's modification time, and every save refreshed it, so a chain of interrupted runs could carry old task data forward indefinitely, inside a report stamped with the new run's start time. Each saved task now records when it was collected; tasks older than 12 hours (`CLOUDSITREP_RESUME_HOURS`) are discarded one by one. When a report does include resumed tasks, the Summary sheet ("Resumed data" row), the document properties, the HTML report header and the audit log (`results.resumed`) say how many and the oldest collection time.
- **Earliest next install / scan compared text in different time zones.** A maintenance window's next run (shown in the window's own time zone) was compared as a string with an association's UTC time, so "02:00 America/New_York" counted as earlier than "05:00 UTC" although it is later. Each schedule now carries a real UTC time (an offset in AWS's value is honoured; a time without one is read in the window's time zone) and the earliest wins; one that can't be read sorts last.
- **Cost labels.** CloudSitrep's own savings estimates use us-east-1 list prices; for resources in any other region the Basis column now says that prices there differ. Cost Explorer figures (Cost Dashboard and the HTML card) are labelled as unblended cost before credits, discounts and refunds, which may not match the invoice (for example when billed through a reseller).

### Changed
- **Excel reports carry no trace of the tool's name.** The title is now "AWS Situation Report - Mon YYYY" (so are the file names), the document properties no longer name the application, version or build digest (those stay in the local audit log), and sheet text says "this report" or "this scan" instead of the product name. In a multi-account scan the workbook author and "Scanned by" are now the operator, not the assumed member-account role.
- **Supported platforms are Linux (including AWS CloudShell) and Windows.** macOS is no longer listed in the docs or launchers, and CI no longer runs the portable zip on macOS; Linux (with networking off) and Windows still run it on every push.
- README, *Adding a resource type*: a short scope rule - a new collector must produce a finding or a decision someone has to act on.
- `output.py` (1,930 lines) is split by sheet family so each part can be read on its own: `summarysheets.py` (Summary, Briefing, Changes, provenance), `patchsheets.py` (Patch Dashboard, Missing Patches, Patch Coverage, End of Support, SSM Not Managed, Fix First), `costsheets.py`, `fixsheets.py` (Operations Checks, Fix Commands), `navigation.py` (workbook guide, navigation bar), `datafiles.py` (CSV, JSON), `sections.py` and `xlsxutil.py` (shared sheet helpers). `output.py` stays the entry point (`write_all`, `write_xlsx`) and still exports the names other modules import. No change to the reports: the xlsx, HTML, CSV and JSON from the test scans are identical before and after.

## [0.13.0] - 2026-12-16

### Added
- **Export / drill-down** (`cloudsitrep export`, menu choice 6): only the sheets you pick, filtered, as a small xlsx (a sheet per choice, marked, with header filters) or CSV - for example `export -s ec2_instances --where State=stopped`. Any resource type or report sheet (Operations Checks, Fix First, Patch Compliance, Missing Patches, SSM Not Managed, End of Support, savings...). Filters `COLUMN=A,B`, `!=`, `~` (contains) and `SHEET.COLUMN=`; a column no chosen sheet has is an error. Data comes from the last scan (each scan now saves its sheets, owner-only, under `<output>/.cloudsitrep-data`, newest 10; `CLOUDSITREP_SNAPSHOTS`) or `--scan` scans only what the sheets need. The menu lists sheets with row counts and offers each sheet's short-list columns (State, Region, Severity...) with value counts, then shows the same export as a command line. `export --list` shows every sheet.
- **`tools/from-git.sh`**: build the portable bundle straight from a git checkout (any branch) and unpack it ready to run - for AWS CloudShell users who get CloudSitrep with `git clone` / `git pull` rather than by uploading the release zip. Same build as a release (pinned packages, SBOM, SHA256SUMS), local and unsigned. See CLOUDSHELL.md, *Get it with git instead*.

### Fixed
- `tools/make_bundle.py` failed on Python 3.9 (AWS CloudShell's Python): pip refused to unpack the urllib3 2.x wheel bundled for Python 3.10+ hosts. It now unpacks wheels for their target Python whatever Python runs the build. CI builds the bundle on 3.9 and 3.12 with `tools/from-git.sh`.

## [0.12.3] - 2026-12-16

### Fixed
- **Patch Run Failures no longer takes 18+ minutes on large accounts.** 0.12.1 asked SSM for failed invocations only (`ListCommandInvocations` filtered by status), but SSM applies those filters while paging through the whole Run Command history, so a big fleet still meant hundreds of calls - one pass per status. It now lists the patch runs themselves (`ListCommands`: one record per run, a few dozen a month, each with its own error counts) and opens only the runs that had errors, by command ID (a direct lookup; newest first, at most 25). Run history is never paged through.

### Added
- **Resume after a dropped session.** CloudShell ends sessions after 20-30 minutes without keyboard input (10 in GovCloud) and stops the scan with them. Every finished task (one collector in one region) is now saved as it completes, compressed and owner-only, under `<output>/.cloudsitrep-resume/`; running the same scan again (same account, partition, FIPS mode, services and regions) within 12 hours (`CLOUDSITREP_RESUME_HOURS`) skips the finished tasks and only runs the rest. The checkpoint is deleted once the reports are written. `--no-resume` (or `CLOUDSITREP_RESUME=off`) starts over.
- **Time limit per task**: a task still running after 15 minutes (`CLOUDSITREP_TASK_MINUTES`) is stopped at its next AWS call and listed in Scan Errors (`TaskTimeout`), so one slow or throttled API can't hold up the whole sitrep.
- **Run log**: progress, including the `... still running:` lines, also goes to `<output>/last-run.log`, so after a dropped session you can see how far the scan got and what was slow.

## [0.12.2] - 2026-12-16

### Changed
- **Menu**: a start screen with presets - Full sitrep, Patching sitrep (EC2, SSM and Patch Manager only, the quickest), Repeat last scan, Custom scan, Network check (preflight). Answers are remembered (owner-only `.cloudsitrep-menu.json` in the output folder: profile name, groups, regions, formats, report name, organization, CUI and FIPS - never credentials) and offered as defaults, so a repeat run is Enter, Enter. AWS profiles are picked by number; invalid numbers and unknown regions are named and asked again (number ranges like 2-4 work). A summary shows what will run, where the report goes and the same scan as a `run.sh` / `run.cmd` command line, then asks before starting. Ctrl+C cancels cleanly.
- One output folder however CloudSitrep is started: the menu and `python -m cloudsitrep scan` now default to `~/cloudsitrep-output` (or `CLOUDSITREP_OUTPUT_ROOT`), like `run.sh` and `run.cmd`. They used to default to an `output` folder in the current directory.

## [0.12.1] - 2026-12-16

### Fixed
- **False "NoNetworkRoute" errors in AWS CloudShell (and anywhere with internet).** The endpoint connection test added in 0.11 looked up hundreds of AWS host names at once at the start of a scan; a busy or throttled DNS resolver (the VPC resolver limits lookups per second) answered some with "temporary failure", and one such answer marked that endpoint unreachable for the whole run. Now at most 8 tests run at once (`CLOUDSITREP_PROBE_PARALLEL`), "temporary failure" lookups are retried with backoff, and a resolver that never settles no longer counts as "no route" - the SDK simply makes the call. Only definite answers mark an endpoint unreachable: the name doesn't exist, or the connection times out, is refused or has no route.
- The NoNetworkRoute message now says why (for example `DNS name not found` or `connection to port 443 timed out after 5s`) and that `CLOUDSITREP_PROBE=off` skips the test on networks with internet access.
- On a host with no network at all, DNS also answers "temporary failure" - every time. So a resolver that has never answered in this run still means no route (`DNS lookup failed: no DNS resolver answered`); only a resolver that has answered other lookups is treated as busy.
- Account Monitoring no longer calls GuardDuty, Inspector or Config, and Pending Maintenance no longer calls ElastiCache, in regions where those services don't exist (for example sa-west-1); the sheet shows "Not offered in this region".
- **Scans of large accounts no longer sit for many minutes at the last task.** Patch Run Results read every `AWS-RunPatchBaseline` invocation of the last 30 days, 50 per call; a big fleet that scans daily has tens of thousands. It now reads only the failed ones (filtered by status, usually a handful of calls) and is renamed **Patch Run Failures**; each instance's last successful operation comes from Patch Manager's compliance data, and *Last patch run failed* is raised only while the failure is newer than the last success.
- When no task has finished for a minute, the scan prints what is still running and for how long (`... still running: patch_runs us-east-1 (4m10s)`), so a slow API is never a silent wait.

## [0.12.0] - 2026-12-15

### Added - patching: did it run, and a second opinion
- **Patch Run Results**: per instance, the last `AWS-RunPatchBaseline` run of the last 30 days (operation, status, detail), last failure, last successful Install, and State Manager association compliance. New checks: *Last patch run failed* (High, with the `get-command-invocation` command to read the output) and *State Manager association failing* (Medium).
- **Maintenance Window Runs**: every window's runs over 35 days, last result, last success. Checks: *Maintenance window's last run failed* (High) and *Enabled maintenance window hasn't run in 35 days* (Medium).
- **Amazon Inspector** (where enabled): coverage and findings per EC2 instance, Lambda function and ECR repository. Checks: *Inspector finds critical/high CVEs that Patch Manager calls compliant* (High: the baseline has a gap), *known-exploited CVE (CISA KEV) present* (High), *Lambda function or container image with critical vulnerabilities* (Medium), *Running instance not scanned by Inspector* (Low). Inspector off is shown as a status, not an error.
- **Replaced, not patched**: patching findings on instances owned by an Auto Scaling group or Elastic Beanstalk environment now say so, and their fix command fixes the source (`start-instance-refresh` per group after a patched AMI, or a Beanstalk platform update) instead of `AWS-RunPatchBaseline` on an instance that will be replaced.

### Added - lifecycle
- **End of Support** sheet (new Lifecycle section): every OS, Lambda runtime, RDS/Aurora engine, EKS version, Beanstalk platform, ElastiCache (Redis OSS) and OpenSearch/Elasticsearch version that is past end of support, on paid extended support, or within 180 days - worst first, with dates and source. RDS/Aurora and EKS dates are live from AWS (`DescribeDBMajorEngineVersions`, `DescribeClusterVersions`); Lambda, ElastiCache and OpenSearch dates are bundled CSVs citing AWS pages (`CLOUDSITREP_LAMBDA_RUNTIMES_CSV`, `CLOUDSITREP_ENGINE_SUPPORT_CSV`).
- Lifecycle checks for each of those, High when past standard support (extended support costs money), Medium within 180 days.
- **Elastic Beanstalk environments**: health, platform branch lifecycle, managed platform updates (with the command to turn them on).

### Added - health, connectivity, capacity, monitoring, housekeeping
- **EC2 Health and Events**: status checks and scheduled events (retirement, stop, reboot, maintenance); events marked [Completed]/[Canceled] are ignored.
- **VPN Connections** (tunnels up) and **Direct Connect** (connections and virtual interfaces).
- **Pending Maintenance**: RDS pending maintenance actions (with the `apply-pending-maintenance-action` command) and ElastiCache service updates not applied; OpenSearch Domains gains service-software-update columns.
- **Service Quotas**: EC2 quotas with a CloudWatch usage metric (24-hour peak) and the VPC, network interface and Elastic IP quotas (counted from the inventory); 80%+ used is Medium, 95%+ High.
- Subnets running out of IP addresses; VPCs without flow logs (data already collected, now checked).
- **Account Monitoring**: per region, CloudTrail logging, AWS Config recording, GuardDuty status and high/medium findings, Inspector status.
- **KMS Keys** (customer-managed; scheduled deletion is High), **CloudWatch Log Groups** (kept forever and 1 GB+), **Network Interfaces** (unattached ENIs; security groups nothing uses).
- **Reserved Instances** (EC2, RDS) and **Savings Plans** ending within 60 days.
- Fix commands for log retention, unattached ENIs, unused security groups, cancelling a KMS key deletion, VPC flow logs and Beanstalk managed updates.

### Changed
- 65 collectors (was 48); the read-only policy has 128 actions (was 92), all Describe/List/Get/BatchGet. Redeploy `policies/cloudsitrep-readonly.json` (and the member-role template for multi-account scans) before the first run.
- `preflight` knows the new endpoints (Inspector, Service Quotas, CloudTrail, Config, GuardDuty, KMS, Logs, Beanstalk, Direct Connect, Savings Plans).

## [0.11.0] - 2026-12-15

### Added
- **Portable all-in-one zip, `cloudsitrep-portable.zip`** (replaces `cloudsitrep-cloudshell.zip`; same contents plus Windows support). Unzip it on any machine with Python 3.9+ - AWS CloudShell, Linux, macOS or **Windows** (`run.cmd`, works from cmd and PowerShell, not blocked by execution policy) - and run it with nothing downloaded or installed. Guide: `docs/PORTABLE.md`.
- **Networks with no internet (VPC endpoints only).** `cloudsitrep preflight` (`./run.sh preflight`, `run.cmd preflight`) finds the API endpoint of every service the chosen regions and groups need (same FIPS setting as the scan), tests each, confirms the credentials through STS and lists the VPC endpoints to create (`com.amazonaws.us-east-1.ssm`, S3 as a gateway endpoint, IAM's global endpoint). Exit 0 all reachable, 3 some not.
- During a scan, each AWS host gets one quick connection test (5 s, `CLOUDSITREP_PROBE_TIMEOUT`) before its first call. A host with no route fails at once instead of retrying for minutes (10 attempts x 10 s per call before). A region where nothing is reachable is listed separately - Summary, Scan Errors, status line - and doesn't make the run Partial, like a region denied by an SCP; one unreachable service in a reachable region is a real gap (Partial) and names the endpoint to create. Skipped behind `HTTPS_PROXY`, or with `CLOUDSITREP_PROBE=off`.
- `CLOUDSITREP_BUNDLED_BOTO3=1` always uses the bundled, SBOM-listed boto3 even when one is installed.

### Changed
- `run.sh` and `run.cmd` only find Python; the integrity check, import path and defaults are in one shared `launch.py`, run isolated (`-I -B -X utf8`), so every OS behaves the same and output is UTF-8 on Windows consoles. `.cmd .bat .ps1 .pyd .dll` count as code in the unexpected-file check. `run.sh verify` exits 5 (was 3) when the check fails, like a normal run.
- The STS call that verifies credentials uses a 10 s connect timeout and 3 attempts, so a missing route is reported in seconds.
- CI runs the test suite on Windows too, and unzips and runs the portable zip on Linux (with networking off), Windows and macOS.

## [0.10.1] - 2026-12-15

### Fixed
- **Reports on large accounts no longer stall after the scan.** Building the HTML report re-read the workbook with a per-row lookup that rescanned the whole sheet each time, and the per-instance groups on Patch Details and Software Inventory did the same, so time grew with the square of the row count (an account with tens of thousands of patch and software rows sat for many minutes with no output). Both are now single passes, the HTML is built from the workbook in memory instead of re-reading the file, and the previous-run lookup is built once. 1,500 instances / 318,000 rows now writes in about 40 seconds (was well over 10 minutes at 300 instances).
- Progress lines while the reports are written ("Writing the Excel report (318,000 rows)...", "done in 33s"), so a long write is visible. `-q` hides them.

## [0.10.0] - 2026-12-15

### Added
- **Cost section** (new `cost` group, on by default): Cost Dashboard (last month, this month so far, AWS's forecast with its 80% range, savings found, **next month if every recommendation is done**, with and without Savings Plans / RIs, savings by action, top services), **Savings Recommendations** (right-size, delete or stop idle, Graviton, upgrade, gp2 -> gp3, release idle IPs, commitments; one per resource, biggest first, with the source of each figure and the CLI command), **Delete Candidates** (what to delete or release, snapshot/AMI first where it matters), and the raw Cost by Service, Cost Forecast, Cost Optimization Hub and Compute Optimizer sheets.
- Sources, best first and never double-counted: Cost Optimization Hub, Compute Optimizer, then CloudSitrep's own list-price estimates for what the scan found (`data/prices.json`, us-east-1).
- Cost figures on the Briefing (with change since the last sitrep) and on the HTML dashboard (tiles, next-month comparison, savings by action, biggest things to delete, top services).
- New read-only permissions: `ce:GetCostAndUsage`, `ce:GetCostForecast`, `cost-optimization-hub:ListRecommendations`, `compute-optimizer:Get{EC2Instance,EBSVolume,LambdaFunction,AutoScalingGroup,Idle}Recommendations` (92 actions in total).

### Notes
- GovCloud: Cost Explorer and Cost Optimization Hub exist only in the commercial partition, so GovCloud runs show Compute Optimizer right-sizing and CloudSitrep estimates and point to the commercial billing account for spend.
- Cost Explorer charges $0.01 per API request (four per run).

## [0.9.0] - 2026-12-15

### Added
- **HTML report with dashboards** (`-f html`, on by default): one self-contained file that opens offline in any browser. A dashboard (bottom line, KPI tiles with change since the last sitrep, Fix these 5 first, patch status, compliance by OS, schedule coverage, findings by category and severity, image age, compliance trend, top actions, changes), then every sheet of the workbook in the same sections and colours, with sorting, filtering, paging, +/- instance groups, the same cross-sheet links, search across every sheet, CSV download of any view, light/dark themes and a print layout. Marking banners stay fixed at the top and bottom.
- **Jira import is now map-and-go**: a new-issues file and an updates file keyed on Issue Key, split using your Jira export of CloudSitrep issues (`jira-issues.csv` in the output folder, or `--jira-issues`). Updates keep the team's status and priority, fixed findings move to Done, returning findings reopen, nothing is duplicated. Columns are named after Jira fields; a how-to comes with the files.

### Changed
- Default output formats are now `xlsx,html` (menu: Enter for both).

### Security
- The HTML report has a Content-Security-Policy that blocks all loading, embeds AWS data as escaped JSON and renders it only as text (tested against markup and formula payloads).

## [0.8.1] - 2026-12-15

### Changed
- **ServiceNow import is now map-and-go.** The ServiceNow CSV's columns are Incident field names, so **Auto Map Matching Fields** maps them in one click. Priority is set through `impact` and `urgency`, due dates are in ServiceNow's date-time format, fixed findings carry `state` 6 with a resolution code and close notes, and `correlation_display` reads CloudSitrep. Optional `CLOUDSITREP_SNOW_ASSIGNMENT_GROUP`, `CLOUDSITREP_SNOW_CALLER`, `CLOUDSITREP_SNOW_CATEGORY` and `CLOUDSITREP_SNOW_CLOSE_CODE`.
- The Tickets folder also holds a ready-to-paste **onBefore transform script** (never opens a ticket for an already-fixed finding, leaves closed tickets alone, reopens a resolved one if the finding returns, keeps the analyst's state, assignment and priority) and a step-by-step **how to import** for that exact file.

## [0.8.0] - 2026-12-15

From "what do we have?" to "what needs doing next?": this release acts on the 12.15 review.

### Added
- **Fix First** sheet, and the Briefing now opens with **"Fix these 5 first"**: instances ranked by a published score that joins missing fixes for exploited CVEs (CISA KEV), critical/security patches and their age, a public IP, an internet-facing load balancer, security groups open to the internet and IMDSv1. Every point is spelled out in a Why column.
- **Patch Coverage** sheet: every schedule's targets (instance IDs, tags, tag keys, resource groups, `*`) resolved to instances, with the next install and scan, whether it reboots, and the gap: missing patches that no schedule will install (High finding). Association `cron()`/`rate()` schedules are worked out.
- **Image Age** collector and sheet (patching at the source): the AMI behind each Auto Scaling group, launch template and set of running instances, its age (stale after 90 days, `CLOUDSITREP_AMI_MAX_DAYS`) and AWS deprecation, with findings for groups that would launch unpatched replacements.
- **Finding IDs, first-seen and due dates** on every finding: stable IDs across runs; due dates from CISA's KEV `dueDate` for exploited CVEs, otherwise 30/90/180 days by severity (`CLOUDSITREP_DUE_DAYS`); overdue flagged.
- **Fix commands, shown but never run**: the AWS CLI command per finding, batched per account and region on a **Fix Commands** sheet and `... - Fix Commands.txt` (for example `AWS-RunPatchBaseline` Install for exactly the affected instances).
- **Ticket export**: Jira and ServiceNow CSVs keyed on the finding ID (ServiceNow `correlation_id` for coalescing updates; Jira label). Resolved findings are exported as Resolved; unread ones are left alone.
- New checks: rejected patch installed; non-compliant patches not counted as missing; missing patches and no schedule installs them; instance has no patching schedule; Auto Scaling launches from a stale or deprecated image; running instances on a deprecated image.
- Regions where every call was denied by an organization SCP are listed separately (Summary, Scan Errors) and no longer make every run Partial; their data is still treated as unread.
- Dependabot keeps the SHA-pinned GitHub Actions current.

### Changed
- **Patch compliance follows AWS's patch compliance states**: reboot-pending, rejected-installed and critical/security/other non-compliant instances count as non-compliant; the compliance % is compliant / scanned, and a Why column says what made an instance non-compliant.
- **Markings: neutral by default, CUI by choice.** Commercial and GovCloud reports are marked COMPANY CONFIDENTIAL (or `<ORGANIZATION> CONFIDENTIAL`); CUI only with `--marking CUI` or yes to the menu's new CUI question. GovCloud runs print a reminder.
- New permissions (all read-only): `ec2:DescribeLaunchTemplates`, `ec2:DescribeLaunchTemplateVersions` (only the image ID is kept), `autoscaling:DescribeLaunchConfigurations`, `resource-groups:ListGroupResources`. 84 actions in total.
- Operations Checks gains Due, Fix command, Finding ID and First seen columns.

### Fixed
- **History no longer treats unread data as fixed**: where a source collector errored for an account and region, previous findings are carried forward as "not re-checked" (Changes sheet, Briefing) instead of "resolved", and missing-patch first-seen dates are kept, so aging never restarts. An unreadable patch status is not a status change.
- `AuthFailure` in an enabled region is now an error (it was treated as "not available").
- A missing or unreadable KEV file is a scan error and marks the KEV check not checked (it silently flagged nothing).
- STS only retries against GovCloud on `InvalidClientTokenId`.
- Output files are owner-only however CloudSitrep is started (`pip install` + `--no-zip` used default permissions).

### Security
- GitHub Actions in CI and the signing release workflow are pinned by commit SHA.
- SECURITY.md re-reviewed for 0.8.0; the ASD STIG self-assessment's output-handling claim now holds for every run mode.

## [0.7.4] - 2026-12-15

### Added
- **Workbook guide** on the Briefing (its own printed page): a colour legend for the tab sections, each section a collapsible group (+/-) listing its sheets as links, with what each shows and how many rows it has (empty sheets greyed).
- **Navigation bar** on the first row of every sheet: `< Briefing`, `< Previous`, `Next >` and where you are (for example "Patching: sheet 3 of 6"). It stays in view while scrolling and is left out of printouts.
- **Click-through on the Briefing**: each key figure opens the sheet behind it (patch compliance -> Patch Dashboard, not managed -> SSM Not Managed, High findings -> Operations Checks), and each top action opens its first finding on Operations Checks.
- **Instance links**: instance IDs on Patch Compliance, SSM Managed, SSM Not Managed and Operations Checks open that instance's row on EC2 Instances.
- Column headers repeat on every printed page.

### Changed
- Data sheets keep row 1 for the navigation bar: column headers are on row 2 and data starts on row 3 (CSV and JSON outputs are unchanged).

## [0.7.3] - 2026-12-15

### Added
- **Systems Manager** section (teal tabs, between Overview and Patching) with two sheets:
  - **SSM Managed**: every node registered with SSM (EC2 and hybrid/on-premises), problem nodes first: health (healthy, offline, agent out of date), ping status and last check-in, agent version, OS, instance profile or hybrid IAM role, association status.
  - **SSM Not Managed**: every EC2 instance SSM doesn't know about, with the likely cause (no instance profile, stopped, or a profile but no registered agent) and the fix. Where the SSM list couldn't be read, instances are shown as Unknown, never as not managed.
- New `ssm` service group (`-s ssm,ec2_instances` for an SSM coverage report). The Summary has a Systems Manager line that links to SSM Not Managed.

## [0.7.2] - 2026-12-15

### Added
- Organization name for the report banner: `--organization "Acme Corp"` (or `CLOUDSITREP_ORGANIZATION`, or the new menu question) marks commercial reports `ACME CORP CONFIDENTIAL` instead of `COMPANY CONFIDENTIAL`. GovCloud reports stay `CUI`, and the name becomes the `Controlled by:` designation line unless `--cui-designation` is given.

### Changed
- Sheets are grouped by section, each with its own tab colour: Overview (Briefing, Summary, Operations Checks, Changes), Patching, Compute, Network, Storage & backup, Databases & messaging, Identity & secrets, Monitoring. The Summary's resource table shows each sheet's section.

## [0.7.1] - 2026-12-15

### Fixed
- Every way of running CloudSitrep (`cloudsitrep`/`sitrep` from a git clone or pip, the menu, and `run.sh`) now ends with the same download banner. It shows the **full path** of the zip (never a relative `output/...` path), what's inside it, and the CloudShell steps: Actions -> Download file -> paste the path. The plain path is also printed on stdout for scripts.

## [0.7.0] - 2026-12-15

### Added
- **Briefing** sheet, first in the report: bottom line, key figures with the last sitrep's values and the change, patch compliance trend, the top 10 actions, and a summary of what changed. Fits one printed page.
- **Report markings:** `CUI` on GovCloud accounts and `COMPANY CONFIDENTIAL` on commercial accounts by default. The marking is a banner on the main sheets, in every sheet's print header and footer, in the file properties, in the JSON and as a READ FIRST file in the CSV folder. `--marking` overrides it (required in other partitions such as aws-iso), and `--cui-designation` adds the CUI designation indicator.
- **CISA Known Exploited Vulnerabilities:** missing patches are matched against the bundled KEV catalog (2026.12.11, 1,826 CVEs). They're listed first, counted per instance, and raise a High finding at the top of Operations Checks (noting ransomware use). `tools/update_kev.py` refreshes the data.
- **History and changes:** each run keeps a small owner-only snapshot. The next run shows new and resolved findings and patch status changes on a **Changes** sheet, and the Briefing compares key figures.
- **Patch aging:** `DaysMissing` from the first sitrep that saw a patch missing. A critical, security or known-exploited patch missing over 30 days (`CLOUDSITREP_PATCH_SLA_DAYS`) is a High finding.
- **Several accounts:** `--accounts` or `--org` assumes `--role-name` (default `CloudSitrepReadOnly`) in each account and writes one combined sitrep, with an Account column on every finding. `policies/cloudsitrep-member-role.cfn.json` (StackSet-ready) creates the role, and `policies/cloudsitrep-hub.json` is the caller's policy.
- Generic partition handling: aws-iso and aws-iso-b home regions, and any other partition falls back to botocore's region data.
- `.github/workflows/ci.yml` (tests on Python 3.9 and 3.12, bandit, shellcheck, pip-audit) and `release.yml` (bundle, SBOM, vulnerability report and digests, signed with Sigstore and attached to the GitHub Release).
- `docs/ASD-STIG-SELF-ASSESSMENT.md` and a dependency gate test that allows only boto3/botocore and openpyxl at runtime.

### Changed
- Operations Checks has an Account column. Known-exploited and overdue patch findings lead the list.
- Patch Compliance adds `KnownExploitedMissing` and `OldestMissingDays`. Missing Patches adds `KnownExploited`, `Ransomware` and `OldestDaysMissing`.

## [0.6.0] - 2026-12-15

### Changed
- **Renamed from CloudCensus to CloudSitrep.** Package and command `cloudsitrep`, with `sitrep` as a short alias. The old `cloudcensus` command still works for this release.
- Reports are named `<name> - AWS Sitrep - <Mon YYYY>` (workbook, zip and Scan Errors file). Inside the zip, the `Asset Inventory/` folder is now `Report/`.
- Settings are `CLOUDSITREP_*` (FIPS, BOUNDARY, OUTPUT, PATCH_SCAN_DAYS, OS_SUPPORT_CSV and the rest). Existing `CLOUDCENSUS_*` variables are still honoured when the new one isn't set.
- CloudShell bundle `cloudsitrep-cloudshell.zip` unpacks to `cloudsitrep/` and writes to `~/cloudsitrep-output`. IAM policy file is `policies/cloudsitrep-readonly.json`, with the same 80 actions.

## [0.5.0] - 2026-12-14

Operations first. CloudCensus now writes one report, with Patch Manager status up front. The compliance outputs are gone.

### Added
- **Patch Dashboard** sheet (third, after Summary and Operations Checks): fleet patch status with shares, compliance rate, critical, security and total missing, failed installs, reboots pending, out-of-date scans, offline agents and patch schedules found, plus breakdowns by OS, region and patch group and the most widespread missing patches.
- **Patch Compliance** now lists every EC2 instance, worst first, including instances with no SSM agent ("Not managed") and those whose patch data couldn't be read ("Unknown", never counted as compliant). It adds critical and security missing counts, scan age, an out-of-date flag (over 7 days, `CLOUDCENSUS_PATCH_SCAN_DAYS`), baseline name, SSM agent status and version, and reboot option. Each instance links to its patch list.
- **Missing Patches** sheet: every missing or failed patch across the fleet, with severity, classification, KB, CVEs and the instances that need it, most severe and most widespread first.
- **Patch Baselines** collector: custom baselines, the default per OS and any AWS baseline mapped to a patch group, with approval rules and patch groups.
- **Patch Schedules** collector: maintenance windows running a patching task (schedule, next run, targets, Scan or Install) and State Manager associations or patch policies running a patching document.
- Operations Checks **Patching** category, listed first: no SSM agent, never scanned, critical or security patches missing, failed installs, regions with managed instances but no patch schedule, other missing patches, out-of-date scans, reboot pending, agent offline, disabled or empty patching windows, outdated agents.
- Operations Checks **Security** category: security groups open to the internet, public RDS, S3, Lambda URLs, OpenSearch and EKS, plain-HTTP load balancers, IMDSv1, console users without MFA, old or unused keys, root account risks, unencrypted EBS, RDS and S3.
- `patching` service group (`-s patching,ec2_instances` gives a quick patch-only report).

### Removed
- NIST 800-53 Security Evidence workbook and control mapping. Its useful findings are now in Operations Checks, without control IDs.
- FedRAMP Integrated Inventory Workbook (`--iiw`, `--iiw-template`), `--no-evidence` and COMPLIANCE.md.
- CloudTrail, AWS Config, GuardDuty, Security Hub and KMS collectors, and the `security` group.
- The `Security Evidence/` folder in the download. Security group rules and patch sheets are in the one report.

### Changed
- IAM policy is 80 actions (the patching reads added, the removed security services taken out).
- Per-instance patch rows no longer count toward the Summary's total resources.

## [0.4.0] - 2026-12-14

This release addresses the 14 Dec 2026 external review. Scans no longer fail silently, evidence never reads clean when data is missing, the compliance mappings are corrected, and coverage is wider for day-to-day IT operations. Several defaults changed. See **Changed**.

### Added
- **Operations Checks** sheet, second in the asset inventory workbook (and `Operations Checks.csv`, and `operations_checks` in JSON). It has 25 checks in five categories: lifecycle and patching, reliability and backup, monitoring, cost, and housekeeping. Each finding has a severity, the resource, what was found and a suggested action. A check-status table shows what was checked and where the source data was incomplete. The Summary sheet links to it.
- **`ops` group with 18 collectors:** NAT gateways, VPC endpoints, Transit Gateways, Elastic IPs, Auto Scaling groups, ECS clusters, ECR repositories, DynamoDB tables, ElastiCache clusters, EFS file systems, SQS queues, SNS topics, Secrets Manager (metadata only), CloudFront, API Gateway (REST/HTTP/WebSocket), AWS Backup plans and protected resources, and CloudWatch alarms.
- **Scan status** of Complete, Partial or Failed, shown on the Summary sheet, in the workbook properties and in the audit log. **Exit codes:** 0 complete, 3 partial, 4 failed (2 usage, 5 integrity failure in `run.sh`).
- Failed detail calls inside a collector (for example one bucket's encryption, one key's DescribeKey) are recorded in the Scan Errors workbook instead of leaving a silent blank.
- 60-minute scan timeout. Unfinished tasks are reported as errors instead of hanging the run.
- `--boundary FILE` (or `CLOUDCENSUS_BOUNDARY`): an authorization-boundary file lists the in-scope regions and, optionally, accounts. The scan is limited to them and refuses other accounts.
- `CLOUDCENSUS_FIPS=on|off|auto`, and a FIPS question in the menu.
- IAM users: `Privileged` and `PrivilegedVia` columns (AdministratorAccess, IAMFullAccess, AWSOrganizationsFullAccess, or any `*`/`iam:*`/`NotAction` allow on `*`, directly, inline or through groups).
- Load balancers: `TargetGroups`, `HealthyTargets` and `HTTPWithoutRedirect` columns. Lambda: `FunctionUrlAuth`. S3: `AclPublic`. EC2: `StoppedSince`. CloudTrail: `TrailARN`. KMS: `KeyManager`.
- End-of-support dates moved to `cloudcensus/data/os_support.csv`, with a vendor source and check date per row. The OS Summary sheet shows the as-of date. `CLOUDCENSUS_OS_SUPPORT_CSV` points at your own copy. Releases ending within 12 months are flagged too.
- COMPLIANCE.md (replaces FEDRAMP.md), organized by platform (where) and by audience (which rules), with an explicit not-covered list.

### Changed
- **The FedRAMP IIW is opt-in** (`--iiw`). It's a CSP deliverable. `--no-iiw` is still accepted.
- **Security evidence is error-aware:** a control whose source data had read errors shows "Incomplete - N read errors", and absence findings (for example "no CloudTrail") are not raised when the source call failed.
- **IA-2(1)** covers privileged IAM users without MFA, as well as root. IA-2(2) covers everyone else.
- **SC-8** no longer flags HTTP listeners that only redirect to HTTPS. The OpenSearch TLS check moved here from SC-13.
- **SC-13 removed:** a TLS policy isn't evidence of FIPS-validated cryptography. The evidence workbook now covers 21 controls.
- SC-7 adds public S3 ACLs and Lambda function URLs with `AuthType NONE`.
- IIW *Public*: Lambda functions with an `AuthType NONE` URL, RDS clusters with a public member, and S3 buckets public by ACL are now Yes.
- Workbook properties name the real producer, `CloudCensus 0.4.0`, plus the build manifest digest and scan status, instead of claiming Microsoft Excel. (This reverses a 0.2.x request to make the files look hand-made: an evidence file has to identify the tool that produced it.)
- The inventory Summary sheet has a one-line **Scan status** (the error details stay in the Scan Errors workbook).
- Summary sheet: new *Scope* (boundary file) and *API endpoints* (FIPS or standard) lines.
- IAM policy: 85 actions. `apigateway:GET` is limited to the `/restapis` and `/apis` list resources so it can't read API key values.
- Menu: separate questions for the evidence workbook, the IIW (default no) and FIPS.

### Fixed
- CloudTrail: organization trails and multi-region trails seen from member regions are found (`includeShadowTrails`) and listed once, from their home region.
- A denied `DescribeKey` no longer drops the KMS key from the list.
- A classic ELB failure no longer loses the ALB/NLB rows, and vice versa.
- An unreadable Route 53 zone, EKS node group, ACM certificate detail or IAM credential report is recorded instead of failing silently.
- `run.sh` integrity failure exits 5 (was 3, which now means a partial scan).

### Documentation
- SECURITY.md states what the integrity check, audit log and workbook properties do and don't prove, and notes that bundled botocore freezes endpoint data.
- "Installs nothing" is qualified: Python 3.11 is an optional one-time `dnf` install.
- Suggested SSP text no longer claims "FIPS 140 validated endpoints" or CM-8 coverage beyond what's collected.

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
