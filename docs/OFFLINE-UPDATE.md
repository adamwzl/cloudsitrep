# Updating CloudSitrep without internet

Use these steps where the machine that runs CloudSitrep can't reach github.com: an isolated VPC, a
GovCloud enclave, a CloudShell VPC environment, or an air-gapped jump box. On such a host,
`./run.sh update` and menu choice 7 print these steps and change nothing (`update --check` exits 4).

An update replaces the **program folder** and keeps the **output folder**. The output folder holds
the history behind patch aging, time to patch, changes since the last run and the POA&M detection
dates. If you lose it, the next report starts again from day 0.

## 1. What to keep and what to replace

| Folder | What it is | On update |
|---|---|---|
| `cloudsitrep/` (where you unzipped it) | The program: code, Python libraries, CISA KEV list, prices, launchers | **Replace** with the new zip |
| `~/cloudsitrep-output/` (Windows: `%USERPROFILE%\cloudsitrep-output\`) | Everything the tool writes | **Keep** |

If you set `CLOUDSITREP_OUTPUT_ROOT`, pass `--history`, or chose another output folder in the menu, the
output folder is wherever that points. Use the same setting with the new version.

Inside the output folder:

| Item | What it holds | Keep? |
|---|---|---|
| `.cloudsitrep-history/` | One snapshot per account set and partition (`aws-<accounts>.json`, `aws-us-gov-<accounts>.json`) and a trend file (`...-trend.jsonl`). Used for changes since the last run, days each patch has been missing, time to patch (fixes kept 365 days), IP address history (1 year), the compliance trend and the POA&M *Original Detection Date*. | **Yes, always.** This is the one that can't be rebuilt. |
| `.cloudsitrep-data/` | Data saved by the last 10 scans (`CLOUDSITREP_SNAPSHOTS`), used by Export / drill-down without re-scanning | Yes, if you use Export |
| `.cloudsitrep-menu.json` | Your menu answers (accounts, regions, output folder, marking and so on) | Yes, saves re-entering them |
| `jira-issues.csv` | Your Jira export, read to build the Jira update file | Yes, if you use Jira |
| Report folders and zips (`... AWS Situation Report ...`) | Past reports | Per your records policy; the tool doesn't read them again |
| `exports/` | Past exports | Optional |
| `.cloudsitrep-resume/` | Checkpoint of an interrupted scan, valid for 12 hours | No. Finish or abandon the scan before updating |

Don't rename the history files. Their names come from the partition and the account list, so a scan of
a different set of accounts starts its own history; that is expected.

The tool writes its files in the output folder owner-only on Linux; on Windows they take the folder's permissions. `--history` and `--audit-log` can put files elsewhere, and the launcher makes a temporary bytecode folder that it removes at exit. It holds no credentials, but it does describe your
estate (instance IDs, IP addresses, findings), so handle copies like the reports.

## 2. On a connected machine: download and check

From the [release page](https://github.com/adamwzl/cloudsitrep/releases/latest), download:

- `cloudsitrep-portable.zip`
- `DIGESTS.txt`
- `cloudsitrep-portable.zip.sigstore.json` (for the signature check)

Check the zip:

```bash
sha256sum cloudsitrep-portable.zip      # must equal the "cloudsitrep-portable.zip SHA-256" line in DIGESTS.txt
python3 -m pip install sigstore
python3 -m sigstore verify github cloudsitrep-portable.zip \
  --bundle cloudsitrep-portable.zip.sigstore.json \
  --cert-identity https://github.com/adamwzl/cloudsitrep/.github/workflows/release.yml@refs/tags/vX.Y.Z
```

The simpler option, with the [GitHub CLI](https://cli.github.com/): it checks that the zip is the one in
the immutable release (published files can never be replaced) and matches GitHub's own record of it.

```bash
gh release verify vX.Y.Z --repo adamwzl/cloudsitrep
gh release verify-asset vX.Y.Z cloudsitrep-portable.zip --repo adamwzl/cloudsitrep
```

On Windows, use `Get-FileHash cloudsitrep-portable.zip` for the hash. Replace `vX.Y.Z` with the release
tag.

**Write down the value to compare against on the offline host.** Once the zip has passed the checks above,
note the zip's SHA-256 (the `sha256sum` output) and the `SHA256SUMS digest (./run.sh verify)` line from
`DIGESTS.txt`, on paper or by another channel (a phone call, a ticket), not on the media that carries the
zip. `DIGESTS.txt` travels with the zip, so anyone who can change the zip on the way can change that
file too. Read the release notes (or `CHANGELOG.md` in the zip) for anything that changes what you do,
for example a check that moved category.

Move the zip and `DIGESTS.txt` across by whatever your site allows: S3 through a VPC endpoint, a file
share, or approved removable media. Don't convert line endings on the way (no `unzip -a`, no ASCII-mode
FTP); the integrity check will refuse a changed `run.sh` or `run.cmd`.

## 3. On the offline host: back up, unpack, check, swap

The examples assume the program is in `~/cloudsitrep` and the zip is in your home folder.

**Linux and CloudShell**

```bash
# 1. Back up the output folder (keeps permissions)
tar -czpf ~/cloudsitrep-output-backup-$(date +%Y%m%d).tgz -C ~ cloudsitrep-output

# 2. Check the zip again on this side
sha256sum ~/cloudsitrep-portable.zip     # same as the SHA-256 you wrote down in section 2, not just as DIGESTS.txt

# 3. Unpack beside the current copy, then check the new copy
mkdir ~/cloudsitrep-new && cd ~/cloudsitrep-new && unzip -q ~/cloudsitrep-portable.zip
cd ~/cloudsitrep-new/cloudsitrep && ./run.sh verify && ./run.sh --version

# 4. Swap, keeping the old copy for a rollback
cd ~ && rm -rf cloudsitrep.old && mv cloudsitrep cloudsitrep.old && mv cloudsitrep-new/cloudsitrep cloudsitrep && rmdir cloudsitrep-new
```

**Windows (PowerShell)**

```powershell
# 1. Back up the output folder
Compress-Archive "$env:USERPROFILE\cloudsitrep-output" "$env:USERPROFILE\cloudsitrep-output-backup-$(Get-Date -Format yyyyMMdd).zip"

# 2. Check the zip again on this side (compare with the SHA-256 you wrote down in section 2)
Get-FileHash "$env:USERPROFILE\cloudsitrep-portable.zip"

# 3. Unpack beside the current copy, then check the new copy
tar -xf "$env:USERPROFILE\cloudsitrep-portable.zip" -C (New-Item -ItemType Directory "$env:USERPROFILE\cloudsitrep-new")
cd "$env:USERPROFILE\cloudsitrep-new\cloudsitrep"; .\run.cmd verify; .\run.cmd --version

# 4. Swap, keeping the old copy for a rollback (close any window whose folder is inside cloudsitrep first)
cd $env:USERPROFILE
if (Test-Path cloudsitrep.old) { Remove-Item -Recurse -Force cloudsitrep.old }
Rename-Item cloudsitrep cloudsitrep.old
Move-Item cloudsitrep-new\cloudsitrep cloudsitrep; Remove-Item cloudsitrep-new
```

`verify` must print `integrity: OK`, and its `SHA256SUMS digest` line must equal the one you wrote down on
the connected machine. Don't compare it with `DIGESTS.txt` or any other file that came on the same media:
`SHA256SUMS` sits inside the zip, so a changed zip carries a matching manifest, and only a value kept
apart from it shows the change. `--version` must print the version you downloaded. If any of these
fails, stop and delete the new folder; the current copy is unchanged.

The output folder isn't touched by any of this. It sits outside the program folder.

## 4. Update the scan role

A new version can read more services. Regenerate the policy from the new copy and replace the one on the
scan role (and redeploy the member role in each account for several accounts):

```bash
./run.sh policy --part 1 > cloudsitrep-readonly-1.json          # two managed policies (attach both)
./run.sh policy --part 2 > cloudsitrep-readonly-2.json
./run.sh policy --hub > cloudsitrep-hub.json                    # several accounts
./run.sh policy --member-role-template > member-role.yaml       # several accounts
```

Details are in [HOW-TO section 9](HOW-TO.md#9-after-an-upgrade-update-the-role). A missing permission
doesn't stop the scan; the Briefing names it.

## 5. Check the first run after the update

Run a scan as usual, then check the Briefing:

- The header line ends in *Version X.Y.Z*, the new version.
- *Since the last run* says *Previous run YYYY-MM-DD: ...*. If it says *First report for these accounts*,
  the history wasn't found: check the output folder setting and that the same accounts were scanned.
- No line saying the scan role is missing permissions (or fix the role as in step 4).

Once a run looks right, delete `cloudsitrep.old` and, when you no longer need it, the backup. (`update` itself
removes an earlier `cloudsitrep.old` only if it is an unchanged CloudSitrep bundle.)

The portable zip uses its own bundled copy of the AWS SDK (boto3, botocore, urllib3), so what runs is what was checked and signed, even where another boto3 is installed. A Region or endpoint AWS adds after a release needs a newer CloudSitrep release, or `CLOUDSITREP_BUNDLED_BOTO3=0` (for example in CloudShell, which keeps its own boto3 current). On a network that inspects HTTPS, set `AWS_CA_BUNDLE` to a PEM file holding its certificate authority: the bundled SDK has its own list of authorities and doesn't read the system's store.

## 6. Roll back

Swap the folders back:

```bash
cd ~ && mv cloudsitrep cloudsitrep.failed && mv cloudsitrep.old cloudsitrep
```

The output folder needs no change: the history file format is versioned, and every release so far uses the same one.
If the new version did change it, the older version would start a fresh history instead of misreading it;
restore the backup from step 3 in that case.

## Moving to a new host, or CloudShell

The history is keyed by partition and account list, not by host, so moving is the same as updating: put
the new program folder on the new host and copy the whole output folder across, keeping its permissions
(`tar -czpf` / `tar -xzpf`).

**CloudShell:** each Region has its own 1 GB home folder. AWS deletes it 120 days after your last session
in that Region, so keep a copy of the output folder (at least `.cloudsitrep-history/`) elsewhere, for
example in S3. Check its size with `du -sh ~/cloudsitrep-output`. Old report zips take most of the space;
move them off and keep the history.

**CloudShell VPC environments** have no persistent storage: the home folder is deleted when the
environment times out (after 20 to 30 minutes idle; 10 minutes in GovCloud) or is deleted. Without a copy,
every report is a first run. Copy the output folder out after each run and back in before the next one,
for example through an S3 VPC endpoint:

```bash
# after a run
tar -czpf /tmp/out.tgz -C ~ cloudsitrep-output && aws s3 cp /tmp/out.tgz s3://YOUR-BUCKET/cloudsitrep/out.tgz
# before the next run
aws s3 cp s3://YOUR-BUCKET/cloudsitrep/out.tgz /tmp/out.tgz && tar -xzpf /tmp/out.tgz -C ~
```

Use a bucket that only the people who run the scan can read, with default encryption on. The copy needs
`s3:PutObject` and `s3:GetObject` on that bucket. The read-only scan policy doesn't include them (CloudSitrep
never writes to AWS), so grant them to the identity you use in CloudShell, not to the scan role.

Source for the CloudShell limits: [AWS CloudShell service quotas and restrictions](https://docs.aws.amazon.com/cloudshell/latest/userguide/limits.html#persistent-storage-limitations).
