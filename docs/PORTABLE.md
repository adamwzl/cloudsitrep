# Portable, offline CloudSitrep

`cloudsitrep-portable.zip` is the whole tool in one file: CloudSitrep, boto3, botocore, urllib3, openpyxl,
the CISA KEV catalog, list prices, launchers for every OS, an SBOM and a SHA-256 manifest. Copy it to
any machine with **Python 3.10 or newer**, unzip it and run it. Nothing is downloaded or installed, and
CloudSitrep makes no internet calls: the only network traffic is HTTPS to the AWS API endpoints it reads
(custom endpoint URLs from your AWS settings are honoured, and must be `https`),
except `run.sh update` / menu choice 7 (Check for updates), which contacts github.com and only when you start it.
On a host with no internet it prints the manual steps instead; updating by hand means copying a new zip across
as in step 1. [Updating without internet](OFFLINE-UPDATE.md) has the whole procedure and the folders to keep.

It runs the same on:

| Where | Launcher | Reports go to |
|---|---|---|
| AWS CloudShell (commercial and GovCloud) | `./run.sh` | `~/cloudsitrep-output` |
| Linux (EC2, a jump box, a laptop) | `./run.sh` | `~/cloudsitrep-output` |
| Windows 10/11, Windows Server 2016+ | `run.cmd` (cmd or PowerShell) | `%USERPROFILE%\cloudsitrep-output` |

Set `CLOUDSITREP_OUTPUT_ROOT` to write somewhere else. The CloudShell steps are in [CLOUDSHELL.md](../CLOUDSHELL.md).

## 1. Get the zip and check it

Download `cloudsitrep-portable.zip` and its `.sigstore.json` from the GitHub release on a connected
machine, verify it there (see [Releases, signatures and DoD approval](../README.md#releases-signatures-and-dod-approval)),
then move it across by whatever your site allows (S3 through a VPC endpoint, removable media, a file share).
To build it yourself: `python3 tools/make_bundle.py dist` (needs internet once, to fetch the pinned wheels).

## 2. Unzip

- **Linux / CloudShell:** `unzip -o cloudsitrep-portable.zip && cd cloudsitrep`
- **Windows:** right-click > Extract All, or `tar -xf cloudsitrep-portable.zip`, then `cd cloudsitrep`

Extract the files as they are. A tool that converts line endings (`unzip -a`, some FTP transfers) changes
`run.sh` or `run.cmd`, and the integrity check then refuses to run.

## 3. Check the network (no-internet sites)

On a host with no internet, AWS is reached through VPC endpoints. Check them before the first scan:

```
./run.sh preflight                       # Windows: run.cmd preflight
./run.sh preflight -r us-east-1,us-west-2 -s core,patching
./run.sh preflight -r all --fips
```

Preflight works out the API endpoint of every service the scan would call (with the same FIPS setting),
tries one connection to each, confirms your credentials through STS, and lists the VPC endpoints to
create for anything unreachable, for example:

```
ssm.us-east-1.amazonaws.com    no route   ssm us-east-1
...
  com.amazonaws.us-east-1.ssm
  com.amazonaws.us-east-1.s3 (gateway endpoint)
  com.amazonaws.iam
```

Create interface endpoints with **private DNS enabled**, so the normal host names resolve to them; S3
uses a gateway endpoint. Exit code 0 means everything is reachable, 3 that something isn't.

What a full scan reaches, per region you scan: `sts`, `ec2`, `ssm`, `autoscaling`, `elasticloadbalancing`,
`rds`, `resource-groups`, `s3` (gateway), plus, for the `ops` and `stack` groups, `ecs`, `ecr.api`, `dynamodb`,
`elasticache`, `elasticfilesystem`, `sqs`, `sns`, `secretsmanager`, `backup`, `monitoring`, `apigateway`,
`es`, `eks`, `lambda`, `acm`, `elasticbeanstalk`, `directconnect`, `kms`, `logs`, `cloudtrail`, `config`,
`guardduty`, `servicequotas`, `inspector2`, and `compute-optimizer` for the `cost` group. Preflight prints the exact list
for your selection; scan only the groups you need (`-s core,ssm,patching`) to need fewer endpoints.

Global services have one endpoint: IAM, Route 53 and CloudFront in us-east-1 (GovCloud: us-gov-west-1),
and Cost Explorer, Cost Optimization Hub and Savings Plans in us-east-1 (commercial only). IAM's VPC endpoint can only be
created in that region; a VPC elsewhere reaches it over Transit Gateway or peering with a shared private
hosted zone, or leaves the `iam` group out.

If you use custom endpoint URLs instead of private DNS, set them the standard SDK way, which CloudSitrep
follows: `AWS_ENDPOINT_URL_<SERVICE>` environment variables (for example `AWS_ENDPOINT_URL_SSM`) or
`endpoint_url` in a `services` section of `~/.aws/config`. Behind an HTTPS proxy, set `HTTPS_PROXY`;
preflight then leaves the route test to the proxy.

## 4. Run

```
./run.sh                                  # the menu (Windows: run.cmd)
./run.sh scan                             # full scan, no questions
./run.sh -r us-east-1 -s core,ssm,patching -n "PROD"
```

Every option in [CLOUDSHELL.md](../CLOUDSHELL.md) works the same with `run.cmd`. Credentials come from the
usual places: an instance role, `aws configure`, `aws sso login` (where IAM Identity Center is reachable),
`--profile`, or environment variables.

**Regions and services with no route don't stall the scan.** Before the first call to each AWS host,
CloudSitrep tries one connection to it (5 seconds at most, `CLOUDSITREP_PROBE_TIMEOUT`; at most 8 at once,
`CLOUDSITREP_PROBE_PARALLEL`); calls to a host with no route fail at once instead of retrying. Only a definite
answer counts as no route - the name doesn't exist, or the connection times out, is refused or is unreachable.
A DNS resolver that keeps answering "try again" (busy or throttled) is retried and then left to the SDK, never
reported as no route. A region where nothing is reachable is listed separately
("no network route, not scanned") and doesn't make the run Partial, like a region denied by an SCP. A single
unreachable service in a region that is otherwise reachable is a real gap: the run is Partial and Scan
Errors names the VPC endpoint to create. `CLOUDSITREP_PROBE=off` turns the connection test off.

## How the zip protects itself

`run.sh` and `run.cmd` only find Python; everything else is in `launch.py`, the same on every OS:

- **Integrity (SI-7):** every file is re-hashed against `SHA256SUMS` before anything runs. A changed,
  missing or unexpected code file (`.py .sh .cmd .bat .ps1 .pth .so .pyd .dll .pyc`) stops the run with
  exit code 5, and so does any added file at all, data included, inside the program folders (`cloudsitrep/`,
  `vendor*/`, `policies/`, `docs/`). `run.sh verify` / `run.cmd verify` prints the result and the manifest digest, to compare with
  `DIGESTS.txt` from the release.
- **Isolated Python:** it runs with `-I` (no `PYTHON*` variables, no user site, neither the current folder nor
  the bundle folder on the import path until the check passes), `-B` (no `.pyc` written) and `-X utf8`.
  A `boto3.py` or `hashlib.py` in the folder you start from is never imported.
- **AWS SDK:** the bundled, pinned boto3, botocore and urllib3, also where another boto3 is installed, so what
  runs is what the SBOM lists and `verify` checked. `PYTHON*` variables have no effect. A Region or endpoint AWS
  adds after a release needs a newer CloudSitrep release, or `CLOUDSITREP_BUNDLED_BOTO3=0`.
- **Using the installed boto3:** `CLOUDSITREP_BUNDLED_BOTO3=0` uses the boto3 installed for that Python (system
  packages, then the default user site), which is not checked. With none installed it says so and uses the
  bundled copy. `run.sh verify` / `run.cmd verify` prints which one a run would use, and the audit log records
  the versions.
- **`aws login` credentials** need the AWS Common Runtime (`awscrt`), which isn't bundled. The bundled SDK uses
  an `awscrt` installed for the Python itself, but not one in the user site. To use that one:
  `python3 -m pip install --user "boto3[crt]"`, then run with `CLOUDSITREP_BUNDLED_BOTO3=0`.
- **HTTPS inspection:** set `AWS_CA_BUNDLE` (or `ca_bundle` in `~/.aws/config`) to a PEM file holding your
  network's certificate authority. The bundled SDK has its own list of authorities and doesn't read the system's
  store.
- This is about `run.sh` and `run.cmd`. `pip install` and a git checkout don't use the launcher: they use the
  boto3 installed for Python.
- **Private output:** files are created owner-only (umask 077 on Linux; on Windows the output folder
  inherits your profile's permissions).
- `run.cmd` is a batch file, so PowerShell execution policy doesn't block it.
