# CloudSitrep: Application Security and Development (ASD) STIG self-assessment

This is the developer's self-assessment of CloudSitrep against the topics of DISA's Application Security and Development STIG. It's here to save an assessor time. It is **not** a completed STIG checklist, and it lists no V-IDs on purpose: the official checklist must be filled from the current ASD STIG release on DISA's Cyber Exchange (open it in STIG Viewer, then use the evidence below).

**What CloudSitrep is, for scoping:** a command-line tool run by an administrator in their own AWS CloudShell or workstation session. It makes read-only AWS API calls with the operator's existing credentials and writes Excel/CSV/JSON files to a local folder. It has **no** web interface, no listening network service, no user accounts or logins of its own, no database, no session management and no stored credentials. That puts most ASD STIG requirements (web sessions, authentication, account management, input from remote users, SOAP/SAML/XML services) out of scope as Not Applicable.

## Applicable areas and evidence

| Area | Status | Evidence |
|---|---|---|
| Least privilege | Meets | Read-only IAM policy generated from the code (`cloudsitrep policy`): 188 actions, all Describe/List/Get/BatchGet reads apart from `iam:GenerateCredentialReport`; `apigateway:GET` scoped to list resources. No write, delete, tag or invoke calls. A test fails the build if the committed policy drifts from the code. |
| No secrets handled or stored | Meets | Uses the caller's existing AWS session (SSO, role, CloudShell). Never requests secret values (`GetSecretValue`, `GetParameter`, `Decrypt` are not in the policy; a test enforces this). Some read calls also return Lambda environment variables, user data and similar fields: they are received and discarded, never written (listed in SECURITY.md). Writes no credentials anywhere. |
| Cryptography in transit | Meets (AWS side) | All traffic is TLS to AWS API endpoints with certificate verification on (boto3 default, never disabled). FIPS endpoints: on by default in GovCloud, `--fips` elsewhere, never falls back to non-FIPS. Client-side TLS uses the host OpenSSL; the audit log records the host FIPS mode and OpenSSL version. |
| Input validation / injection | Meets | No interpreter, shell, `eval`/`exec` or pickle on data. Untrusted data (resource tags, names) is written to spreadsheets as text only; formula injection is neutralised in xlsx and CSV, with a regression test. File names are sanitised. |
| Integrity of the application | Meets (with operator step) | `run.sh` verifies every bundle file against `SHA256SUMS` before each run and refuses to run on a mismatch or an added file in the program folders (exit 5). Releases are signed with Sigstore (keyless, tied to the repository's release workflow); verify the signature and compare digests with your CM record. |
| Supply chain / third-party components | Meets | Three declared runtime dependencies (boto3/botocore, openpyxl, urllib3), pinned, vendored and used by default; CycloneDX SBOM in every bundle and release; `pip-audit` vulnerability report attached to each release; a test fails the build if any other third-party import appears. CI and release workflows pin every third-party GitHub Action by commit SHA. |
| Error handling | Meets | Failed API calls are recorded (Scan Errors workbook, exit code 3) instead of being hidden; reports never present unread data as clean. Error text contains AWS error codes, not credentials. |
| Audit records | Partially meets | Each run appends a JSON record (operator ARN, accounts, regions, FIPS mode, endpoints, output hashes) to a local log with owner-only permissions. AWS CloudTrail is the authoritative audit record of every API call; the local log isn't tamper-protected. |
| Sensitive output handling | Meets | On Linux every scan runs with `umask 077` and sets each output to owner-only (files 600, folders 700), however it was started: zip, `run.sh`, `pip install`, or `--no-zip` (tested). On Windows files take the folder's permissions. `--history` and `--audit-log` can name other places, and the launcher makes a temporary bytecode folder that it removes at exit. Every report carries a handling marking: CUI in GovCloud (classification levels are refused there, since GovCloud is unclassified only), FOR INTERNAL USE ONLY in commercial unless the operator chooses CUI (`--marking CUI`), operator-supplied in other partitions (required there). Print headers and footers repeat it. |
| Static analysis | Meets | `bandit` (no findings) and `shellcheck` (clean) run in CI on every change. |
| Code signing of the release | Meets | Sigstore keyless signatures for the zip, SBOM and digests file (`release.yml`). |
| Configuration / hardening guidance | Meets | README, CLOUDSHELL.md and SECURITY.md describe permissions, FIPS, markings, residual risk and safe operation. |
| Vulnerability management | Meets | Dependencies are pinned and re-audited on every release (pip-audit in the release workflow). |

## Not applicable (no such function in CloudSitrep)

Web application and session controls (cookies, session IDs, timeouts, CSRF/XSS), user authentication and password management, account management and roles inside the application, web services (SOAP, REST endpoints, WS-Security, SAML assertions), database access and SQL, application-hosted cryptographic key management, mobile code, and network listeners.

## Operator responsibilities

- Approve a specific release: record its digests and verify its signature before first use and after each upgrade.
- Run it under a dedicated read-only role, and store the reports according to their marking.
- Review the Scan Errors workbook (or exit code) on every run.
