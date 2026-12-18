# Checking a GovCloud run

A way to check that CloudSitrep works in a GovCloud account and to report what doesn't, **without sharing the report**. Everything here is read-only in AWS: it runs a normal scan and never a Fix Script.

## Run it

In GovCloud CloudShell, or on any Linux host with read-only credentials for the account:

```bash
git clone https://github.com/adamwzl/cloudsitrep ~/cloudsitrep-src     # first time
git -C ~/cloudsitrep-src pull                                           # later times
~/cloudsitrep-src/tools/govcloud-check.sh
```

It takes about as long as a scan (10-30 minutes). To rebuild from a newer checkout and re-check the last scan without scanning again, add `--reuse`. It:

1. builds `~/cloudsitrep` from the checkout (or `~/cloudsitrep-bundle`, when `~/cloudsitrep` is the git checkout itself) (as [`tools/from-git.sh`](../tools/from-git.sh) does);
2. scans every Region in scope into its own folder, `~/cloudsitrep-govcheck` (or the folder you pass as the first argument), so your usual output folder and its history are untouched;
3. runs `diagnostics` and `update --check`, and checks the Fix Scripts;
4. writes `~/cloudsitrep-govcheck/govcloud-check-result.txt` and prints it.

## What the result holds

- **Automatic checks A-F**, each PASS or FAIL:
  - A, the scan ran in the GovCloud partition;
  - B, the scan status is Complete;
  - C, there are no access-denied errors;
  - D, no Fix Script command names a commercial ARN (`arn:aws:`);
  - E, every Region in the Fix Scripts is a GovCloud Region;
  - F, the update check reached GitHub.
- **Checks G-K to make yourself** in the report: the Briefing header, the GovCloud cost estimate, patch compliance against Patch Manager, operating systems on OS Summary, and the Network Diagram.
- **The diagnostics:** the error code, API and Regions of every call that failed. See *Scan Errors* under [Troubleshooting](HOW-TO.md#11-troubleshooting).

The result holds no account IDs, ARNs, resource names or IDs, IP addresses, counts or AWS error messages. Read it before you send it.

## Reporting back

Send `govcloud-check-result.txt` and the letters G-K that are No. Keep the report itself.

An automatic FAIL usually comes with a diagnostics line that names the API and error code. That is enough to reproduce the problem in a test and fix it.
