#!/usr/bin/env bash
# GovCloud check: build from this git checkout, scan, and write one file you can share.
#
#   git clone https://github.com/adamwzl/cloudsitrep ~/cloudsitrep-src     # or: git -C ~/cloudsitrep-src pull
#   ~/cloudsitrep-src/tools/govcloud-check.sh
#   ~/cloudsitrep-src/tools/govcloud-check.sh --reuse    # rebuild and re-check the last scan, no new scan
#
# Read-only in AWS: it runs a normal scan, never a Fix Script. The report goes to its own folder
# (~/cloudsitrep-govcheck, or $1), so your usual output folder and its history are not touched.
#
# The shareable result is <folder>/govcloud-check-result.txt: the diagnostics (error codes, API names and
# regions only) and pass/fail for the checks a script can make. It holds no account IDs, ARNs, resource
# names or AWS error messages. Read it before you send it. The report itself stays with you.
set -uo pipefail

REUSE=0
if [ "${1:-}" = "--reuse" ]; then REUSE=1; shift; fi
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:-$HOME/cloudsitrep-govcheck}"
# Build into ~/cloudsitrep, unless that folder is something else (such as this git checkout):
# then into ~/cloudsitrep-bundle. Never replaces a folder that isn't a CloudSitrep bundle.
APP="$HOME/cloudsitrep"
if [ -e "$APP" ] && [ ! -f "$APP/SHA256SUMS" ]; then APP="$HOME/cloudsitrep-bundle"; fi
RESULT="$OUT/govcloud-check-result.txt"
REGION_RX='[a-z]{2}(-[a-z]+)+-[0-9]'

echo "== 1/4 Building $APP from this checkout"
"$SRC/tools/from-git.sh" "$APP" || { echo "Build failed; nothing was scanned." >&2; exit 1; }

mkdir -p "$OUT"
if [ "$REUSE" = 1 ]; then
  echo "== 2/4 Reusing the last scan in $OUT (no new scan)"
  scan_rc="not run (--reuse)"
else
  echo "== 2/4 Scanning (read-only; about 10-30 minutes)"
  "$APP/run.sh" scan -n "GOV-CHECK" -o "$OUT" --no-zip
  scan_rc=$?
fi

echo "== 3/4 Checking"
"$APP/run.sh" update --check >/dev/null 2>&1
upd_rc=$?

pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; }

checks() {
  local diag="$1"
  # A. partition
  if grep -q '^Partition: *aws-us-gov$' <<<"$diag"; then pass "A. Scan ran in the GovCloud partition"
  else fail "A. Scan ran in the GovCloud partition ($(grep '^Partition:' <<<"$diag" | tr -s ' '))"; fi
  # B. scan status
  local status; status=$(sed -n 's/^Scan status: *//p' <<<"$diag")
  if [ "$status" = "Complete" ]; then pass "B. Scan status Complete"
  else fail "B. Scan status ${status:-unknown} (scan exit code $scan_rc; the reasons are in the diagnostics below)"; fi
  # C. permissions
  local denied; denied=$(grep -cE '^(ERROR|PARTIAL) .*(AccessDenied|UnauthorizedOperation|AuthorizationError|NotAuthorized)' <<<"$diag")
  if [ "$denied" -eq 0 ]; then pass "C. No access-denied errors"
  else fail "C. $denied access-denied line(s) in the diagnostics"; fi
  # D/E. Fix Scripts: partition and regions
  local scripts=() f
  while IFS= read -r -d '' f; do scripts+=("$f"); done < <(find "$OUT" -maxdepth 2 -name '*Fix Script*.sh' -print0)
  if [ "${#scripts[@]}" -eq 0 ]; then
    pass "D. Fix Scripts name no commercial ARN (no Fix Script written: nothing to fix)"
    pass "E. Fix Scripts target only GovCloud regions (no Fix Script written)"
  else
    local arns; arns=$(cat "${scripts[@]}" | grep -c 'arn:aws:')
    if [ "$arns" -eq 0 ]; then pass "D. Fix Scripts name no commercial ARN (${#scripts[@]} script(s))"
    else fail "D. $arns Fix Script line(s) name a commercial ARN (arn:aws:)"; fi
    local other; other=$(cat "${scripts[@]}" | grep -oE "\b$REGION_RX\b" | grep -v '^us-gov-' | sort -u | tr '\n' ' ')
    if [ -z "$other" ]; then pass "E. Fix Scripts target only GovCloud regions"
    else fail "E. Fix Scripts name non-GovCloud regions: $other"; fi
  fi
  # F. update check
  case "$upd_rc" in
    0|10) pass "F. Update check reached GitHub (exit $upd_rc)" ;;
    *)    fail "F. Update check could not reach GitHub (exit $upd_rc)" ;;
  esac
}

diag="$("$APP/run.sh" diagnostics -o "$OUT" 2>&1)"
commit="$(git -C "$SRC" rev-parse --short HEAD 2>/dev/null || echo '?')"
{
  echo "GovCloud check result (built from commit $commit)"
  echo
  echo "-- Automatic checks"
  checks "$diag"
  echo
  echo "-- Checks to make in the report yourself (send the letters that are No)"
  echo "G. The Briefing header says AWS GovCloud (US)."
  echo "H. The Cost section says GovCloud has no Cost Explorer, and 'Estimated monthly run rate, EC2 + EBS'"
  echo "   has a value (if the account has EC2 instances)."
  echo "I. If instances are managed by Systems Manager: Patch compliance is a percentage within 1 or 2 nodes"
  echo "   of Patch Manager's compliance page in the console."
  echo "J. The OS Summary sheet names your instances' operating systems (none shown as unknown where the"
  echo "   EC2 console shows the platform)."
  echo "K. The Network Diagram sheet shows your VPCs."
  echo
  echo "-- Diagnostics"
  echo "$diag"
} > "$RESULT"
chmod 600 "$RESULT" 2>/dev/null

echo "== 4/4 Done"
echo
cat "$RESULT"
echo
echo "Report (keep it, don't send it): $OUT"
echo "To share: read $RESULT, then send it, with the letters G-K that are No."
