#!/usr/bin/env bash
# CloudCensus runner for AWS CloudShell (works on any Linux/macOS with Python 3.9+).
#
#   ./run.sh                     full scan: every service, every enabled region -> Excel + CSV, zipped
#   ./run.sh menu                interactive menu
#   ./run.sh -r us-gov-west-1 -s iam,security     any `cloudcensus scan` options
#   ./run.sh list | policy | verify | help
#
# Results go to ~/cloudcensus-output/<timestamp>/ and are zipped to
# ~/cloudcensus-output/"<Friendly name> - AWS Asset Inventory - <Mon YYYY>.zip" for download.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_ROOT="${CLOUDCENSUS_OUTPUT_ROOT:-$HOME/cloudcensus-output}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
RUN_DIR="$OUT_ROOT/$STAMP"

# Reports describe your whole account: keep every file this script writes private to you.
umask 077

# ---- Python ------------------------------------------------------------------
# Prefer the newest interpreter (3.9+) that already has boto3; otherwise the newest one,
# with the boto3 bundled in ./vendor-aws. Nothing is ever installed.
#
# Every python call below runs with -E (ignore PYTHON* environment variables) and with the
# current directory removed from the import path, so a file such as ./boto3.py or ./zipfile.py
# in the folder you launch from can never be imported in place of the real module.
version_ok() { (cd / && "$1" -I -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)') >/dev/null 2>&1; }
has_boto3()  { (cd / && "$1" -E -c 'import sys; sys.path[:] = [p for p in sys.path if p not in ("", ".")]; import boto3') >/dev/null 2>&1; }
py_minor()   { (cd / && "$1" -I -c 'import sys; print(sys.version_info[1])'); }

PY="${PYTHON:-}"
if [ -z "$PY" ]; then
  candidates=""
  for c in python3.13 python3.12 python3.11 python3.10 python3 python3.9; do
    p="$(command -v "$c" 2>/dev/null)" || continue
    version_ok "$p" || continue
    candidates="$candidates $p"
    if has_boto3 "$p"; then PY="$p"; break; fi
  done
  [ -n "$PY" ] || PY="$(echo "$candidates" | awk '{print $1}')"
fi
if [ -z "$PY" ] || ! version_ok "$PY"; then
  echo "CloudCensus needs Python 3.9 or newer (found: ${PY:-none})." >&2
  exit 1
fi

SEARCH="$HERE:$HERE/vendor"
if ! has_boto3 "$PY"; then
  if [ "$(py_minor "$PY")" -ge 10 ]; then
    SEARCH="$SEARCH:$HERE/vendor-aws:$HERE/vendor-urllib3"
    echo "Using bundled boto3 (none installed for $PY)." >&2
  else
    # botocore only supports urllib3 1.26.x on Python 3.9. See SECURITY.md for why this is
    # still safe here, and install Python 3.10+ (sudo dnf install -y python3.11) for the
    # fully patched stack - run.sh picks it up automatically.
    SEARCH="$SEARCH:$HERE/vendor-aws:$HERE/vendor-urllib3-py39"
    echo "Using bundled boto3 on Python 3.9 (urllib3 1.26.20; Python 3.10+ preferred - see SECURITY.md)." >&2
  fi
fi

# ---- Integrity (SI-7) ---------------------------------------------------------
# Every file of the bundle is listed with its SHA-256 in SHA256SUMS. Before anything runs,
# all of them are re-hashed; a changed, missing or unexpected code file stops the run.
VERIFY='import hashlib, os, sys
root, verbose = sys.argv[1], sys.argv[2] == "1"
man = os.path.join(root, "SHA256SUMS")
if not os.path.isfile(man):
    print("integrity: SHA256SUMS manifest is missing - refusing to run", file=sys.stderr); sys.exit(3)
listed, bad = {}, []
for line in open(man, encoding="utf-8"):
    digest, _, rel = line.rstrip("\n").partition("  ")
    listed[rel] = digest
for rel, digest in listed.items():
    p = os.path.join(root, rel)
    if not os.path.isfile(p):
        bad.append("missing:  " + rel); continue
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    if h.hexdigest() != digest:
        bad.append("modified: " + rel)
for d, dirs, files in os.walk(root):
    dirs[:] = [x for x in dirs if x != "__pycache__"]
    for f in files:
        rel = os.path.relpath(os.path.join(d, f), root).replace(os.sep, "/")
        if rel != "SHA256SUMS" and rel not in listed and f.endswith((".py", ".sh", ".pth", ".so", ".pyc")):
            bad.append("unexpected code: " + rel)
if bad:
    print("integrity: CHECK FAILED - the bundle has been altered:", file=sys.stderr)
    for b in bad[:20]:
        print("  " + b, file=sys.stderr)
    sys.exit(3)
if verbose:
    print("integrity: OK - %d files match SHA256SUMS" % len(listed))
    h = hashlib.sha256(open(man, "rb").read()).hexdigest()
    print("SHA256SUMS digest: " + h)'
verify_bundle() { (cd / && "$PY" -I -c "$VERIFY" "$HERE" "${1:-0}"); }

# Launch with an explicit, fixed import path (no current directory, no PYTHONPATH).
LAUNCH='import sys
sys.path[:] = sys.argv[1].split(":") + [p for p in sys.path if p not in ("", ".")]
import warnings
warnings.filterwarnings("ignore", message=".*Boto3 will no longer support Python.*")
from cloudcensus.cli import main
sys.argv = ["cloudcensus"] + sys.argv[2:]
sys.exit(main())'
cc() { "$PY" -E -B -c "$LAUNCH" "$SEARCH" "$@"; }

# Everything a run exports goes into ONE zip, sorted into folders so the security results stay
# separate from the asset inventory (share or withhold each independently):
#   Asset Inventory/    inventory workbook, Integrated Inventory Workbook, CSVs, JSON
#   Security Evidence/  NIST 800-53 Security Evidence workbook
#   Scan Errors/        only when something could not be read
package_results() {
  if [ -d "$RUN_DIR" ] && [ -n "$(ls -A "$RUN_DIR" 2>/dev/null)" ]; then
    local zipf
    zipf="$("$PY" -I - "$RUN_DIR" "$OUT_ROOT" "$STAMP" <<'PYZIP'
import os, sys, zipfile
run_dir, out_root, stamp = sys.argv[1:4]
names = sorted(os.listdir(run_dir))

def folder(name):
    if " - Scan Errors" in name:
        return "Scan Errors"
    if "NIST 800-53 Security Evidence" in name:
        return "Security Evidence"
    return "Asset Inventory"

# Zip name follows the inventory report: "<name> - AWS Asset Inventory - Dec 2026.xlsx"
# -> "<name> - AWS Reports - Dec 2026.zip" (shortest inventory workbook name = the main report).
reports = [n for n in names if n.endswith(".xlsx") and folder(n) == "Asset Inventory"]
stem = min(reports, key=len)[:-5] if reports else "AWS Reports " + stamp
stem = stem.replace("AWS Asset Inventory", "AWS Reports", 1)
dest = os.path.join(out_root, stem + ".zip")
n = 2
while os.path.exists(dest):
    dest = os.path.join(out_root, "%s (%d).zip" % (stem, n))
    n += 1
with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
    for d, _, files in os.walk(run_dir):
        for f in sorted(files):
            full = os.path.join(d, f)
            rel = os.path.relpath(full, run_dir)
            top = rel.split(os.sep)[0]
            z.write(full, os.path.join(folder(top), rel))
print(dest)
PYZIP
)"
    echo
    echo "============================================================"
    echo " Download:   $zipf"
    echo
    (cd / && "$PY" -I -c 'import sys, zipfile
tops = {}
for n in zipfile.ZipFile(sys.argv[1]).namelist():
    parts = n.split("/")
    tops.setdefault(parts[0], set()).add(parts[1])
for t in ("Asset Inventory", "Security Evidence", "Scan Errors"):
    for item in sorted(tops.get(t, ())):
        print("   %-19s %s" % (t + "/", item))' "$zipf")
    echo
    echo " Audit log:  $OUT_ROOT/audit.log"
    echo
    echo " CloudShell: Actions -> Download file -> paste the full path"
    echo " (the name contains spaces - copy everything after 'Download:')"
    echo "============================================================"
  fi
}

if [ "${1:-}" = "verify" ]; then verify_bundle 1; exit $?; fi
verify_bundle 0 || exit 3

case "${1:-}" in
  help|-h|--help)
    sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'
    echo; cc scan --help; exit 0 ;;
  list)    cc list; exit 0 ;;
  policy)  cc policy "${@:2}"; exit 0 ;;
  menu)
    mkdir -p "$RUN_DIR"
    CLOUDCENSUS_OUTPUT="$RUN_DIR" CLOUDCENSUS_AUDIT_LOG="$OUT_ROOT/audit.log" cc menu || rc=$?
    package_results; exit "${rc:-0}" ;;
  *)
    mkdir -p "$RUN_DIR"
    if [ "$#" -eq 0 ]; then
      set -- -f xlsx,csv            # default: everything, all enabled regions
    fi
    has_fmt=0; for a in "$@"; do case "$a" in -f|--format|--format=*) has_fmt=1;; esac; done
    [ "$has_fmt" -eq 1 ] || set -- "$@" -f xlsx,csv
    rc=0
    cc scan -o "$RUN_DIR" --audit-log "$OUT_ROOT/audit.log" "$@" || rc=$?
    package_results; exit "$rc" ;;
esac
