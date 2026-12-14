#!/usr/bin/env bash
# CloudCensus runner for AWS CloudShell (works on any Linux/macOS with Python 3.9+).
#
#   ./run.sh                     full scan: every service, every enabled region -> Excel + CSV, zipped
#   ./run.sh menu                interactive menu
#   ./run.sh -r us-gov-west-1 -s iam,security     any `cloudcensus scan` options
#   ./run.sh list | policy | help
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

# Launch with an explicit, fixed import path (no current directory, no PYTHONPATH).
LAUNCH='import sys
sys.path[:] = sys.argv[1].split(":") + [p for p in sys.path if p not in ("", ".")]
import warnings
warnings.filterwarnings("ignore", message=".*Boto3 will no longer support Python.*")
from cloudcensus.cli import main
sys.argv = ["cloudcensus"] + sys.argv[2:]
sys.exit(main())'
cc() { "$PY" -E -B -c "$LAUNCH" "$SEARCH" "$@"; }

package_results() {
  if [ -d "$RUN_DIR" ] && [ -n "$(ls -A "$RUN_DIR" 2>/dev/null)" ]; then
    # Name the zip after the report itself, e.g. "<System name> - AWS Asset Inventory - Dec 2026.zip".
    # The "- Scan Errors.xlsx" workbook (if any) is kept out of the zip and offered separately.
    local stem="" errfile="" f
    for f in "$RUN_DIR"/*.xlsx "$RUN_DIR"/*.json; do
      [ -e "$f" ] || continue
      f="$(basename "$f")"
      case "$f" in
        *" - Scan Errors"*) errfile="$f" ;;
        *) [ -n "$stem" ] || stem="${f%.*}" ;;
      esac
    done
    [ -n "$stem" ] || stem="AWS Asset Inventory $STAMP"
    local zipf="$OUT_ROOT/$stem.zip" n=2
    while [ -e "$zipf" ]; do zipf="$OUT_ROOT/$stem ($n).zip"; n=$((n + 1)); done
    "$PY" -I - "$zipf" "$RUN_DIR" <<'PYZIP'
import os, sys, zipfile
dest, root = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
    for d, _, files in os.walk(root):
        for f in sorted(files):
            if " - Scan Errors" in f:
                continue
            full = os.path.join(d, f)
            z.write(full, os.path.relpath(full, root))
PYZIP
    local errcopy=""
    if [ -n "$errfile" ]; then
      errcopy="$OUT_ROOT/$errfile"; n=2
      while [ -e "$errcopy" ]; do errcopy="$OUT_ROOT/${errfile%.xlsx} ($n).xlsx"; n=$((n + 1)); done
      cp "$RUN_DIR/$errfile" "$errcopy"
    fi
    echo
    echo "============================================================"
    echo " Report:       $zipf"
    if [ -n "$errcopy" ]; then
      echo " Scan errors:  $errcopy"
      echo "               (separate file - some resources could not be read)"
    fi
    echo
    echo " CloudShell: Actions -> Download file -> paste the full path"
    echo " (names contain spaces - copy everything after the label)"
    echo "============================================================"
  fi
}

case "${1:-}" in
  help|-h|--help)
    sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'
    echo; cc scan --help; exit 0 ;;
  list)    cc list; exit 0 ;;
  policy)  cc policy "${@:2}"; exit 0 ;;
  menu)
    mkdir -p "$RUN_DIR"
    CLOUDCENSUS_OUTPUT="$RUN_DIR" cc menu || rc=$?
    package_results; exit "${rc:-0}" ;;
  *)
    mkdir -p "$RUN_DIR"
    if [ "$#" -eq 0 ]; then
      set -- -f xlsx,csv            # default: everything, all enabled regions
    fi
    has_fmt=0; for a in "$@"; do case "$a" in -f|--format|--format=*) has_fmt=1;; esac; done
    [ "$has_fmt" -eq 1 ] || set -- "$@" -f xlsx,csv
    rc=0
    cc scan -o "$RUN_DIR" "$@" || rc=$?
    package_results; exit "$rc" ;;
esac
