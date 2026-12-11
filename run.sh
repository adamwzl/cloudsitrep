#!/usr/bin/env bash
# CloudCensus runner for AWS CloudShell (works on any Linux/macOS with Python 3.9+).
#
#   ./run.sh                     full scan: every service, every enabled region -> Excel + CSV, zipped
#   ./run.sh menu                interactive menu
#   ./run.sh -r us-gov-west-1 -s iam,security     any `cloudcensus scan` options
#   ./run.sh list | policy | help
#
# Results go to ~/cloudcensus-output/<timestamp>/ and are zipped to
# ~/cloudcensus-output/cloudcensus-report-<timestamp>.zip for download.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_ROOT="${CLOUDCENSUS_OUTPUT_ROOT:-$HOME/cloudcensus-output}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
RUN_DIR="$OUT_ROOT/$STAMP"

# ---- Python ------------------------------------------------------------------
PY="${PYTHON:-}"
if [ -z "$PY" ]; then
  for c in python3.12 python3.11 python3.10 python3.9 python3; do
    if command -v "$c" >/dev/null 2>&1; then PY="$c"; break; fi
  done
fi
if [ -z "$PY" ] || ! "$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)'; then
  echo "CloudCensus needs Python 3.9 or newer (found: ${PY:-none})." >&2
  exit 1
fi

# Bundled pure-Python deps (openpyxl) live in ./vendor; boto3 comes with CloudShell.
export PYTHONPATH="$HERE:$HERE/vendor${PYTHONPATH:+:$PYTHONPATH}"
export PYTHONDONTWRITEBYTECODE=1
if ! "$PY" -c 'import boto3' >/dev/null 2>&1; then
  echo "boto3 not found - installing it for this user..." >&2
  "$PY" -m pip install --user --quiet boto3
fi

cc() { "$PY" -m cloudcensus "$@"; }

package_results() {
  if [ -d "$RUN_DIR" ] && [ -n "$(ls -A "$RUN_DIR" 2>/dev/null)" ]; then
    local zipf="$OUT_ROOT/cloudcensus-report-$STAMP.zip"
    if command -v zip >/dev/null 2>&1; then
      (cd "$RUN_DIR" && zip -qr "$zipf" .)
    else
      "$PY" -c 'import shutil,sys; shutil.make_archive(sys.argv[1][:-4], "zip", sys.argv[2])' "$zipf" "$RUN_DIR"
    fi
    echo
    echo "============================================================"
    echo " Report files:   $RUN_DIR"
    echo " Download this:  $zipf"
    echo " (CloudShell: Actions -> Download file -> paste the path above)"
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
