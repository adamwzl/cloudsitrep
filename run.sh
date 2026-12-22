#!/usr/bin/env bash
# CloudSitrep runner for AWS CloudShell and Linux (Windows: run.cmd). Python 3.10+.
#
#   ./run.sh                     interactive menu (with no terminal, e.g. cron: a full scan)
#   ./run.sh scan                full scan: every service, every enabled region -> Excel + HTML + CSV, zipped
#   ./run.sh preflight           can this machine reach every AWS endpoint? (no internet / VPC endpoints)
#   ./run.sh -r us-gov-west-1 -s patching,ec2_instances   any `cloudsitrep scan` options
#   ./run.sh update [--check]    check GitHub for a newer release and update this copy (asks first)
#   ./run.sh list | policy | verify | help
#   ./run.sh --boundary boundary.txt                 scope regions (and accounts) from a boundary file
#
# Exit codes: 0 complete, 3 partial (some data unreadable), 4 failed, 2 usage error, 5 integrity check failed,
# 10 (update --check) a newer release exists.
#
# Nothing is downloaded or installed, except by `update` and only when you run it: boto3 and openpyxl
# are in this folder (CLOUDSITREP_BUNDLED_BOTO3=0 uses an installed boto3). Every run produces ONE download,
# ~/cloudsitrep-output/"<Friendly name> - AWS Situation Report - <Mon YYYY>.zip". The integrity
# check, import path and defaults are in launch.py, shared with run.cmd, so every OS behaves the same.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Reports describe your whole account: keep every file this script writes private to you.
umask 077

# ---- Python ------------------------------------------------------------------
# Take the newest interpreter (3.10+): the launcher uses the boto3 bundled in ./vendor-aws. Only with
# CLOUDSITREP_BUNDLED_BOTO3=0 is one that has boto3 preferred, found as launch.py finds it: the system
# packages, then the default user site. Probes run from / with -I, so a stray ./boto3.py can't be picked up.
version_ok() { (cd / && "$1" -I -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)') >/dev/null 2>&1; }
has_boto3()  { (cd / && "$1" -I -c 'import os, site, sys
for k in [k for k in os.environ if k.startswith("PYTHON")]: del os.environ[k]
site.USER_BASE = site.USER_SITE = None
sys.path[:] = [p for p in sys.path if p not in ("", ".")] + [site.getusersitepackages()]
import boto3') >/dev/null 2>&1; }

case "$(printf '%s' "${CLOUDSITREP_BUNDLED_BOTO3:-}" | tr '[:upper:]' '[:lower:]')" in
  0|off|no|false) installed=1 ;;
  *) installed="" ;;
esac

PY="${PYTHON:-}"
if [ -z "$PY" ]; then
  candidates=""
  for c in python3.13 python3.12 python3.11 python3.10 python3; do
    p="$(command -v "$c" 2>/dev/null)" || continue
    version_ok "$p" || continue
    candidates="$candidates $p"
    if [ -z "$installed" ] || has_boto3 "$p"; then PY="$p"; break; fi
  done
  [ -n "$PY" ] || PY="$(echo "$candidates" | awk '{print $1}')"
fi
if [ -z "$PY" ] || ! version_ok "$PY"; then
  echo "CloudSitrep needs Python 3.10 or newer (found: ${PY:-none})." >&2
  if command -v python3 >/dev/null 2>&1; then
    echo "On AWS CloudShell, Amazon Linux or RHEL: sudo dnf install -y python3.11" >&2
    echo "(CloudShell resets installed packages when a session ends, so you may need to run it again in a new session.)" >&2
  fi
  exit 1
fi

if [ "${1:-}" = "help" ] || [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'
  echo
fi
exec "$PY" -I -B -X utf8 "$HERE/launch.py" "$@"
