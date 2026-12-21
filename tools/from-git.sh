#!/usr/bin/env bash
# Build the portable CloudSitrep bundle from this git checkout and unpack it, ready to run.
# For AWS CloudShell (or any Linux host with Python 3.10+ and internet access to PyPI):
#
#   git clone https://github.com/adamwzl/cloudsitrep.git                   # first time
#   cd cloudsitrep && git pull                                             # later (any branch: git checkout <name>)
#   ./tools/from-git.sh                                                    # builds into ~/cloudsitrep-bundle
#   cd ~/cloudsitrep-bundle && ./run.sh
#
# The bundle is built exactly as a release is (pinned packages, SBOM, SHA256SUMS), but locally and
# unsigned; for production use the signed release zip. Reports still go to ~/cloudsitrep-output.
# The bundle records this checkout (build-info.json), so its menu's "Check for updates" can
# `git pull` here and run this script again.
# Optional argument: where to unpack (default ~/cloudsitrep-bundle).
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="${1:-$HOME/cloudsitrep-bundle}"
PY="${PYTHON:-python3}"
case "$DEST" in /*) ;; *) DEST="$PWD/$DEST" ;; esac     # absolute, because the script changes folder below

if [ -e "$DEST" ] && [ ! -f "$DEST/SHA256SUMS" ]; then
  echo "$DEST exists and isn't a CloudSitrep bundle - not replacing it. Pass another folder." >&2
  exit 2
fi
if [ "$(cd "$DEST" 2>/dev/null && pwd)" = "$SRC" ]; then
  echo "Unpack somewhere other than the git checkout itself." >&2
  exit 2
fi

cd "$SRC"     # python is run with -I below; this keeps the folder you ran from out of the picture too
BUILD="$(mktemp -d)"
trap 'rm -rf "$BUILD"' EXIT
branch="$(git -C "$SRC" rev-parse --abbrev-ref HEAD 2>/dev/null || echo '?')"
commit="$(git -C "$SRC" rev-parse --short HEAD 2>/dev/null || echo '?')"
echo "Building CloudSitrep from ${branch} @ ${commit} (downloads the pinned packages from PyPI, about a minute)..."
"$PY" -I "$SRC/tools/make_bundle.py" "$BUILD" --source "$SRC" >"$BUILD/build.log" 2>&1 || { tail -20 "$BUILD/build.log" >&2; exit 1; }

mkdir -p "$BUILD/x"
if command -v unzip >/dev/null 2>&1; then
  unzip -q "$BUILD/cloudsitrep-portable.zip" -d "$BUILD/x"
else
  "$PY" -I -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' \
    "$BUILD/cloudsitrep-portable.zip" "$BUILD/x"
  chmod +x "$BUILD/x/cloudsitrep/run.sh"
fi
rm -rf "$DEST"
mkdir -p "$(dirname "$DEST")"
mv "$BUILD/x/cloudsitrep" "$DEST"
"$DEST/run.sh" verify | tail -1
echo
echo "Ready: cd $DEST && ./run.sh      (${branch} @ ${commit}, unsigned local build)"
