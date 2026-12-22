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
# Optional argument: where to unpack (default ~/cloudsitrep-bundle). A previous build there is replaced only
# once the new one passes its check; it is removed only if it holds nothing but its own unchanged files.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="${1:-$HOME/cloudsitrep-bundle}"
DEST="${DEST%/}"
PY="${PYTHON:-python3}"
case "$DEST" in /*|[A-Za-z]:*) ;; *) DEST="$PWD/$DEST" ;; esac     # absolute, because the script changes folder below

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
SWAP=""     # set while the new build is going into place
OLD=""      # where the previous build was moved
# shellcheck disable=SC2317  # run by the trap
finish() {
  if [ -n "$SWAP" ]; then
    rm -rf "$DEST"        # our own half-made or failed copy
    if [ -n "$OLD" ]; then
      if mv "$OLD" "$DEST"; then echo "The previous build is back at $DEST." >&2
      else echo "The previous build is at $OLD." >&2; fi
    fi
  fi
  rm -rf "$BUILD"
}
trap finish EXIT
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
mkdir -p "$(dirname "$DEST")"
if [ -e "$DEST" ]; then
  to="$DEST.old"
  n=2
  while [ -e "$to" ] || [ -L "$to" ]; do to="$DEST.old-$n"; n=$((n + 1)); done
  mv "$DEST" "$to"
  OLD="$to"
fi
SWAP=1
mv "$BUILD/x/cloudsitrep" "$DEST"
"$DEST/run.sh" verify | tail -1
SWAP=""
if [ -n "$OLD" ]; then
  if "$PY" -I -B -c 'import sys, pathlib; sys.path.insert(0, sys.argv[1]); from cloudsitrep.update import pure_bundle
sys.exit(0 if pure_bundle(pathlib.Path(sys.argv[2])) else 1)' "$SRC" "$OLD"; then
    rm -rf "$OLD"
  else
    echo "Kept the previous build at $OLD (it has files of your own, or changed ones)."
  fi
fi
echo
echo "Ready: cd $DEST && ./run.sh      (${branch} @ ${commit}, unsigned local build)"
