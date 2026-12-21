#!/usr/bin/env python3
"""Build the portable all-in-one bundle reproducibly.

    python3 tools/make_bundle.py OUT_DIR [--source GIT_CHECKOUT]

Creates OUT_DIR/cloudsitrep/ with:
  cloudsitrep/ policies/ docs               the tool
  launch.py run.sh run.cmd                  launchers (launch.py: integrity check + import path, every OS)
  vendor/ vendor-aws/ vendor-urllib3*/      pinned third-party packages (pure Python)
  sbom.cdx.json                             CycloneDX 1.5 SBOM, with SHA-256 of each wheel
  build-info.json                           only with --source: where the checkout is, so `update` can pull
  SHA256SUMS                                hash of every file; run.sh verifies it before each run
and OUT_DIR/cloudsitrep-portable.zip: upload or copy it anywhere with Python 3.9+ (CloudShell, a
Linux/Windows host, an isolated VPC with no internet), unzip, run. Nothing is installed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess  # nosec B404 - build-time only, fixed argument lists, no shell
import sys
import tempfile
import uuid
import zipfile
from datetime import datetime, timezone
from email.parser import Parser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from cloudsitrep import __version__  # noqa: E402

# (target dir, python version used for resolution, requirements file). Each file pins name==version
# with the SHA-256 of the wheel, and pip is run with --require-hashes: a package replaced or tampered
# with on the index (or on the way) is refused, and the same version can't change under the same pin.
REQ_DIR = ROOT / "tools" / "requirements"
VENDOR = [
    ("vendor", "3.9", "requirements-vendor.txt"),
    ("vendor-aws", "3.9", "requirements-vendor-aws.txt"),
    ("vendor-urllib3", "3.10", "requirements-vendor-urllib3.txt"),          # Python 3.10+: fully patched
    ("vendor-urllib3-py39", "3.9", "requirements-vendor-urllib3-py39.txt"),  # Python 3.9: last line botocore supports
]
INDEX_URL = "https://pypi.org/simple"
COPY = ["cloudsitrep", "policies", "docs", "launch.py", "run.sh", "run.cmd", "LICENSE", "README.md", "CLOUDSHELL.md", "SECURITY.md",
        "CHANGELOG.md"]


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def pins(req_file: str) -> list[str]:
    """The `name==version` of a requirements file, without the hashes (SBOM and the pip-audit input)."""
    out = []
    for line in (REQ_DIR / req_file).read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].split(" --hash", 1)[0].strip()
        if line:
            out.append(line)
    return out


def pip(*args: str) -> None:
    # --isolated: pip ignores every PIP_* variable (PIP_INDEX_URL, PIP_EXTRA_INDEX_URL, PIP_FIND_LINKS ...) and
    # its config files, so no other index can supply a package; proxy variables (HTTPS_PROXY) still work
    env = {k: v for k, v in os.environ.items() if not k.startswith("PIP_")}
    # -I and a fixed working folder: a pip.py or similar in the folder you ran from is never imported
    subprocess.run([sys.executable, "-I", "-m", "pip", "--isolated", *args], check=True, env=env,  # nosec B603
                   cwd=str(ROOT))


def git_info(source: Path) -> dict:
    """What the Update check needs to know about the checkout a bundle is built from."""
    def git(*args: str) -> str:
        try:
            r = subprocess.run(["git", "-C", str(source), *args], capture_output=True, text=True)  # nosec B603 B607
        except OSError:                             # no git on this build host: branch/commit stay blank
            return ""
        return r.stdout.strip() if r.returncode == 0 else ""
    return {"built_from": "git", "source": str(source.resolve()),
            "branch": git("rev-parse", "--abbrev-ref", "HEAD"), "commit": git("rev-parse", "--short", "HEAD")}


def main(out: Path, source: Path | None = None) -> Path:
    dest = out / "cloudsitrep"
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    for name in COPY:
        src = ROOT / name
        if src.is_dir():
            shutil.copytree(src, dest / name, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        elif src.exists():
            shutil.copy2(src, dest / name)
    (dest / "run.sh").chmod(0o755)
    # Line endings are part of the signed bytes: run.sh must be LF (bash), run.cmd CRLF (cmd.exe).
    if b"\r" in (dest / "run.sh").read_bytes():
        sys.exit("run.sh has CRLF line endings (check .gitattributes / core.autocrlf)")
    cmd = (dest / "run.cmd").read_bytes()
    if cmd.count(b"\n") != cmd.count(b"\r\n"):
        sys.exit("run.cmd must have CRLF line endings (check .gitattributes)")

    components = []
    with tempfile.TemporaryDirectory() as tmp:
        for target, pyver, req_file in VENDOR:
            wheels = Path(tmp) / target
            pip("download", "-q", "--index-url", INDEX_URL, "--require-hashes", "--no-deps", "--only-binary=:all:",
                "--implementation", "py", "--abi", "none", "--platform", "any", "--python-version", pyver,
                "-d", str(wheels), "-r", str(REQ_DIR / req_file))
            for whl in sorted(wheels.glob("*.whl")):
                # The wheels are for the target Python (pyver), not the one running this build: unpacking
                # the 3.10+ urllib3 on Python 3.9 (AWS CloudShell) must not be refused.
                pip("install", "-q", "--no-deps", "--no-index", "--ignore-requires-python",
                    "--target", str(dest / target), str(whl))
                with zipfile.ZipFile(whl) as z:
                    meta_name = next(n for n in z.namelist() if n.endswith(".dist-info/METADATA"))
                    meta = Parser().parsestr(z.read(meta_name).decode("utf-8", "replace"))
                lic = meta.get("License-Expression") or (meta.get("License") or "").split("\n")[0][:80]
                if not lic:
                    lic = next((c.split("::")[-1].strip() for c in meta.get_all("Classifier") or []
                                if c.startswith("License ::")), "")
                name, ver = meta["Name"], meta["Version"]
                components.append({
                    "type": "library", "bom-ref": f"pkg:pypi/{name.lower()}@{ver}", "name": name,
                    "version": ver, "purl": f"pkg:pypi/{name.lower()}@{ver}",
                    "hashes": [{"alg": "SHA-256", "content": sha256(whl)}],
                    "licenses": [{"license": {"name": lic}}] if lic else [],
                    "properties": [{"name": "cloudsitrep:bundle-dir", "value": target},
                                   {"name": "cloudsitrep:wheel", "value": whl.name}],
                })
            shutil.rmtree(dest / target / "bin", ignore_errors=True)

    sbom = {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "component": {"type": "application", "bom-ref": f"cloudsitrep@{__version__}", "name": "cloudsitrep",
                          "version": __version__, "licenses": [{"license": {"id": "MIT"}}]},
        },
        "components": components,
        "dependencies": [{"ref": f"cloudsitrep@{__version__}", "dependsOn": [c["bom-ref"] for c in components]}],
    }
    (dest / "sbom.cdx.json").write_text(json.dumps(sbom, indent=2) + "\n")

    if source is not None:     # before SHA256SUMS, so the manifest covers it
        (dest / "build-info.json").write_text(json.dumps(git_info(source), indent=2) + "\n")

    for p in dest.rglob("__pycache__"):
        shutil.rmtree(p, ignore_errors=True)
    files = sorted(p for p in dest.rglob("*") if p.is_file() and p.name != "SHA256SUMS")
    (dest / "SHA256SUMS").write_text(
        "".join(f"{sha256(p)}  {p.relative_to(dest).as_posix()}\n" for p in files))

    zpath = out / "cloudsitrep-portable.zip"
    zpath.unlink(missing_ok=True)
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for p in sorted(dest.rglob("*")):
            info = zipfile.ZipInfo.from_file(p, p.relative_to(out).as_posix())
            if p.is_dir():
                z.writestr(info, b"")
                continue
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, p.read_bytes())
    # Release artifacts next to the zip (published, and signed, by .github/workflows/release.yml)
    shutil.copy2(dest / "sbom.cdx.json", out / "sbom.cdx.json")
    modern = [r for d, _, f in VENDOR if d != "vendor-urllib3-py39" for r in pins(f)]
    legacy = [r for d, _, f in VENDOR if d != "vendor-urllib3" for r in pins(f)]
    (out / "requirements-bundled.txt").write_text("\n".join(modern) + "\n")
    (out / "requirements-bundled-py39.txt").write_text("\n".join(legacy) + "\n")
    digests = (f"CloudSitrep {__version__}\n"
               f"cloudsitrep-portable.zip SHA-256: {sha256(zpath)}\n"
               f"SHA256SUMS digest (./run.sh verify): {sha256(dest / 'SHA256SUMS')}\n")
    (out / "DIGESTS.txt").write_text(digests)
    print(f"bundle: {zpath}")
    print(f"SHA256SUMS digest: {sha256(dest / 'SHA256SUMS')}")
    print(f"zip sha256:        {sha256(zpath)}")
    return zpath


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("out", type=Path)
    ap.add_argument("--source", type=Path, default=None,
                    help="the git checkout this build comes from (records it in build-info.json); "
                         "release builds leave it out")
    a = ap.parse_args()
    main(a.out.resolve(), a.source)
