"""CloudSitrep portable launcher: the same steps on Linux and Windows.

Started by run.sh / run.cmd as `python -I -B -X utf8 launch.py [command] [options]`:
  -I    isolated: no PYTHON* variables, no user site, neither this folder nor the current
        directory on the import path, so a stray boto3.py or zipfile.py can't be imported
  -B    no .pyc files written into the bundle
  -X utf8  UTF-8 for files and the console on every OS (Windows consoles default to cp1252)

Steps: check Python >= 3.9; verify every bundle file against SHA256SUMS (SI-7); put the tool
and the bundled packages on an explicit import path; run CloudSitrep with private file
permissions and the bundle's defaults. Nothing is downloaded or installed, except by `update` (menu
choice 7), and only when you start it.

Commands:  (none) full scan | menu | preflight | list | policy | verify | update | help | scan options
Exit codes: 0 complete, 3 partial (preflight: endpoints with no route), 4 failed, 2 usage error,
            5 integrity check failed, 10 (update --check) a newer release exists.
"""
import sys

if sys.version_info < (3, 9):
    sys.stderr.write("CloudSitrep needs Python 3.9 or newer (this is %d.%d).\n" % sys.version_info[:2])
    sys.exit(1)

import hashlib  # noqa: E402 - after the version check, so old Pythons get a clear message
import os  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
CODE = (".py", ".sh", ".cmd", ".bat", ".ps1", ".pth", ".so", ".pyd", ".dll", ".pyc")


def verify(verbose: bool = False) -> int:
    """0 when every file listed in SHA256SUMS matches and no unlisted code file exists."""
    man = os.path.join(HERE, "SHA256SUMS")
    if not os.path.isfile(man):
        print("integrity: SHA256SUMS manifest is missing - refusing to run", file=sys.stderr)
        return 5
    listed, bad = {}, []
    with open(man, encoding="utf-8") as fh:
        for line in fh:
            digest, _, rel = line.rstrip("\r\n").partition("  ")
            if rel:
                listed[rel] = digest
    for rel, digest in listed.items():
        path = os.path.join(HERE, *rel.split("/"))
        if not os.path.isfile(path):
            bad.append("missing:  " + rel)
            continue
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        if h.hexdigest() != digest:
            bad.append("modified: " + rel)
    for d, dirs, files in os.walk(HERE):
        dirs[:] = [x for x in dirs if x != "__pycache__"]
        for f in files:
            rel = os.path.relpath(os.path.join(d, f), HERE).replace(os.sep, "/")
            if rel != "SHA256SUMS" and rel not in listed and f.lower().endswith(CODE):
                bad.append("unexpected code: " + rel)
    if bad:
        print("integrity: CHECK FAILED - the bundle has been altered:", file=sys.stderr)
        for b in bad[:20]:
            print("  " + b, file=sys.stderr)
        if any(b.startswith("modified:") and b.endswith((".cmd", ".sh")) for b in bad):
            print("  (a .cmd/.sh changed: was the zip extracted with line-ending conversion? Extract it "
                  "as-is, e.g. with Windows Explorer, 'tar -xf' or 'unzip' without -a)", file=sys.stderr)
        return 5
    if verbose:
        print("integrity: OK - %d files match SHA256SUMS" % len(listed))
        with open(man, "rb") as fh:
            print("SHA256SUMS digest: " + hashlib.sha256(fh.read()).hexdigest())
    return 0


def _has(module: str, paths) -> bool:
    return any(os.path.isdir(os.path.join(p, module)) for p in paths if p)


def import_path() -> list:
    """The tool, the bundled openpyxl, and boto3: the one already installed for this Python if
    there is one (CloudShell keeps it current), otherwise the bundled, pinned copy."""
    paths = [HERE, os.path.join(HERE, "vendor")]
    system = [p for p in sys.path if p and os.path.isdir(p)]
    user = ""
    try:
        import site
        user = site.getusersitepackages()   # -I hides the user site; still use its boto3 if that's where it is
    except Exception:  # noqa: BLE001 - some embedded Pythons have no user site
        user = ""
    if os.environ.get("CLOUDSITREP_BUNDLED_BOTO3", "").lower() in ("1", "on", "yes", "true"):
        installed = False
    elif _has("boto3", system):
        installed = True
    elif user and _has("boto3", [user]):
        paths.append(user)
        installed = True
    else:
        installed = False
    if not installed:
        if sys.version_info >= (3, 10):
            paths += [os.path.join(HERE, "vendor-aws"), os.path.join(HERE, "vendor-urllib3")]
            print("Using bundled boto3 (none installed for this Python).", file=sys.stderr)
        else:
            # botocore supports only urllib3 1.26.x on Python 3.9 (see SECURITY.md); 3.10+ preferred
            paths += [os.path.join(HERE, "vendor-aws"), os.path.join(HERE, "vendor-urllib3-py39")]
            print("Using bundled boto3 on Python 3.9 (urllib3 1.26.20; Python 3.10+ preferred - see "
                  "SECURITY.md).", file=sys.stderr)
    return paths


def usage() -> None:
    launcher = "run.cmd" if os.name == "nt" else "./run.sh"
    print("""CloudSitrep portable - runs from this folder with no internet and nothing installed
(update is the one command that goes online, only when you run it).

  {0}                      full scan: every service, every enabled region -> Excel, HTML, CSV, zipped
  {0} menu                 interactive menu
  {0} preflight [-r ..]    can this machine reach every AWS endpoint? (no internet / VPC endpoints)
  {0} export -s ec2_instances --where State=stopped   just those rows, as a small xlsx
  {0} export --list        sheets you can export, and the saved scans they come from
  {0} combine a.zip b.zip  one report from separate single-account scans (no AWS access needed)
  {0} -r us-east-1 -s patching,ec2_instances     any `scan` options
  {0} update [--check]     check GitHub for a newer release and update this copy (asks first);
                           --check only reports. The only command that uses the internet.
  {0} list | policy | verify | help
  {0} --boundary boundary.txt                    scope regions (and accounts) from a boundary file

Output: {1}
Exit codes: 0 complete, 3 partial, 4 failed, 2 usage error, 5 integrity check failed,
            10 (update --check) a newer release exists.
""".format(launcher, output_root()))


def output_root() -> str:
    return os.environ.get("CLOUDSITREP_OUTPUT_ROOT") or os.path.join(os.path.expanduser("~"), "cloudsitrep-output")


def main(argv) -> int:
    if argv[:1] == ["verify"]:
        return verify(verbose=True)
    rc = verify()
    if rc:
        return rc
    os.umask(0o077)       # reports describe the whole account: every file written is private
    sys.path[:] = import_path() + [p for p in sys.path if p not in ("", ".", HERE)]
    import warnings
    warnings.filterwarnings("ignore", message=".*Boto3 will no longer support Python.*")
    from cloudsitrep.cli import main as cli

    cmd = argv[0] if argv else ""
    if cmd in ("help", "-h", "--help"):
        usage()
        cli(["scan", "--help"])
        return 0
    if cmd in ("list", "policy", "preflight", "update", "--version"):
        return cli(argv)
    out = output_root()
    os.makedirs(out, exist_ok=True)
    audit = os.path.join(out, "audit.log")
    if cmd in ("export", "diagnostics", "combine"):
        rest = list(argv[1:])
        if not any(a in ("-o", "--output") or a.startswith("--output=") for a in rest):
            rest = ["-o", out] + rest
        return cli([cmd] + rest)
    if cmd == "menu":
        os.environ["CLOUDSITREP_OUTPUT"] = out
        os.environ["CLOUDSITREP_AUDIT_LOG"] = audit
        return cli(["menu"])
    args = argv[1:] if cmd == "scan" else list(argv)
    if not any(a in ("-f", "--format") or a.startswith("--format=") for a in args):
        args += ["-f", "xlsx,html,csv"]       # default: everything
    return cli(["scan", "-o", out, "--audit-log", audit] + args)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        print("\nStopped.", file=sys.stderr)
        sys.exit(130)
