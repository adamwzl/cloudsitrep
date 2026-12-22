"""CloudSitrep portable launcher: the same steps on Linux and Windows.

Started by run.sh / run.cmd as `python -I -B -X utf8 launch.py [command] [options]`:
  -I    isolated: no PYTHON* variables, no user site, neither this folder nor the current
        directory on the import path, so a stray boto3.py or zipfile.py can't be imported
  AWS SDK: the bundled boto3, botocore and urllib3, so what runs is what was checked. Set
        CLOUDSITREP_BUNDLED_BOTO3=0 to use the boto3 installed for this Python instead (it is not
        checked); that is the one case where the user site is added, after everything else.
  -B    no .pyc files written into the bundle (and none read: see private_bytecode_cache)
  -X utf8  UTF-8 for files and the console on every OS (Windows consoles default to cp1252)

Steps: check Python >= 3.10; verify every bundle file against SHA256SUMS (SI-7); put the tool
and the bundled packages on an explicit import path; run CloudSitrep with private file
permissions and the bundle's defaults. Nothing is downloaded or installed, except by `update` (menu
choice 7), and only when you start it.

Commands:  (none) menu at a terminal, full scan when not (cron, a pipe) | menu | scan [options] | preflight |
           list | policy | verify | update | help | scan options
Exit codes: 0 complete, 3 partial (preflight: endpoints with no route), 4 failed, 2 usage error,
            5 integrity check failed, 10 (update --check) a newer release exists.
"""
import sys

if sys.version_info < (3, 10):
    sys.stderr.write("CloudSitrep needs Python 3.10 or newer (this is %d.%d).\n" % sys.version_info[:2])
    sys.stderr.write("On AWS CloudShell, Amazon Linux or RHEL: sudo dnf install -y python3.11 ; on Windows: python.org\n")
    sys.exit(1)

import atexit  # noqa: E402 - after the version check, so old Pythons get a clear message
import hashlib  # noqa: E402
import importlib.machinery  # noqa: E402
import os  # noqa: E402
import shutil  # noqa: E402
import stat  # noqa: E402
import tempfile  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
# Every file name ending that is code, or can start code: all the suffixes this Python imports (.py, .pyc,
# .so / .pyd extension modules incl. tagged ones like .cpython-312-x86_64-linux-gnu.so; .pyw only on Windows,
# so it is named too) plus scripts and .pth files. Taken from importlib so the list can't fall behind.
CODE = tuple(sorted({s.lower() for s in importlib.machinery.all_suffixes()} |
                    {".py", ".pyw", ".pyc", ".pyd", ".so", ".dll", ".pth", ".sh", ".cmd", ".bat", ".ps1"}))


def private_bytecode_cache() -> str:
    """Never load compiled code from a __pycache__ folder next to the sources. -B only stops WRITING .pyc files:
    Python still READS them, and an unchecked-hash .pyc is run without looking at its source, so one planted
    beside a bundled module would bypass the SHA256SUMS check (which skips __pycache__). Pointing
    sys.pycache_prefix (3.8+) at a fresh empty folder makes Python look for bytecode only there, so every
    module is compiled from the source file that was verified. The folder is removed at exit."""
    d = tempfile.mkdtemp(prefix="cloudsitrep-pyc-")
    sys.pycache_prefix = d
    atexit.register(shutil.rmtree, d, True)
    return d


def _is_link(path: str) -> bool:
    """A symlink, or on Windows a junction (islink() is false for those). Only the junction's own reparse tag
    counts: OneDrive placeholders are reparse points too, and are ordinary files."""
    if os.path.islink(path):
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return getattr(st, "st_reparse_tag", 0) == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", -1)


# files Windows Explorer drops into a folder on its own
OS_DROPPINGS = ("Thumbs.db", "desktop.ini")


def verify(verbose: bool = False) -> int:
    """0 when every file listed in SHA256SUMS matches and nothing was added. In the program folders (any top-level
    folder that holds a listed file) every unlisted file fails, data included: botocore reads its endpoints and
    API models from there. Elsewhere (the bundle's top level, a folder of your own) an unlisted code file, link
    or build-info.json fails, so a saved report or note doesn't stop the tool. Compiled .pyc files in a
    __pycache__ folder are never loaded and are only counted."""
    man = os.path.join(HERE, "SHA256SUMS")
    if not os.path.isfile(man):
        print("integrity: SHA256SUMS manifest is missing - refusing to run", file=sys.stderr)
        return 5
    listed, bad, compiled = {}, [], 0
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
    # folded case: on Windows "Vendor-AWS" and "vendor-aws" are the same folder
    program = {rel.split("/")[0].casefold() for rel in listed if "/" in rel}
    for d, dirs, files in os.walk(HERE):
        # os.walk lists a symlinked folder in `dirs` but does not enter it, while an import would: a link to
        # elsewhere would bring in code that was never hashed. Any link in the bundle fails.
        for name in dirs + files:
            if _is_link(os.path.join(d, name)):
                bad.append("unexpected link: " + os.path.relpath(os.path.join(d, name), HERE).replace(os.sep, "/"))
        dirs[:] = [n for n in dirs if not _is_link(os.path.join(d, n))]     # reported; never walked into
        for f in files:
            rel = os.path.relpath(os.path.join(d, f), HERE).replace(os.sep, "/")
            if rel == "SHA256SUMS" or rel in listed:
                continue
            # only .pyc files are excused: botocore would read a data folder that is merely named __pycache__
            if os.path.basename(d) == "__pycache__" and f.lower().endswith(".pyc"):
                compiled += 1
                continue
            top, inside, _ = rel.partition("/")
            if f.lower().endswith(CODE):
                bad.append("unexpected code: " + rel)
            elif inside and top.casefold() in program and f not in OS_DROPPINGS:
                bad.append("unexpected file: " + rel)
    # build-info.json is not code, but it decides what `update` does (fetch and merge in a folder it names), so
    # it is covered by the manifest like the code is: present only when listed
    if os.path.lexists(os.path.join(HERE, "build-info.json")) and "build-info.json" not in listed:
        bad.append("unexpected file: build-info.json")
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
        if compiled:
            print("note: %d compiled .pyc file(s) found in the bundle - ignored: compiled files are never loaded"
                  % compiled)
        print(sdk_line())
        with open(man, "rb") as fh:
            print("SHA256SUMS digest: " + hashlib.sha256(fh.read()).hexdigest())
    return 0


def _has(module: str, paths) -> bool:
    return any(os.path.isdir(os.path.join(p, module)) for p in paths if p)


LATE: list = []     # import_path() puts the user site here: main() appends it after the standard library


def _wants_installed() -> bool:
    """CLOUDSITREP_BUNDLED_BOTO3=0. Unset, 1 or anything unrecognised means the bundled copy."""
    return os.environ.get("CLOUDSITREP_BUNDLED_BOTO3", "").strip().lower() in ("0", "off", "no", "false")


def _user_site() -> str:
    """The platform's default user site. -I does not stop site from reading PYTHONUSERBASE (it has already
    done so at startup), so PYTHON* variables are set aside and the folder is worked out again."""
    try:
        import site
        saved = {k: os.environ.pop(k) for k in list(os.environ) if k.upper().startswith("PYTHON")}
        try:
            site.USER_BASE = site.USER_SITE = None
            return site.getusersitepackages()
        finally:
            os.environ.update(saved)
    except Exception:  # noqa: BLE001 - some embedded Pythons have no user site
        return ""


def _installed_sdk() -> tuple:
    """(folder of the installed boto3 to use or "", user site to add or ""). Both empty: the bundled copy."""
    if not _wants_installed():
        return "", ""
    system = [p for p in sys.path if p and os.path.isdir(p)]
    user = _user_site()
    found = next((p for p in system + [user] if _has("boto3", [p])), "")
    if not found:
        return "", ""
    # awscrt (needed by `aws login` credentials) may be in the user site even when boto3 is not
    return found, user if found == user or _has("awscrt", [user]) else ""


def sdk_line() -> str:
    """For `verify`: which AWS SDK a run from here would use."""
    found = _installed_sdk()[0]
    if found:
        return "AWS SDK for a run: the boto3 installed in %s (not covered by SHA256SUMS)" % found
    if _wants_installed():
        return "AWS SDK for a run: bundled (CLOUDSITREP_BUNDLED_BOTO3=0, but no boto3 is installed)"
    return "AWS SDK for a run: bundled (CLOUDSITREP_BUNDLED_BOTO3=0 uses an installed boto3 instead)"


def import_path() -> list:
    """The tool, the bundled openpyxl and the bundled AWS SDK; with CLOUDSITREP_BUNDLED_BOTO3=0 the boto3
    installed for this Python, when there is one. A user site that is needed then is not in the returned
    list but in LATE, to go after everything else."""
    paths = [HERE, os.path.join(HERE, "vendor")]
    del LATE[:]
    found, user = _installed_sdk()
    if user:
        # LATE, not `paths`: after the standard library, so a json.py or ssl.py sitting in the user site can
        # never shadow the real module (boto3 is still found there)
        LATE.append(user)
    if not found:
        paths += [os.path.join(HERE, "vendor-aws"), os.path.join(HERE, "vendor-urllib3")]
        if _wants_installed():
            print("CLOUDSITREP_BUNDLED_BOTO3=0, but no boto3 is installed for this Python: using the bundled "
                  "copy.", file=sys.stderr)
    return paths


def _bundled_sdk_only() -> None:
    """Drop any copy a .pth file imported at startup, and say what to do when the bundled SDK lacks an extra."""
    if sys.flags.isolated:          # a real run (run.sh / run.cmd), not an import of this file
        for name in [n for n in sys.modules if n.split(".")[0] in ("boto3", "botocore", "s3transfer", "urllib3")]:
            del sys.modules[name]
    try:
        from botocore.exceptions import MissingDependencyException
    except ImportError:
        return
    hint = (" (CloudSitrep is using its bundled AWS SDK: install boto3[crt] for this Python and set "
            "CLOUDSITREP_BUNDLED_BOTO3=0.)")
    if hint not in MissingDependencyException.fmt:
        MissingDependencyException.fmt += hint


def usage() -> None:
    launcher = "run.cmd" if os.name == "nt" else "./run.sh"
    print("""CloudSitrep portable - runs from this folder with no internet and nothing installed
(update is the one command that goes online, only when you run it).

  {0}                      interactive menu (with no terminal, e.g. cron: a full scan)
  {0} scan                 full scan: every service, every enabled region -> Excel, HTML, CSV, zipped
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


def interactive() -> bool:
    """A person at a terminal (both ends), not cron, a CI job or a pipe."""
    try:
        return sys.stdin.isatty() and sys.stdout.isatty()
    except (AttributeError, ValueError):
        return False


def output_root() -> str:
    return os.environ.get("CLOUDSITREP_OUTPUT_ROOT") or os.path.join(os.path.expanduser("~"), "cloudsitrep-output")


def main(argv) -> int:
    private_bytecode_cache()       # before anything from the bundle is imported
    if argv[:1] == ["verify"]:
        return verify(verbose=True)
    rc = verify()
    if rc:
        return rc
    os.umask(0o077)       # reports describe the whole account: every file written is private
    front = import_path()
    sys.path[:] = front + [p for p in sys.path if p not in ("", ".", HERE)] + LATE
    if os.path.join(HERE, "vendor-aws") in front:
        _bundled_sdk_only()
    import warnings
    from cloudsitrep.cli import main as cli

    if not argv and interactive():
        argv = ["menu"]           # at a terminal, no arguments: the menu (a scheduled job still gets a full scan)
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
        if cmd == "export" and not any(a == "--audit-log" or a.startswith("--audit-log=") for a in rest):
            rest = ["--audit-log", audit] + rest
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
