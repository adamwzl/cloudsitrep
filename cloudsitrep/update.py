"""Check for updates: compare this copy with the latest GitHub release and update it if asked.

The one thing CloudSitrep contacts besides AWS, and only when you start it (menu choice 7, or
`./run.sh update`). Standard library only. What an update does depends on how this copy was made:

  git bundle      built by tools/from-git.sh (build-info.json says where the checkout is):
                  fetches in the checkout, shows the new commits, fast-forwards to the last one shown,
                  then tools/from-git.sh rebuilds this folder
  release zip     downloads the release's cloudsitrep-portable.zip and DIGESTS.txt from
                  github.com/adamwzl/cloudsitrep, checks the SHA-256, unpacks next to this folder,
                  runs the new copy's integrity check (SHA256SUMS), then swaps the folders; nothing is
                  deleted until the new copy is in place
  git checkout    `python -m cloudsitrep` from a clone: the same fetch and fast-forward, no rebuild
  pip install     reports the latest release and how to upgrade

Nothing is installed without a yes. `--check` changes no program files; in a git checkout it runs
`git fetch`, which updates remote-tracking refs and tags. Reports and settings live in
~/cloudsitrep-output, outside the bundle, and are never touched.

Exit codes of `update --check`: 0 up to date, 10 an update is available, 4 could not check.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import socket
import ssl
import stat
import subprocess  # nosec B404 - git and the bundle's own scripts, fixed argument lists, no shell
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from . import __version__, version_label

REPO = "adamwzl/cloudsitrep"
API_URL = f"https://api.github.com/repos/{REPO}/releases/latest"
DOWNLOAD_URL = f"https://github.com/{REPO}/releases/download/{{tag}}/{{name}}"
PAGE_URL = f"https://github.com/{REPO}/releases/tag/{{tag}}"
ZIP_NAME = "cloudsitrep-portable.zip"
DIGESTS_NAME = "DIGESTS.txt"
TOP = "cloudsitrep"

EXIT_OK = 0
EXIT_AVAILABLE = 10      # `update --check`: a newer release exists
EXIT_FAILED = 4          # could not check, or the update failed (nothing was changed unless it says so)

TIMEOUT = 15
MAX_JSON = 1 << 20
MAX_DIGESTS = 1 << 16
MAX_ZIP = 200 << 20
MAX_UNPACKED = 1 << 30
ALLOWED_HOSTS = ("github.com", "githubusercontent.com")   # GitHub serves release assets from its CDN
_TAG = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
_DIGEST_LINE = re.compile(r"^cloudsitrep-portable\.zip SHA-256: ([0-9a-fA-F]{64})\s*$", re.M)
_VERSION_LINE = re.compile(r"""^__version__\s*=\s*["']([^"']+)["']""", re.M)

Say = Callable[[str], None]
Confirm = Callable[[str], bool]


class UpdateError(Exception):
    """Something went wrong; nothing was changed unless the message says so."""


class NetworkError(UpdateError):
    """GitHub could not be reached (no internet, a VPC with no route, a proxy, a rate limit)."""


@dataclass
class Release:
    tag: str
    version: str
    published: str
    url: str
    immutable: bool = False        # GitHub's own flag: published files and the tag can never be replaced


@dataclass
class Install:
    kind: str                      # "git-bundle", "release", "git-checkout", "pip-checkout" or "pip"
    root: Path                     # the bundle folder (or the checkout)
    source: Optional[Path] = None  # the git checkout (git-bundle, git-checkout)
    branch: str = ""
    commit: str = ""
    note: str = ""
    pip: str = ""                  # "pip install ." / "pip install -e .": how it was installed from the checkout

    def describe(self) -> str:
        if self.kind == "git-bundle":
            return f"built from git {self.branch or '?'} @ {self.commit or '?'}"
        if self.kind == "git-checkout":
            return "git checkout"
        if self.kind == "pip-checkout":
            return f"{self.pip} from the git checkout {self.source}"
        return "release zip" if self.kind == "release" else "pip"


@dataclass
class Outcome:
    code: int
    stop: bool = False             # the code on disk changed: the menu must exit, not carry on


@dataclass
class GitState:
    branch: str
    commit: str
    upstream: str = ""
    ahead: int = 0
    behind: int = 0
    dirty: bool = False
    log: list = field(default_factory=list)
    version: str = ""
    target: str = ""               # full SHA of the upstream as listed; only this is merged


# ---- pure helpers (no network, no subprocess) --------------------------------------------------

def tag_version(tag: object) -> Optional[str]:
    """'v0.25.0' -> '0.25.0'; anything that isn't exactly vX.Y.Z -> None."""
    if not isinstance(tag, str) or not _TAG.fullmatch(tag):
        return None
    return tag[1:]


def parse_version(text: str) -> tuple:
    """'0.25.0' -> (0, 25, 0). A suffix such as '0.25.0rc1' compares as 0.25.0 (releases are plain)."""
    nums = re.match(r"^\s*v?(\d+)(?:\.(\d+))?(?:\.(\d+))?", text or "")
    if not nums:
        raise ValueError(f"not a version: {text!r}")
    return tuple(int(n or 0) for n in nums.groups())


def is_newer(latest: str, current: str) -> bool:
    return parse_version(latest) > parse_version(current)


def parse_digests(text: str) -> Optional[str]:
    """The zip's SHA-256 from a release's DIGESTS.txt, lower case; None when there is no such line."""
    m = _DIGEST_LINE.search(text)
    return m.group(1).lower() if m else None


def digests_version(text: str) -> Optional[str]:
    m = re.match(r"^CloudSitrep (\S+)", text)
    return m.group(1) if m else None


def package_version(init_py: Path) -> Optional[str]:
    try:
        m = _VERSION_LINE.search(init_py.read_text(encoding="utf-8"))
    except OSError:
        return None
    return m.group(1) if m else None


def parse_counts(text: str) -> tuple:
    """`git rev-list --left-right --count HEAD...@{u}` -> (ahead, behind)."""
    parts = text.split()
    if len(parts) != 2 or not all(p.isdigit() for p in parts):
        raise UpdateError(f"unexpected git output: {text.strip()[:80]!r}")
    return int(parts[0]), int(parts[1])


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _require_https(url: str) -> None:
    u = urllib.parse.urlsplit(url)
    host = (u.hostname or "").lower()
    if u.scheme != "https" or not any(host == h or host.endswith("." + h) for h in ALLOWED_HOSTS):
        raise UpdateError(f"refusing to contact {url[:80]!r}: only https://github.com addresses are used")


def safe_extract(zip_path: Path, dest: Path, top: str = TOP) -> int:
    """Unpack the members under `top/` into `dest` (the top folder itself is dropped). Rejects absolute
    paths, drive letters, backslashes, `..`, symlinks and special files, anything outside `top/`, and
    absurd sizes - before writing anything. Returns the number of files written."""
    with zipfile.ZipFile(zip_path) as z:
        infos = z.infolist()
        plan = []
        total = 0
        for info in infos:
            name = info.filename
            if not name or name.startswith("/") or "\\" in name or re.match(r"^[A-Za-z]:", name) or "\x00" in name:
                raise UpdateError(f"unsafe path in the zip: {name!r}")
            parts = name.split("/")
            if parts[-1] == "":
                parts.pop()                                  # a folder entry 'cloudsitrep/x/'
            if any(p in ("..", ".", "") for p in parts) or parts[0] != top:
                raise UpdateError(f"unexpected path in the zip (not under {top}/): {name!r}")
            kind = (info.external_attr >> 16) & 0o170000
            if kind not in (0, stat.S_IFREG, stat.S_IFDIR):
                raise UpdateError(f"the zip holds a link or special file: {name!r}")
            total += info.file_size
            if total > MAX_UNPACKED:
                raise UpdateError("the zip unpacks to an unreasonable size")
            plan.append((info, parts[1:], name.endswith("/")))
        base = dest.resolve()
        dest.mkdir(parents=True, exist_ok=True)
        written = 0
        for info, rel, is_dir in plan:
            if not rel:
                continue
            target = base.joinpath(*rel)
            try:
                target.resolve().relative_to(base)
            except ValueError:
                raise UpdateError(f"unsafe path in the zip: {info.filename!r}") from None
            if is_dir:
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(info) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out, 1 << 20)
            if os.name != "nt" and target.suffix == ".sh":
                target.chmod(0o755)
            written += 1
        return written


def read_build_info(root: Path) -> dict:
    try:
        data = json.loads((root / "build-info.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def detect_install(pkg_dir: Optional[Path] = None) -> Install:
    """How this copy was installed. The bundle root is the folder with SHA256SUMS and launch.py above
    the package; build-info.json (written by make_bundle.py --source) says if it was built from git."""
    pkg = Path(pkg_dir or Path(__file__).resolve().parent).resolve()
    root = pkg.parent
    if (root / "SHA256SUMS").is_file() and (root / "launch.py").is_file():
        info = read_build_info(root)
        if info.get("built_from") == "git" and isinstance(info.get("source"), str):
            src = Path(info["source"])
            inst = Install("git-bundle", root, src, str(info.get("branch") or ""), str(info.get("commit") or ""))
            if not (src / ".git").exists():
                inst.kind = "release"
                inst.note = f"it was built from {src}, which is gone, so it is updated like a release zip"
            return inst
        return Install("release", root)
    src, editable = pip_source()
    if (root / ".git").exists():
        return Install("git-checkout", root, root, pip="pip install -e ." if editable else "")
    if src is not None and (src / ".git").exists():
        return Install("pip-checkout", root, src, pip="pip install -e ." if editable else "pip install .")
    return Install("pip", root)


def pip_source() -> tuple:
    """(folder, editable) when pip installed this package from a local folder (`pip install .` in a git
    clone), from pip's direct_url.json (PEP 610); (None, False) otherwise."""
    try:
        from importlib.metadata import PackageNotFoundError, distribution
        text = distribution("cloudsitrep").read_text("direct_url.json")
    except (ImportError, PackageNotFoundError, OSError):
        return None, False
    try:
        data = json.loads(text or "")
    except ValueError:
        return None, False
    url = data.get("url", "") if isinstance(data, dict) else ""
    if not isinstance(url, str) or not url.startswith("file:"):
        return None, False
    folder = Path(urllib.request.url2pathname(urllib.parse.urlsplit(url).path))
    return folder, bool((data.get("dir_info") or {}).get("editable"))


# ---- network and subprocess, each behind one small function (tests replace them) --------------

class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _require_https(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


CERT_HINT = ("If this network inspects HTTPS (a company proxy or an antivirus web shield), its certificate "
             "authority must be trusted by this machine: on Windows it must be in the Windows certificate store, "
             "on Linux point SSL_CERT_FILE at a bundle that includes it.")


def tls_context() -> ssl.SSLContext:
    """Full certificate and host-name checking against the system trust store, as Python 3.12 does it.

    Python 3.13 added VERIFY_X509_STRICT to the default context. It rejects the certificate authorities
    that many HTTPS-inspecting proxies and antivirus products install (for example "Basic Constraints of
    CA cert not marked critical"), although Windows trusts them. Only that flag is cleared: the chain must
    still end in a trusted root, the host name must match, and every downloaded file is still checked
    against its SHA-256 and the release's immutable flag.
    """
    ctx = ssl.create_default_context()
    ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
    return ctx


def _open(url: str, accept: str):
    _require_https(url)
    req = urllib.request.Request(url, headers={"User-Agent": "cloudsitrep-update-check", "Accept": accept})
    # honours HTTPS_PROXY / NO_PROXY
    opener = urllib.request.build_opener(_HttpsOnly, urllib.request.HTTPSHandler(context=tls_context()))
    try:
        # scheme and host were validated by _require_https above (https, github.com only)
        return opener.open(req, timeout=TIMEOUT)  # nosec B310
    except urllib.error.HTTPError as e:
        raise NetworkError(f"GitHub answered HTTP {e.code} for {url.rsplit('/', 1)[-1]}") from None
    except (urllib.error.URLError, OSError, socket.timeout) as e:
        reason = getattr(e, "reason", e)
        hint = f". {CERT_HINT}" if isinstance(reason, ssl.SSLCertVerificationError) else ""
        raise NetworkError(f"{type(reason).__name__}: {reason}{hint}") from None


def http_get(url: str, max_bytes: int, accept: str = "*/*") -> bytes:
    with _open(url, accept) as resp:
        data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise UpdateError("the answer from GitHub is larger than expected - refusing it")
    return data


def download(url: str, dest: Path, max_bytes: int, say: Optional[Say] = None) -> None:
    """Stream `url` to `dest`, never more than `max_bytes`."""
    say = say or (lambda s: None)
    with _open(url, "application/octet-stream") as resp:
        try:
            size = int(resp.headers.get("Content-Length") or 0)
        except ValueError:
            size = 0
        if size > max_bytes:
            raise UpdateError(f"{dest.name} is {size / 1e6:.0f} MB, more than the {max_bytes >> 20} MB allowed")
        say(f"  Downloading {dest.name}" + (f" ({size / 1e6:.1f} MB)" if size else "") + " ...")
        got = 0
        with open(dest, "wb") as out:
            while True:
                chunk = resp.read(1 << 20)
                if not chunk:
                    break
                got += len(chunk)
                if got > max_bytes:
                    raise UpdateError(f"{dest.name} is larger than the {max_bytes >> 20} MB allowed")
                out.write(chunk)
        if size and got != size:
            raise UpdateError(f"{dest.name}: got {got} of {size} bytes")


def fetch_latest() -> Release:
    try:
        data = json.loads(http_get(API_URL, MAX_JSON, "application/vnd.github+json").decode("utf-8"))
    except ValueError:
        raise UpdateError("GitHub's answer was not understood") from None
    tag = data.get("tag_name") if isinstance(data, dict) else None
    version = tag_version(tag)
    if not version:
        raise UpdateError(f"the latest release has an unexpected tag: {str(tag)[:40]!r}")
    # exactly true: a string, 1 or a missing field must not pass
    return Release(tag, version, str(data.get("published_at") or "")[:10], PAGE_URL.format(tag=tag),
                   data.get("immutable") is True)


def require_immutable(rel: Release) -> None:
    """Only a release GitHub marks immutable is installed: with `Enable release immutability` on, its
    files and tag cannot be replaced after publishing, so the zip and its DIGESTS.txt (served from the same
    release) can't both be swapped by someone who gained write access to the repository."""
    if not rel.immutable:
        raise UpdateError(
            f"GitHub does not mark release {rel.tag} immutable, so its files could have been replaced after "
            f"publishing. Nothing was changed. Check it with `gh release verify {rel.tag} --repo {REPO}` or "
            "follow docs/OFFLINE-UPDATE.md.")


_WINDOWS = os.name == "nt"


def _which(name: str) -> Optional[str]:
    """Full path of a program on PATH, or None. Windows looks in the current folder first (for CreateProcess,
    and for shutil.which before Python 3.12 whatever the setting below says), so a git.exe planted there would
    run. There PATH is read here: only its absolute entries count."""
    if not _WINDOWS:
        return shutil.which(name)
    os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"      # inherited by git, bash and their children
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        entry = entry.strip('"')
        if not (os.path.isabs(entry) and os.path.splitdrive(entry)[0]):
            continue                                            # empty, ".", relative or without a drive
        for ext in (".exe", ".cmd", ".bat"):
            path = os.path.join(entry, name + ext)
            if os.path.isfile(path):
                return path
    return None


def _git(src: Path, *args: str, timeout: int = 120) -> tuple:
    """(returncode, text): stdout when it worked, else stderr. Never prompts."""
    git = _which("git")
    if not git:
        return 127, "git was not found on PATH"
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    try:
        p = subprocess.run([git, "-C", str(src), *args], capture_output=True, text=True,  # nosec B603
                           encoding="utf-8", errors="replace", timeout=timeout, env=env,
                           stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError) as e:
        return 127, str(e)
    return p.returncode, (p.stdout if p.returncode == 0 else (p.stderr or p.stdout))


def _have_git() -> bool:
    return _which("git") is not None


def _rebuild(src: Path, dest: Path) -> int:
    """tools/from-git.sh DEST, output streamed. It replaces `dest` only after the new build worked."""
    bash = _which("bash")
    script = src / "tools" / "from-git.sh"
    if not bash or not script.is_file():
        print(f"  Cannot rebuild: {'bash' if not bash else str(script)} not found.")
        return 127
    env = dict(os.environ, PYTHON=sys.executable)
    # fixed working folder (the checkout, not wherever the user ran this from); the script runs python with -I
    return subprocess.run([bash, str(script), str(dest)], env=env, cwd=str(src)).returncode  # nosec B603


def _verify_bundle(folder: Path) -> tuple:
    """The new bundle's own integrity check, run in its own isolated interpreter."""
    try:
        p = subprocess.run([sys.executable, "-I", "-B", "-X", "utf8", str(folder / "launch.py"), "verify"],  # nosec B603
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
    except (OSError, subprocess.SubprocessError) as e:
        return 1, str(e)
    return p.returncode, ((p.stdout or "") + (p.stderr or "")).strip()


# ---- flows -------------------------------------------------------------------------------------

def _start_hint(root: Path) -> str:
    if os.name == "nt":                          # PowerShell 5.1 has no &&, and needs the .\\
        return f'cd "{root}" and then .\\run.cmd menu'
    return f"cd {root} && ./run.sh menu"


def _started_inside(root: Path) -> bool:
    """Windows can't rename a folder that is a console's current directory. We inherit the console's, so
    this finds it before anything is downloaded (another window in the folder still fails at the swap)."""
    if os.name != "nt":
        return False
    try:
        here, top = (os.path.normcase(os.path.realpath(p)) for p in (os.getcwd(), root))
        return os.path.commonpath([here, top]) == top
    except (OSError, ValueError):                # ValueError: another drive
        return False


def _outside_steps(root: Path, say: Say) -> None:
    say(f"Nothing was downloaded or changed. Windows can't replace a folder that is open, and this window is "
        f"inside {root.name}. Quit CloudSitrep if the menu is open, then update from the folder above it "
        "(PowerShell or cmd):")
    say(f'    cd "{root.parent}"')
    say(f"    .\\{root.name}\\run.cmd update")
    say("Close other windows that are open in that folder first.")


def _manual_steps(say: Say, reason: str) -> None:
    say(f"Could not reach GitHub ({reason}).")
    say("Nothing was changed. To update by hand, on a machine that can reach github.com:")
    say(f"    curl -fsSLO https://github.com/{REPO}/releases/latest/download/{ZIP_NAME}")
    say(f"    curl -fsSLO https://github.com/{REPO}/releases/latest/download/{DIGESTS_NAME}")
    say(f"    sha256sum {ZIP_NAME}      (Windows: certutil -hashfile {ZIP_NAME} SHA256)")
    say(f"    gh release verify-asset <tag> {ZIP_NAME} --repo {REPO}   (<tag> = the release, e.g. v1.2.3)")
    say(f"    unzip {ZIP_NAME}")
    say(f"The sha256sum must equal the '{ZIP_NAME} SHA-256' line in {DIGESTS_NAME}, and verify-asset confirms "
        "the zip came from the immutable release. Unzipping makes a new "
        "cloudsitrep folder; reports in ~/cloudsitrep-output stay where they are.")
    say("Copy it across however your site allows. HTTPS_PROXY is honoured here if a proxy is needed.")


def _is_link(path: Path) -> bool:
    """A symlink, or on Windows a junction."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISLNK(st.st_mode) or (
        getattr(st, "st_reparse_tag", 0) == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", -1))


def pure_bundle(folder: Path) -> bool:
    """A CloudSitrep bundle holding nothing of the user's: every file is listed in its own SHA256SUMS and
    unchanged (.pyc in __pycache__ aside), and there are no links. Only such a folder is ever removed."""
    def fail(error):
        raise error
    try:
        if _is_link(folder):
            return False
        listed = {}
        for line in (folder / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
            digest, _, rel = line.partition("  ")
            if rel:
                listed[rel] = digest
        if "launch.py" not in listed or "cloudsitrep/__init__.py" not in listed:
            return False
        for d, dirs, files in os.walk(folder, onerror=fail):
            if any(_is_link(Path(d, n)) for n in dirs + files):
                return False
            for name in files:
                path = Path(d, name)
                rel = path.relative_to(folder).as_posix()
                if rel == "SHA256SUMS" or (path.parent.name == "__pycache__" and name.endswith(".pyc")):
                    continue
                if rel not in listed or not path.is_file() or sha256_file(path) != listed[rel]:
                    return False
    except (OSError, ValueError):
        return False
    return True


def _free_name(path: Path) -> Path:
    """`path`, or `path-2`, `path-3` ... : the first that nothing is using."""
    free, n = path, 1
    while os.path.lexists(free):
        n += 1
        free = path.with_name(f"{path.name}-{n}")
    return free


def _rmtree(path: Path) -> None:
    """Remove a folder. A symlink in its place is unlinked, never followed (the staging and .old folders
    sit in a parent that other users may write to)."""
    if os.path.islink(path):
        os.unlink(path)
        return

    def fix(func, p, _exc):                      # Windows: read-only files
        if not os.path.islink(p):                # chmod would follow the link
            os.chmod(p, stat.S_IWRITE)
        func(p)
    shutil.rmtree(path, onerror=fix)


def install_release(inst: Install, rel: Release, say: Say) -> Outcome:
    root = inst.root
    previous = root.parent / f"{root.name}.old"
    old = _free_name(previous)          # nothing is deleted before the new copy is in place
    staged = None            # set once the fresh staging folder exists (never the install itself)
    tmp = Path(tempfile.mkdtemp(prefix="cloudsitrep-update-"))
    try:
        require_immutable(rel)                    # before anything is downloaded
        zpath, dpath = tmp / ZIP_NAME, tmp / DIGESTS_NAME
        download(DOWNLOAD_URL.format(tag=rel.tag, name=DIGESTS_NAME), dpath, MAX_DIGESTS, say)
        digests = dpath.read_text(encoding="utf-8", errors="replace")
        want = parse_digests(digests)
        if not want:
            raise UpdateError(f"{DIGESTS_NAME} has no '{ZIP_NAME} SHA-256' line - nothing was changed")
        dv = digests_version(digests)
        if dv and dv != rel.version:
            raise UpdateError(f"{DIGESTS_NAME} is for {dv}, not {rel.version} - nothing was changed")
        download(DOWNLOAD_URL.format(tag=rel.tag, name=ZIP_NAME), zpath, MAX_ZIP, say)
        got = sha256_file(zpath)
        if got != want:
            raise UpdateError(f"SHA-256 of the download ({got[:16]}...) does not match {DIGESTS_NAME} "
                              f"({want[:16]}...) - nothing was changed")
        say(f"  SHA-256 matches {DIGESTS_NAME}.")
        # a fresh folder with an unpredictable name, created by us (mode 0700) in the same parent so the
        # final rename stays on one filesystem; nobody can pre-create or redirect it
        try:
            staged = Path(tempfile.mkdtemp(prefix=f"{root.name}.new-", dir=root.parent))
        except OSError as e:
            raise UpdateError(f"could not create a staging folder next to {root.name}: {e}") from None
        try:
            n = safe_extract(zpath, staged)
        except (zipfile.BadZipFile, OSError) as e:
            _rmtree(staged)
            raise UpdateError(f"the zip could not be unpacked: {e}") from None
        except UpdateError:
            _rmtree(staged)
            raise
        say(f"  Unpacked {n} files to {staged}")
        if package_version(staged / "cloudsitrep" / "__init__.py") != rel.version:
            _rmtree(staged)
            raise UpdateError(f"the new copy does not report version {rel.version} - nothing was changed")
        rc, text = _verify_bundle(staged)
        if rc != 0:
            _rmtree(staged)
            detail = text.splitlines()[-1][:200] if text else ""
            raise UpdateError(f"the new copy failed its integrity check (SHA256SUMS), so it was removed. {detail}")
        say("  Integrity check of the new copy: OK (every file matches its SHA256SUMS).")
    except UpdateError as e:
        say(f"Update stopped: {e}")
        return Outcome(EXIT_FAILED)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    moved = False
    try:
        os.rename(root, old)
        moved = True
        os.rename(staged, root)
    except OSError as e:
        if moved:
            try:
                os.rename(old, root)                 # put the current copy back
            except OSError as e2:
                say(f"Could not put {root.name} back: {e2}. The current copy is at {old}.")
        say(f"Could not swap the folders ({e}). On Windows this happens while the folder is in use, for "
            "example when a console's current directory is inside it.")
        say(f"The new copy is verified and waiting at {staged}")
        say("Close this window, then rename that folder to replace this one (or just start it from there).")
        say("Reports and settings in the output folder are untouched.")
        return Outcome(EXIT_FAILED, stop=True)
    say("")
    if old != previous:                 # an earlier .old: removed only if it holds nothing of the user's
        if pure_bundle(previous):
            try:
                _rmtree(previous)
                os.rename(old, previous)
                old = previous
            except OSError as e:
                say(f"Could not remove the earlier {previous.name} ({e}).")
        else:
            say(f"{previous} was kept: it is not an unchanged CloudSitrep bundle.")
    say(f"Updated to {rel.version} (old copy kept at {old}).")
    say(f"Start again: {_start_hint(root)}")
    say("Reports and settings (the output folder) were not touched. To check the release yourself: "
        f"`gh release verify-asset {rel.tag} {ZIP_NAME} --repo {REPO}`, or the Sigstore signature check "
        "in docs/OFFLINE-UPDATE.md.")
    return Outcome(EXIT_OK, stop=True)


def read_git_state(src: Path) -> GitState:
    rc, out = _git(src, "rev-parse", "--abbrev-ref", "HEAD")
    if rc != 0:
        raise UpdateError(f"{src} is not a git checkout ({out.strip()[:80]})")
    rc, head = _git(src, "rev-parse", "--short", "HEAD")
    if rc != 0:
        raise UpdateError(f"could not read HEAD ({head.strip()[:80]})")
    st = GitState(branch=out.strip(), commit=head.strip())
    st.dirty = bool(_git(src, "status", "--porcelain", "--untracked-files=no")[1].strip())
    rc, up = _git(src, "rev-parse", "--abbrev-ref", "@{u}")
    if rc != 0:
        return st
    st.upstream = up.strip()
    rc, sha = _git(src, "rev-parse", "@{u}")
    if rc != 0:
        raise UpdateError(f"could not read {st.upstream} ({sha.strip()[:80]})")
    st.target = sha.strip()
    rc, counts = _git(src, "rev-list", "--left-right", "--count", f"HEAD...{st.target}")
    if rc != 0:                       # never "up to date" when the comparison failed
        raise UpdateError(f"could not compare with {st.upstream} ({counts.strip()[:80]})")
    st.ahead, st.behind = parse_counts(counts)
    if st.behind:
        rc, log = _git(src, "log", "--oneline", "-n", "10", f"HEAD..{st.target}")
        if rc != 0:
            raise UpdateError(f"could not list the new commits ({log.strip()[:80]})")
        st.log = [ln for ln in log.splitlines() if ln][:10]
        rc, init = _git(src, "show", f"{st.target}:cloudsitrep/__init__.py")
        m = _VERSION_LINE.search(init) if rc == 0 else None
        st.version = m.group(1) if m else ""
    return st


def git_update(inst: Install, check_only: bool, confirm: Optional[Confirm], say: Say) -> Outcome:
    src = inst.source or inst.root
    if not _have_git():
        say("git was not found on PATH, so the checkout cannot be updated from here.")
        return Outcome(EXIT_FAILED)
    say(f"Git checkout: {src}")
    rc, out = _git(src, "fetch", "--tags", "--quiet", timeout=300)
    if rc != 0:
        say(f"Could not fetch from the git remote ({out.strip()[:150]}). Nothing was changed.")
        return Outcome(EXIT_FAILED)
    try:
        st = read_git_state(src)
    except UpdateError as e:
        say(f"Update stopped: {e}")
        return Outcome(EXIT_FAILED)
    say(f"  branch {st.branch} @ {st.commit}" + (f", tracking {st.upstream}" if st.upstream else ""))
    # nothing to pull, but the bundle may be older than the checkout (a failed rebuild, or a pull by hand)
    built = inst.commit if inst.kind == "git-bundle" and inst.commit != "?" else ""
    if built and not st.behind and not (st.commit.startswith(built) or built.startswith(st.commit)):
        say(f"  This bundle was built from {built} but the checkout is at {st.commit}: it needs a rebuild.")
        if check_only:
            return Outcome(EXIT_AVAILABLE)
        if st.dirty:
            say("  The checkout has uncommitted changes, so it is not rebuilt. Commit or stash them first.")
            return Outcome(EXIT_OK)
        if not (confirm and confirm(f"Rebuild {inst.root} from the checkout?")):
            say("Nothing was changed.")
            return Outcome(EXIT_OK)
        return _rebuild_bundle(src, inst.root, st.version or st.commit, say)
    if not st.upstream:
        say(f"  Branch {st.branch} has no upstream branch, so there is nothing to pull "
            "(git branch --set-upstream-to=origin/<branch>). Nothing was changed.")
        return Outcome(EXIT_OK)
    if st.behind == 0:
        extra = f" ({st.ahead} local commit{'s' if st.ahead != 1 else ''} not on {st.upstream})" if st.ahead else ""
        say(f"  Up to date with {st.upstream}{extra}.")
        return Outcome(EXIT_OK)
    say(f"  {st.behind} new commit{'s' if st.behind != 1 else ''} on {st.upstream}"
        + (f", version {st.version}" if st.version else "") + ":")
    for ln in st.log:
        say("    " + ln[:110])
    if st.behind > len(st.log):
        say(f"    ... and {st.behind - len(st.log)} more")
    if check_only:
        say("An update is available (run without --check to pull it).")
        return Outcome(EXIT_AVAILABLE)
    if st.dirty:
        say("  The checkout has uncommitted changes, so nothing is pulled. Commit or stash them first.")
        return Outcome(EXIT_OK)
    if st.ahead:
        say(f"  The checkout has {st.ahead} local commit{'s' if st.ahead != 1 else ''} that {st.upstream} "
            "does not have (diverged), so nothing is pulled. Merge or rebase it yourself.")
        return Outcome(EXIT_OK)
    rebuild = inst.kind == "git-bundle"
    q = f"Pull these {st.behind} commits" + (f" and rebuild {inst.root}?" if rebuild else "?")
    if not (confirm and confirm(q)):
        say("Nothing was changed.")
        return Outcome(EXIT_OK)
    # not `git pull`: it would fetch again and take commits that arrived after the list above was shown
    rc, out = _git(src, "merge", "--ff-only", st.target, timeout=300)
    if rc != 0:
        say(f"git merge failed ({out.strip()[:200]}). Nothing was changed.")
        return Outcome(EXIT_FAILED)
    say(f"  Pulled {st.behind} commits.")
    if not rebuild:
        say(f"Updated the checkout to {st.version or st.commit}.")
        if inst.pip:
            # pip copied the old code (and its version) into site-packages; it must be installed again
            say(f"Now install it again so pip picks up the new code:  cd {src} && {inst.pip}")
            say("Then start CloudSitrep again.")
        else:
            say("Start CloudSitrep again to use it. If you also installed it with pip install ., run that "
                f"again in {src}.")
        return Outcome(EXIT_OK, stop=True)
    return _rebuild_bundle(src, inst.root, st.version, say)


def _rebuild_bundle(src: Path, root: Path, version: str, say: Say) -> Outcome:
    say(f"  Rebuilding {root} (downloads the pinned packages from PyPI, about a minute) ...")
    if _rebuild(src, root) != 0:
        say("The rebuild failed (see above); the checkout is updated. Fix the problem and run "
            f"{src}/tools/from-git.sh {root} yourself.")
        return Outcome(EXIT_FAILED, stop=True)
    new = package_version(root / "cloudsitrep" / "__init__.py") or version or "the new version"
    say("")
    say(f"Updated to {new}. Start the menu again: {_start_hint(root)}")
    return Outcome(EXIT_OK, stop=True)


def run_update(check_only: bool = False, confirm: Optional[Confirm] = None, say: Say = print,
               install: Optional[Install] = None) -> Outcome:
    """The whole feature. `confirm(question) -> bool` is asked before anything is changed; with no
    `confirm`, or with check_only, nothing is. Returns the exit code and whether to stop the menu."""
    inst = install or detect_install()
    say(f"This copy: {version_label()} ({inst.describe()})")
    if inst.note:
        say(f"  ({inst.note})")
    latest, err = None, ""
    try:
        latest = fetch_latest()
    except UpdateError as e:
        err = str(e)
    if latest:
        say(f"Latest release: {latest.version}" + (f" (published {latest.published})" if latest.published else ""))
        say(f"  {latest.url}")
    if inst.kind in ("git-bundle", "git-checkout", "pip-checkout"):
        if err:
            say(f"(Could not look up the latest release: {err}. Checking the git remote instead.)")
        return git_update(inst, check_only, confirm, say)
    if latest is None:
        _manual_steps(say, err)
        return Outcome(EXIT_FAILED)
    if not is_newer(latest.version, __version__):
        newer = parse_version(__version__) > parse_version(latest.version)
        say("This copy is newer than the latest release (a development build)." if newer
            else "You have the latest release.")
        return Outcome(EXIT_OK)
    if inst.kind == "pip":
        say(f"A newer release is available. Upgrade with:  pip install -U git+https://github.com/{REPO}@{latest.tag}")
        return Outcome(EXIT_AVAILABLE if check_only else EXIT_OK)
    if check_only:
        say(f"An update is available: {__version__} -> {latest.version}. Run without --check to install it.")
        if not latest.immutable:
            say(f"  (GitHub does not mark {latest.tag} immutable, so the update would be refused.)")
        return Outcome(EXIT_AVAILABLE)
    try:
        require_immutable(latest)
    except UpdateError as e:
        say(f"Update stopped: {e}")
        return Outcome(EXIT_FAILED)
    if _started_inside(inst.root):
        say(f"An update is available: {__version__} -> {latest.version}.")
        _outside_steps(inst.root, say)
        return Outcome(EXIT_FAILED)
    say(f"Update available: {__version__} -> {latest.version}. It is downloaded from github.com/{REPO}, "
        "checked against the published SHA-256 and the bundle's SHA256SUMS, then swapped in. The old copy is kept "
        "as cloudsitrep.old; an earlier cloudsitrep.old is removed only if it is an unchanged CloudSitrep bundle.")
    if not (confirm and confirm(f"Download and install {latest.version}?")):
        say("Nothing was changed.")
        return Outcome(EXIT_OK)
    return install_release(inst, latest, say)


def cmd_update(check_only: bool) -> int:
    """`cloudsitrep update [--check]` on the command line."""
    def confirm(question: str) -> bool:
        try:
            return input(f"{question} (Y/n): ").strip().lower() in ("", "y", "yes")
        except (EOFError, KeyboardInterrupt):
            print()
            return False
    return run_update(check_only, None if check_only else confirm).code
