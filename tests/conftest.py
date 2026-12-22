"""Every test runs as if on an empty machine: its own home, output folder and AWS files, no probes, no
instance metadata, and no connection to anything but this host (a try fails the test, even if caught)."""
import site
import socket

import pytest


def _local(host) -> bool:
    host = host.decode() if isinstance(host, bytes) else str(host or "")
    return host in ("", "localhost", "::1", "0.0.0.0", "::") or host.startswith("127.")


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path_factory):
    home = tmp_path_factory.mktemp("home")
    user_base = site.getuserbase()                 # where a subprocess finds packages installed with --user
    for key, value in {"HOME": home, "USERPROFILE": home, "PYTHONUSERBASE": user_base,
                       "CLOUDSITREP_OUTPUT_ROOT": home / "cloudsitrep-output",
                       "AWS_CONFIG_FILE": home / "aws-config", "AWS_SHARED_CREDENTIALS_FILE": home / "aws-credentials",
                       "CLOUDSITREP_PROBE": "off", "AWS_EC2_METADATA_DISABLED": "true"}.items():
        monkeypatch.setenv(key, str(value))
    for key in ("AWS_PROFILE", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(key, raising=False)

    tried = []
    real_connect, real_connect_ex, real_lookup = socket.socket.connect, socket.socket.connect_ex, socket.getaddrinfo

    def guard(address):
        if isinstance(address, tuple) and not _local(address[0]):
            tried.append(address[0])
            raise OSError(f"tests may not connect to {address[0]}")

    def connect(sock, address):
        guard(address)
        return real_connect(sock, address)

    def connect_ex(sock, address):
        guard(address)
        return real_connect_ex(sock, address)

    def lookup(host, *args, **kwargs):
        if not _local(host) and host != socket.gethostname():
            tried.append(host)
            raise socket.gaierror(f"tests may not look up {host}")
        return real_lookup(host, *args, **kwargs)

    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)
    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    yield home
    if tried:
        pytest.fail(f"the test tried to reach the network: {sorted(set(map(str, tried)))}", pytrace=False)
