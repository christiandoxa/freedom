#!/usr/bin/python3 -I
"""Temporarily route outbound traffic on Linux, macOS, or Windows."""

import argparse
from base64 import b64encode
from contextlib import ExitStack, closing, contextmanager, suppress
import ctypes
import hashlib
from hmac import compare_digest
from http.client import HTTPConnection, HTTPException, HTTPSConnection, IncompleteRead
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_network
import json
import os
from pathlib import Path
import platform
from secrets import token_hex
from selectors import DefaultSelector, EVENT_READ
import shlex
import shutil
import signal
import socket
from ssl import PROTOCOL_TLS_CLIENT, SSLContext, SSLCertVerificationError
from stat import S_ISLNK
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic, sleep
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import urlopen
import zipfile


SYSTEM_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/libexec/freedom"
SING_BOX_VERSION = "1.14.6"
SING_BOX_SHA256 = {
    "linux-amd64": "273e16c1c7881bee94d71e2e38f5bbb5e14971995fd8dd4e145394bf6d23311b",
    "linux-arm64": "7c38264607307de3d2d715f231833b329d84720da4cfd820400ff7ec7ca0d5ea",
    "darwin-amd64": "7613bc6d825c402a56fcce8ea00ac3abd31aacfaf85980c071a990e26f6d9c79",
    "darwin-arm64": "86846438c4e4f1ae15dacf3567fe8cedbc33381162d0a474d921755683aa8174",
    "windows-amd64": "c298c9c295d320ac838aa284a36121cd6f1450feb6768b56fa4ed59f0d24517b",
    "windows-arm64": "1c74feb669e3f1e8d75589739ab4a7f33d8035f48b16ad980ac91078d871a840",
}
TOR_VERSION = "16.0.3"
TOR_RELEASE = "v0.6.0"
TOR_SHA256 = {
    "linux-x86_64": "a3fae0d3c263b81ba09e3446bd2af92bc9f8f6edf5bd8f16ab666c6140dc29f7",
    "linux-aarch64": "4252a9635fa7c9ab65bb26568364f76adaf0b7f23a1e60448c2d855afdd3f57b",
    "macos-x86_64": "57b86966733bc1abf7f2aedaad95a94f4dd79517bdadf9028260f2ac97204a8a",
    "macos-aarch64": "0afc78ae11288edd5e5cbb6f3ca45ede0505f275aabd95ccccd620630ee59e28",
    "windows-x86_64": "b70cabe2b93b5b1fd144466e42afaabe7a1a470228912657b3b5776e9cb7a9f1",
}
# Public LEAP CA published at https://black.riseup.net/ca.crt.
RISEUP_CA = """-----BEGIN CERTIFICATE-----
MIIBYjCCAQigAwIBAgIBATAKBggqhkjOPQQDAjAXMRUwEwYDVQQDEwxMRUFQIFJv
b3QgQ0EwHhcNMjYxMTAzMTkwNDQ4WhcNMzExMTAzMTkwOTQ4WjAXMRUwEwYDVQQD
EwxMRUFQIFJvb3QgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQxOXBGu+gf
pjHzVteGTWL6XnFxtEnKMFpKaJkA/VOHmESzoLsZRQxt88GssxaqC01J17idQiqv
zgNpedmtvFtyo0UwQzAOBgNVHQ8BAf8EBAMCAqQwEgYDVR0TAQH/BAgwBgEB/wIB
ATAdBgNVHQ4EFgQUZdoUlJrCIUNFrpffAq+LQjnwEz4wCgYIKoZIzj0EAwIDSAAw
RQIgAQj003fHNaIWVth97ldbW7RFHIlPBMOpzlnIAXGRGqsCIQDM0Jup2mwcolhm
4tgylCf58Z5pmt7bXAn6fBtoFbwjmA==
-----END CERTIFICATE-----
"""
DOWNLOAD_LIMIT = 80 * 1024 * 1024
PORT = 18443
LINUX_ROUTE_TABLE = 18443
SPOTIFY_PROBES = (
    ("apresolve.spotify.com", "/?type=accesspoint&type=dealer&type=spclient", range(200, 201)),
    ("spclient.wg.spotify.com", "/", range(200, 500)),
)
SPOTIFY_WEB_PROBES = (
    ("open.spotify.com", "/", range(200, 400)),
    ("open.spotifycdn.com", "/", range(200, 500)),
)
SPOTIFY_DOMAINS = ["spotify.com", "scdn.co", "spotifycdn.com"]
SPOTIFY_WEB_HOSTS = (
    "open.spotify.com", "www.spotify.com", "open.spotifycdn.com", "encore.scdn.co", "i.scdn.co",
    "apresolve.spotify.com", "clienttoken.spotify.com", "api.spotify.com",
    "api-partner.spotify.com", "spclient.wg.spotify.com", "dealer.spotify.com",
)
LOCAL_NETWORKS = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
)


def require_command(name):
    path = shutil.which(name, path=SYSTEM_PATH)
    if path is None:
        raise RuntimeError(f"Install {name} in a system executable directory and try again.")
    return path


def confirm_install(dependencies):
    names = ", ".join(dependencies)
    if not sys.stdin.isatty():
        raise RuntimeError(f"Missing {names}. Run Freedom in an interactive terminal to approve installation.")
    try:
        answer = input(f"Missing {names}. Install now? [y/N] ")
    except EOFError:
        answer = ""
    if answer.strip().lower() not in ("y", "yes"):
        raise RuntimeError("Installation declined.")


def macos_curl_environment():
    env = os.environ.copy()
    for name in ("CURL_CA_BUNDLE", "SSL_CERT_FILE", "SSL_CERT_DIR"):
        env.pop(name, None)
    return env


def download_with_macos_curl(url, destination):
    with TemporaryDirectory(dir=destination.parent) as directory:
        archive = Path(directory) / destination.name
        try:
            subprocess.run(
                ["/usr/bin/curl", "--disable", "--fail", "--silent", "--show-error", "--location",
                 "--proto", "=https", "--proto-redir", "=https", "--connect-timeout", "20",
                 "--max-time", "180", "--retry", "1", "--retry-max-time", "180",
                 "--max-filesize", str(DOWNLOAD_LIMIT), "--output", str(archive), "--", url],
                env=macos_curl_environment(), check=True, capture_output=True, timeout=195,
            )
        except subprocess.CalledProcessError as error:
            raise RuntimeError(f"Could not download {destination.name} with macOS curl (exit {error.returncode}).") from error
        except (OSError, subprocess.TimeoutExpired) as error:
            raise RuntimeError(f"Could not download {destination.name} with macOS curl. {error}") from error
        with archive.open("rb") as stream:
            return stream.read(DOWNLOAD_LIMIT + 1)


def download_verified(url, expected_sha256, destination):
    for attempt in (1, 2):
        try:
            with urlopen(url, timeout=30) as response:
                if not response.geturl().startswith("https://"):
                    raise RuntimeError("The download was redirected away from HTTPS.")
                contents = response.read(DOWNLOAD_LIMIT + 1)
            break
        except (URLError, TimeoutError, ConnectionError, IncompleteRead) as error:
            if sys.platform == "darwin" and isinstance(getattr(error, "reason", error), SSLCertVerificationError):
                print("Python could not verify the download certificate. Trying macOS curl.", file=sys.stderr, flush=True)
                contents = download_with_macos_curl(url, destination)
                break
            if attempt == 2 or (isinstance(error, HTTPError) and error.code < 500):
                raise RuntimeError(f"Could not download {destination.name}. {error}") from error
            print(f"Download interrupted for {destination.name}. Retrying.", file=sys.stderr, flush=True)
            sleep(1)
    if len(contents) > DOWNLOAD_LIMIT or hashlib.sha256(contents).hexdigest() != expected_sha256:
        raise RuntimeError(f"Checksum verification failed for {destination.name}.")
    destination.write_bytes(contents)


def architecture():
    # shortcut: the installer bundles x64 and ARM64, add pinned release assets for other architectures as needed.
    return {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(platform.machine().lower())


def install_linux_sudo():
    confirm_install(["sudo"])
    su = require_command("su")
    managers = {
        "apt-get": ("install", "-y", "--no-install-recommends"),
        "dnf": ("install", "-y"),
        "pacman": ("-S", "--needed", "--noconfirm"),
        "zypper": ("--non-interactive", "install"),
        "apk": ("add",),
    }
    for manager, arguments in managers.items():
        command = shutil.which(manager, path=SYSTEM_PATH)
        if command:
            commands = []
            if manager == "apt-get":
                commands.append(shlex.join([command, "update"]))
            commands.append(shlex.join([command, *arguments, "sudo"]))
            subprocess.run([su, "-c", " && ".join(commands), "root"], check=True)
            return
    raise RuntimeError("Install sudo with your distribution's package manager or run Freedom as root.")


def install_sing_box(runtime, filename, checksum, executable):
    runtime.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=runtime.parent) as directory:
        directory = Path(directory)
        archive = directory / filename
        url = f"https://github.com/SagerNet/sing-box/releases/download/v{SING_BOX_VERSION}/{filename}"
        download_verified(url, checksum, archive)
        if filename.endswith(".zip"):
            with zipfile.ZipFile(archive) as package:
                package.extractall(directory)
        else:
            with tarfile.open(archive) as package:
                # This archive has already been checked against a pinned publisher digest.
                options = {"filter": "data"} if hasattr(tarfile, "data_filter") else {}
                package.extractall(directory, **options)
        extracted = directory / runtime.name
        if not (extracted / executable).is_file():
            raise RuntimeError("The verified archive does not contain sing-box.")
        try:
            extracted.rename(runtime)
        except OSError:
            if not (runtime / executable).is_file():
                raise


def compatible_sing_box(executable):
    if executable:
        try:
            result = subprocess.run([executable, "version"], check=True, capture_output=True, text=True, timeout=5)
            words = result.stdout.split()
            return words[:2] == ["sing-box", "version"] and tuple(int(part) for part in words[2].split(".")) >= (1, 14, 0)
        except (OSError, IndexError, ValueError, subprocess.SubprocessError):
            return False
    return False


def ensure_sing_box(privileged=False):
    windows = sys.platform == "win32"
    executable = "sing-box.exe" if windows else "sing-box"
    search_path = SYSTEM_PATH if privileged and not windows else None
    command = shutil.which(executable, path=search_path)
    if compatible_sing_box(command):
        return command

    system = "windows" if windows else sys.platform
    target = f"{system}-{architecture()}"
    checksum = SING_BOX_SHA256.get(target)
    if checksum is None:
        raise RuntimeError("Install sing-box 1.14 or newer for this architecture.")
    runtime_name = f"sing-box-{SING_BOX_VERSION}-{target}"
    if not privileged:
        cache = Path.home() / ".cache" / "freedom"
    elif windows:
        cache = Path(os.environ["ProgramFiles"]) / "Freedom"
    elif system == "darwin":
        cache = Path("/Library/Application Support/Freedom")
        previous = Path("/usr/local/libexec/freedom") / runtime_name / executable
        if previous.is_file():
            permissions = (entry.lstat() for entry in (previous, *previous.parents))
            if all(info.st_uid == 0 and not (info.st_mode & 0o022) and not S_ISLNK(info.st_mode) for info in permissions):
                return str(previous)
    else:
        cache = Path("/usr/local/libexec/freedom")
    runtime = cache / runtime_name
    binary = runtime / executable
    if not binary.is_file():
        confirm_install([f"sing-box {SING_BOX_VERSION} from the verified release"])
        extension = "zip" if windows else "tar.gz"
        install_sing_box(runtime, f"{runtime.name}.{extension}", checksum, executable)
    return str(binary)


def tor_archive_name():
    system = {"linux": "linux", "darwin": "macos", "win32": "windows"}[sys.platform]
    cpu = "x86_64" if system == "windows" or architecture() == "amd64" else "aarch64"
    target = f"{system}-{cpu}"
    return f"tor-expert-bundle-{target}-{TOR_VERSION}.tar.gz", TOR_SHA256[target]


def tor_environment(tor):
    if sys.platform == "linux":
        return {**os.environ, "LD_LIBRARY_PATH": str(tor.parent)}
    return None


def ensure_tor():
    name, checksum = tor_archive_name()
    if sys.platform == "win32":
        directory = Path(os.environ["ProgramFiles"]) / "Freedom"
    elif sys.platform == "darwin":
        directory = Path("/Library/Application Support/Freedom")
    else:
        directory = Path("/usr/local/libexec/freedom")
    runtime = directory / name[:-7]
    executable = runtime / "tor" / ("tor.exe" if sys.platform == "win32" else "tor")
    if executable.is_file():
        return executable

    bundled = Path(sys.executable).with_name(name) if getattr(sys, "frozen", False) else None
    if not (bundled and bundled.is_file()):
        confirm_install([f"Tor Expert Bundle {TOR_VERSION} for the built-in Spotify relay"])
    directory.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=directory) as scratch:
        archive = Path(scratch) / name
        if bundled and bundled.is_file():
            shutil.copyfile(bundled, archive)
            if archive.stat().st_size > DOWNLOAD_LIMIT or hashlib.sha256(archive.read_bytes()).hexdigest() != checksum:
                raise RuntimeError("The bundled Tor archive failed checksum verification.")
        else:
            mirror = f"https://github.com/christiandoxa/freedom/releases/download/{TOR_RELEASE}/{name}"
            try:
                download_verified(mirror, checksum, archive)
            except RuntimeError:
                download_verified(f"https://dist.torproject.org/torbrowser/{TOR_VERSION}/{name}", checksum, archive)
        extracted = Path(scratch) / "runtime"
        with tarfile.open(archive) as package:
            members = [entry for entry in package if entry.name.split("/", 1)[0] in ("tor", "data")]
            options = {"filter": "data"} if hasattr(tarfile, "data_filter") else {}
            package.extractall(extracted, members=members, **options)
        if not (extracted / "tor" / executable.name).is_file():
            raise RuntimeError("The verified bundle does not contain Tor.")
        try:
            extracted.rename(runtime)
        except OSError:
            if not executable.is_file():
                raise
    return executable


def elevation_command(*arguments):
    if getattr(sys, "frozen", False):
        os.environ["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
        return [sys.executable, *arguments]
    python = require_command("python3") if sys.platform == "linux" else sys.executable
    return [python, "-I", str(Path(__file__).resolve()), *arguments]


@contextmanager
def route_lock():
    if sys.platform == "win32":
        directory = Path(os.environ["ProgramFiles"]) / "Freedom"
        directory.mkdir(exist_ok=True)
    else:
        directory = Path("/run" if sys.platform == "linux" else "/var/run")
    with (directory / "freedom.lock").open("a+b") as lock:
        if sys.platform == "win32":
            import msvcrt

            try:
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            except PermissionError:
                raise RuntimeError("Freedom is already running.") from None
        else:
            import fcntl

            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError("Freedom is already running.") from None
        yield


def windows_route_entries(version):
    netsh = Path(os.environ["SystemRoot"]) / "System32/netsh.exe"
    output = subprocess.check_output([str(netsh), "interface", f"ipv{version}", "show", "route", "store=active"],
                                     encoding="ascii", errors="replace", timeout=10)
    return [(fields[3], fields[4]) for fields in map(str.split, output.splitlines())
            if len(fields) >= 5 and "/" in fields[3] and fields[4].isdigit()]


def existing_route_prefixes():
    try:
        if sys.platform == "linux":
            ip = require_command("ip")
            destinations = []
            for family in ("-4", "-6"):
                output = subprocess.check_output([ip, "-j", family, "route", "show", "table", "all"], timeout=5)
                destinations.extend(route["dst"] for route in json.loads(output)
                                    if "dst" in route and str(route.get("table")) != str(LINUX_ROUTE_TABLE))
        elif sys.platform == "darwin":
            output = subprocess.check_output(["/usr/sbin/netstat", "-rnW"], text=True, timeout=5)
            destinations = [line.split()[0] for line in output.splitlines() if line.strip()]
        else:
            destinations = [prefix for version in (4, 6) for prefix, _ in windows_route_entries(version)]
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError):
        print("Could not read existing routes. Private networks still use system routing.", file=sys.stderr, flush=True)
        return []

    prefixes = set()
    for destination in destinations:
        address, _, length = destination.strip().partition("/")
        address = address.split("%", 1)[0]
        if sys.platform == "darwin" and address.replace(".", "").isdigit() and address.count(".") < 3:
            octets = address.count(".") + 1
            length = length or str(8 * octets)
            address += ".0" * (4 - octets)
        try:
            prefix = ip_network(f"{address}/{length}" if length else address, strict=False)
        except ValueError:
            continue
        if prefix.prefixlen:
            prefixes.add(str(prefix))
    return sorted(prefixes)


def parse_spotify_proxy(value):
    message = "Use an HTTPS proxy URL or socks5://127.0.0.1:PORT without credentials."
    try:
        endpoint = urlsplit(value)
        port = endpoint.port
    except ValueError:
        raise argparse.ArgumentTypeError(message) from None
    if (any(character.isspace() for character in value) or not endpoint.hostname or port == 0 or endpoint.netloc.endswith(":")
            or endpoint.username is not None or endpoint.path not in ("", "/") or endpoint.query or endpoint.fragment):
        raise argparse.ArgumentTypeError(message)
    if endpoint.scheme == "https" or (endpoint.scheme == "socks5" and endpoint.hostname == "127.0.0.1" and port):
        return endpoint
    raise argparse.ArgumentTypeError(message)


def has_ipv6_route():
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as probe:
            # A UDP connect checks the kernel route without sending a packet.
            probe.connect(("2606:4700:4700::1111", 443))
    except OSError:
        return False
    return True


def sing_box_config(proxy_only, spotify_proxy=None, tls_mode="records", system_routes=(), *, spotify_relay=None, ipv6=True,
                    adaptive_tls=None):
    if proxy_only:
        inbound = {"type": "http", "listen": "127.0.0.1", "listen_port": PORT}
    else:
        addresses = ["198.18.0.1/30"]
        routes = ["0.0.0.0/1", "128.0.0.0/1"]
        if ipv6:
            addresses.append("fdfe:dcba:9876::1/126")
            routes.extend(["::/1", "8000::/1"])
        inbound = {
            "type": "tun",
            "address": addresses,
            "auto_route": True,
            "dns_mode": "disabled",
            "route_address": routes,
            "route_exclude_address": sorted(
                prefix for prefix in set(LOCAL_NETWORKS).union(system_routes) if ipv6 or ":" not in prefix
            ),
        }
        if sys.platform == "linux":
            # Keep Freedom's policy routes separate from sing-box's default table and rule range.
            inbound.update(strict_route=True, iproute2_table_index=LINUX_ROUTE_TABLE, iproute2_rule_index=18443)
    fragment = {"records": "tls_record_fragment", "packets": "tls_fragment"}.get(tls_mode)
    rules = []
    config = {
        "log": {"level": "warn"},
        "dns": {"servers": [{"type": "local", "tag": "system"}]},
        "inbounds": [inbound],
        "outbounds": [{"type": "direct", "tag": "direct", "connect_timeout": "10s"}],
        "route": {
            "auto_detect_interface": not proxy_only,
            "default_domain_resolver": "system",
            "rules": rules,
            "final": "direct",
        },
    }
    if spotify_relay is not None:
        spotify_proxy = spotify_relay.proxy
    if spotify_proxy:
        host = spotify_proxy.hostname
        outbound = {"tag": "spotify-proxy", "server": host, "server_port": spotify_proxy.port or 443}
        if spotify_proxy.scheme == "socks5":
            outbound.update(type="socks", version="5", network="tcp")
        else:
            outbound.update(type="http", tls={"enabled": True, "server_name": host})
        if host == "127.0.0.1":
            outbound["inet4_bind_address"] = host
        config["outbounds"].append(outbound)
        rules.extend([
            {"network": "tcp", "process_name": ["spotify", "Spotify", "Spotify.exe"],
             "action": "route", "outbound": "spotify-proxy"},
            {"network": ["tcp", "udp"], "port": [80, 443], "action": "sniff", "sniffer": ["http", "tls", "quic"]},
            # The relay carries TCP. Let Spotify clients retry QUIC over HTTPS.
            {"network": "udp", "port": 443, "domain_suffix": SPOTIFY_DOMAINS, "action": "reject", "no_drop": True},
        ])
        if spotify_relay is not None and spotify_relay.ipv4_only:
            # Let the built-in relay resolve an address on its own network.
            family = {} if spotify_relay.built_in else {"ip_version": 6}
            for host in SPOTIFY_WEB_HOSTS:
                rules.append({"network": "tcp", **family, "domain": host, "action": "route",
                              "override_address": host, "outbound": "spotify-proxy"})
            # Spotify's global API frontend can serve requests from its regional API hostnames.
            rules.append({"network": "tcp", "ip_version": 6, "domain_regex": r"^[a-z0-9]+-spclient\.spotify\.com$",
                          "action": "route", "override_address": "spclient.wg.spotify.com", "outbound": "spotify-proxy"})
        rules.append({"network": "tcp", "domain_suffix": SPOTIFY_DOMAINS, "action": "route", "outbound": "spotify-proxy"})
        if spotify_relay is not None:
            spotify_relay.configure(config)
    if adaptive_tls is not None:
        listener, egress, secret = adaptive_tls
        config["inbounds"].append({
            "type": "http", "tag": "adaptive-egress", "listen": "127.0.0.1", "listen_port": egress,
            "users": [{"username": path, "password": secret} for path in ("direct", "fragmented")],
        })
        config["outbounds"].append({
            "type": "http", "tag": "adaptive-tls", "server": "127.0.0.1", "server_port": listener,
            "inet4_bind_address": "127.0.0.1", "username": "freedom", "password": secret,
        })
        rules[:0] = [
            {"inbound": "adaptive-egress", "auth_user": "fragmented", "action": "route", "outbound": "direct",
             "tls_record_fragment": True},
            {"inbound": "adaptive-egress", "action": "route", "outbound": "direct"},
        ]
        rules.extend([
            {"network": "tcp", "action": "sniff", "sniffer": ["tls"], "timeout": "120ms"},
            {"network": "tcp", "protocol": "tls", "action": "route", "outbound": "adaptive-tls"},
        ])
    if not proxy_only and (fragment or adaptive_tls is not None):
        # Give browsers a fast fallback to the TCP path.
        rules.extend([
            {"network": "udp", "port": 443, "action": "sniff", "sniffer": ["quic"]},
            {"network": "udp", "port": 443, "protocol": "quic", "action": "reject", "no_drop": True},
        ])
    if fragment:
        rules.append({"network": "tcp", "action": "route-options", fragment: True})
    return config


def read_bytes(stream, size):
    data = bytearray()
    while len(data) < size:
        chunk = stream.recv(size - len(data))
        if not chunk:
            break
        data.extend(chunk)
    return bytes(data)


def read_tls_start(stream):
    header = read_bytes(stream, 5)
    if len(header) != 5 or header[:2] != b"\x16\x03":
        return header, False
    length = int.from_bytes(header[3:5], "big")
    if not 4 <= length <= 16384:
        return header, False
    payload = read_bytes(stream, length)
    # Retry only a complete ClientHello by itself, leaving any early data unread.
    replayable = len(payload) == length and payload[0] == 1 and int.from_bytes(payload[1:4], "big") == length - 4
    return header + payload, replayable


def first_response(streams, timeout):
    deadline = monotonic() + timeout
    with DefaultSelector() as selector:
        for stream in streams:
            selector.register(stream, EVENT_READ)
        while streams:
            ready = selector.select(max(0, deadline - monotonic()))
            if not ready:
                break
            for key, _ in ready:
                stream = key.fileobj
                try:
                    data = stream.recv(16384)
                except OSError:
                    data = b""
                if data:
                    return stream, data
                selector.unregister(stream)
                stream.close()
                streams.remove(stream)
    return None, b""


def forward_stream(source, destination):
    try:
        while data := source.recv(65536):
            destination.sendall(data)
    except OSError:
        for stream in (source, destination):
            with suppress(OSError):
                stream.shutdown(socket.SHUT_RDWR)
    else:
        with suppress(OSError):
            destination.shutdown(socket.SHUT_WR)


class TLSFallbackHandler(BaseHTTPRequestHandler):
    rbufsize = 0
    timeout = 12

    def log_message(self, *_):
        pass

    def connect_egress(self, target, user, timeout):
        connection = HTTPConnection("127.0.0.1", self.server.egress_port, timeout=timeout)
        token = b64encode(f"{user}:{self.server.secret}".encode("ascii")).decode("ascii")
        try:
            connection.set_tunnel(target.hostname, target.port, headers={"Proxy-Authorization": f"Basic {token}"})
            connection.connect()
        except (OSError, HTTPException):
            connection.close()
            raise
        return connection

    def do_CONNECT(self):
        self.close_connection = True
        authorization = self.headers.get("Proxy-Authorization", "").encode("latin-1")
        if not compare_digest(authorization, self.server.authorization):
            self.send_error(407)
            return
        try:
            target = urlsplit(f"//{self.path}")
            if not target.hostname or not target.port or target.username or target.path or target.query or target.fragment:
                raise ValueError("Invalid CONNECT destination")
        except ValueError:
            self.send_error(400)
            return

        with ExitStack() as connections:
            try:
                direct = connections.enter_context(closing(self.connect_egress(target, "direct", 11))).sock
            except (OSError, HTTPException):
                self.send_error(502)
                return
            self.send_response_only(200, "Connection established")
            self.end_headers()
            try:
                hello, replayable = read_tls_start(self.connection)
                candidates = []
                try:
                    direct.sendall(hello)
                    candidates.append(direct)
                except OSError:
                    direct.close()
                selected, response = direct, b""
                if replayable:
                    selected, response = first_response(candidates, 1.5)
                    if selected is None:
                        with suppress(OSError, HTTPException):
                            fragmented = connections.enter_context(closing(self.connect_egress(target, "fragmented", 3))).sock
                            fragmented.sendall(hello)
                            candidates.append(fragmented)
                        selected, response = first_response(candidates, 8)
                    if selected is None:
                        return
                elif not candidates:
                    return
                for candidate in candidates:
                    if candidate is not selected:
                        candidate.close()
                self.connection.settimeout(None)
                selected.settimeout(None)
                self.connection.sendall(response)
                download = Thread(target=forward_stream, args=(selected, self.connection), daemon=True)
                download.start()
                forward_stream(self.connection, selected)
                download.join()
            except OSError:
                return


@contextmanager
def adaptive_tls_listener():
    with ThreadingHTTPServer(("127.0.0.1", 0), TLSFallbackHandler) as server:
        server.egress_port = loopback_port()
        server.secret = token_hex(24)
        server.authorization = b"Basic " + b64encode(f"freedom:{server.secret}".encode("ascii"))
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True)
        thread.start()
        try:
            yield server.server_port, server.egress_port, server.secret
        finally:
            server.shutdown()
            thread.join()


def read_spotify_relay(profile=None):
    if profile is None:
        directory = Path(os.environ["ProgramFiles"]) / "Freedom" if sys.platform == "win32" else Path("/etc/freedom")
        path = directory / "spotify-relay.json"
    else:
        path = profile
    try:
        path = path.resolve(strict=True)
    except FileNotFoundError:
        if profile is None:
            return None
        raise RuntimeError("Spotify relay profile was not found.") from None
    if profile is None and sys.platform != "win32":
        for item in (path, *path.parents):
            info = item.stat()
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise RuntimeError("The default Spotify relay profile and its directories must be writable only by root.")
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise RuntimeError("Could not read the Spotify relay JSON profile.") from None
    if (not isinstance(config, dict) or not isinstance(config.get("route", {}), dict)
            or not (config.get("outbounds") or config.get("endpoints"))):
        raise RuntimeError("The Spotify relay profile needs a sing-box outbound or endpoint.")
    if "bootstrap" in config:
        command = config["bootstrap"]
        if (not isinstance(command, list) or not command
                or not all(isinstance(argument, str) and "\x00" not in argument for argument in command)
                or not Path(command[0]).is_absolute()
                or (sys.platform == "win32" and Path(command[0]).suffix.lower() != ".exe")):
            raise RuntimeError("Relay bootstrap must be an argument list starting with an absolute executable path.")
    paths = config.get("bootstrap_bypass", [])
    if not isinstance(paths, list) or not all(isinstance(path, str) and Path(path).is_absolute() for path in paths):
        raise RuntimeError("Relay bootstrap bypass entries must be absolute executable paths.")
    if not isinstance(config.get("ipv4_only", False), bool):
        raise RuntimeError("Spotify relay ipv4_only must be true or false.")
    return config


def stop_child(process, timeout=None):
    if process.poll() is None:
        try:
            process.send_signal(signal.CTRL_BREAK_EVENT if sys.platform == "win32" else signal.SIGTERM)
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def loopback_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def request_riseup(port, secret, context, path):
    connection = HTTPSConnection("127.0.0.1", port, context=context, timeout=22)
    authorization = b64encode(f"freedom:{secret}".encode()).decode()
    try:
        connection.set_tunnel("api.black.riseup.net", 4430, headers={"Proxy-Authorization": f"Basic {authorization}"})
        connection.request("GET", f"/3/{path}", headers={"Connection": "close"})
        response = connection.getresponse()
        if response.status != 200:
            raise RuntimeError(f"Riseup returned HTTP {response.status} for relay setup.")
        data = response.read(512 * 1024 + 1)
        if len(data) > 512 * 1024:
            raise RuntimeError("The relay provider response exceeds the limit.")
        return data
    finally:
        connection.close()


def riseup_profile(directory, gateways, credentials, socks_port):
    servers = []
    for gateway in gateways["gateways"]:
        address = ip_network(gateway["ip_address"])
        if address.version == 4 and address.prefixlen == 32 and address.is_global and any(
            transport["type"] == "openvpn" and "tcp" in transport["protocols"] and "80" in transport["ports"]
            for transport in gateway["capabilities"]["transport"]
        ):
            servers.append({"server": str(address.network_address), "server_port": 80})
    if not servers:
        raise RuntimeError("Riseup has no compatible TCP gateways in its directory.")
    ca = directory / "riseup-ca.pem"
    ca.write_text(RISEUP_CA, encoding="ascii")
    client = directory / "riseup-client.pem"
    client.write_bytes(credentials)
    context = SSLContext(PROTOCOL_TLS_CLIENT)
    context.load_cert_chain(str(client))
    return {
        "ipv4_only": True,
        "outbounds": [{"type": "socks", "tag": "tor", "server": "127.0.0.1", "server_port": socks_port,
                       "version": "5", "network": "tcp"}],
        "endpoints": [{
            "type": "openvpn-client", "tag": "riseup", "mode": "tls", "network": "tcp", "detour": "tor",
            "servers": servers, "connect_timeout": "15s", "tls_timeout": "25s", "auth": "SHA512",
            "data_ciphers": ["AES-256-GCM"], "tls": {"certificate_path": str(ca), "client_certificate_path": str(client),
                                                     "client_key_path": str(client), "remote_certificate_tls": "server",
                                                     "version_min": "1.2"},
        }],
        "route": {"final": "riseup"},
    }


def bootstrap_tor(tor, lyrebird, bridges, directory, socks_port, group):
    preferred = [line for line in bridges.get("obfs4", []) if line.split()[1].endswith((":443", ":80"))]
    alternatives = [line for kind in ("obfs4", "meek", "snowflake", "webtunnel") for line in bridges.get(kind, [])]
    torrc = directory / "torrc"
    log = directory / "tor.log"
    for attempt, (candidates, timeout) in enumerate(((None, 18), (preferred, 85), (alternatives, 85))):
        if candidates == []:
            continue
        command = [str(tor), "-f", str(torrc), "--DataDirectory", str(directory / f"tor-{attempt}"),
                   "--SocksPort", f"127.0.0.1:{socks_port}", "--Log", "notice stdout"]
        lines = ["ClientOnly 1"]
        if candidates:
            protocols = ",".join(sorted({line.split()[0] for line in candidates}))
            lines.extend(["UseBridges 1", f"ClientTransportPlugin {protocols} exec ./pluggable_transports/{lyrebird.name}"])
            lines.extend(f"Bridge {line}" for line in candidates)
        torrc.write_text("\n".join(lines) + "\n", encoding="utf-8")
        with log.open("wb") as output:
            process = subprocess.Popen(command, cwd=tor.parent, env=tor_environment(tor),
                                       stdout=output, stderr=subprocess.STDOUT, **group)
        ready = False
        deadline = monotonic() + timeout
        try:
            while process.poll() is None and monotonic() < deadline:
                if "Bootstrapped 100%" in log.read_text(encoding="utf-8", errors="replace"):
                    ready = True
                    return command, process
                sleep(0.4)
        finally:
            if not ready:
                stop_child(process, timeout=8)
    raise RuntimeError("Tor could not connect using the built-in transports.")


@contextmanager
def built_in_spotify_relay(backend):
    print("Preparing the built-in Spotify relay through Riseup.", flush=True)
    tor = ensure_tor()
    transports = tor.parent / "pluggable_transports"
    lyrebird = transports / ("lyrebird.exe" if sys.platform == "win32" else "lyrebird")
    configuration = json.loads((transports / "pt_config.json").read_text(encoding="utf-8"))
    if not configuration["bridges"] or not lyrebird.is_file():
        raise RuntimeError("The verified Tor bundle is missing its default transport configuration.")
    group = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if sys.platform == "win32" else {"start_new_session": True}
    with TemporaryDirectory(prefix="freedom-spotify-") as scratch, ExitStack() as processes:
        directory = Path(scratch)
        socks_port = loopback_port()
        command, bootstrap = bootstrap_tor(tor, lyrebird, configuration["bridges"], directory, socks_port, group)
        processes.callback(stop_child, bootstrap, 8)

        port = loopback_port()
        secret = token_hex(24)
        proxy_config = directory / "provider-proxy.json"
        proxy_config.write_text(json.dumps({
            "inbounds": [{"type": "http", "listen": "127.0.0.1", "listen_port": port,
                          "users": [{"username": "freedom", "password": secret}]}],
            "outbounds": [{"type": "socks", "server": "127.0.0.1", "server_port": socks_port, "version": "5"}],
        }), encoding="utf-8")
        proxy = subprocess.Popen([backend, "run", "-c", str(proxy_config)], stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, **group)
        try:
            deadline = monotonic() + 8
            while True:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                        break
                except OSError:
                    if proxy.poll() is not None or monotonic() >= deadline:
                        raise RuntimeError("The relay setup proxy did not start.") from None
                    sleep(0.1)
            context = SSLContext(PROTOCOL_TLS_CLIENT)
            context.load_verify_locations(cadata=RISEUP_CA)
            gateways = json.loads(request_riseup(port, secret, context, "config/eip-service.json"))
            credentials = request_riseup(port, secret, context, "cert")
        finally:
            stop_child(proxy, timeout=8)

        profile = riseup_profile(directory, gateways, credentials, socks_port)
        profile.update(bootstrap=command, bootstrap_bypass=[str(tor), str(lyrebird)])
        relay = SpotifyRelay(profile, built_in=True)
        relay.bootstrap = bootstrap
        relay.bootstrap_directory = tor.parent
        relay.bootstrap_environment = tor_environment(tor)
        yield relay


class SpotifyRelay:
    def __init__(self, config, *, built_in=False):
        with socket.socket() as control, socket.socket() as probe, socket.socket() as relay:
            for listener in (control, probe, relay):
                listener.bind(("127.0.0.1", 0))
            self.control_port, self.probe_port, self.relay_port = (
                listener.getsockname()[1] for listener in (control, probe, relay)
            )
        self.secret = token_hex(24)
        self.proxy = parse_spotify_proxy(f"socks5://127.0.0.1:{self.relay_port}")
        self.config = config
        self.bootstrap_command = self.config.pop("bootstrap", None)
        self.bootstrap_bypass = self.config.pop("bootstrap_bypass", [])
        self.ipv4_only = self.config.pop("ipv4_only", False)
        self.config["inbounds"] = [{
            "type": "socks", "tag": "spotify-relay", "listen": "127.0.0.1", "listen_port": self.relay_port,
            "users": [{"username": "freedom", "password": self.secret}],
        }]
        self.config.setdefault("route", {}).setdefault("auto_detect_interface", True)
        self.bootstrap = None
        self.bootstrap_directory = None
        self.bootstrap_environment = None
        self.built_in = built_in
        self.process = None
        self.next_probe = monotonic() + 2
        self.startup_deadline = 0
        self.failures = 0
        self.active = False

    def configure(self, config):
        config["experimental"] = {"clash_api": {
            "external_controller": f"127.0.0.1:{self.control_port}", "secret": self.secret, "default_mode": "Rule",
        }}
        config["inbounds"].append({
            "type": "http", "tag": "spotify-check", "listen": "127.0.0.1", "listen_port": self.probe_port,
            "users": [{"username": route, "password": self.secret} for route in ("direct", "relay")],
        })
        rules = config["route"]["rules"]
        for rule in rules:
            rule["clash_mode"] = "SpotifyRelay"
        spotify_rule = rules[0]
        rules.insert(0, {"inbound": "spotify-check", "auth_user": "relay", "action": "route", "outbound": "spotify-proxy"})
        if self.bootstrap_bypass:
            rules.insert(2, {"network": "tcp", "process_path": self.bootstrap_bypass, "action": "route", "outbound": "direct"})
        if self.ipv4_only:
            rules.insert(1, {
                "network": spotify_rule["network"], "process_name": spotify_rule["process_name"],
                "clash_mode": spotify_rule["clash_mode"], "ip_version": 6, "action": "reject", "no_drop": True,
            })
        config["outbounds"][-1].update(username="freedom", password=self.secret)

    def reachable(self, route):
        auth = b64encode(f"{route}:{self.secret}".encode()).decode()
        probes = (*SPOTIFY_PROBES, *SPOTIFY_WEB_PROBES) if route == "direct" or self.built_in else SPOTIFY_PROBES
        timeout = 4 if route == "direct" else 6
        for host, path, statuses in probes:
            connection = HTTPSConnection("127.0.0.1", self.probe_port, timeout=timeout)
            try:
                connection.set_tunnel(host, 443, headers={"Proxy-Authorization": f"Basic {auth}"})
                connection.request("GET", path, headers={"Connection": "close"})
                status = connection.getresponse().status
            except SSLCertVerificationError:
                if sys.platform != "darwin":
                    return False
                status = self.macos_probe_status(route, host, path, timeout)
            except (OSError, HTTPException):
                return False
            finally:
                connection.close()
            if status not in statuses:
                return False
        return True

    def macos_probe_status(self, route, host, path, timeout):
        try:
            response = subprocess.run(
                ["/usr/bin/curl", "--disable", "--config", "-", "--silent", "--proto", "=https", "--noproxy", "",
                 "--proxy", f"http://127.0.0.1:{self.probe_port}", "--output", os.devnull,
                 "--write-out", "%{http_code}", "--max-time", str(timeout), "--", f"https://{host}{path}"],
                input=f'proxy-user = "{route}:{self.secret}"\n', env=macos_curl_environment(),
                capture_output=True, text=True, timeout=timeout + 2,
            )
            return int(response.stdout) if response.returncode == 0 else 0
        except (OSError, subprocess.TimeoutExpired, ValueError):
            return 0

    def set_mode(self, mode):
        connection = HTTPConnection("127.0.0.1", self.control_port, timeout=2)
        try:
            connection.request("PATCH", "/configs", body=json.dumps({"mode": mode}), headers={
                "Authorization": f"Bearer {self.secret}", "Content-Type": "application/json",
            })
            return connection.getresponse().status == 204
        except (OSError, HTTPException):
            return False
        finally:
            connection.close()

    def update(self, executable, path, group):
        if self.process is not None and (
            self.process.poll() is not None or (self.bootstrap is not None and self.bootstrap.poll() is not None)
        ):
            if self.active and not self.set_mode("Rule"):
                return
            self.close()
            print("Spotify relay stopped. Continuing with the direct connection.", flush=True)
            self.next_probe = monotonic() + 20
            self.active = False
            self.failures = 0
        if self.active or monotonic() < self.next_probe:
            return
        self.next_probe = monotonic() + 4
        if self.process is not None:
            if self.reachable("relay") and self.process.poll() is None and self.set_mode("SpotifyRelay"):
                self.active = True
                print("Spotify relay is ready. Spotify Desktop and Web Player now use it.", flush=True)
            elif monotonic() >= self.startup_deadline:
                self.close()
                self.next_probe = monotonic() + 20
                print("Spotify relay did not become ready. Continuing with the direct connection.", flush=True)
            return
        if self.built_in:
            print("Starting the built-in Spotify relay.", flush=True)
        else:
            if self.reachable("direct"):
                self.failures = 0
                self.next_probe = monotonic() + 20
                return
            self.failures += 1
            if self.failures < 2:
                return
            print("Spotify's direct connection failed. Starting the configured relay.", flush=True)
        self.failures = 0
        try:
            self.start(executable, path, group)
        except OSError:
            self.close()
            self.next_probe = monotonic() + 20
            print("Could not start the Spotify relay. Continuing with the direct connection.", flush=True)

    def start(self, executable, path, group):
        options = dict(group, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if self.bootstrap_command and (self.bootstrap is None or self.bootstrap.poll() is not None):
            self.bootstrap = subprocess.Popen(self.bootstrap_command, cwd=self.bootstrap_directory,
                                              env=self.bootstrap_environment, **options)
        self.process = subprocess.Popen([executable, "run", "-c", str(path)], **options)
        self.startup_deadline = monotonic() + 240

    def close(self):
        try:
            if self.process is not None:
                stop_child(self.process, timeout=8)
                self.process = None
        finally:
            if self.bootstrap is not None:
                stop_child(self.bootstrap, timeout=8)
                self.bootstrap = None


def run_sing_box(executable, config, relay=None):
    windows = sys.platform == "win32"
    preflight = sys.platform == "darwin" and relay is not None and relay.built_in and config["inbounds"][0]["type"] == "tun"
    stopping = False

    def request_stop(*_):
        nonlocal stopping
        stopping = True

    def wait_for_relay(backend, deadline):
        while not stopping and monotonic() < deadline and backend.poll() is None and relay.process.poll() is None:
            if relay.reachable("relay"):
                return True
            sleep(1)
        return False

    signals = (signal.SIGINT, signal.SIGTERM, signal.SIGBREAK if windows else signal.SIGHUP)
    previous = {signum: signal.signal(signum, request_stop) for signum in signals}
    group = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if windows else {"start_new_session": True}
    try:
        with TemporaryDirectory() as directory, ExitStack() as cleanup:
            path = Path(directory) / "config.json"
            relay_path = Path(directory) / "spotify-relay.json"
            if relay is not None:
                cleanup.callback(relay.close)
                relay_path.write_text(json.dumps(relay.config), encoding="utf-8")
            if preflight and not stopping:
                print("Starting the built-in Spotify relay before changing macOS routes.", flush=True)
                probe_config = sing_box_config(True, tls_mode="direct", spotify_relay=relay)
                probe_config["inbounds"].pop(0)
                probe_path = Path(directory) / "spotify-check.json"
                probe_path.write_text(json.dumps(probe_config), encoding="utf-8")
                relay.start(executable, relay_path, group)
                with subprocess.Popen([executable, "run", "-c", str(probe_path)], stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL, **group) as probe:
                    try:
                        ready = wait_for_relay(probe, relay.startup_deadline)
                    finally:
                        stop_child(probe)
                if not ready and not stopping:
                    raise RuntimeError("The built-in Spotify relay did not become ready. macOS kept its original routes.")
                config["experimental"]["clash_api"]["default_mode"] = "SpotifyRelay"
            if stopping:
                return 130
            path.write_text(json.dumps(config), encoding="utf-8")
            print("Starting Freedom. Press Ctrl+C to stop.", flush=True)
            with subprocess.Popen([executable, "run", "-c", str(path)], **group) as backend:
                try:
                    if preflight:
                        ready = wait_for_relay(backend, monotonic() + 35)
                        if stopping:
                            return 130
                        if not ready:
                            raise RuntimeError("The Spotify relay lost connectivity after routing changed. Restoring macOS routes.")
                        relay.active = True
                        print("Spotify relay is ready. Spotify Desktop and Web Player now use it.", flush=True)
                    while not stopping and backend.poll() is None:
                        if relay is not None:
                            relay.update(executable, relay_path, group)
                        sleep(0.2)
                finally:
                    stop_child(backend)
                return backend.wait()
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)


def run_native_redirect(spotify_proxy=None, tls_mode="auto", relay_profile=None):
    flags = ["--spotify-proxy", spotify_proxy.geturl()] if spotify_proxy else []
    if relay_profile is not None:
        flags.extend(["--spotify-relay", str(relay_profile.absolute())])
    if tls_mode != "auto":
        flags.extend(["--tls-mode", tls_mode])
    if sys.platform == "win32":
        shell = ctypes.windll.shell32
        if not shell.IsUserAnAdmin():
            execute = shell.ShellExecuteW
            execute.argtypes = [ctypes.c_void_p, *(ctypes.c_wchar_p,) * 4, ctypes.c_int]
            execute.restype = ctypes.c_void_p
            executable, *arguments = elevation_command(*flags)
            result = execute(None, "runas", executable, subprocess.list2cmdline(arguments), None, 1)
            if not result or result <= 32:
                raise RuntimeError("Freedom requires an administrator terminal to set up system routing.")
            return
    elif os.geteuid() != 0:
        if sys.platform == "linux" and not shutil.which("sudo", path=SYSTEM_PATH):
            install_linux_sudo()
        sudo = require_command("sudo")
        os.execv(sudo, [sudo, "--", *elevation_command(*flags)])
    backend = ensure_sing_box(privileged=True)
    with route_lock(), ExitStack() as resources:
        settings = read_spotify_relay(relay_profile) if spotify_proxy is None else None
        relay = SpotifyRelay(settings) if settings is not None else None
        if spotify_proxy is None and relay is None:
            try:
                relay = resources.enter_context(built_in_spotify_relay(backend))
            except (OSError, RuntimeError, HTTPException, ValueError, KeyError, TypeError, tarfile.TarError) as error:
                print(f"Built-in Spotify relay setup failed. Continuing with the direct route. {error}",
                      file=sys.stderr, flush=True)
        adaptive = resources.enter_context(adaptive_tls_listener()) if tls_mode == "auto" else None
        config = sing_box_config(False, spotify_proxy, tls_mode, existing_route_prefixes(),
                                 spotify_relay=relay, ipv6=has_ipv6_route(), adaptive_tls=adaptive)
        return run_sing_box(backend, config, relay)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--proxy-only", action="store_true", help="Run the HTTP proxy for manual client configuration.")
    mode.add_argument("--spotify-proxy", type=parse_spotify_proxy, metavar="URL",
                      help="Route Spotify Desktop and Web Player through an HTTPS or local SOCKS5 proxy.")
    mode.add_argument("--spotify-relay", type=Path, metavar="FILE",
                      help="Start a configured sing-box relay when Spotify cannot connect directly.")
    parser.add_argument("--tls-mode", choices=("records", "packets", "direct"),
                        help="Override automatic TLS handling with records, packets, or direct connections.")
    options = parser.parse_args()

    if sys.platform not in ("linux", "darwin", "win32"):
        parser.error("Freedom supports Linux, macOS, and Windows.")
    if getattr(sys, "frozen", False):
        # Restore the system library search path for networking tools launched by the bundle.
        if sys.platform == "win32":
            ctypes.windll.kernel32.SetDllDirectoryW(None)
        elif sys.platform == "linux":
            original = os.environ.pop("LD_LIBRARY_PATH_ORIG", None)
            if original is None:
                os.environ.pop("LD_LIBRARY_PATH", None)
            else:
                os.environ["LD_LIBRARY_PATH"] = original
    if options.proxy_only:
        return run_sing_box(ensure_sing_box(), sing_box_config(proxy_only=True, tls_mode=options.tls_mode or "records"))
    return run_native_redirect(options.spotify_proxy, options.tls_mode or "auto", options.spotify_relay)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, RuntimeError, subprocess.SubprocessError, tarfile.TarError, zipfile.BadZipFile) as error:
        sys.exit(f"Freedom failed. {error}")
