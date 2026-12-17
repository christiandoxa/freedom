#!/usr/bin/python3 -I
"""Temporarily route outbound traffic on Linux, macOS, or Windows."""

import argparse
import asyncio
from base64 import b64encode
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing, contextmanager, suppress
import ctypes
import errno
import hashlib
from hmac import compare_digest
from http.client import HTTPConnection, HTTPException, HTTPSConnection, IncompleteRead
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address, ip_network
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
from ssl import (ALERT_DESCRIPTION_UNRECOGNIZED_NAME, MemoryBIO, PROTOCOL_TLS_CLIENT, PROTOCOL_TLS_SERVER,
                 SSLContext, SSLCertVerificationError, SSLError)
from stat import FILE_ATTRIBUTE_REPARSE_POINT, S_ISDIR, S_ISLNK
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from threading import Condition, Event, Lock, Thread
from time import monotonic, process_time, sleep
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
DIRECT_TLS_TIMEOUT = 11
SILENT_TLS_FALLBACK_DELAY = 2
HALF_CLOSE_IDLE_TIMEOUT = 120
RELAY_HEALTH_INTERVAL = 5
RELAY_RECOVERY_TIMEOUT = 60
RELAY_STARTUP_GRACE = 35
LINUX_ROUTE_TABLE = 18443
LINUX_ROUTE_RULE_PRIORITY = 18443
LINUX_PRESERVE_PRIORITY = LINUX_ROUTE_RULE_PRIORITY - 1
LINUX_PRESERVE_PROTOCOL = "242"
LINUX_EGRESS_PRIORITY = LINUX_PRESERVE_PRIORITY - 1
LINUX_TUN_SOURCE_PRIORITY = LINUX_EGRESS_PRIORITY - 1
LINUX_EGRESS_MARK = 0x4652444D
DIRECT_RECONNECT_GRACE = 10
NETWORK_CHECK_INTERVAL = 5
RESPONSE_CHECK_DELAY = 30
HANDSHAKE_LIMIT = 48
RETRY_LIMIT = 32
ENDPOINT_RETRY_LIMIT = 8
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
        confirm_install([f"Tor Expert Bundle {TOR_VERSION} for the built-in relay"])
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


def windows_route_entries(version, *, gateways=False):
    netsh = Path(os.environ["SystemRoot"]) / "System32/netsh.exe"
    output = subprocess.check_output([str(netsh), "interface", f"ipv{version}", "show", "route", "store=active"],
                                     encoding="ascii", errors="replace", timeout=10)
    return [(fields[3], fields[4], tuple(fields[5:])) if gateways else (fields[3], fields[4])
            for fields in map(str.split, output.splitlines())
            if len(fields) >= 5 and "/" in fields[3] and fields[4].isdigit()]


def existing_route_prefixes(paths=None, *, running=False):
    entries = []
    try:
        if sys.platform == "linux":
            ip = require_command("ip")
            for family in ("-4", "-6"):
                output = subprocess.check_output([ip, "-j", family, "route", "show", "table", "all"], timeout=5)
                for route in json.loads(output):
                    if str(route.get("table")) != str(LINUX_ROUTE_TABLE) and "dst" in route:
                        entries.append((route["dst"], route.get("dev"),
                                        (route.get("gateway"), route.get("prefsrc"), route.get("metric"))))
        elif sys.platform == "darwin":
            output = subprocess.check_output(["/usr/sbin/netstat", "-rnW"], text=True, timeout=5)
            interface = 3
            for fields in map(str.split, output.splitlines()):
                if "Netif" in fields:
                    interface = fields.index("Netif")
                elif len(fields) > interface and not any(flag in fields[2] for flag in "WL"):
                    entries.append((fields[0], fields[interface], fields[1]))
        else:
            for version in (4, 6):
                entries.extend(windows_route_entries(version, gateways=True))
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError):
        return None

    # Ignore routes installed on our own tunnel, including split defaults.
    tunnel = {device for dst, device, _ in entries if running and device and dst.split("/")[0] in
              ("198.18.0.1", "198.18.0.2", "fdfe:dcba:9876::1", "fdfe:dcba:9876::2")}
    prefixes = set()
    for destination, device, gateway in entries:
        if device in tunnel:
            continue
        if destination == "default":
            if paths is not None:
                paths.add((destination, device, gateway))
            continue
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
        if paths is not None and not (prefix.is_link_local or prefix.is_multicast or prefix.is_loopback):
            paths.add((str(prefix), device, gateway))
        if prefix.prefixlen:
            prefixes.add(str(prefix))
    return sorted(prefixes)


def established_peer_routes():
    # These TUN backends can exempt only whole addresses. Require repeated connections to the same service.
    mac = sys.platform == "darwin"
    command = (["/usr/sbin/netstat", "-anvW", "-p", "tcp"] if mac else
               [str(Path(os.environ["SystemRoot"]) / "System32/netstat.exe"), "-no"])
    try:
        output = subprocess.check_output(command, encoding="ascii", errors="replace",
                                         stderr=subprocess.DEVNULL, timeout=3)
    except (OSError, subprocess.SubprocessError):
        return set()

    peers = {}
    for line in output.splitlines():
        fields = line.split()
        if not fields or not fields[0].lower().startswith("tcp"):
            continue
        try:
            if mac:
                if fields[5] != "ESTABLISHED" or min(int(fields[6]), int(fields[7])) < 1024:
                    continue
                source, destination = fields[3:5]
                owner = None
            else:
                if fields[3] != "ESTABLISHED":
                    continue
                source, destination = fields[1:3]
                owner = int(fields[4])
            local, _, sport = source.rpartition("." if mac else ":")
            remote, _, dport = destination.rpartition("." if mac else ":")
            address = ip_address(remote.strip("[]"))
            address = getattr(address, "ipv4_mapped", None) or address
            if (address.is_global and not address.is_multicast and 0 < int(dport) < 49152
                    and 49152 <= int(sport) <= 65535):
                peers.setdefault((owner, local, address, dport), set()).add(sport)
        except (IndexError, ValueError):
            continue
    return {str(ip_network(address)) for (_, _, address, _), ports in peers.items() if len(ports) >= 2}


class TLSTransfer:
    """Lifetime and payload counters for one TLS stream."""

    def __init__(self, endpoint, sent, received, *, direct=True):
        self.endpoint = endpoint
        self.direct = direct
        self.sent = sent
        self.received = received
        self.socket_id = None
        self.closed = False
        self.last_received = monotonic()
        self.waiting_since = None
        self.stalled = False
        self.baseline = (0, 0)

    def current(self):
        return (not self.closed and not self.stalled and self.sent > self.baseline[0]
                and self.received > self.baseline[1])

    def recent_direct(self, now, max_age):
        return (self.direct and self.current() and min(self.sent, self.received) >= 1024
                and now - self.last_received < max_age)


def available_memory():
    if sys.platform == "win32":
        # MEMORYSTATUSEX starts with two DWORDs followed by seven 64-bit sizes.
        status = (ctypes.c_uint64 * 8)()
        status[0] = ctypes.sizeof(status)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            return status[2]
    elif sys.platform == "darwin":
        output = subprocess.check_output(["/usr/bin/vm_stat"], text=True, timeout=1)
        pages = {name: int(count.strip().rstrip(".")) for name, _, count in
                 (line.partition(":") for line in output.splitlines())
                 if name in ("Pages free", "Pages inactive", "Pages speculative")}
        reusable = pages["Pages free"] + pages["Pages inactive"] + pages.get("Pages speculative", 0)
        return reusable * os.sysconf("SC_PAGESIZE")
    else:
        available = next(int(row.split()[1]) * 1024 for row in Path("/proc/meminfo").read_text().splitlines()
                         if row.startswith("MemAvailable:"))
        with suppress(OSError, ValueError):
            limit = int(Path("/sys/fs/cgroup/memory.max").read_text())
            available = min(available, limit - int(Path("/sys/fs/cgroup/memory.current").read_text()))
        return available


def spare_descriptors():
    if os.name == "posix":
        import resource

        limit, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
        if limit != resource.RLIM_INFINITY:
            try:
                return limit - len(os.listdir("/proc/self/fd" if sys.platform == "linux" else "/dev/fd"))
            except OSError as error:
                if error.errno in (errno.EMFILE, errno.ENFILE):
                    return 0
                raise


def tcp_counters():
    if sys.platform == "win32":
        sent = retransmitted = 0
        for family in (socket.AF_INET, socket.AF_INET6):
            stats = (ctypes.c_uint32 * 15)()  # MIB_TCPSTATS
            if ctypes.windll.iphlpapi.GetTcpStatisticsEx(ctypes.byref(stats), family) == 0:
                sent += stats[10]
                retransmitted += stats[11]
        return sent, retransmitted
    if sys.platform == "darwin":
        output = subprocess.check_output(["/usr/sbin/netstat", "-s", "-p", "tcp"], text=True, timeout=1)
        rows = output.splitlines()
        sent = next(int(row.split()[0]) for row in rows if row.endswith((" packets sent", " packet sent")))
        repeated = next(int(row.split()[0]) for row in rows if "data packet" in row and "retransmitted" in row)
        return sent, repeated
    names, values = (row.split() for row in Path("/proc/net/snmp").read_text().splitlines() if row.startswith("Tcp:"))
    return int(values[names.index("OutSegs")]), int(values[names.index("RetransSegs")])


def check_tls_client(client, stream=None, early=None):
    # Keep watching for EOF behind early data, without sending it to competing paths.
    timeout = client.gettimeout()
    try:
        client.setblocking(False)
        while client.recv(1, socket.MSG_PEEK):
            if stream is None or len(early) >= 65536:
                return False
            early.extend(stream.read1(65536 - len(early)))
        raise ConnectionAbortedError("Client closed during the TLS handshake.")
    except BlockingIOError:
        return True
    finally:
        client.settimeout(timeout)


class RouteHistory:
    def __init__(self, paths=None):
        self.lock = Condition(Lock())
        self.transfers = set()
        self.timings = {}
        self.generation = 0
        self.paths = paths
        self.system_routes = ()
        self.failures = {}
        self.probes = set()
        self.active = {}
        self.handshakes = 0
        self.handshake_load = Counter()
        self.capacity = HANDSHAKE_LIMIT
        self.cpu_sample = monotonic(), process_time()
        self.tcp_sample = None
        self.loss_until = 0
        self.outcomes = {}
        self.short_waits = {}
        self.retries = deque()
        self.retry_count = 0
        self.dialing = Counter()
        self.recheck = Event()
        self.events = Counter()

    def sample_load(self):
        def sample(read):
            try:
                return read()
            except (OSError, ValueError, KeyError, IndexError, StopIteration, subprocess.SubprocessError):
                return None

        memory, spare, tcp = sample(available_memory), sample(spare_descriptors), sample(tcp_counters)
        now, cpu = monotonic(), process_time()
        then, previous = self.cpu_sample
        self.cpu_sample = now, cpu
        busy_cpu = now - then >= 0.5 and cpu - previous > 0.8 * (now - then)
        ceiling = HANDSHAKE_LIMIT
        if memory is not None:
            ceiling = min(ceiling, memory // (4 * 1024 * 1024))
        if spare is not None:
            ceiling = min(ceiling, spare // 8)
        with self.lock:
            target = HANDSHAKE_LIMIT
            if busy_cpu or len(self.transfers) >= 1024:
                # Drain gradually and leave room for a new peer. Resource ceilings still apply immediately.
                busy = max(sum(self.handshake_load.values()), self.direct_workers())
                target = max(HANDSHAKE_LIMIT // 2, self.capacity - 4, min(self.capacity, busy + 1))
            capacity = min(target, self.capacity + 4, max(4, ceiling))
            if capacity < self.capacity:
                self.events["capacity_reductions"] += 1
            elif capacity > self.capacity:
                self.lock.notify_all()
            self.capacity = capacity
            if tcp and self.tcp_sample:
                sent, repeated = (new - old for new, old in zip(tcp, self.tcp_sample))
                if sent >= 0 and repeated >= 3 and repeated >= 0.03 * sent:
                    self.loss_until = now + 6
                    self.events["retransmit_windows"] += 1
            self.tcp_sample = tcp

    def refresh(self):
        paths = set()
        prefixes = existing_route_prefixes(paths, running=True)
        if prefixes is None or paths == self.paths:
            return
        with self.lock:
            self.paths = paths
            self.system_routes = tuple(map(ip_network, prefixes))
            self.generation += 1
            self.timings.clear()
            self.failures.clear()
            self.probes.clear()
            self.lock.notify_all()
            self.tcp_sample = None
            self.loss_until = 0
            self.outcomes.clear()
            self.short_waits.clear()
            self.events["route_changes"] += 1
            for transfer in self.transfers:
                # Keep the original wait for replies that span a route change.
                transfer.baseline = transfer.sent, transfer.received

    @staticmethod
    def _latency_estimate(sample, now):
        if sample and now < sample[2]:
            return sample[0] + 4 * sample[1]

    def _retry_available(self, total, own):
        limit = min(RETRY_LIMIT, max(8, self.capacity * 2 // 3))
        if total >= limit or own >= min(ENDPOINT_RETRY_LIMIT, limit // 4):
            return False
        # Reserve the last quarter for destinations with little or no usage.
        return total < limit - limit // 4 or own < max(1, limit // 16)

    def _can_retry(self, endpoint):
        now = monotonic()
        while self.retries and now - self.retries[0][0] >= 1:
            self.retries.popleft()
        busy = sum(peer == endpoint and route != "direct" for (peer, route), _ in self.active.values())
        recent = sum(peer == endpoint for _, peer in self.retries)
        return self._retry_available(self.retry_count, busy) and self._retry_available(len(self.retries), recent)

    def handshake_available(self, total, own, endpoint, parked=0):
        if total >= self.capacity:
            return False
        reserve = self.capacity // 4
        key = endpoint, "direct"
        if total >= self.capacity - reserve or total + parked >= self.capacity:
            # Limit recovery across peers, including clients already waiting on a check.
            failure = self.failures.get(key)
            if key in self.probes or (failure and failure[0] >= 2 and monotonic() - failure[1] < 120):
                return False
        if not own:
            return True
        # Even the smallest pool must let a second client try a usable path
        # while the first client owns the recovery check.
        if key in self.probes and own >= max(2, reserve):
            return False
        if total < self.capacity - reserve:
            return True
        # Lend spare slots to small bursts, keeping the last few for unseen peers.
        return own < reserve and total < self.capacity - max(1, reserve // 4)

    def direct_workers(self):
        return sum(count for (_, direct), count in self.dialing.items() if direct)

    def direct_available(self, endpoint):
        return self.handshake_available(self.direct_workers(), self.dialing[endpoint, True], endpoint)

    def wait_for_client(self, check_client, ready, timeout):
        if check_client is None:
            return self.lock.wait_for(ready, timeout=timeout)
        deadline = monotonic() + timeout
        while True:
            check_client()
            if ready():
                return True
            remaining = deadline - monotonic()
            if remaining <= 0:
                return False
            self.lock.wait_for(ready, timeout=min(0.05, remaining))

    def record_wait(self, started, *, recovery=False):
        elapsed = int((monotonic() - started) * 1000)
        self.events["max_queue_ms"] = max(self.events["max_queue_ms"], elapsed)
        if recovery:
            self.events["max_recovery_ms"] = max(self.events["max_recovery_ms"], elapsed)

    def admit(self, endpoint, path, generation, *, recover=False, deadline=None, wait_for_recovery=None):
        with self.lock:
            key = endpoint, path

            def ready():
                return generation != self.generation or (
                    key not in self.probes and (path != "relay" or self._can_retry(endpoint)))

            now = monotonic()
            if recover and not ready():
                previous = self.failures.get(key)
                estimate = self._latency_estimate(previous[3] if previous else None, now)
                wait = max(1.5, estimate if estimate is not None else SILENT_TLS_FALLBACK_DELAY)
                wait = min(3.5, wait + (0.5 if now < self.loss_until else 0))
                if deadline is not None:
                    wait = min(wait, deadline - now)

                self.events["recovery_waits"] += 1
                try:
                    resume = wait_for_recovery or self.lock.wait_for
                    if not resume(ready, timeout=wait):
                        return None
                finally:
                    self.record_wait(now, recovery=True)
                now = monotonic()
            if deadline is not None and now >= deadline:
                return None
            if generation != self.generation and path != "direct":
                return None
            failures, until, earliest, sample = self.failures.get(key, (0, 0, 0, None))
            early = recover and path == "direct" and now >= earliest
            if key in self.probes or (now < until and not early):
                self.events["cooldown_skips"] += 1
                return None
            if path != "direct":
                if not self._can_retry(endpoint):
                    self.events["limited_retries"] += 1
                    return None
                self.retries.append((now, endpoint))
                self.retry_count += 1
            if generation == self.generation and failures >= 2 and now - until < 120:
                # Older attempts must still release their slots, but cannot resolve this probe.
                for old, (other, _) in self.active.items():
                    if other == key:
                        self.active[old] = other, None
                self.probes.add(key)
                if now < until:
                    self.failures[key] = failures, until, now + 0.25, sample
                    self.events["early_probes"] += 1
            ticket = object()
            self.active[ticket] = key, generation
            return ticket

    def reserve_worker(self, ticket):
        # A losing dial can still be resolving a name after the handshake has finished.
        with self.lock:
            (endpoint, path), _ = self.active[ticket]
            direct = path == "direct"
            peer = endpoint, direct
            if direct:
                if not self.direct_available(endpoint):
                    return None
            else:
                total = sum(count for (_, is_direct), count in self.dialing.items() if not is_direct)
                if not self._retry_available(total, self.dialing[peer]):
                    return None
            self.dialing[peer] += 1

        def release():
            with self.lock:
                if direct and (not self.handshakes or not self.direct_available(endpoint)):
                    self.lock.notify_all()
                self.dialing[peer] -= 1
                if not self.dialing[peer]:
                    del self.dialing[peer]

        return release

    def finish(self, ticket, success):
        with self.lock:
            if ticket not in self.active:
                return
            key, generation = self.active.pop(ticket)
            endpoint, path = key
            if path != "direct":
                self.retry_count -= 1
            if generation != self.generation:
                return
            if key in self.probes:
                self.probes.remove(key)
                self.lock.notify_all()
            # Cancellation or a faster competing path tells us nothing about reachability.
            if success is None:
                return
            now = monotonic()
            if path == "direct":
                if success:
                    self.short_waits.pop(endpoint, None)
                results = self.outcomes.pop(endpoint, None)
                if results is None:
                    if len(self.outcomes) >= 512:
                        self.outcomes.pop(next(iter(self.outcomes)))
                    results = deque(maxlen=64)
                results.append((now, success))
                self.outcomes[endpoint] = results
            previous = self.failures.pop(key, None)
            if success:
                if previous:
                    self.events["paths_recovered"] += 1
                return
            count = previous[0] + 1 if previous and now - previous[1] < 120 else 1
            ceiling = 4 if path == "direct" else 30
            delay = min(ceiling, 2 ** min(5, count - 2)) if count >= 2 else 0
            if len(self.failures) >= 512:
                self.failures.pop(next(iter(self.failures)))
            self.events[path + "_failures"] += 1
            sample = None
            if path == "direct":
                # A pre-outage measurement may guide waiters, but must not shorten a new dial.
                sample = self.timings.pop(endpoint, None) or (previous[3] if previous else None)
                self.recheck.set()
            self.failures[key] = count, now + delay, now + 0.25 if count > 2 else now, sample

    def check_progress(self):
        now = monotonic()
        with self.lock:
            for transfer in self.transfers:
                since = transfer.waiting_since
                stalled = since is not None and now - since >= RESPONSE_CHECK_DELAY
                if stalled != transfer.stalled:
                    transfer.stalled = stalled
                    self.events["unanswered" if stalled else "resumed"] += 1
                    if stalled:
                        self.recheck.set()

    def report(self):
        with self.lock:
            if not self.events:
                return
            counts = dict(self.events, active_tls=len(self.transfers))
            self.events.clear()
        with suppress(OSError):
            print("Freedom " + json.dumps(counts, sort_keys=True), file=sys.stderr, flush=True)

    def record(self, transfer, latency, generation):
        with self.lock:
            if self.generation != generation:
                return
            # Live streams own their entries until close. Only historical caches may evict.
            self.transfers.add(transfer)
            previous = self.timings.pop(transfer.endpoint, None)
            if not transfer.direct:
                return
            now = monotonic()
            if previous and now < previous[2]:
                mean, deviation, _ = previous
                deviation += (abs(latency - mean) - deviation) / 4
                mean += (latency - mean) / 8
            else:
                mean, deviation = latency, latency / 2
            if len(self.timings) >= 512:
                self.timings.pop(next(iter(self.timings)))
            self.timings[transfer.endpoint] = mean, deviation, now + 120

    def note_short_wait(self, endpoint, generation, started, tried_both):
        # A silent cancellation can suggest a client deadline, but is not a path failure.
        now = monotonic()
        elapsed = now - started
        if not 0.25 <= elapsed <= (DIRECT_TLS_TIMEOUT if tried_both else 3.5):
            return
        with self.lock:
            if generation != self.generation:
                return
            # A concurrent success supersedes a slower client's cancellation.
            results = self.outcomes.get(endpoint)
            if results and results[-1][1] and results[-1][0] >= started:
                return
            expires, previous, both = self.short_waits.get(endpoint, (0, 0, False))
            if now < expires and previous < elapsed / 6 and (both or not tried_both):
                return
            self.short_waits.pop(endpoint, None)
            if len(self.short_waits) >= 512:
                self.short_waits.pop(next(iter(self.short_waits)))
            # Leave at least two thirds of the observed wait for a backup to answer.
            self.short_waits[endpoint] = now + 20, elapsed / 6, tried_both
            self.events["short_client_waits"] += 1

    def timeouts(self, endpoint):
        now = monotonic()
        with self.lock:
            estimate = self._latency_estimate(self.timings.get(endpoint), now)
            results = [ok for when, ok in self.outcomes.get(endpoint, ()) if now - when < 20]
            loss = now < self.loss_until
        silence, budget = SILENT_TLS_FALLBACK_DELAY, DIRECT_TLS_TIMEOUT
        if estimate is not None:
            silence, budget = min(3.5, max(0.4, estimate)), max(3, 4 * estimate)
        if loss:
            # Allow a retransmission on previously fast paths without delaying first attempts.
            silence, budget = max(silence, 1), budget + 1
        if len(results) >= 4 and sum(results) * 2 <= len(results):
            silence = min(silence, 1)
        return silence, min(DIRECT_TLS_TIMEOUT, budget)

    def direct_conflicts(self, now):
        # A slow reply on one stream need not disqualify a responsive sibling.
        conflicts = {flow.endpoint for flow in self.transfers if flow.stalled}
        if conflicts:
            conflicts.difference_update(flow.endpoint for flow in self.transfers
                                        if flow.waiting_since is None and flow.recent_direct(now, RESPONSE_CHECK_DELAY))
        conflicts.update(flow.endpoint for flow in self.transfers if not flow.direct)
        conflicts.update(peer for peer, (expires, _, both) in self.short_waits.items() if both and now < expires)
        conflicts.update(peer for (peer, path), (count, until, _, _) in self.failures.items()
                         if path == "direct" and count >= 2 and now < until + DIRECT_RECONNECT_GRACE)
        return conflicts

    def direct_services(self):
        now = monotonic()
        with self.lock:
            eligible = {flow.endpoint for flow in self.transfers if flow.recent_direct(now, 120)}
            return eligible - self.direct_conflicts(now)


def linux_tcp_connections(ss, peers=None, pending=None):
    args = ["-H", "-n", "-t", "-e", "state", "established"]
    options = dict(text=True, errors="replace", stderr=subprocess.DEVNULL, timeout=2)
    try:
        extra = ["-O", "-i"] if peers is not None else []
        output = subprocess.check_output([ss, *extra, *args], **options)
    except subprocess.CalledProcessError:
        if peers is None:
            raise
        output = subprocess.check_output([ss, *args], **options)
    connections = {}
    next_pending = {}
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        source, _, source_port = fields[2].rpartition(":")
        destination, _, destination_port = fields[3].rpartition(":")
        try:
            local = ip_address(source.strip("[]").split("%", 1)[0])
            remote = ip_address(destination.strip("[]").split("%", 1)[0])
            ports = int(source_port), int(destination_port)
        except ValueError:
            continue
        local = getattr(local, "ipv4_mapped", None) or local
        remote = getattr(remote, "ipv4_mapped", None) or remote
        cookie = next((field for field in fields[4:] if field.startswith("sk:")), None)
        if local.version == remote.version and cookie is not None and all(0 < port <= 65535 for port in ports):
            flow = local, ports[0], remote, ports[1]
            connections[flow] = cookie
            if peers is not None and remote.is_global and not remote.is_multicast and ports[0] >= 1024:
                stats = dict(token.split(":", 1) for token in fields[4:] if ":" in token)
                with suppress(KeyError, ValueError):
                    uid = int(stats.get("uid", 0))
                    # A TCP handshake alone can succeed even when the service is unreachable.
                    sent = int(stats.get("bytes_acked", 0)) - 1  # TCP counts the initial SYN.
                    received = int(stats.get("bytes_received", 0))
                    # ss reports the age of each direction in milliseconds, including on native sockets.
                    recv_age = int(stats.get("lastrcv", 120000))
                    send_age = int(stats.get("lastsnd", recv_age))
                    if pending is not None and uid > 0 and send_age < recv_age < 120000:
                        # Measure the first unanswered send relative to the last received byte.
                        key = flow, cookie, uid, received
                        first = min(recv_age - send_age, pending.get(key, recv_age))
                        next_pending[key] = first
                        send_age = recv_age - first
                    unanswered = RESPONSE_CHECK_DELAY * 1000 <= send_age < recv_age
                    healthy = uid > 0 and min(sent, received) >= 1024 and recv_age < 120000 and not unanswered
                    peers[flow] = ((uid, remote, ports[1]), healthy, (sent, received))
    if pending is not None:
        pending.clear()
        pending.update(next_pending)
    return connections


@contextmanager
def preserve_linux_tcp(inbound, history=None):
    ip = shutil.which("ip", path=SYSTEM_PATH)
    ss = shutil.which("ss", path=SYSTEM_PATH)
    active = {}
    generation = history.generation if history else 0
    learned = {}
    pending = {}
    targets = {}
    tun_sources = {ip_address(address.split("/")[0]) for address in inbound.get("address", ())}
    next_check = monotonic() + 2

    def policy_rule(family, action, priority, *match):
        args = [ip, f"-{family}", "rule", action, "pref", str(priority), "protocol", LINUX_PRESERVE_PROTOCOL, *match]
        with suppress(OSError, subprocess.SubprocessError):
            return subprocess.run(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=2).returncode == 0
        return False

    def change(family, action, flow, target):
        if len(flow) == 3:
            uid, remote, destination_port = flow
            match = ["iif", "lo", "uidrange", f"{uid}-{uid}", "to", str(remote), "ipproto", "tcp"]
        else:
            local, source_port, remote, destination_port = flow
            match = ["from", str(local), "to", str(remote), "ipproto", "tcp", "sport", str(source_port)]
        return policy_rule(family, action, LINUX_PRESERVE_PRIORITY, *match, "dport", str(destination_port), "goto", str(target))

    def learn(peer, target):
        if peer in learned or (len(learned) < 256 and change(peer[1].version, "add", peer, target)):
            learned[peer] = target, monotonic() + DIRECT_RECONNECT_GRACE

    def prune():
        nonlocal next_check, generation
        if not (active or learned or (targets and history.transfers)) or monotonic() < next_check:
            return
        now = monotonic()
        next_check = now + 2
        transfers = ()
        conflicts = set()
        sample_generation = 0
        if history is not None:
            with history.lock:
                transfers = tuple(history.transfers)
                conflicts = history.direct_conflicts(now)
                sample_generation = history.generation
        with suppress(OSError, subprocess.SubprocessError):
            peers = {}
            connections = linux_tcp_connections(ss, peers if history is not None else None, pending)
            for flow, (cookie, target, baseline) in list(active.items()):
                if connections.get(flow) != cookie:
                    if change(flow[0].version, "del", flow, target):
                        del active[flow]
                    continue
                # A preserved socket can resume after its service preference expires.
                # Require both counters to advance on the same socket and route.
                sample = peers.get(flow)
                if (sample is None or baseline is None or sample[0] != baseline[0]
                        or generation != sample_generation or flow[2:] in conflicts or sample[0] in learned):
                    active[flow] = cookie, target, sample
                elif (sample[1] and flow[0] not in tun_sources and generation == history.generation
                      and all(new > old for new, old in zip(sample[2], baseline[2]))):
                    learn(sample[0], target)
            for peer, (target, _) in list(learned.items()):
                if generation != sample_generation or peer[1:] in conflicts:
                    learned[peer] = target, 0
            generation = sample_generation
            # Only bind an unambiguous live stream. A reused tuple gets a different socket cookie.
            counts = Counter(flow[2:] for flow in connections if flow[0] in tun_sources)
            candidates = {flow[2:]: flow for flow in peers if flow[0] in targets and counts[flow[2:]] == 1}
            for transfer in transfers:
                if transfer.closed or transfer.endpoint in conflicts:
                    continue
                flow = transfer.socket_id[0] if transfer.socket_id else candidates.get(transfer.endpoint)
                if flow not in peers:
                    continue
                peer, healthy, totals = peers[flow]
                identity = flow, connections[flow]
                if transfer.socket_id is None and totals == (transfer.sent, transfer.received):
                    transfer.socket_id = identity
                if (healthy and transfer.socket_id == identity and transfer.current()
                        and generation == history.generation):
                    learn(peer, targets[flow[0]])
            for flow, (peer, healthy, _) in peers.items():
                if flow[0] in tun_sources:
                    continue
                if peer in learned:
                    target, expires = learned[peer]
                    if healthy and expires:
                        learn(peer, target)
                    elif now >= expires and flow not in active:
                        # Keep idle native sockets working as new attempts return to automatic routing.
                        if change(flow[0].version, "add", flow, target):
                            active[flow] = connections[flow], target, peers[flow]
                        else:
                            learned[peer] = target, now + DIRECT_RECONNECT_GRACE
            for peer, (target, expires) in list(learned.items()):
                if now >= expires and change(peer[1].version, "del", peer, target):
                    del learned[peer]

    try:
        if ip is not None and ss is not None:
            networks = tuple(map(ip_network, inbound["route_address"]))
            excluded = tuple(map(ip_network, inbound.get("route_exclude_address", ())))
            with suppress(OSError, ValueError, subprocess.SubprocessError):
                peers = {}
                connections = linux_tcp_connections(ss, peers if history is not None else None, pending)
                for family in {network.version for network in networks}:
                    rules = json.loads(subprocess.check_output([ip, f"-{family}", "-N", "-j", "rule", "show"], timeout=2))
                    priorities = [rule["priority"] for rule in rules if "priority" in rule]
                    reserved = [rule for rule in rules if rule.get("priority") == LINUX_PRESERVE_PRIORITY]
                    for rule in reserved:
                        if (str(rule.get("protocol")) == LINUX_PRESERVE_PROTOCOL
                                and rule.get("ipproto") in ("tcp", "ipproto-6", 6)
                                and all(key in rule for key in ("dst", "dport", "goto"))):
                            if "sport" in rule and "src" in rule:
                                flow = (ip_address(rule["src"]), rule["sport"], ip_address(rule["dst"]), rule["dport"])
                            elif (rule.get("iif") == "lo" and rule.get("src") == "all"
                                  and "uid_start" in rule and rule["uid_start"] == rule.get("uid_end")):
                                flow = (rule["uid_start"], ip_address(rule["dst"]), rule["dport"])
                            else:
                                continue
                            if change(family, "del", flow, rule["goto"]):
                                priorities.remove(LINUX_PRESERVE_PRIORITY)
                    if LINUX_PRESERVE_PRIORITY in priorities:
                        continue
                    # Resume the original policy chain after Freedom's rules for this TCP flow.
                    target = min((priority for priority in priorities if priority > LINUX_PRESERVE_PRIORITY), default=None)
                    if target is None:
                        continue
                    for source in tun_sources:
                        if source.version != family or history is None:
                            continue
                        # Only traffic already bound to the TUN address stays on its table.
                        guard = {"priority": LINUX_TUN_SOURCE_PRIORITY, "protocol": LINUX_PRESERVE_PROTOCOL,
                                 "src": str(source), "iif": "lo", "ipproto": "ipproto-6",
                                 "table": str(LINUX_ROUTE_TABLE)}
                        if guard in rules or (LINUX_TUN_SOURCE_PRIORITY not in priorities and policy_rule(
                                family, "add", LINUX_TUN_SOURCE_PRIORITY, "iif", "lo", "from", str(source),
                                "ipproto", "tcp", "lookup", str(LINUX_ROUTE_TABLE))):
                            targets[source] = target
                    for flow, cookie in connections.items():
                        remote = flow[2]
                        if remote.version != family or not any(remote in network for network in networks):
                            continue
                        if not any(remote in network for network in excluded) and change(family, "add", flow, target):
                            active[flow] = cookie, target, peers.get(flow)
                            peer, healthy, _ = peers.get(flow, (None, False, None))
                            if healthy:
                                learn(peer, target)
        yield prune
    finally:
        for peer, (target, _) in learned.items():
            change(peer[1].version, "del", peer, target)
        for flow, (_, target, _) in active.items():
            change(flow[0].version, "del", flow, target)
        for source in targets:
            policy_rule(source.version, "del", LINUX_TUN_SOURCE_PRIORITY, "iif", "lo", "from", str(source),
                        "ipproto", "tcp", "lookup", str(LINUX_ROUTE_TABLE))


@contextmanager
def linux_system_egress(config):
    ip = shutil.which("ip", path=SYSTEM_PATH)
    if ip is None or not config["route"]["auto_detect_interface"]:
        yield config
        return

    # sing-box's Linux TUN policy chain ends with this no-op rule.
    target = config["inbounds"][0]["iproute2_rule_index"] + 10
    mark = hex(LINUX_EGRESS_MARK)
    args = ["pref", str(LINUX_EGRESS_PRIORITY), "protocol", LINUX_PRESERVE_PROTOCOL,
            "iif", "lo", "fwmark", mark, "goto", str(target)]

    def change(family, action):
        with suppress(OSError, subprocess.SubprocessError):
            return subprocess.run([ip, family, "rule", action, *args], stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, timeout=2).returncode == 0
        return False

    with ExitStack() as rules:
        try:
            for version in sorted({ip_network(address, strict=False).version for address in config["inbounds"][0]["address"]}):
                family = f"-{version}"
                existing = json.loads(subprocess.check_output([ip, family, "-N", "-j", "rule", "show"], timeout=2))
                owned = {"priority": LINUX_EGRESS_PRIORITY, "protocol": LINUX_PRESERVE_PROTOCOL,
                         "src": "all", "iif": "lo", "fwmark": mark, "goto": target}
                for rule in existing:
                    rule.pop("unresolved", None)
                    if rule == owned:
                        continue
                    if rule.get("priority") == LINUX_EGRESS_PRIORITY:
                        raise ValueError("Routing priority is in use.")
                    if "fwmark" in rule:
                        mask = int(rule.get("fwmask", "0xffffffff"), 0)
                        match = int(rule["fwmark"], 0) & mask
                        if (match == 0) != (match == (LINUX_EGRESS_MARK & mask)):
                            raise ValueError("Routing mark would change an existing policy.")
                if owned not in existing and not change(family, "add"):
                    raise OSError("Could not install the routing rule.")
                rules.callback(change, family, "del")
        except (OSError, ValueError, subprocess.SubprocessError):
            rules.close()
        else:
            config = {**config, "route": {**config["route"], "auto_detect_interface": False,
                                         "default_mark": LINUX_EGRESS_MARK}}
        yield config


def parse_relay_proxy(value):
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
            probe.connect(("2001:db8::1", 443))
    except OSError:
        return False
    return True


def sing_box_config(proxy_only, tls_mode="records", system_routes=(), *, relay=None, ipv6=True,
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
            inbound.update(strict_route=True, iproute2_table_index=LINUX_ROUTE_TABLE,
                           iproute2_rule_index=LINUX_ROUTE_RULE_PRIORITY)
    fragment = {"records": "tls_record_fragment", "packets": "tls_fragment"}.get(tls_mode)
    rules = []
    config = {
        "log": {"level": "fatal" if adaptive_tls is not None else "warn"},
        "dns": {"servers": [{"type": "local", "tag": "system"}]},
        "inbounds": [inbound],
        "outbounds": [{
            "type": "direct", "tag": "direct", "connect_timeout": "10s",
            # Detect dead idle connections before applications try to reuse them.
            "tcp_keep_alive": "30s", "tcp_keep_alive_interval": "5s",
        }],
        "route": {
            "auto_detect_interface": not proxy_only,
            "default_domain_resolver": "system",
            "rules": rules,
            "final": "direct",
        },
    }
    if adaptive_tls is not None:
        listener, egress, secret = adaptive_tls
        paths = ["direct", "fragmented"]
        if relay is not None:
            paths.append("relay")
            config["outbounds"].append(relay.outbound)
            rules.append({"inbound": "adaptive-egress", "auth_user": "relay", "action": "route", "outbound": "relay"})
        config["inbounds"].append({
            "type": "http", "tag": "adaptive-egress", "listen": "127.0.0.1", "listen_port": egress,
            "users": [{"username": path, "password": secret} for path in paths],
        })
        config["outbounds"].append({
            "type": "http", "tag": "adaptive-tls", "server": "127.0.0.1", "server_port": listener,
            "inet4_bind_address": "127.0.0.1", "username": "freedom", "password": secret,
        })
        rules.extend([
            {"inbound": "adaptive-egress", "auth_user": "fragmented", "action": "route", "outbound": "direct",
             "tls_record_fragment": True},
            {"inbound": "adaptive-egress", "action": "route", "outbound": "direct"},
        ])
        if relay is not None and relay.bootstrap_bypass:
            rules.append({"process_path": relay.bootstrap_bypass, "action": "route", "outbound": "direct"})
        rules.extend([
            {"network": "tcp", "action": "sniff", "sniffer": ["tls"], "timeout": "120ms"},
            {"network": "tcp", "protocol": "tls", "action": "route", "outbound": "adaptive-tls"},
        ])
    if not proxy_only and fragment:
        # Give browsers a fast fallback to the TCP path.
        rules.extend([
            {"network": "udp", "port": 443, "action": "sniff", "sniffer": ["quic"]},
            {"network": "udp", "port": 443, "protocol": "quic", "action": "reject", "no_drop": True},
        ])
    if fragment:
        rules.append({"network": "tcp", "action": "route-options", fragment: True})
    return config


def read_tls_start(stream):
    header = stream.read(5)
    if len(header) < 5 and header.startswith(b"\x16"):
        return b"", False
    if header[:2] != b"\x16\x03":
        return header, False
    length = int.from_bytes(header[3:5], "big")
    if not 4 <= length <= 16384:
        return header, False
    payload = stream.read(length)
    if len(payload) != length:
        return b"", False
    # Retry only a complete ClientHello by itself, keeping early data out of retries.
    replayable = payload[0] == 1 and int.from_bytes(payload[1:4], "big") == length - 4
    return header + payload, replayable


@contextmanager
def pending_tls_dial(dial, history, ticket):
    release = history.reserve_worker(ticket)
    if release is None:
        yield None, None
        return
    try:
        ready, signal = socket.socketpair()
    except OSError:
        release()
        yield None, None
        return
    lock = Lock()
    result = None

    def connect():
        nonlocal result
        # Closing the signal socket wakes the selector when the dial finishes.
        with signal:
            try:
                upstream = dial()
            except (OSError, HTTPException):
                upstream = None
            finally:
                release()
            with lock:
                if ready.fileno() >= 0:
                    result = upstream
                elif upstream is not None:
                    upstream.close()

    def take():
        nonlocal result
        with lock:
            ready.close()
            upstream, result = result, None
            return upstream

    with ready, signal:
        try:
            Thread(target=connect, daemon=True).start()
        except (OSError, RuntimeError):
            release()
            ready.close()
            signal.close()
            yield None, None
            return
        try:
            yield ready, take
        finally:
            with lock:
                ready.close()
                if result is not None:
                    result.close()


def first_response(streams, client, timeout, *, wait_when_empty=False, dial_ready=(), partial_timeout=None,
                   first_byte_deadline=None, check_client=None):
    finish_by = monotonic() + timeout
    deadline = finish_by if first_byte_deadline is None else min(finish_by, first_byte_deadline)
    with DefaultSelector() as selector:
        selector.register(client, EVENT_READ)
        for stream in streams:
            selector.register(stream, EVENT_READ)
        for event in dial_ready:
            selector.register(event, EVENT_READ)
        while (streams or wait_when_empty or dial_ready) and selector.get_map():
            ready = selector.select(max(0, deadline - monotonic()))
            if not ready:
                break
            for key, _ in ready:
                stream = key.fileobj
                if stream in dial_ready:
                    return stream, b""
                if stream is client:
                    watching = check_client() if check_client else check_tls_client(client)
                    if not watching:
                        selector.unregister(client)
                    continue
                try:
                    data = stream.recv(16384)
                except OSError:
                    data = b""
                if data:
                    response = streams[stream]
                    response.extend(data)
                    if response[0] in (0x15, 0x16) and response[1:2] in (b"", b"\x03"):
                        # A split TLS record does not establish a usable path yet.
                        record_end = 5
                        if len(response) >= 5:
                            record_end += int.from_bytes(response[3:5], "big")
                        if len(response) < record_end <= 5 + 16384:
                            if partial_timeout is not None:
                                deadline = min(finish_by, monotonic() + partial_timeout)
                            continue
                    return stream, bytes(response)
                selector.unregister(stream)
                stream.close()
                del streams[stream]
    if wait_when_empty:
        sleep(max(0, deadline - monotonic()))
    return None, b""


async def forward_streams(client, upstream, observation=None):
    loop = asyncio.get_running_loop()
    progress = loop.time()
    transfer = None
    exchanged = False
    if observation:
        history, transfer, latency, generation = observation
        initial = transfer.sent, transfer.received
        transfer.baseline = initial
        with history.lock:
            history.transfers.add(transfer)

    async def copy(source, destination):
        nonlocal progress, exchanged
        while data := await loop.sock_recv(source, 65536):
            if transfer is not None:
                if source is client and transfer.waiting_since is None:
                    transfer.waiting_since = monotonic()
                elif source is upstream:
                    transfer.waiting_since = None
            await loop.sock_sendall(destination, data)
            progress = loop.time()
            if transfer is not None:
                if source is client:
                    transfer.sent += len(data)
                else:
                    transfer.received += len(data)
                    transfer.last_received = monotonic()
                if not exchanged and transfer.sent > initial[0] and transfer.received > initial[1]:
                    history.record(transfer, latency, generation)
                    exchanged = True
            # A busy loopback socket can remain readable and writable indefinitely.
            await asyncio.sleep(0)
        destination.shutdown(socket.SHUT_WR)

    with client, upstream:
        client.setblocking(False)
        upstream.setblocking(False)
        tasks = [asyncio.create_task(copy(client, upstream)), asyncio.create_task(copy(upstream, client))]
        try:
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
            # After FIN, allow the other side to drain as long as it keeps making progress.
            progress = loop.time()
            while pending:
                remaining = progress + HALF_CLOSE_IDLE_TIMEOUT - loop.time()
                if remaining <= 0:
                    break
                _, pending = await asyncio.wait(pending, timeout=remaining)
        except OSError:
            pass
        finally:
            if transfer is not None:
                transfer.closed = True
                with history.lock:
                    history.transfers.discard(transfer)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)


def relay_address(host, excluded_routes):
    try:
        address = ip_address(host)
    except ValueError:
        return None
    address = getattr(address, "ipv4_mapped", None) or address
    if address.is_global and not address.is_multicast and not any(address in prefix for prefix in excluded_routes):
        return address


def client_hello_name(hello):
    hostname = None

    def read_name(_stream, server_name, _context):
        nonlocal hostname
        hostname = server_name
        return ALERT_DESCRIPTION_UNRECOGNIZED_NAME

    context = SSLContext(PROTOCOL_TLS_SERVER)
    context.sni_callback = read_name
    incoming = MemoryBIO()
    incoming.write(hello)
    stream = context.wrap_bio(incoming, MemoryBIO(), server_side=True)
    with suppress(SSLError):
        stream.do_handshake()
    return hostname


def relay_destination(host, hello, ipv4_only, excluded_routes):
    address = relay_address(host, excluded_routes)
    if address is None:
        return None
    if not ipv4_only or address.version == 4:
        return str(address)
    name = client_hello_name(hello)
    if name and "." in name:
        with suppress(OSError, UnicodeError):
            for _, _, _, _, (candidate, _) in socket.getaddrinfo(name, 0, socket.AF_INET, socket.SOCK_STREAM):
                if relay_address(candidate, excluded_routes) is not None:
                    return candidate


class EgressSocket(socket.socket):
    cancelled = False

    def cancel(self):
        self.cancelled = True
        with suppress(OSError):
            self.shutdown(socket.SHUT_RDWR)

    def recv_into(self, *args):
        # Shutdown alone may not wake a pending Windows read. Keep short waits
        # inside the socket so a timeout never invalidates the buffered HTTP reader.
        timeout = self.gettimeout()
        deadline = monotonic() + timeout
        try:
            while not self.cancelled:
                remaining = deadline - monotonic()
                if remaining <= 0:
                    raise socket.timeout
                self.settimeout(min(0.05, remaining))
                try:
                    return super().recv_into(*args)
                except socket.timeout:
                    continue
            raise ConnectionAbortedError
        finally:
            self.settimeout(timeout)


class TLSFallbackHandler(BaseHTTPRequestHandler):
    timeout = 12
    disable_nagle_algorithm = True

    def log_message(self, *_):
        pass

    def check_client(self):
        return check_tls_client(self.connection, self.rfile, self.early)

    def wait_for_recovery(self, ready, timeout):
        # Called with the history lock held. A waiter owns no dial or active handshake slot.
        server, request = self.server, self.connection
        peer = server.peers[request]
        server.parked[request] = peer
        server.free_slot(peer)
        server.history.lock.notify_all()

        def available():
            return server.loop is None or (ready() and server.peer_available(peer, resuming=True))

        if not server.history.wait_for_client(self.check_client, available, timeout) or server.loop is None:
            raise TimeoutError
        del server.parked[request]
        server.load[peer] += 1
        return True

    def cancel_dials(self):
        with self.dial_lock:
            opening, self.opening = self.opening, None
        for stream in opening:
            stream.cancel()

    def connect_egress(self, host, port, user, timeout):
        connection = HTTPConnection("127.0.0.1", self.server.egress_port, timeout=timeout)
        token = b64encode(f"{user}:{self.server.secret}".encode("ascii")).decode("ascii")
        authority = f"[{host}]" if ":" in host else host
        connection.set_tunnel(authority, port, headers={"Proxy-Authorization": f"Basic {token}"})
        with self.dial_lock:
            if self.opening is None:
                raise ConnectionAbortedError
            connection.sock = stream = EgressSocket()
            self.opening.add(stream)
        try:
            stream.settimeout(timeout)
            stream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            stream.connect((connection.host, connection.port))
            if stream.cancelled:
                raise ConnectionAbortedError
            connection._tunnel()
        except (OSError, HTTPException):
            connection.close()
            raise
        finally:
            with self.dial_lock:
                if self.opening is not None:
                    self.opening.discard(stream)
        return connection

    def select_tls_stream(self, host, hello, candidates, dial, start, endpoint, generation):
        history = self.server.history
        attempts = {}
        completed = False
        winner = None
        started = monotonic()
        try:
            winner, response = self.race(host, hello, candidates, dial, start, endpoint, generation, attempts)
            completed = True
            return winner, response
        except (ConnectionAbortedError, ConnectionResetError):
            if ("direct" in attempts or "fragmented" in attempts) and not any(candidates.values()):
                tried_both = "fragmented" in attempts or "relay" in attempts
                history.note_short_wait(endpoint, generation, started, tried_both)
            raise
        finally:
            for ticket, stream in attempts.values():
                success = None
                if completed:
                    if winner is None or (stream is not None and stream.fileno() < 0):
                        success = False
                    elif stream is winner:
                        success = True
                history.finish(ticket, success)

    def race(self, host, hello, candidates, dial, start, endpoint, generation, attempts):
        history = self.server.history
        silence, budget = history.timeouts(endpoint)
        grace = 1.5
        with history.lock:
            until, head_start, tried_both = history.short_waits.get(endpoint, (0, 0, False))
        short_wait = monotonic() < until
        if short_wait:
            silence = min(silence, head_start)
        relay = self.server.relay
        with ExitStack() as direct_dials, ExitStack() as relay_dial:
            pending = {}
            relay_ready = relay_stream = None

            def launch(stack, path, connect, *, recover_by=None):
                self.check_client()
                if path in attempts:
                    history.finish(attempts.pop(path)[0], False)
                ticket = history.admit(endpoint, path, generation, recover=recover_by is not None,
                                       deadline=recover_by, wait_for_recovery=self.wait_for_recovery)
                if ticket is None:
                    return None
                attempts[path] = ticket, None
                ready, take = stack.enter_context(pending_tls_dial(connect, history, ticket))
                if ready is None:
                    del attempts[path]
                    history.finish(ticket, None)
                    with history.lock:
                        history.events["busy_workers"] += 1
                    return None
                pending[ready] = path, take
                return ready

            def wait_until(deadline, *, retry=False, partial_timeout=None, first_byte_deadline=None):
                nonlocal relay_ready, relay_stream
                while True:
                    selected, response = first_response(candidates, self.connection, max(0, deadline - monotonic()),
                                                        wait_when_empty=retry, dial_ready=pending,
                                                        partial_timeout=partial_timeout,
                                                        first_byte_deadline=first_byte_deadline,
                                                        check_client=self.check_client)
                    if selected not in pending:
                        # A reset must release its retry slot before another path is admitted.
                        for path, (ticket, stream) in list(attempts.items()):
                            if stream is not None and stream not in candidates:
                                history.finish(ticket, False)
                                del attempts[path]
                        return selected, response
                    path, take = pending.pop(selected)
                    stream = start(take())
                    ticket, _ = attempts.pop(path)
                    if stream is None:
                        history.finish(ticket, False)
                    else:
                        attempts[path] = ticket, stream
                    if selected is relay_ready:
                        relay_stream = stream
                        relay_ready = None
                        relay_dial.close()

            def finish_direct():
                if direct_ready is None and not retried_direct and not pending and not candidates:
                    # With no viable alternative, let one client check for recovery immediately.
                    launch(direct_dials, "direct", connect_direct, recover_by=same_route_deadline)
                return wait_until(same_route_deadline)

            def relay_available():
                try:
                    return relay is not None and relay.available
                except (OSError, RuntimeError, subprocess.SubprocessError):
                    return False

            def connect_direct():
                return dial(host, "direct", budget)

            def direct_recovered():
                if retried_direct or "direct" in attempts or "fragmented" in attempts:
                    return False
                results = history.outcomes.get(endpoint)
                return generation != history.generation or (
                    bool(results) and results[-1][1] and results[-1][0] >= started)

            def retry_direct(deadline):
                nonlocal retried_direct, direct_ready, same_route_deadline
                with history.lock:
                    if not direct_recovered():
                        return
                retried_direct = True
                direct_ready = launch(direct_dials, "direct", connect_direct)
                same_route_deadline = min(deadline, monotonic() + budget)

            started = monotonic()
            retried_direct = False
            direct_ready = launch(direct_dials, "direct", connect_direct)
            direct_deadline = started + budget
            selected, response = wait_until(direct_deadline, partial_timeout=grace,
                                            first_byte_deadline=started + silence)
            if selected is not None:
                return selected, response
            relay_after = monotonic()
            if short_wait and tried_both and not any(candidates.values()) and relay_available():
                grace = min(grace, head_start)
            elif (pending or candidates) and not any(candidates.values()):
                # Keep the full direct head start unless both paths recently failed for this service.
                with history.lock:
                    failed_both = all(
                        (failure := history.failures.get((endpoint, path))) and relay_after - failure[1] < 60
                        for path in ("direct", "fragmented")
                    )
                if not failed_both or not relay_available():
                    relay_after = max(relay_after, direct_deadline)
            launch(direct_dials, "fragmented", lambda: dial(host, "fragmented", 3))
            same_route_deadline = relay_after + budget

            # Keep reading the direct streams while the backup dials and its DNS lookup run.
            selected, response = wait_until(relay_after + grace)
            if selected is not None:
                return selected, response
            if relay is not None and not pending and not candidates and not relay_available():
                startup_deadline = relay.starting_until

                def startup_ready():
                    return relay_available() or generation != history.generation or direct_recovered()

                # A sibling handshake can prove recovery before the relay starts.
                while not relay_available():
                    now = monotonic()
                    if now >= startup_deadline:
                        break
                    if pending or candidates:
                        if now >= same_route_deadline:
                            # Only the recovery dial is live here. Release it before parking again.
                            pending.pop(direct_ready, None)
                            direct_dials.close()
                            ticket, stream = attempts.pop("direct")
                            if stream is not None:
                                del candidates[stream]
                                stream.close()
                            history.finish(ticket, False)
                            continue
                        selected, response = wait_until(min(same_route_deadline, now + 0.1))
                        if selected is not None:
                            return selected, response
                        continue
                    with history.lock:
                        history.events["relay_waits"] += 1
                        try:
                            self.wait_for_recovery(startup_ready, startup_deadline - now)
                        finally:
                            history.record_wait(now)
                    if retried_direct or relay_available():
                        break
                    retry_direct(startup_deadline)
            excluded = self.server.excluded_routes + self.server.history.system_routes
            if not relay_available() or relay_address(host, excluded) is None:
                return finish_direct()

            address = None
            lookup_finished = False

            def dial_relay():
                nonlocal address, lookup_finished
                if not lookup_finished:
                    address = relay_destination(host, hello, relay.ipv4_only, excluded)
                    lookup_finished = True
                timeout = deadline - monotonic()
                if address is not None and timeout > 0 and relay_available():
                    return dial(address, "relay", timeout)

            deadline = monotonic() + 15
            for interval in (1, 2, 4, 7, 1):
                now = monotonic()
                remaining = deadline - now
                if remaining <= 0:
                    break
                retry_direct(deadline)
                if not relay_available() or (lookup_finished and address is None):
                    pending.pop(relay_ready, None)
                    relay_dial.close()
                    return finish_direct()
                if relay_ready is None and relay_stream not in candidates:
                    relay_ready = launch(relay_dial, "relay", dial_relay,
                                         recover_by=deadline if not pending and not candidates else None)
                    if relay_ready is None and not pending and not candidates:
                        return finish_direct()
                # Notice direct recovery without speeding up the relay retry schedule.
                next_relay = min(deadline, now + interval)
                while True:
                    wake = next_relay if retried_direct else min(next_relay, monotonic() + 0.1)
                    selected, response = wait_until(wake, retry=True)
                    if selected is not None:
                        return selected, response
                    if wake >= next_relay:
                        break
                    retry_direct(deadline)
        return None, b""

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

        try:
            with ExitStack() as connections:
                history = self.server.history
                generation = history.generation
                address = relay_address(target.hostname, self.server.excluded_routes + history.system_routes)
                self.early = bytearray()
                hello, replayable = self.server.read_handshake(self, (address or target.hostname, target.port))
                if not hello:
                    return
                self.dial_lock = Lock()
                self.opening = set()
                connections.callback(self.cancel_dials)
                candidates = {}
                direct = None

                def dial(host, path, timeout):
                    nonlocal direct
                    with suppress(OSError, HTTPException):
                        upstream = self.connect_egress(host, target.port, path, timeout)
                        if path == "direct":
                            direct = upstream.sock
                        return upstream

                def start(upstream):
                    if upstream is None:
                        return None
                    connections.enter_context(closing(upstream))
                    try:
                        upstream.sock.sendall(hello)
                    except OSError:
                        upstream.close()
                    else:
                        candidates[upstream.sock] = bytearray()
                        return upstream.sock

                if generation != history.generation:
                    generation = history.generation
                    address = relay_address(target.hostname, self.server.excluded_routes + history.system_routes)
                endpoint = (address, target.port)
                started = monotonic()
                if replayable and address is not None:
                    selected, response = self.select_tls_stream(target.hostname, hello, candidates, dial, start,
                                                                 endpoint, generation)
                else:
                    selected, response = start(dial(target.hostname, "direct", DIRECT_TLS_TIMEOUT)), b""
                latency = monotonic() - started
                if selected is None:
                    return
                for candidate in candidates:
                    if candidate is not selected:
                        candidate.close()
                self.connection.sendall(response)
                # Drain any bytes buffered past ClientHello once, only to the winner.
                self.connection.setblocking(False)
                self.early.extend(self.rfile.read1() or b"")
                if self.early:
                    selected.sendall(self.early)
                observation = None
                if (address is not None and response[:2] == b"\x16\x03"
                        and response[5:6] == b"\x02"):
                    transfer = TLSTransfer(endpoint, len(hello) + len(self.early), len(response),
                                           direct=selected is direct)
                    observation = history, transfer, latency, generation
                self.server.forward(self.connection, selected, observation)
        except OSError:
            return


class TLSFallbackServer(ThreadingHTTPServer):
    request_queue_size = socket.SOMAXCONN
    accept_wait_since = None

    def reader_reserve(self):
        return min(HANDSHAKE_LIMIT, 2 * self.history.capacity)

    def get_request(self):
        # Leave bursts in the listen queue while still letting serve_forever notice shutdown.
        history = self.history
        with history.lock:
            def available():
                # Bound readers separately so unfinished CONNECTs and hellos cannot take dial slots.
                unclassified = history.handshakes - len(self.peers)
                reading = unclassified + sum(peer is None for peer in self.waiting.values())
                reserve = self.reader_reserve()
                readers = reserve + history.capacity // 4
                # The previous queue can still be draining after a capacity reduction.
                return reading < readers and history.handshakes < readers + 2 * reserve

            if not available():
                if self.accept_wait_since is None:
                    self.accept_wait_since = monotonic()
                    history.events["accept_waits"] += 1
                if not history.lock.wait_for(available, timeout=0.1):
                    history.record_wait(self.accept_wait_since)
                    raise BlockingIOError
            if self.accept_wait_since is not None:
                history.record_wait(self.accept_wait_since)
                self.accept_wait_since = None
            history.handshakes += 1
        try:
            return super().get_request()
        except OSError:
            self.release_handshake()
            raise

    def peer_available(self, endpoint, *, resuming=False):
        history = self.history
        active = len(self.peers) - len(self.waiting) - len(self.parked)

        def eligible(peer):
            own = self.load[peer]
            # Keep the per-peer limit while its clients share the same recovery result.
            if (peer, "direct") in history.probes:
                own += sum(other == peer for other in self.parked.values())
            # A parked client already counts towards the combined admission limit.
            parked = 0 if resuming and peer == endpoint else len(self.parked)
            return (history.handshake_available(active, own, peer, parked)
                    and history.direct_available(peer))

        if not eligible(endpoint):
            return False
        # Lend idle shares, then favor the least busy destinations with a complete hello.
        own = self.load[endpoint]
        return not own or not any(other and self.load[other] < own and eligible(other)
                                  for other in self.waiting.values())

    def read_handshake(self, handler, endpoint):
        history, request = self.history, handler.connection
        with history.lock:
            limit = history.capacity + self.reader_reserve()
            overflow = not self.peer_available(endpoint) and (
                len(self.waiting) >= limit or len(self.peers) >= limit + history.capacity
                or sum(peer == endpoint for peer in self.peers.values()) >= limit)
            if overflow:
                history.events["queue_overflows"] += 1
            else:
                self.peers[request] = endpoint
                self.waiting[request] = None

        if overflow:
            handler.send_error(503)
            return None, False
        handler.send_response_only(200, "Connection established")
        handler.end_headers()
        hello, replayable = read_tls_start(handler.rfile)
        if not hello:
            return None, False
        with history.lock:
            self.waiting[request] = endpoint
            if self.accept_wait_since is not None:
                history.lock.notify_all()
            if not self.peer_available(endpoint):
                def available():
                    return self.loop is None or self.peer_available(endpoint)

                check = handler.check_client if replayable else None
                started = monotonic()
                try:
                    if not history.wait_for_client(check, available, request.gettimeout()):
                        history.events["queue_timeouts"] += 1
                        raise TimeoutError
                finally:
                    history.record_wait(started)
            if self.loop is None:
                raise ConnectionAbortedError
            del self.waiting[request]
            self.load[endpoint] += 1
        return hello, replayable

    def free_slot(self, endpoint):
        self.load[endpoint] -= 1
        if not self.load[endpoint]:
            del self.load[endpoint]

    def release_handshake(self, request=None):
        with self.history.lock:
            endpoint = self.peers.pop(request, None)
            if endpoint is not None and request not in self.waiting and request not in self.parked:
                self.free_slot(endpoint)
            self.parked.pop(request, None)
            self.waiting.pop(request, None)
            self.history.handshakes -= 1
            self.history.lock.notify_all()

    def shutdown_request(self, request):
        try:
            super().shutdown_request(request)
        finally:
            self.release_handshake(request)

    async def serve(self):
        self.loop = asyncio.get_running_loop()
        self.handoff = Lock()
        self.streams = set()
        self.peers = {}
        self.load = self.history.handshake_load
        self.waiting = {}
        self.parked = {}

        def accept():
            try:
                self.serve_forever(0.2)
            finally:
                # Queue the end of the accept loop after the last socket handoff.
                with self.handoff:
                    self.loop = None
                with self.history.lock:
                    self.history.lock.notify_all()

        await self.loop.run_in_executor(None, accept)

    def forward(self, client, upstream, observation):
        def start():
            task = asyncio.create_task(forward_streams(incoming, outgoing, observation))
            self.streams.add(task)
            task.add_done_callback(self.streams.discard)

        # Transfer ownership before the HTTP handler closes its request and tunnel.
        with self.handoff, ExitStack() as sockets:
            if self.loop is None:
                return
            incoming = sockets.enter_context(socket.socket(fileno=client.detach()))
            outgoing = sockets.enter_context(socket.socket(fileno=upstream.detach()))
            self.loop.call_soon_threadsafe(start)
            sockets.pop_all()


@contextmanager
def adaptive_tls_listener(relay=None, system_routes=(), history=None):
    if os.name == "posix":
        import resource

        # Pending handshakes use additional descriptors beyond the client and upstream sockets.
        with suppress(OSError, ValueError):
            soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            target = 8192 if hard == resource.RLIM_INFINITY else min(hard, 8192)
            if soft != resource.RLIM_INFINITY and soft < target:
                resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))

    with TLSFallbackServer(("127.0.0.1", 0), TLSFallbackHandler) as server:
        server.egress_port = loopback_port()
        server.secret = token_hex(24)
        server.authorization = b"Basic " + b64encode(f"freedom:{server.secret}".encode("ascii"))
        server.relay = relay
        server.history = history or RouteHistory()
        server.excluded_routes = tuple(map(ip_network, (*LOCAL_NETWORKS, *system_routes)))
        thread = Thread(target=asyncio.run, args=(server.serve(),), daemon=True)
        thread.start()
        try:
            yield server.server_port, server.egress_port, server.secret
        finally:
            server.shutdown()
            thread.join()


def default_config_path(name):
    directory = Path(os.environ["ProgramFiles"]) / "Freedom" if sys.platform == "win32" else Path("/etc/freedom")
    try:
        path = (directory / name).resolve(strict=True)
    except FileNotFoundError:
        return None
    if sys.platform != "win32":
        for item in (path, *path.parents):
            info = item.stat()
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise RuntimeError(f"{name} and its directories must be writable only by root.")
    return path


def read_direct_routes():
    path = default_config_path("direct-hosts")
    if path is None:
        return set()
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as error:
        raise RuntimeError("Could not read the direct-hosts file.") from error
    hosts = {line.partition("#")[0].strip() for line in lines}
    prefixes = set()
    for host in sorted(hosts - {""}):
        try:
            addresses = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except socket.gaierror as error:
            raise RuntimeError(f"Could not resolve direct host {host!r}.") from error
        for _, _, _, _, address in addresses:
            prefixes.add(str(ip_network(address[0].split("%", 1)[0])))
    return prefixes


def read_relay_profile(profile=None):
    if profile is None:
        path = default_config_path("relay.json")
        if path is None:
            return None
    else:
        try:
            path = profile.resolve(strict=True)
        except FileNotFoundError:
            raise RuntimeError("Relay profile was not found.") from None
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise RuntimeError("Could not read the relay JSON profile.") from None
    if (not isinstance(config, dict) or not isinstance(config.get("route", {}), dict)
            or not (config.get("outbounds") or config.get("endpoints"))):
        raise RuntimeError("The relay profile needs a sing-box outbound or endpoint.")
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
        raise RuntimeError("Relay ipv4_only must be true or false.")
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


def request_riseup(port, secret, context, path, stopping=None):
    authorization = b64encode(f"freedom:{secret}".encode()).decode()
    for provider_port in (443, 4430):
        if stopping is not None and stopping.is_set():
            raise RuntimeError("Relay setup was interrupted.")
        try:
            with closing(HTTPSConnection("127.0.0.1", port, context=context, timeout=22)) as connection:
                connection.set_tunnel("api.black.riseup.net", provider_port,
                                      headers={"Proxy-Authorization": f"Basic {authorization}"})
                connection.request("GET", f"/3/{path}", headers={"Connection": "close"})
                response = connection.getresponse()
                if response.status != 200:
                    raise RuntimeError(f"Riseup returned HTTP {response.status} for relay setup.")
                data = response.read(512 * 1024 + 1)
                if len(data) > 512 * 1024:
                    raise RuntimeError("The relay provider response exceeds the limit.")
                return data
        except (OSError, HTTPException, RuntimeError):
            if provider_port == 4430:
                raise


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
        "outbounds": [{"type": "socks", "tag": "tor", "server": "127.0.0.1", "server_port": socks_port,
                       "version": "5", "network": "tcp"}],
        "endpoints": [{
            "type": "openvpn-client", "tag": "riseup", "mode": "tls", "network": "tcp", "detour": "tor",
            "servers": servers, "connect_timeout": "15s", "tls_timeout": "25s", "auth": "SHA512",
            # The TCP socket can stay open when the relay stops receiving packets.
            "ping_interval": "10s", "ping_restart": "30s",
            "data_ciphers": ["AES-256-GCM"], "tls": {"certificate_path": str(ca), "client_certificate_path": str(client),
                                                     "client_key_path": str(client), "remote_certificate_tls": "server",
                                                     "version_min": "1.2"},
        }],
        "route": {"final": "riseup"},
    }


def tor_directory_cache(directory):
    with suppress(OSError):
        directory.mkdir(mode=0o700, exist_ok=True)
        info = directory.lstat()
        if not S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT:
            return None
        if sys.platform != "win32" and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
            return None
        if os.access(directory, os.W_OK):
            return directory


def bootstrap_tor(tor, lyrebird, bridges, directory, group, stopping, *, directory_cache=None):
    preferred = [line for line in bridges.get("obfs4", []) if line.split()[1].endswith((":443", ":80"))]
    alternatives = [line for kind in ("obfs4", "meek", "snowflake", "webtunnel") for line in bridges.get(kind, [])]
    attempts = iter((index, candidates, timeout) for index, (candidates, timeout) in
                    enumerate(((None, 18), (preferred, 85), (alternatives, 85))) if candidates != [])
    active = {}
    next_attempt = next(attempts, None)
    next_start = 0
    winner = None

    def launch(attempt, candidates, timeout):
        torrc = directory / f"tor-{attempt}.conf"
        log = directory / f"tor-{attempt}.log"
        socks_port = loopback_port()
        command = [str(tor), "-f", str(torrc), "--DataDirectory", str(directory / f"tor-{attempt}"),
                   "--SocksPort", f"127.0.0.1:{socks_port}", "--Log", "notice stdout"]
        if directory_cache is not None:
            cached = tor_directory_cache(directory_cache / f"tor-{attempt}")
            if cached is not None:
                command.extend(["--CacheDirectory", str(cached)])
        lines = ["ClientOnly 1"]
        if candidates:
            protocols = ",".join(sorted({line.split()[0] for line in candidates}))
            lines.extend(["UseBridges 1", f"ClientTransportPlugin {protocols} exec ./pluggable_transports/{lyrebird.name}"])
            lines.extend(f"Bridge {line}" for line in candidates)
        torrc.write_text("\n".join(lines) + "\n", encoding="utf-8")
        with log.open("wb") as output:
            process = subprocess.Popen(command, cwd=tor.parent, env=tor_environment(tor),
                                       stdout=output, stderr=subprocess.STDOUT, **group)
        active[process] = (socks_port, log, monotonic() + timeout)

    try:
        while not stopping.is_set() and (next_attempt is not None or active):
            for process, (port, log, deadline) in list(active.items()):
                if process.poll() is None and monotonic() < deadline:
                    if "Bootstrapped 100%" in log.read_text(encoding="utf-8", errors="replace"):
                        winner = process
                        return winner, port
                    continue
                stop_child(process, timeout=8)
                del active[process]
            if next_attempt is not None and len(active) < 2 and (not active or monotonic() >= next_start):
                attempt, candidates, timeout = next_attempt
                if attempt == 2 and active:
                    # Starting early should not shorten the time available to the last transport.
                    timeout += max(0, max(deadline for _, _, deadline in active.values()) - monotonic())
                launch(attempt, candidates, timeout)
                next_attempt = next(attempts, None)
                # Keep one slot for the next transport when a bootstrap stalls.
                next_start = monotonic() + (3 if attempt == 0 else 15)
            stopping.wait(0.4)
    finally:
        for process in active:
            if process is not winner:
                stop_child(process, timeout=8)
    raise RuntimeError("Tor could not connect using the built-in transports.")


@contextmanager
def provision_riseup(backend, tor, lyrebird, bridges, relay, group, stopping, *, directory_cache=None):
    with TemporaryDirectory(prefix="freedom-relay-") as scratch, ExitStack() as processes:
        directory = Path(scratch)
        bootstrap, socks_port = bootstrap_tor(tor, lyrebird, bridges, directory, group, stopping,
                                             directory_cache=directory_cache)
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
        relay.setup_proxy = proxy
        try:
            deadline = monotonic() + 8
            while True:
                if stopping.is_set():
                    raise RuntimeError("Relay setup was interrupted.")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                        break
                except OSError:
                    if proxy.poll() is not None or monotonic() >= deadline:
                        raise RuntimeError("The relay setup proxy did not start.") from None
                    stopping.wait(0.1)
            context = SSLContext(PROTOCOL_TLS_CLIENT)
            context.load_verify_locations(cadata=RISEUP_CA)
            with ThreadPoolExecutor(max_workers=1) as requests:
                gateway_request = requests.submit(request_riseup, port, secret, context, "config/eip-service.json", stopping)
                credentials = request_riseup(port, secret, context, "cert", stopping)
                gateways = json.loads(gateway_request.result())
        finally:
            relay.setup_proxy = None
            stop_child(proxy, timeout=8)

        yield riseup_profile(directory, gateways, credentials, socks_port), bootstrap


def built_in_relay(backend):
    tor = ensure_tor()
    transports = tor.parent / "pluggable_transports"
    lyrebird = transports / ("lyrebird.exe" if sys.platform == "win32" else "lyrebird")
    bridges = json.loads((transports / "pt_config.json").read_text(encoding="utf-8"))["bridges"]
    if not bridges or not lyrebird.is_file():
        raise RuntimeError("The verified Tor bundle is missing its default transport configuration.")
    directory_cache = tor_directory_cache(tor.parent.parent / "directory-cache")

    def prepare(relay, group, stopping):
        return provision_riseup(backend, tor, lyrebird, bridges, relay, group, stopping, directory_cache=directory_cache)

    return Relay({"ipv4_only": True, "bootstrap_bypass": [str(tor), str(lyrebird)]}, prepare)


class Relay:
    def __init__(self, profile, prepare=None):
        self.config = dict(profile)
        self.prepare = prepare
        self.bootstrap = self.config.pop("bootstrap", None)
        self.bootstrap_bypass = self.config.pop("bootstrap_bypass", [])
        self.ipv4_only = self.config.pop("ipv4_only", False)
        self.process = None
        self.transport = None
        self.setup_proxy = None
        self.openvpn_api = None
        self.openvpn_ready = True
        self.starting_until = 0
        port = loopback_port()
        secret = token_hex(24)
        self.config["inbounds"] = [{
            "type": "socks", "listen": "127.0.0.1", "listen_port": port,
            "users": [{"username": "freedom", "password": secret}],
        }]
        self.config["route"] = {"auto_detect_interface": True, **self.config.get("route", {})}
        self.outbound = {
            "type": "socks", "tag": "relay", "server": "127.0.0.1", "server_port": port,
            "version": "5", "network": "tcp", "inet4_bind_address": "127.0.0.1",
            "username": "freedom", "password": secret,
        }

    @contextmanager
    def run(self, executable, directory, group, stopping=None):
        options = dict(group, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        stopping = stopping if stopping is not None else Event()
        with ExitStack() as children:
            config = self.config
            transport = api_env = None
            if self.prepare is not None:
                profile, transport = children.enter_context(self.prepare(self, group, stopping))
                config = {**config, **profile, "route": {**config["route"], **profile["route"]}}
                if any(endpoint["type"] == "openvpn-client" for endpoint in profile.get("endpoints", ())):
                    port = loopback_port()
                    secret = token_hex(24)
                    config["services"] = [{"type": "api", "listen": "127.0.0.1", "listen_port": port,
                                           "secret": secret, "dashboard": False}]
                    api_env = {**os.environ, "BOX_API_URL": f"http://127.0.0.1:{port}", "BOX_API_SECRET": secret}
            if stopping.is_set():
                raise RuntimeError("Relay setup was interrupted.")
            path = Path(directory) / "relay.json"
            path.write_text(json.dumps(config), encoding="utf-8")
            if self.bootstrap is not None:
                bootstrap = subprocess.Popen(self.bootstrap, **options)
                children.callback(stop_child, bootstrap, 8)
            process = subprocess.Popen([executable, "run", "-c", str(path)], **options)
            children.callback(stop_child, process, 8)
            if api_env is not None:
                self.wait_for_openvpn(executable, process, transport, api_env, stopping)
            self.openvpn_api = api_env
            self.openvpn_ready = True
            self.transport = transport
            self.process = process
            try:
                yield process
            finally:
                self.process = None
                self.transport = None
                self.openvpn_api = None

    @staticmethod
    def openvpn_connected(executable, api_env):
        with suppress(subprocess.TimeoutExpired):
            status = subprocess.run([executable, "api", "openvpn", "status"], env=api_env,
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    encoding="utf-8", errors="replace", timeout=2)
            return status.returncode == 0 and any(line.split() == ["State:", "connected"]
                                                  for line in status.stdout.splitlines())
        return False

    def wait_for_openvpn(self, executable, process, transport, api_env, stopping):
        deadline = monotonic() + 90
        while (not stopping.is_set() and process.poll() is None
               and (transport is None or transport.poll() is None)):
            if self.openvpn_connected(executable, api_env):
                return
            if monotonic() >= deadline or stopping.wait(0.5):
                break
        raise RuntimeError("The relay tunnel did not connect.")

    @property
    def running(self):
        process = self.process
        transport = self.transport
        return (process is not None and process.poll() is None
                and (transport is None or transport.poll() is None))

    @property
    def available(self):
        return self.running and self.openvpn_ready

    @contextmanager
    def supervise(self, executable, directory, group):
        stopping = Event()

        def maintain():
            delay = 1
            while not stopping.is_set():
                try:
                    if self.prepare is not None:
                        self.starting_until = monotonic() + RELAY_STARTUP_GRACE
                    with self.run(executable, directory, group, stopping):
                        self.starting_until = 0
                        ready_at = monotonic()
                        next_status = ready_at + RELAY_HEALTH_INTERVAL
                        recover_by = ready_at + RELAY_RECOVERY_TIMEOUT
                        if self.prepare is not None and self.available:
                            print("Built-in relay is ready.", flush=True)
                        while self.running and not stopping.wait(0.2):
                            now = monotonic()
                            if self.openvpn_api is not None and now >= next_status:
                                self.openvpn_ready = self.openvpn_connected(executable, self.openvpn_api)
                                next_status = now + RELAY_HEALTH_INTERVAL
                                if self.openvpn_ready:
                                    recover_by = now + RELAY_RECOVERY_TIMEOUT
                                elif now >= recover_by:
                                    raise RuntimeError("The relay tunnel stayed disconnected.")
                            if now - ready_at >= delay:
                                delay = 1
                except (OSError, RuntimeError, HTTPException, ValueError, KeyError, TypeError) as error:
                    if not stopping.is_set():
                        print(f"Relay unavailable. Retrying in {delay}s. {error}", file=sys.stderr, flush=True)
                stopping.wait(delay)
                delay = min(delay * 2, 30)

        worker = Thread(target=maintain)
        worker.start()
        try:
            yield
        finally:
            stopping.set()
            proxy = self.setup_proxy
            if proxy is not None:
                # Unblock an in-progress request before joining the provisioning thread.
                with suppress(OSError):
                    proxy.kill()
            worker.join()


@contextmanager
def watch_routes(history, directory, config):
    # The non-Linux backends can reload per-service rules without moving established sockets.
    path = Path(directory) / "services.json"
    dynamic = sys.platform in ("win32", "darwin")
    previous = set()

    def publish(services):
        rules = [{"ip_cidr": str(ip_network(address)), "port": port}
                 for address, port in sorted(services, key=str)]
        pending = path.with_suffix(".new")
        pending.write_text(json.dumps({"version": 3, "rules": rules}), encoding="utf-8")
        pending.replace(path)

    if dynamic:
        try:
            publish(previous)
        except OSError:
            dynamic = False
            history.events["service_rules_unavailable"] += 1
    if dynamic:
        route = config["route"]
        files = [*route.get("rule_set", ()), {"type": "local", "tag": "services", "format": "source", "path": str(path)}]
        rules = list(route["rules"])
        index = next(i for i, rule in enumerate(rules) if rule["action"] == "sniff")
        rules.insert(index, {"network": "tcp", "rule_set": "services", "action": "route", "outbound": "direct"})
        config = {**config, "route": {**route, "rule_set": files, "rules": rules}}

    stop = Event()

    def watch():
        nonlocal previous
        next_sample = monotonic()
        next_check = monotonic() + NETWORK_CHECK_INTERVAL
        recovering_until = 0
        next_report = monotonic() + 60
        while not stop.wait(1):
            history.check_progress()
            if monotonic() >= next_sample:
                history.sample_load()
                next_sample = monotonic() + 2
            if history.recheck.is_set():
                history.recheck.clear()
                recovering_until = monotonic() + NETWORK_CHECK_INTERVAL
            if monotonic() < recovering_until or monotonic() >= next_check:
                try:
                    history.refresh()
                except (OSError, ValueError, subprocess.SubprocessError):
                    with history.lock:
                        history.events["route_read_errors"] += 1
                next_check = monotonic() + NETWORK_CHECK_INTERVAL
            if monotonic() >= next_report:
                history.report()
                next_report = monotonic() + 60
            if dynamic and not stop.is_set():
                services = history.direct_services()
                if services != previous:
                    with suppress(OSError):
                        publish(services)
                        previous = services

    worker = Thread(target=watch, daemon=True)
    worker.start()
    try:
        yield config
    finally:
        stop.set()
        worker.join(timeout=1)
        history.report()


def run_sing_box(executable, config, relay=None, history=None):
    windows = sys.platform == "win32"
    stopping = False

    def request_stop(*_):
        nonlocal stopping
        stopping = True

    signals = (signal.SIGINT, signal.SIGTERM, signal.SIGBREAK if windows else signal.SIGHUP)
    previous = {signum: signal.signal(signum, request_stop) for signum in signals}
    group = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if windows else {"start_new_session": True}
    try:
        with TemporaryDirectory() as directory, ExitStack() as background, ExitStack() as routes:
            path = Path(directory) / "config.json"
            if stopping:
                return 130
            inbound = config["inbounds"][0]
            prune = None
            if sys.platform == "linux" and inbound["type"] == "tun":
                prune = routes.enter_context(preserve_linux_tcp(inbound, history))
                config = routes.enter_context(linux_system_egress(config))
            if history is not None:
                config = routes.enter_context(watch_routes(history, directory, config))
            if stopping:
                return 130
            path.write_text(json.dumps(config), encoding="utf-8")
            print("Starting Freedom. Press Ctrl+C to stop.", flush=True)
            with subprocess.Popen([executable, "run", "-c", str(path)], **group) as backend:
                try:
                    if relay is not None:
                        background.enter_context(relay.supervise(executable, directory, group))
                    while not stopping and backend.poll() is None:
                        if prune is not None:
                            prune()
                        sleep(0.2)
                finally:
                    stop_child(backend)
                return backend.wait()
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)


def run_native_redirect(relay_proxy=None, tls_mode="auto", relay_profile=None):
    flags = ["--relay-proxy", relay_proxy.geturl()] if relay_proxy else []
    if relay_profile is not None:
        flags.extend(["--relay-profile", str(relay_profile.absolute())])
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
        paths = set()
        routes = existing_route_prefixes(paths)
        if routes is None:
            print("Could not read existing routes. Using direct TLS and keeping private networks on the system route.",
                  file=sys.stderr, flush=True)
        system_routes = set(routes or ()).union(read_direct_routes())
        relay = adaptive = None
        history = RouteHistory(paths) if tls_mode == "auto" else None
        if tls_mode == "auto" and routes is not None:
            if sys.platform != "linux":
                system_routes.update(established_peer_routes())
            if relay_proxy is not None:
                host = relay_proxy.hostname
                relay = Relay({"outbounds": [{
                    "server": host, "server_port": relay_proxy.port or 443,
                    **({"type": "socks", "version": "5", "inet4_bind_address": host} if relay_proxy.scheme == "socks5"
                       else {"type": "http", "tls": {"enabled": True, "server_name": host}}),
                }], "route": {"default_domain_resolver": "system"},
                    "dns": {"servers": [{"type": "local", "tag": "system"}]}})
            else:
                settings = read_relay_profile(relay_profile)
                if settings is not None:
                    relay = Relay(settings)
                else:
                    try:
                        relay = built_in_relay(backend)
                    except (OSError, RuntimeError, HTTPException, ValueError, KeyError, TypeError, tarfile.TarError) as error:
                        print(f"Built-in relay setup failed. Continuing with direct routing. {error}",
                              file=sys.stderr, flush=True)
        if tls_mode == "auto":
            adaptive = resources.enter_context(adaptive_tls_listener(relay, system_routes, history))
        config = sing_box_config(False, tls_mode, system_routes, relay=relay, ipv6=has_ipv6_route(), adaptive_tls=adaptive)
        return run_sing_box(backend, config, relay, history)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--proxy-only", action="store_true", help="Run the HTTP proxy for manual client configuration.")
    mode.add_argument("--relay-proxy", type=parse_relay_proxy, metavar="URL",
                      help="Use an HTTPS or local SOCKS5 proxy as the TLS fallback relay.")
    mode.add_argument("--relay-profile", type=Path, metavar="FILE",
                      help="Use a trusted sing-box JSON profile as the TLS fallback relay.")
    parser.add_argument("--tls-mode", choices=("records", "packets", "direct"),
                        help="Override automatic TLS handling with records, packets, or direct connections.")
    options = parser.parse_args()
    if options.tls_mode and (options.relay_proxy or options.relay_profile):
        parser.error("Relay options require automatic TLS handling.")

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
    return run_native_redirect(options.relay_proxy, options.tls_mode or "auto", options.relay_profile)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, RuntimeError, subprocess.SubprocessError, tarfile.TarError, zipfile.BadZipFile) as error:
        sys.exit(f"Freedom failed. {error}")
