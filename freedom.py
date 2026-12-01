#!/usr/bin/python3 -I
"""Temporarily redirect web traffic on Linux, macOS, or Windows."""

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from time import sleep
from urllib.request import urlopen
import zipfile


SYSTEM_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/libexec/freedom"
ZAPRET_VERSION = "v72.13"
ZAPRET_SHA256 = "25c74e6c5f48963fa244c2955e76694a07c39447245a0457e2efdc74b3317e68"
SING_BOX_VERSION = "1.14.6"
SING_BOX_SHA256 = {
    "linux-amd64": "273e16c1c7881bee94d71e2e38f5bbb5e14971995fd8dd4e145394bf6d23311b",
    "linux-arm64": "7c38264607307de3d2d715f231833b329d84720da4cfd820400ff7ec7ca0d5ea",
    "darwin-amd64": "7613bc6d825c402a56fcce8ea00ac3abd31aacfaf85980c071a990e26f6d9c79",
    "darwin-arm64": "86846438c4e4f1ae15dacf3567fe8cedbc33381162d0a474d921755683aa8174",
    "windows-amd64": "c298c9c295d320ac838aa284a36121cd6f1450feb6768b56fa4ed59f0d24517b",
    "windows-arm64": "1c74feb669e3f1e8d75589739ab4a7f33d8035f48b16ad980ac91078d871a840",
}
DOWNLOAD_LIMIT = 80 * 1024 * 1024
PORT = 18443
TABLE = "freedom"
LOCAL_IPV4 = (
    "0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, "
    "172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4"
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


def download_verified(url, expected_sha256, destination):
    with urlopen(url, timeout=30) as response:
        if not response.geturl().startswith("https://"):
            raise RuntimeError("The download was redirected away from HTTPS.")
        contents = response.read(DOWNLOAD_LIMIT + 1)
    if len(contents) > DOWNLOAD_LIMIT or hashlib.sha256(contents).hexdigest() != expected_sha256:
        raise RuntimeError(f"Checksum verification failed for {destination.name}.")
    destination.write_bytes(contents)


def architecture():
    # shortcut: the installer bundles x64 and ARM64, add pinned release assets for other architectures as needed.
    return {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(platform.machine().lower())


def run_as_admin(command):
    if os.geteuid() == 0:
        subprocess.run(command, check=True)
    elif sudo := shutil.which("sudo", path=SYSTEM_PATH):
        subprocess.run([sudo, "--", *command], check=True)
    elif su := shutil.which("su", path=SYSTEM_PATH):
        subprocess.run([su, "-c", shlex.join(command), "root"], check=True)
    else:
        raise RuntimeError("Open a root terminal to install these tools.")


def install_linux_packages(packages):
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
            if manager == "apt-get":
                run_as_admin([command, "update"])
            run_as_admin([command, *arguments, *packages])
            return
    raise RuntimeError(f"Install {', '.join(packages)} with your distribution's package manager.")


def install_tpws():
    variant = {"amd64": "linux-x86_64", "arm64": "linux-arm64"}.get(architecture())
    if variant is None:
        raise RuntimeError("Install tpws from zapret for this Linux architecture.")
    release = f"zapret-{ZAPRET_VERSION}"
    with TemporaryDirectory() as directory:
        archive = Path(directory) / f"{release}.tar.gz"
        url = f"https://github.com/bol-van/zapret/releases/download/{ZAPRET_VERSION}/{archive.name}"
        download_verified(url, ZAPRET_SHA256, archive)
        binary = Path(directory) / "tpws"
        with tarfile.open(archive, "r:gz") as package:
            member = package.getmember(f"{release}/binaries/{variant}/tpws")
            if not member.isfile():
                raise RuntimeError("The verified release does not contain a regular tpws executable.")
            with package.extractfile(member) as source, binary.open("wb") as target:
                shutil.copyfileobj(source, target)
        if not shutil.which("tpws", path=SYSTEM_PATH):
            run_as_admin([require_command("install"), "-m", "0755", str(binary), "/usr/local/bin/tpws"])


def ensure_linux_dependencies():
    packages = []
    if os.geteuid() != 0 and not shutil.which("sudo", path=SYSTEM_PATH):
        packages.append("sudo")
    if not shutil.which("nft", path=SYSTEM_PATH):
        packages.append("nftables")
    needs_tpws = not shutil.which("tpws", path=SYSTEM_PATH)
    missing = packages + (["tpws from the verified zapret release"] if needs_tpws else [])
    if missing:
        confirm_install(missing)
        if packages:
            install_linux_packages(packages)
        if needs_tpws:
            install_tpws()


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
    if privileged:
        cache = Path(os.environ["ProgramFiles"]) / "Freedom" if windows else Path("/usr/local/libexec/freedom")
    else:
        cache = Path.home() / ".cache" / "freedom"
    runtime = cache / f"sing-box-{SING_BOX_VERSION}-{target}"
    binary = runtime / executable
    if not binary.is_file():
        confirm_install([f"sing-box {SING_BOX_VERSION} from the verified release"])
        extension = "zip" if windows else "tar.gz"
        install_sing_box(runtime, f"{runtime.name}.{extension}", checksum, executable)
    return str(binary)


def nft(*args, rules=None, check=True):
    result = subprocess.run(
        ["nft", *args], input=rules, text=True, capture_output=True,
        timeout=6, start_new_session=True,
    )
    if check and result.returncode:
        raise RuntimeError(result.stderr.strip() or "nftables could not apply the requested rule.")
    return result


def web_rules(proxy_uid):
    return f"""\
create table inet {TABLE}
add chain inet {TABLE} output {{ type nat hook output priority dstnat + 5; policy accept; }}
add rule inet {TABLE} output meta skuid {proxy_uid} return
add rule inet {TABLE} output fib daddr type local return
add rule inet {TABLE} output ip daddr != {{ {LOCAL_IPV4} }} tcp dport 443 redirect to :{PORT}
add rule inet {TABLE} output ip6 daddr 2000::/3 tcp dport 443 redirect to :{PORT}
"""


def wait_for_proxy(proxy):
    for _ in range(30):
        if proxy.poll() is not None:
            raise RuntimeError("tpws exited during startup.")
        try:
            for address in ("127.0.0.1", "::1"):
                with socket.create_connection((address, PORT), timeout=0.15):
                    pass
            return
        except OSError:
            sleep(0.1)
    raise RuntimeError("tpws could not open the local proxy.")


def run_session():
    import pwd

    if nft("list", "table", "inet", TABLE, check=False).returncode == 0:
        raise RuntimeError("The freedom nftables table already exists.")

    stopping = False

    def request_stop(*_):
        nonlocal stopping
        stopping = True

    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(signum, request_stop)

    user = pwd.getpwnam("nobody")
    with subprocess.Popen(
        ["tpws", "--bind-addr=127.0.0.1", "--bind-addr=::1", f"--port={PORT}",
         "--filter-l7=tls", "--tlsrec=midsld", "--split-pos=1,midsld", "--user=nobody"],
        start_new_session=True,
    ) as proxy:
        applying = False
        try:
            wait_for_proxy(proxy)
            if stopping:
                return
            applying = True
            nft("-f", "-", rules=web_rules(user.pw_uid))
            print("Freedom is active. Press Ctrl+C to stop.", flush=True)
            while not stopping:
                if proxy.poll() is not None:
                    raise RuntimeError("tpws exited while redirection was active.")
                sleep(0.25)
        finally:
            try:
                if applying:
                    result = nft("delete", "table", "inet", TABLE, check=False)
                    if result.returncode and nft("list", "table", "inet", TABLE, check=False).returncode == 0:
                        raise RuntimeError(result.stderr.strip())
                    print("HTTPS redirection stopped.", flush=True)
            finally:
                if proxy.poll() is None:
                    proxy.terminate()
                    try:
                        proxy.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proxy.kill()


def elevation_command():
    if getattr(sys, "frozen", False):
        os.environ["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
        return [sys.executable]
    python = require_command("python3") if sys.platform == "linux" else sys.executable
    return [python, "-I", str(Path(__file__).resolve())]


def run_linux_redirect():
    import fcntl

    ensure_linux_dependencies()
    if os.geteuid() != 0:
        sudo = require_command("sudo")
        os.execv(sudo, [sudo, "--", *elevation_command()])

    require_command("nft")
    require_command("tpws")
    os.environ["PATH"] = SYSTEM_PATH
    with open("/run/freedom.lock", "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("Freedom is already running.") from None
        run_session()


def sing_box_config(proxy_only):
    if proxy_only:
        inbound = {"type": "http", "listen": "127.0.0.1", "listen_port": PORT}
    else:
        inbound = {
            "type": "tun",
            "address": ["198.18.0.1/30", "fdfe:dcba:9876::1/126"],
            "auto_route": True,
            "dns_mode": "disabled",
            "route_address": ["0.0.0.0/1", "128.0.0.0/1", "2000::/3"],
            "route_exclude_address": LOCAL_IPV4.split(", "),
        }
    return {
        "log": {"level": "warn"},
        "dns": {"servers": [{"type": "local", "tag": "system"}]},
        "inbounds": [inbound],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {
            "auto_detect_interface": not proxy_only,
            "default_domain_resolver": "system",
            "rules": [{"network": "tcp", "port": 443, "action": "route-options", "tls_record_fragment": True}],
            "final": "direct",
        },
    }


def run_sing_box(executable, config):
    windows = sys.platform == "win32"
    stopping = False

    def request_stop(*_):
        nonlocal stopping
        stopping = True

    signals = (signal.SIGINT, signal.SIGTERM, signal.SIGBREAK if windows else signal.SIGHUP)
    previous = {signum: signal.signal(signum, request_stop) for signum in signals}
    group = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if windows else {"start_new_session": True}
    try:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(config), encoding="utf-8")
            if stopping:
                return 130
            print("Starting Freedom. Press Ctrl+C to stop.", flush=True)
            with subprocess.Popen([executable, "run", "-c", str(path)], **group) as backend:
                while not stopping and backend.poll() is None:
                    sleep(0.2)
                if stopping and backend.poll() is None:
                    backend.send_signal(signal.CTRL_BREAK_EVENT if windows else signal.SIGTERM)
                return backend.wait()
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)


def run_native_redirect():
    if sys.platform == "win32":
        shell = ctypes.windll.shell32
        if not shell.IsUserAnAdmin():
            execute = shell.ShellExecuteW
            execute.argtypes = [ctypes.c_void_p, *(ctypes.c_wchar_p,) * 4, ctypes.c_int]
            execute.restype = ctypes.c_void_p
            executable, *arguments = elevation_command()
            result = execute(None, "runas", executable, subprocess.list2cmdline(arguments), None, 1)
            if not result or result <= 32:
                raise RuntimeError("Freedom requires an administrator terminal to set up system routing.")
            return
    elif os.geteuid() != 0:
        sudo = require_command("sudo")
        os.execv(sudo, [sudo, "--", *elevation_command()])
    return run_sing_box(ensure_sing_box(privileged=True), sing_box_config(proxy_only=False))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proxy-only", action="store_true", help="Run the HTTP proxy for manual client configuration.")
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
        return run_sing_box(ensure_sing_box(), sing_box_config(proxy_only=True))
    if sys.platform == "linux":
        return run_linux_redirect()
    return run_native_redirect()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, RuntimeError, subprocess.SubprocessError, tarfile.TarError, zipfile.BadZipFile) as error:
        sys.exit(f"Freedom failed. {error}")
