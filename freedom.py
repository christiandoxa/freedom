#!/usr/bin/python3 -I
"""Temporarily route outbound traffic on Linux, macOS, or Windows."""

import argparse
from contextlib import contextmanager
import ctypes
import hashlib
from http.client import IncompleteRead
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import signal
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from time import sleep
from urllib.error import HTTPError, URLError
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
DOWNLOAD_LIMIT = 80 * 1024 * 1024
PORT = 18443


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
    for attempt in (1, 2):
        try:
            with urlopen(url, timeout=30) as response:
                if not response.geturl().startswith("https://"):
                    raise RuntimeError("The download was redirected away from HTTPS.")
                contents = response.read(DOWNLOAD_LIMIT + 1)
            break
        except (URLError, TimeoutError, ConnectionError, IncompleteRead) as error:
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


def elevation_command():
    if getattr(sys, "frozen", False):
        os.environ["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
        return [sys.executable]
    python = require_command("python3") if sys.platform == "linux" else sys.executable
    return [python, "-I", str(Path(__file__).resolve())]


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


def sing_box_config(proxy_only):
    if proxy_only:
        inbound = {"type": "http", "listen": "127.0.0.1", "listen_port": PORT}
    else:
        inbound = {
            "type": "tun",
            "address": ["198.18.0.1/30", "fdfe:dcba:9876::1/126"],
            "auto_route": True,
            "dns_mode": "disabled",
            # Cover both address families without replacing the existing default routes.
            "route_address": ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"],
        }
        if sys.platform == "linux":
            # Keep Freedom's policy routes separate from sing-box's default table and rule range.
            inbound.update(strict_route=True, iproute2_table_index=18443, iproute2_rule_index=18443)
    return {
        "log": {"level": "warn"},
        "dns": {"servers": [{"type": "local", "tag": "system"}]},
        "inbounds": [inbound],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {
            "auto_detect_interface": not proxy_only,
            "default_domain_resolver": "system",
            "rules": [{"network": "tcp", "action": "route-options", "tls_record_fragment": True}],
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
        if sys.platform == "linux" and not shutil.which("sudo", path=SYSTEM_PATH):
            install_linux_sudo()
        sudo = require_command("sudo")
        os.execv(sudo, [sudo, "--", *elevation_command()])
    backend = ensure_sing_box(privileged=True)
    with route_lock():
        return run_sing_box(backend, sing_box_config(proxy_only=False))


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
    return run_native_redirect()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, RuntimeError, subprocess.SubprocessError, tarfile.TarError, zipfile.BadZipFile) as error:
        sys.exit(f"Freedom failed. {error}")
