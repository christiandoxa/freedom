#!/usr/bin/python3 -I
"""Redirect outbound HTTPS over TCP through a local tpws proxy on Linux."""

import argparse
import fcntl
import os
from pathlib import Path
import pwd
import shutil
import signal
import socket
import subprocess
import sys
from time import sleep


SYSTEM_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
PORT = 18443
TABLE = "freedom"
LOCAL_IPV4 = (
    "0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, "
    "172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4"
)
STOP_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


def require_command(name):
    path = shutil.which(name, path=SYSTEM_PATH)
    if path is None:
        raise RuntimeError(f"Install {name} in a system executable directory and try again.")
    return path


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
    if nft("list", "table", "inet", TABLE, check=False).returncode == 0:
        raise RuntimeError("The freedom nftables table already exists.")

    stopping = False

    def request_stop(*_):
        nonlocal stopping
        stopping = True

    for signum in STOP_SIGNALS:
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


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    if os.geteuid() != 0:
        script = str(Path(__file__).resolve())
        sudo = require_command("sudo")
        python = require_command("python3")
        os.execv(sudo, [sudo, "--", python, "-I", script])

    require_command("nft")
    require_command("tpws")
    os.environ["PATH"] = SYSTEM_PATH
    with open("/run/freedom.lock", "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("Freedom is already running.") from None
        run_session()


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f"freedom.py failed. {error}")
