"""Exercise a clean relay startup while macOS system routing is active."""

from http.client import HTTPSConnection
import os
from pathlib import Path
import re
import runpy
import signal
from ssl import PROTOCOL_TLS_CLIENT, SSLContext
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from unittest.mock import patch

from proxy_smoke import SCRIPT


GITHUB = "https://github.com/christiandoxa/freedom"
SPOTIFY = "https://open.spotify.com/"
SPOTIFY_READY = "Spotify relay is ready."
STATUS_LINES = ("Preparing", "Starting Freedom", "Starting the built-in Spotify relay", "Built-in Spotify relay",
                "Spotify relay", "Original macOS routes", "RuntimeError: The Spotify relay",
                "RuntimeError: The built-in Spotify relay")


def launch_freedom(pid_path):
    app = runpy.run_path(str(SCRIPT))
    namespace = app["main"].__globals__
    assert app["read_spotify_relay"]() is None
    Path(pid_path).write_text(str(os.getpid()), encoding="ascii")
    run = app["run_sing_box"]
    reachable = app["SpotifyRelay"].reachable
    baseline = route_interface("1.1.1.1")
    attempted = ready = False
    empty_trust_store = SSLContext(PROTOCOL_TLS_CLIENT)

    def https_without_ca(*args, **kwargs):
        return HTTPSConnection(*args, **kwargs, context=empty_trust_store)

    def check_reachable(relay, route):
        nonlocal attempted, ready
        if not ready:
            assert route == "relay" and route_interface("1.1.1.1") == baseline
            if not attempted:
                attempted = True
                print("Original macOS routes stayed active during the first relay retry.", flush=True)
                return False
        with patch.dict(namespace, HTTPSConnection=https_without_ca):
            healthy = reachable(relay, route)
        ready = ready or healthy
        return healthy

    def debug_run(executable, config, relay):
        config["log"]["level"] = "debug"
        return run(executable, config, relay)

    with patch.dict(namespace, confirm_install=lambda _: None, run_sing_box=debug_run), \
            patch.object(app["SpotifyRelay"], "reachable", check_reachable), \
            patch.object(sys, "frozen", True, create=True), \
            patch.object(sys, "executable", str(Path("dist/freedom/freedom").resolve())):
        return app["run_native_redirect"]()


def route_interface(destination):
    result = subprocess.run(["/sbin/route", "-n", "get", destination], check=True, capture_output=True, text=True, timeout=6)
    return re.search(r"(?m)^\s*interface:\s*(\S+)", result.stdout).group(1)


def check_github():
    subprocess.run(["/usr/bin/curl", "--noproxy", "*", "--fail", "--silent", "--show-error", "--max-time", "12",
                    "--output", "/dev/null", GITHUB], check=True, timeout=15)


def wait_for_status(process, log, expected, timeout):
    deadline = monotonic() + timeout
    while process.poll() is None and monotonic() < deadline:
        output = log.read_text(encoding="utf-8", errors="replace")
        if "Built-in Spotify relay setup failed" in output:
            break
        if expected in output:
            return
        sleep(1)
    raise AssertionError(f"Freedom did not reach this stage: {expected}")


def main():
    from playwright.sync_api import sync_playwright

    check_github()
    baseline = route_interface("1.1.1.1")
    with TemporaryDirectory() as scratch:
        directory = Path(scratch)
        log = directory / "freedom.log"
        pid_path = directory / "freedom.pid"
        with log.open("w") as output:
            process = subprocess.Popen(["sudo", "-n", sys.executable, str(Path(__file__).resolve()), str(pid_path)],
                                       stdout=output, stderr=subprocess.STDOUT)
        try:
            wait_for_status(process, log, "Starting Freedom.", 315)
            wait_for_status(process, log, "sing-box started", 15)
            assert route_interface("1.1.1.1") != baseline, "Freedom did not install its normal system routes."
            wait_for_status(process, log, SPOTIFY_READY, 60)
            print("Spotify probes passed using the macOS trust store with Python's trust store empty.", flush=True)
            check_github()
            print("GitHub is reachable with the Spotify relay active.", flush=True)
            with sync_playwright() as playwright:
                for args in ([], ["--host-resolver-rules=MAP open.spotify.com 203.0.113.10"]):
                    offset = log.stat().st_size
                    try:
                        browser = playwright.chromium.launch(channel="chrome", headless=True, args=args)
                        page = browser.new_page()
                        response = page.goto(SPOTIFY, wait_until="commit", timeout=30_000)
                        assert response and response.ok, "Spotify Web Player did not respond successfully."
                        page.locator('main a[href*="/track/"], main a[href*="/artist/"]').first.wait_for(timeout=60_000)
                        browser.close()
                    finally:
                        trace = log.read_bytes()[offset:].decode(errors="replace")
                        trace = re.sub(r"\x1b\[[0-9;]*m", "", trace)
                        requests = re.findall(r"\[(\d+) [^]]+\].*domain: open\.spotify\.com(?:[, \n]|$)", trace)
                        proxied = any(re.search(rf"\[{request} [^]]+\].*outbound/socks\[spotify-proxy\]", trace)
                                      for request in requests)
                        print(f"Chrome Spotify request detected: {bool(requests)}, sent through relay: {proxied}.", flush=True)
                    assert proxied, "The browser did not use the Spotify relay."
                    scenario = "an unusable local IPv4 answer" if args else "normal DNS"
                    print(f"Spotify Web Player displayed its catalog in headless Chrome with {scenario}.", flush=True)
        finally:
            if process.poll() is None:
                if pid_path.exists():
                    subprocess.run(["sudo", "-n", "/bin/kill", f"-{signal.SIGINT.value}", pid_path.read_text()],
                                   check=True, timeout=8)
                else:
                    process.terminate()
                process.wait(timeout=25)
            for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith(STATUS_LINES):
                    print(line, flush=True)
                if "FATAL" in line:
                    print(line, flush=True)
            assert route_interface("1.1.1.1") == baseline, "Freedom left the system route redirected."
    check_github()
    print("The original route and GitHub connectivity were restored.")


if __name__ == "__main__":
    raise SystemExit(launch_freedom(sys.argv[1]) if len(sys.argv) > 1 else main())
