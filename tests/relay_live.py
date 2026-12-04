"""Exercise the generated relay with public HTTPS URLs supplied at runtime."""

from base64 import b64encode
from contextlib import ExitStack, closing, nullcontext
from http.client import HTTPConnection, HTTPResponse
import json
import os
from pathlib import Path
import runpy
import socket
from ssl import create_default_context
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from unittest.mock import patch
from urllib.parse import urlsplit

from proxy_smoke import SCRIPT


def verify_fallback(url, listener, secret):
    endpoint = urlsplit(url)
    assert endpoint.scheme == "https" and endpoint.hostname and endpoint.username is None
    port = endpoint.port or 443
    address = socket.getaddrinfo(endpoint.hostname, port, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    path = endpoint.path or "/"
    if endpoint.query:
        path += "?" + endpoint.query
    auth = b64encode(f"freedom:{secret}".encode("ascii")).decode("ascii")
    with closing(HTTPConnection("127.0.0.1", listener, timeout=45)) as client:
        client.set_tunnel(address, port, headers={"Proxy-Authorization": f"Basic {auth}"})
        client.connect()
        with create_default_context().wrap_socket(client.sock, server_hostname=endpoint.hostname) as connection:
            connection.sendall(f"GET {path} HTTP/1.1\r\nHost: {endpoint.netloc}\r\nConnection: close\r\n\r\n".encode("ascii"))
            with HTTPResponse(connection) as response:
                response.begin()
                assert 200 <= response.status < 400, f"The relay returned HTTP {response.status}."
                print(f"Public HTTPS request through the TLS fallback succeeded ({response.status}).", flush=True)


def main():
    urls = os.environ["FREEDOM_RELAY_CHECK_URLS"].split()
    assert urls, "Supply at least one public HTTPS URL."
    app = runpy.run_path(str(SCRIPT))
    executable = os.environ["FREEDOM_TEST_BACKEND"]
    windows = sys.platform == "win32"
    group = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if windows else {"start_new_session": True}
    with TemporaryDirectory(ignore_cleanup_errors=windows) as temp, ExitStack() as cleanup:
        directory = Path(temp)
        name, _ = app["tor_archive_name"]()
        bundled = Path("dist/freedom") / name
        tor_dependency = nullcontext()
        if bundled.is_file():
            with tarfile.open(bundled) as package:
                package.extractall(directory, filter="data")
            tor = directory / "tor" / ("tor.exe" if windows else "tor")
            tor_dependency = patch.dict(app["built_in_relay"].__globals__, ensure_tor=lambda: tor)
        with tor_dependency:
            relay = cleanup.enter_context(app["built_in_relay"](executable))
        relay_process = cleanup.enter_context(relay.run(executable, directory, group))
        adaptive = cleanup.enter_context(app["adaptive_tls_listener"](relay))
        listener, egress, secret = adaptive
        config = app["sing_box_config"](True, tls_mode="auto", relay=relay, adaptive_tls=adaptive)
        config["inbounds"].pop(0)
        config["route"]["rules"].insert(0, {
            "inbound": "adaptive-egress", "auth_user": ["direct", "fragmented"], "action": "reject", "no_drop": True,
        })
        path = directory / "egress.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        backend = subprocess.Popen([executable, "run", "-c", str(path)], **group)
        cleanup.callback(app["stop_child"], backend, 8)
        deadline = monotonic() + 10
        while True:
            try:
                with socket.create_connection(("127.0.0.1", egress), timeout=0.2):
                    break
            except OSError:
                assert monotonic() < deadline and backend.poll() is None and relay_process.poll() is None
                sleep(0.1)

        for url in urls:
            verify_fallback(url, listener, secret)


if __name__ == "__main__":
    main()
