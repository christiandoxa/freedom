import http.client
import json
import os
from pathlib import Path
import runpy
import signal
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from proxy_smoke import BODY, SCRIPT, serve_origin, tls_contexts


TEST_IP = "198.19.0.2"
TEST_ROUTE = f"{TEST_IP}/32"
WINDOWS = sys.platform == "win32"


def route_device():
    if WINDOWS:
        command = [
            "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
            f"Get-NetRoute -DestinationPrefix '{TEST_ROUTE}' -ErrorAction SilentlyContinue | "
            "Select-Object -ExpandProperty InterfaceIndex",
        ]
        return subprocess.run(command, capture_output=True, text=True, timeout=10).stdout.strip()
    if sys.platform == "darwin":
        result = subprocess.run(["/sbin/route", "-n", "get", TEST_IP], capture_output=True, text=True, timeout=5)
        return next((line.split(":", 1)[1].strip() for line in result.stdout.splitlines()
                     if line.strip().startswith("interface:")), "")
    result = subprocess.run(["ip", "-j", "route", "get", TEST_IP], capture_output=True, text=True, timeout=5)
    return json.loads(result.stdout)[0].get("dev", "") if result.returncode == 0 else ""


def wait_for_route(process, baseline):
    deadline = monotonic() + 25
    while process.poll() is None and monotonic() < deadline:
        current = route_device()
        if current and current != baseline:
            return
        sleep(0.2)
    raise AssertionError("Freedom did not establish the temporary route.")


def verify_tunneled_https(tls):
    with socket.create_connection((TEST_IP, 443), timeout=5) as tcp:
        with tls.wrap_socket(tcp, server_hostname="127.0.0.1") as connection:
            connection.sendall(b"GET /check HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            response = http.client.HTTPResponse(connection)
            response.begin()
            assert response.status == 200, response.status
            assert response.read() == BODY


def main():
    executable = os.environ["FREEDOM_TEST_BACKEND"]
    application = runpy.run_path(str(SCRIPT))
    with TemporaryDirectory() as directory:
        server_tls, client_tls = tls_contexts(directory)
        with serve_origin(server_tls) as origin_port:
            config = application["sing_box_config"](proxy_only=False)
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(config), encoding="utf-8")
            subprocess.run([executable, "check", "-c", str(path)], check=True, timeout=10)

            # Exercise a reserved test route and a local origin on the hosted runner.
            config["inbounds"][0]["route_address"] = [TEST_ROUTE]
            config["route"]["auto_detect_interface"] = False
            config["route"]["rules"][0].update(override_address="127.0.0.1", override_port=origin_port)
            path.write_text(json.dumps(config), encoding="utf-8")
            baseline = route_device()
            group = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if WINDOWS else {"start_new_session": True}
            command = [sys.executable, str(Path(__file__).resolve()), executable, str(path)]
            process = subprocess.Popen(command, **group)
            try:
                wait_for_route(process, baseline)
                verify_tunneled_https(client_tls)
            finally:
                if process.poll() is None:
                    process.send_signal(signal.CTRL_BREAK_EVENT if WINDOWS else signal.SIGINT)
                assert process.wait(timeout=20) == 0, "The tunnel backend failed during shutdown."
            assert route_device() == baseline, "Freedom left a test route behind."
    print("Transparent HTTPS forwarding and route restoration passed.")


if __name__ == "__main__":
    if len(sys.argv) == 3:
        application = runpy.run_path(str(SCRIPT))
        config = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
        raise SystemExit(application["run_sing_box"](sys.argv[1], config))
    main()
