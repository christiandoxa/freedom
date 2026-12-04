from contextlib import contextmanager, ExitStack
import http.client
from ipaddress import ip_address
import json
import os
from pathlib import Path
import runpy
import signal
import socket
from socketserver import DatagramRequestHandler, UDPServer
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic, sleep

from proxy_smoke import BODY, SCRIPT, serve_origin, tls_contexts


TEST_IPS = ("198.19.0.2", "2001:db8:121::2")
TEST_ROUTES = [f"{ip}/{ip_address(ip).max_prefixlen}" for ip in TEST_IPS]
BYPASS_IPS = ("10.55.31.2", "fd30:fcad::2", "203.0.113.9")
BYPASS_ROUTES = [f"{ip}/{ip_address(ip).max_prefixlen}" for ip in BYPASS_IPS]
HTTP_PORT = 8080
TLS_PORT = 8443
UDP_PORT = 53535
WEB_PORT = 443
WEB_HOST = "open.spotify.com"
RELAY_BODY = b"response through the relay\n"
WINDOWS = sys.platform == "win32"
APP = runpy.run_path(str(SCRIPT))


def route_device(address, prefix):
    if WINDOWS:
        entries = APP["windows_route_entries"](ip_address(address).version)
        return "\n".join(sorted(index for destination, index in entries if destination == prefix))
    if sys.platform == "darwin":
        family = "-inet6" if ":" in address else "-inet"
        result = subprocess.run(["/sbin/route", "-n", "get", family, address], capture_output=True, text=True, timeout=5)
        return next((line.split(":", 1)[1].strip() for line in result.stdout.splitlines()
                     if line.strip().startswith("interface:")), "")
    result = subprocess.run(["ip", "-j", "route", "get", address], capture_output=True, text=True, timeout=5)
    return json.loads(result.stdout)[0].get("dev", "") if result.returncode == 0 else ""


def route_devices():
    return [route_device(address, prefix) for address, prefix in zip(TEST_IPS, TEST_ROUTES)]


def wait_for_routes(process, baseline):
    deadline = monotonic() + 30
    while process.poll() is None and monotonic() < deadline:
        current = route_devices()
        if all(device and device != previous for device, previous in zip(current, baseline)):
            return
        sleep(0.2)
    raise AssertionError("Freedom did not establish the temporary IPv4 and IPv6 routes.")


def verify_http(address, port, tls=None, host="localhost", expected=BODY):
    tcp = socket.create_connection((address, port), timeout=5)
    with tcp, (tls.wrap_socket(tcp, server_hostname=host) if tls else tcp) as connection:
        connection.sendall(f"GET /check HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii"))
        response = http.client.HTTPResponse(connection)
        response.begin()
        assert response.status == 200, response.status
        assert response.read() == expected


class Echo(DatagramRequestHandler):
    def handle(self):
        self.wfile.write(self.rfile.read())


@contextmanager
def serve_udp():
    with UDPServer(("127.0.0.1", 0), Echo) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            thread.join()


def verify_udp(address, port):
    with socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(5)
        client.connect((address, port))
        client.sendall(BODY)
        assert client.recv(4096) == BODY


def main():
    if sys.platform == "linux":
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    executable = os.environ["FREEDOM_TEST_BACKEND"]
    group = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if WINDOWS else {"start_new_session": True}
    with TemporaryDirectory() as directory:
        server_tls, client_tls = tls_contexts(directory)
        with ExitStack() as stack:
            adaptive = stack.enter_context(APP["adaptive_tls_listener"]())
            http_port = stack.enter_context(serve_origin())
            tls_port = stack.enter_context(serve_origin(server_tls))
            udp_port = stack.enter_context(serve_udp())
            relay_port = stack.enter_context(serve_origin(server_tls, RELAY_BODY))
            relay = APP["SpotifyRelay"]({
                "outbounds": [{"type": "direct", "tag": "direct"}], "ipv4_only": True,
                "route": {"auto_detect_interface": False, "rules": [
                    {"ip_version": 6, "action": "reject", "no_drop": True},
                    {"port": [WEB_PORT, TLS_PORT], "action": "route-options",
                     "override_address": "127.0.0.1", "override_port": relay_port},
                ]},
            })
            config = APP["sing_box_config"](False, tls_mode="auto", system_routes=[BYPASS_ROUTES[-1]],
                                          spotify_relay=relay, adaptive_tls=adaptive)

            # Limit the routed destinations to test networks on the hosted runner.
            config["inbounds"][0]["route_address"] = TEST_ROUTES + BYPASS_ROUTES
            config["route"]["auto_detect_interface"] = False
            desktop_rule = next(rule for rule in config["route"]["rules"] if "process_name" in rule and "outbound" in rule)
            desktop_rule.update(process_name=[Path(sys.executable).resolve().name, "Python"], port=TLS_PORT)
            origins = [("tcp", HTTP_PORT, http_port), ("tcp", TLS_PORT, tls_port),
                       ("tcp", WEB_PORT, tls_port), ("udp", UDP_PORT, udp_port), ("udp", WEB_PORT, udp_port)]
            config["route"]["rules"][:0] = [
                {"inbound": "adaptive-egress", "port": external, "action": "route-options",
                 "override_address": "127.0.0.1", "override_port": origin}
                for network, external, origin in origins if network == "tcp"
            ]
            for network, external, origin in origins:
                config["route"]["rules"].append({
                    "network": network, "port": external, "action": "route-options",
                    "override_address": "127.0.0.1", "override_port": origin,
                })
            path = Path(directory) / "config.json"
            relay_path = Path(directory) / "relay.json"
            for candidate, settings in ((path, config), (relay_path, relay.config)):
                candidate.write_text(json.dumps(settings), encoding="utf-8")
                subprocess.run([executable, "check", "-c", str(candidate)], check=True, timeout=10)
            baseline = route_devices()
            bypass_before = [route_device(ip, prefix) for ip, prefix in zip(BYPASS_IPS, BYPASS_ROUTES)]
            relay.process = subprocess.Popen([executable, "run", "-c", str(relay_path)], **group)
            stack.callback(relay.close)
            command = [sys.executable, str(Path(__file__).resolve()), executable, str(path)]
            process = subprocess.Popen(command, **group)
            try:
                wait_for_routes(process, baseline)
                bypass_during = [route_device(ip, prefix) for ip, prefix in zip(BYPASS_IPS, BYPASS_ROUTES)]
                assert bypass_during == bypass_before, "Freedom redirected a private or preserved route."
                for address in TEST_IPS:
                    verify_http(address, HTTP_PORT)
                    verify_http(address, TLS_PORT, client_tls)
                    verify_udp(address, UDP_PORT)
                verify_http(TEST_IPS[0], WEB_PORT, client_tls, WEB_HOST)
                assert relay.set_mode("SpotifyRelay"), "Freedom could not select the relay."
                for address in TEST_IPS:
                    verify_http(address, WEB_PORT, client_tls, WEB_HOST, RELAY_BODY)
                    verify_http(address, WEB_PORT, client_tls)
                    verify_udp(address, WEB_PORT)
                verify_http(TEST_IPS[0], TLS_PORT, client_tls, expected=RELAY_BODY)
            finally:
                if process.poll() is None:
                    process.send_signal(signal.CTRL_BREAK_EVENT if WINDOWS else signal.SIGINT)
                assert process.wait(timeout=20) == 0, "The tunnel backend failed during shutdown."
            assert route_devices() == baseline, "Freedom left a test route behind."
    print("IPv4 and IPv6 forwarding, Spotify relay routing, system route bypass, and route restoration passed.")


if __name__ == "__main__":
    if len(sys.argv) == 3:
        config = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
        raise SystemExit(APP["run_sing_box"](sys.argv[1], config))
    main()
