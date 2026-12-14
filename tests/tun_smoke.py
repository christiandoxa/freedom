from contextlib import closing, contextmanager, ExitStack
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
from unittest.mock import patch

from proxy_smoke import BODY, SCRIPT, serve_origin, tls_contexts


TEST_IPS = ("198.19.0.2", "2001:db8:121::2")
TEST_ROUTES = [f"{ip}/{ip_address(ip).max_prefixlen}" for ip in TEST_IPS]
BYPASS_IPS = ("10.55.31.2", "fd30:fcad::2", "203.0.113.9")
BYPASS_ROUTES = [f"{ip}/{ip_address(ip).max_prefixlen}" for ip in BYPASS_IPS]
HTTP_PORT = 8080
TLS_PORT = 8443
UDP_PORT = 53535
WEB_PORT = 443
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


def verify_http(address, port, tls=None, host="localhost", expected=BODY, timeout=5):
    tcp = socket.create_connection((address, port), timeout=timeout)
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


def verify_live_rules(history, tls):
    def check_body(expected):
        until = monotonic() + 12
        while True:
            try:
                verify_http(TEST_IPS[0], TLS_PORT, tls, expected=expected)
                return
            except AssertionError:
                if monotonic() >= until:
                    raise
                sleep(0.5)

    # Use the same long-lived connection before, during and after a rule change.
    with closing(http.client.HTTPConnection(TEST_IPS[0], TLS_PORT, timeout=5)) as active:
        active.connect()
        active.sock = tls.wrap_socket(active.sock, server_hostname="localhost")
        original = active.sock

        def exchange():
            active.request("GET", "/check", headers={"X-Padding": "a" * 2048})
            assert active.getresponse().read() == BODY and active.sock is original

        exchange()
        check_body(RELAY_BODY)
        verify_http(TEST_IPS[0], HTTP_PORT)
        verify_http(TEST_IPS[1], TLS_PORT, tls)
        exchange()
        history.paths = {("previous",)}
        history.refresh()
        assert history.generation > 0
        check_body(BODY)
        exchange()
    print("Live TCP rules applied and withdrawn without moving an established TLS stream.")


def main():
    linux = sys.platform == "linux"
    if linux:
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
        rules_before = [subprocess.check_output(["ip", "-j", family, "rule", "show"]) for family in ("-4", "-6")]
    executable = os.environ["FREEDOM_TEST_BACKEND"]
    group = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if WINDOWS else {"start_new_session": True}
    with TemporaryDirectory() as directory:
        server_tls, client_tls = tls_contexts(directory)
        with ExitStack() as stack:
            http_port = stack.enter_context(serve_origin())
            tls_port = stack.enter_context(serve_origin(server_tls))
            udp_port = stack.enter_context(serve_udp())
            relay_port = stack.enter_context(serve_origin(server_tls, RELAY_BODY))
            stalled_tls = stack.enter_context(socket.socket())
            stalled_tls.bind(("127.0.0.1", 0))
            stalled_tls.listen(8)
            relay = APP["Relay"]({
                "outbounds": [{"type": "direct", "tag": "direct"}],
                "route": {"auto_detect_interface": False, "rules": [
                    {"port": WEB_PORT, "action": "route-options",
                     "override_address": "127.0.0.1", "override_port": relay_port},
                ]},
            })
            # Allow the isolated test destinations to exercise the public relay path.
            stack.enter_context(patch.dict(APP["relay_destination"].__globals__,
                                           relay_address=lambda host, _: ip_address(host) if host in TEST_IPS else None))
            history = APP["RouteHistory"]()
            adaptive = stack.enter_context(APP["adaptive_tls_listener"](relay, history=history))
            config = APP["sing_box_config"](False, tls_mode="auto", system_routes=[BYPASS_ROUTES[-1]],
                                          relay=relay, adaptive_tls=adaptive)

            # Limit the routed destinations to test networks on the hosted runner.
            config["inbounds"][0]["route_address"] = TEST_ROUTES + BYPASS_ROUTES
            config["route"]["auto_detect_interface"] = linux
            origins = [("tcp", HTTP_PORT, http_port), ("tcp", TLS_PORT, tls_port),
                       ("udp", UDP_PORT, udp_port), ("udp", WEB_PORT, udp_port)]
            config["route"]["rules"][:0] = [
                {"inbound": "adaptive-egress", "auth_user": ["direct", "fragmented"], "port": WEB_PORT,
                 "action": "route-options", "override_address": "127.0.0.1", "override_port": stalled_tls.getsockname()[1]},
                {"inbound": "adaptive-egress", "port": TLS_PORT, "action": "route-options",
                 "override_address": "127.0.0.1", "override_port": tls_port},
            ]
            for network, external, origin in origins:
                config["route"]["rules"].append({
                    "network": network, "port": external, "action": "route-options",
                    "override_address": "127.0.0.1", "override_port": origin,
                })
            # Exercise the portable rule file on Linux as well as the two native readers.
            stack.enter_context(patch.dict(APP["watch_routes"].__wrapped__.__globals__, NETWORK_CHECK_INTERVAL=120))
            with patch.object(sys, "platform", "darwin" if linux else sys.platform):
                config = stack.enter_context(APP["watch_routes"](history, directory, config))
            rule = next(r for r in config["route"]["rules"] if r.get("rule_set") == "services")
            rule.update(override_address="127.0.0.1", override_port=relay_port)
            path = Path(directory) / "config.json"
            relay_path = Path(directory) / "relay.json"
            for candidate, settings in ((path, config), (relay_path, relay.config)):
                candidate.write_text(json.dumps(settings), encoding="utf-8")
                subprocess.run([executable, "check", "-c", str(candidate)], check=True, timeout=10)
            baseline = route_devices()
            bypass_before = [route_device(ip, prefix) for ip, prefix in zip(BYPASS_IPS, BYPASS_ROUTES)]
            stack.enter_context(relay.run(executable, directory, group))
            command = [sys.executable, str(Path(__file__).resolve()), executable, str(path)]
            process = subprocess.Popen(command, **group)
            try:
                wait_for_routes(process, baseline)
                bypass_during = [route_device(ip, prefix) for ip, prefix in zip(BYPASS_IPS, BYPASS_ROUTES)]
                assert bypass_during == bypass_before, "Freedom redirected a private or preserved route."
                if linux:
                    for family in ("-4", "-6"):
                        rules = json.loads(subprocess.check_output(["ip", "-j", family, "rule", "show"]))
                        assert any(rule.get("fwmark") == hex(APP["LINUX_EGRESS_MARK"]) for rule in rules)
                verify_live_rules(history, client_tls)
                for address in TEST_IPS:
                    verify_http(address, HTTP_PORT)
                    verify_http(address, TLS_PORT, client_tls)
                    verify_udp(address, UDP_PORT)
                for address in TEST_IPS:
                    verify_http(address, WEB_PORT, client_tls, expected=RELAY_BODY,
                                timeout=APP["DIRECT_TLS_TIMEOUT"] + 5)
                    verify_udp(address, WEB_PORT)
            finally:
                if process.poll() is None:
                    process.send_signal(signal.CTRL_BREAK_EVENT if WINDOWS else signal.SIGINT)
                assert process.wait(timeout=20) == 0, "The tunnel backend failed during shutdown."
            assert route_devices() == baseline, "Freedom left a test route behind."
            if linux:
                assert [subprocess.check_output(["ip", "-j", family, "rule", "show"]) for family in ("-4", "-6")] == rules_before
    print("IPv4 and IPv6 forwarding, TLS relay fallback, system route bypass, and route restoration passed.")


if __name__ == "__main__":
    if len(sys.argv) == 3:
        config = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
        raise SystemExit(APP["run_sing_box"](sys.argv[1], config))
    main()
