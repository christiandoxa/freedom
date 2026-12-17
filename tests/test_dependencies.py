from argparse import ArgumentTypeError
import asyncio
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing, contextmanager, nullcontext, suppress
import hashlib
from http.client import HTTPConnection
from io import StringIO
from ipaddress import ip_address, ip_network
import json
from pathlib import Path
import socket
from ssl import MemoryBIO, PROTOCOL_TLS_CLIENT, SSLContext, SSLWantReadError, SSLCertVerificationError
from tempfile import TemporaryDirectory
from threading import Barrier, Event, Thread, active_count
from time import monotonic, sleep
import unittest
from unittest.mock import Mock, patch
from urllib.error import URLError

import freedom


def read_bytes(stream, size):
    data = bytearray()
    while len(data) < size:
        chunk = stream.recv(size - len(data))
        if not chunk:
            break
        data.extend(chunk)
    return bytes(data)


class DependencyTests(unittest.TestCase):
    def test_tor_archive_matches_each_platform(self):
        for platform, cpu, target in (("linux", "amd64", "linux-x86_64"), ("darwin", "arm64", "macos-aarch64"),
                                      ("win32", "arm64", "windows-x86_64")):
            with self.subTest(platform=platform), patch.object(freedom.sys, "platform", platform), \
                    patch.object(freedom, "architecture", return_value=cpu):
                name, checksum = freedom.tor_archive_name()
                self.assertIn(target, name)
                self.assertEqual(checksum, freedom.TOR_SHA256[target])

    @patch("freedom.HTTPSConnection")
    def test_relay_provider_tries_standard_https_before_the_alternate_port(self, connection):
        primary = Mock()
        primary.request.side_effect = ConnectionResetError()
        alternate = Mock()
        alternate.getresponse.return_value = Mock(status=200, read=Mock(return_value=b"{}"))
        connection.side_effect = [primary, alternate]

        context = SSLContext(PROTOCOL_TLS_CLIENT)
        self.assertEqual(freedom.request_riseup(18443, "fixture", context, "config/eip-service.json"), b"{}")
        self.assertEqual([conn.set_tunnel.call_args.args[1] for conn in (primary, alternate)], [443, 4430])
        for conn in (primary, alternate):
            conn.close.assert_called_once()

    @patch("freedom.SSLContext")
    def test_automatic_profile_uses_only_public_supported_gateways(self, _):
        capability = {"transport": [{"type": "openvpn", "protocols": ["tcp"], "ports": ["80"]}]}
        gateways = {"gateways": [{"ip_address": ip, "capabilities": capability}
                                 for ip in ("1.1.1.1", "10.0.0.1", "2001:db8::1")]}
        with TemporaryDirectory() as path:
            profile = freedom.riseup_profile(Path(path), gateways, b"test certificate bundle", 1080)
            self.assertEqual(profile["endpoints"][0]["servers"], [{"server": "1.1.1.1", "server_port": 80}])
            self.assertEqual(profile["endpoints"][0]["ping_interval"], "10s")
            self.assertEqual(profile["endpoints"][0]["ping_restart"], "30s")
            self.assertEqual(profile["route"]["final"], "riseup")
            self.assertEqual(profile["outbounds"][0]["server_port"], 1080)

    def test_bridge_bootstraps_overlap_with_at_most_two_processes(self):
        bridges = {"obfs4": ["obfs4 192.0.2.1:443"], "webtunnel": ["webtunnel 192.0.2.2:443"]}
        for winner, ready_at in ((1, 0), (2, 0), (2, 110)):
            with self.subTest(winner=winner, ready_at=ready_at):
                elapsed = 0
                started = []
                running = set()
                ready_log = None

                def launch(command, stdout, **_):
                    nonlocal ready_log
                    self.assertLess(len(running), 2)
                    attempt = len(started)
                    port = 1080 + attempt
                    self.assertIn(f"127.0.0.1:{port}", command)
                    self.assertEqual(command[command.index("--CacheDirectory") + 1],
                                     str(directory_cache / f"tor-{attempt}"))
                    self.assertEqual(command[command.index("--DataDirectory") + 1], str(Path(directory) / f"tor-{attempt}"))
                    if attempt == winner:
                        ready_log = Path(stdout.name)
                    process = Mock(poll=lambda: None)
                    started.append((elapsed, process))
                    running.add(process)
                    return process

                def wait(seconds):
                    nonlocal elapsed, ready_log
                    elapsed += seconds
                    if ready_log is not None and elapsed >= ready_at:
                        ready_log.write_text("Bootstrapped 100%", encoding="utf-8")
                        ready_log = None

                with TemporaryDirectory() as directory, patch("freedom.monotonic", side_effect=lambda: elapsed), \
                        patch("freedom.subprocess.Popen", side_effect=launch), \
                        patch("freedom.loopback_port", side_effect=[1080, 1081, 1082]), \
                        patch("freedom.stop_child", side_effect=lambda process, timeout: running.remove(process)):
                    stopping = Mock(is_set=lambda: False, wait=wait)
                    directory_cache = freedom.tor_directory_cache(Path(directory) / "directory-cache")
                    process, port = freedom.bootstrap_tor(Path("tor"), Path("lyrebird"), bridges,
                                                          Path(directory), {}, stopping, directory_cache=directory_cache)
                self.assertEqual((process, port), (started[winner][1], 1080 + winner))
                self.assertLess(started[1][0], 18)
                self.assertLess(started[winner][0], 20)
                self.assertEqual(running, {process})

    def test_tor_cache_ignores_a_file_at_the_cache_path(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "directory-cache"
            path.write_text("fixture", encoding="utf-8")
            self.assertIsNone(freedom.tor_directory_cache(path))

    def test_relay_gateway_directory_and_certificate_are_requested_together(self):
        started = Barrier(2, timeout=3)
        transport = Mock()
        profiles = Mock(return_value={"route": {}})

        def request(_port, _secret, _context, path, _stopping):
            started.wait()
            return b"{}" if path == "config/eip-service.json" else b"certificate"

        with patch("freedom.bootstrap_tor", return_value=(transport, 1080)), \
                patch("freedom.subprocess.Popen"), patch("freedom.stop_child"), \
                patch("freedom.socket.create_connection"), patch("freedom.request_riseup", side_effect=request), \
                patch("freedom.riseup_profile", profiles):
            with freedom.provision_riseup("sing-box", Path("tor"), Path("lyrebird"), {}, Mock(), {}, Event()) as result:
                self.assertEqual(result, ({"route": {}}, transport))
        self.assertEqual(profiles.call_args.args[1:], ({}, b"certificate", 1080))

    def test_standalone_elevation_relaunches_the_executable(self):
        args = ["--relay-proxy", "https://proxy.example:443", "--tls-mode", "packets"]
        with patch.object(freedom.sys, "frozen", True, create=True), patch.dict(freedom.os.environ):
            self.assertEqual(freedom.elevation_command(*args), [freedom.sys.executable, *args])
            self.assertEqual(freedom.os.environ["PYINSTALLER_RESET_ENVIRONMENT"], "1")

    @unittest.skipUnless(freedom.os.name == "posix", "Requires POSIX descriptor limits")
    def test_tls_listener_raises_the_soft_descriptor_limit(self):
        import resource

        for soft, hard, target in ((1024, 4096, 4096), (1024, resource.RLIM_INFINITY, 8192), (16384, 32768, None)):
            with self.subTest(soft=soft, hard=hard), patch.object(resource, "getrlimit", return_value=(soft, hard)), \
                    patch.object(resource, "setrlimit") as set_limit, freedom.adaptive_tls_listener():
                if target is None:
                    set_limit.assert_not_called()
                else:
                    set_limit.assert_called_once_with(resource.RLIMIT_NOFILE, (target, hard))

    def test_consuming_a_dial_result_closes_its_notification_socket(self):
        upstream = Mock()
        history = freedom.RouteHistory()
        ticket = history.admit((ip_address("192.0.2.1"), 443), "direct", 0)
        with freedom.pending_tls_dial(lambda: upstream, history, ticket) as (ready, take):
            with freedom.DefaultSelector() as selector:
                selector.register(ready, freedom.EVENT_READ)
                self.assertTrue(selector.select(timeout=2))
            self.assertIs(take(), upstream)
            self.assertEqual(ready.fileno(), -1)
        history.finish(ticket, True)
        self.assertFalse(history.dialing)

    def test_relay_is_only_selected_by_the_authenticated_fallback(self):
        relay = freedom.Relay({
            "outbounds": [{"type": "direct"}],
            "bootstrap_bypass": [str(Path("transport").resolve())],
        })
        with freedom.adaptive_tls_listener(relay) as adaptive:
            config = freedom.sing_box_config(False, tls_mode="auto", relay=relay, adaptive_tls=adaptive)
        rules = config["route"]["rules"]
        self.assertEqual(config["route"]["final"], "direct")
        self.assertEqual([rule for rule in rules if rule.get("outbound") == "relay"], [
            {"inbound": "adaptive-egress", "auth_user": "relay", "action": "route", "outbound": "relay"},
        ])
        self.assertIn({"process_path": relay.bootstrap_bypass,
                       "action": "route", "outbound": "direct"}, rules)
        self.assertEqual(relay.config["inbounds"][0]["users"][0]["password"], relay.outbound["password"])
        self.assertNotIn("bootstrap_bypass", relay.config)

    def test_relay_proxy_rejects_untrusted_url_forms(self):
        for url in ("http://proxy.example:80", "socks5://proxy.example:443", "https://user@proxy.example",
                    "socks5://127.0.0.1", "https://proxy.example:", "https://proxy.example:0", "https://proxy.example:99999"):
            with self.subTest(url=url), self.assertRaises(ArgumentTypeError):
                freedom.parse_relay_proxy(url)

    def test_relay_skips_private_addresses_and_preserved_routes(self):
        exclusions = (ip_network("9.9.9.0/24"),)
        for host in ("localhost", "127.0.0.1", "10.2.3.4", "100.64.0.1", "9.9.9.9", "::ffff:9.9.9.9",
                     "fd12::1", "ff02::1", "224.0.0.1", "203.0.113.9"):
            with self.subTest(host=host):
                self.assertIsNone(freedom.relay_destination(host, b"", False, exclusions))
        self.assertEqual(freedom.relay_destination("8.8.8.8", b"", False, exclusions), "8.8.8.8")

    @patch("freedom.socket.getaddrinfo")
    def test_ipv4_only_relay_resolves_the_client_hello_name(self, lookup):
        outgoing = MemoryBIO()
        client = SSLContext(PROTOCOL_TLS_CLIENT).wrap_bio(MemoryBIO(), outgoing, server_hostname="service.example")
        with self.assertRaises(SSLWantReadError):
            client.do_handshake()
        lookup.return_value = [(socket.AF_INET, socket.SOCK_STREAM, 0, "", (host, 0))
                               for host in ("10.2.3.4", "9.9.9.9", "8.8.8.8")]
        exclusions = (ip_network("9.9.9.0/24"),)
        self.assertEqual(freedom.relay_destination("2001:4860::1", outgoing.read(), True, exclusions), "8.8.8.8")
        lookup.assert_called_once_with("service.example", 0, socket.AF_INET, socket.SOCK_STREAM)

    @patch("freedom.stop_child")
    @patch("freedom.subprocess.Popen")
    def test_relay_cleans_up_bootstrap_when_the_backend_fails_to_start(self, popen, stop):
        bootstrap = Mock()
        popen.side_effect = [bootstrap, OSError("startup failed")]
        relay = freedom.Relay({"outbounds": [{"type": "direct"}], "bootstrap": [str(Path("transport").resolve())]})
        with TemporaryDirectory() as directory, self.assertRaises(OSError):
            with relay.run("sing-box", directory, {}):
                self.fail("The relay did not start.")
        stop.assert_called_once_with(bootstrap, 8)

    @patch("freedom.stop_child")
    @patch("freedom.subprocess.Popen", return_value=Mock(poll=lambda: None))
    @patch("freedom.subprocess.run")
    def test_builtin_relay_becomes_available_after_openvpn_connects(self, command, _popen, _stop):
        @contextmanager
        def prepare(*_):
            yield {"route": {}, "endpoints": [{"type": "openvpn-client"}]}, None

        relay = freedom.Relay({}, prepare)
        states = iter(("connecting", "connected"))

        def status(*args, **kwargs):
            self.assertFalse(relay.available)
            self.assertEqual(args[0], ["sing-box", "api", "openvpn", "status"])
            self.assertTrue(kwargs["env"]["BOX_API_SECRET"])
            return Mock(returncode=0, stdout=f"State:   {next(states)}\n")

        command.side_effect = status
        stopping = Mock(is_set=lambda: False, wait=lambda _: False)
        with TemporaryDirectory() as directory, relay.run("sing-box", directory, {}, stopping):
            self.assertTrue(relay.available)
        self.assertFalse(relay.available)
        self.assertEqual(command.call_count, 2)

    @patch("freedom.stop_child")
    @patch("freedom.subprocess.Popen", return_value=Mock(poll=lambda: None))
    @patch("freedom.subprocess.run")
    def test_running_openvpn_relay_is_available_only_while_connected(self, command, popen, _stop):
        @contextmanager
        def prepare(*_):
            yield {"route": {}, "endpoints": [{"type": "openvpn-client"}]}, None

        connected = Event()
        connected.set()
        command.side_effect = lambda *_, **__: Mock(
            returncode=0, stdout=f"State: {'connected' if connected.is_set() or popen.call_count > 1 else 'reconnecting'}\n"
        )
        relay = freedom.Relay({}, prepare)

        def expect(available):
            deadline = monotonic() + 4
            while relay.available != available and monotonic() < deadline:
                sleep(0.01)
            self.assertEqual(relay.available, available)

        with patch("freedom.RELAY_HEALTH_INTERVAL", 0.05), patch("freedom.RELAY_RECOVERY_TIMEOUT", 0.6), \
                TemporaryDirectory() as directory, relay.supervise("sing-box", directory, {}):
            expect(True)
            connected.clear()
            expect(False)
            connected.set()
            expect(True)
            popen.assert_called_once()
            connected.clear()
            expect(False)
            expect(True)
            self.assertEqual(popen.call_count, 2)

    def test_relay_recovers_from_setup_and_transport_failures_without_restarting_the_tunnel(self):
        starting = Event()
        recovered = Event()
        deadline = monotonic() + 8
        backend = Mock(poll=lambda: 0 if recovered.is_set() or monotonic() >= deadline else None)
        backend.wait.return_value = 0
        attempts = []

        @contextmanager
        def prepare(*_):
            attempts.append(starting.is_set())
            if len(attempts) == 1:
                raise OSError("relay temporarily unavailable")
            transport = Mock(poll=lambda: 1) if len(attempts) == 2 else Mock(poll=lambda: None)
            yield {"route": {}}, transport

        def poll_relay():
            if len(attempts) == 3:
                recovered.set()
            return None

        def start_backend(args, **_):
            if Path(args[-1]).name == "config.json":
                starting.set()
                return nullcontext(backend)
            return Mock(poll=poll_relay)

        relay = freedom.Relay({"outbounds": [{"type": "direct"}]}, prepare)
        config = freedom.sing_box_config(proxy_only=True)
        with patch("freedom.subprocess.Popen", side_effect=start_backend) as popen, patch("freedom.stop_child"):
            self.assertEqual(freedom.run_sing_box("sing-box", config, relay), 0)
        self.assertTrue(recovered.is_set())
        self.assertEqual(attempts, [True, True, True])
        self.assertEqual([Path(call.args[0][-1]).name for call in popen.call_args_list],
                         ["config.json", "relay.json", "relay.json"])

    def test_tls_modes_select_only_one_fragmentation_method(self):
        for mode, option in (("records", "tls_record_fragment"), ("packets", "tls_fragment"), ("direct", None)):
            with self.subTest(mode=mode):
                rules = freedom.sing_box_config(proxy_only=True, tls_mode=mode)["route"]["rules"]
                expected = [{"network": "tcp", "action": "route-options", option: True}] if option else []
                self.assertEqual(rules, expected)

    def test_quic_rejection_is_limited_to_tun_fragmentation_modes(self):
        sniff = {"network": "udp", "port": 443, "action": "sniff", "sniffer": ["quic"]}
        reject = {"network": "udp", "port": 443, "protocol": "quic", "action": "reject", "no_drop": True}
        self.assertEqual(freedom.sing_box_config(proxy_only=False, tls_mode="direct")["route"]["rules"], [])
        with freedom.adaptive_tls_listener() as listener:
            rules = freedom.sing_box_config(False, tls_mode="auto", adaptive_tls=listener)["route"]["rules"]
        self.assertNotIn(sniff, rules)
        self.assertNotIn(reject, rules)
        for mode in ("records", "packets"):
            with self.subTest(mode=mode):
                rules = freedom.sing_box_config(proxy_only=False, tls_mode=mode)["route"]["rules"]
                self.assertEqual(rules[:-1], [sniff, reject])

    def test_automatic_tls_retries_only_the_client_hello(self):
        hello = b"\x16\x03\x01\x00\x07\x01\x00\x00\x03abc"
        client_data = b"later client data"
        server_response = b"server response"
        routes = ("direct", "fragmented", "relay")
        scenarios = [(path, False) for path in routes] + [("direct", True)]
        for wanted, wait_for_relay in scenarios:
            with self.subTest(wanted=wanted, wait_for_relay=wait_for_relay):
                observed = []
                workers = []
                relay_started = Event()

                def connect_egress(_handler, host, port, path, _timeout):
                    self.assertEqual((host, port), ("8.8.8.8", 443))
                    refused = path != wanted or (path == "relay" and not relay_started.is_set())
                    upstream, server = socket.socketpair()

                    def receive():
                        with server:
                            server.settimeout(5)
                            first = read_bytes(server, len(hello))
                            if path == "relay":
                                relay_started.set()
                            if refused:
                                server.settimeout(0.05)
                                later = b""
                                with suppress(TimeoutError):
                                    later = server.recv(len(client_data))
                            else:
                                if wait_for_relay:
                                    self.assertTrue(relay_started.wait(timeout=5))
                                server.sendall(server_response)
                                later = read_bytes(server, len(client_data))
                                server.sendall(later)
                            observed.append((path, first, later))

                    worker = Thread(target=receive, daemon=True)
                    workers.append(worker)
                    worker.start()
                    return Mock(sock=upstream, close=upstream.close)

                with patch.object(freedom.TLSFallbackHandler, "connect_egress", connect_egress), \
                        patch("freedom.DIRECT_TLS_TIMEOUT", 0.3), patch("freedom.sleep"), \
                        freedom.adaptive_tls_listener(Mock(ipv4_only=False)) as (port, _, secret), \
                        closing(HTTPConnection("127.0.0.1", port, timeout=5)) as client:
                    auth = b64encode(f"freedom:{secret}".encode()).decode()
                    client.set_tunnel("8.8.8.8", 443, headers={"Proxy-Authorization": f"Basic {auth}"})
                    client.connect()
                    client.sock.sendall(hello + client_data)
                    expected = server_response + client_data
                    self.assertEqual(read_bytes(client.sock, len(expected)), expected)
                    for worker in workers:
                        worker.join(timeout=5)
                    expected_paths = [(path, hello, b"") for path in routes[:routes.index(wanted)]]
                    if wanted == "relay":
                        expected_paths.append((wanted, hello, b""))
                    if wait_for_relay:
                        expected_paths.extend((path, hello, b"") for path in ("fragmented", "relay"))
                    expected_paths.append((wanted, hello, client_data))
                    self.assertCountEqual(observed, expected_paths)

    def test_established_tls_connections_share_workers_and_preserve_buffered_data(self):
        hello = b"\x16\x03\x01\x00\x07\x01\x00\x00\x03abc"
        payload = bytes(range(256)) * 128
        response = b"HTTP/1.0 200 Connection established\r\n\r\nready"
        origins = []
        clients = []

        def connect(*_):
            upstream, peer = socket.socketpair()
            peer.settimeout(5)
            origins.append(peer)
            peer.sendall(b"ready")
            return Mock(sock=upstream, close=upstream.close)

        with patch.object(freedom.TLSFallbackHandler, "connect_egress", connect), \
                ExitStack() as sockets, ExitStack() as service:
            port, _, secret = service.enter_context(freedom.adaptive_tls_listener())
            auth = b64encode(f"freedom:{secret}".encode()).decode()
            request = f"CONNECT 192.0.2.1:443 HTTP/1.1\r\nProxy-Authorization: Basic {auth}\r\n\r\n".encode()
            baseline = active_count()
            for _ in range(16):
                client = sockets.enter_context(socket.create_connection(("127.0.0.1", port), timeout=5))
                clients.append(client)
                client.sendall(request + hello + payload)
                self.assertEqual(read_bytes(client, len(response)), response)
                peer = sockets.enter_context(origins[-1])
                self.assertEqual(read_bytes(peer, len(hello) + len(payload)), hello + payload)
            for client, peer in zip(clients, origins):
                peer.sendall(b"ping")
                self.assertEqual(read_bytes(client, 4), b"ping")
                client.sendall(b"pong")
                self.assertEqual(read_bytes(peer, 4), b"pong")
            self.assertLessEqual(active_count(), baseline + 4)
            service.close()
            for peer in clients + origins:
                self.assertEqual(peer.recv(1), b"")

    def test_only_direct_two_way_tls_records_an_observation(self):
        hello = b"\x16\x03\x01\x00\x07\x01\x00\x00\x03abc"
        response = b"\x16\x03\x03\x00\x04\x02\x00\x00\x00"
        for path in ("direct", "fragmented", "relay"):
            history = freedom.RouteHistory()
            upstream, peer = socket.socketpair()

            def connect(_handler, _host, _port, route, _timeout):
                if route != path:
                    raise ConnectionRefusedError
                return Mock(sock=upstream, close=upstream.close)

            with self.subTest(path=path), upstream, peer, patch.object(freedom.TLSFallbackHandler, "connect_egress", connect), \
                    freedom.adaptive_tls_listener(Mock(ipv4_only=False), history=history) as (port, _, secret), \
                    closing(HTTPConnection("127.0.0.1", port, timeout=5)) as client:
                auth = b64encode(f"freedom:{secret}".encode()).decode()
                client.set_tunnel("8.8.8.8", 8443, headers={"Proxy-Authorization": f"Basic {auth}"})
                client.connect()
                peer.settimeout(5)
                client.sock.sendall(hello)
                self.assertEqual(read_bytes(peer, len(hello)), hello)
                peer.sendall(response)
                self.assertEqual(read_bytes(client.sock, len(response)), response)
                self.assertFalse(history.timings)
                for _ in range(2):
                    client.sock.sendall(b"ping")
                    self.assertEqual(read_bytes(peer, 4), b"ping")
                    peer.sendall(b"pong")
                    self.assertEqual(read_bytes(client.sock, 4), b"pong")
            self.assertEqual(list(history.timings), [(ip_address("8.8.8.8"), 8443)] if path == "direct" else [])
            self.assertFalse(history.transfers)

    def test_measured_tls_deadlines_are_bounded_and_expire(self):
        history = freedom.RouteHistory()
        flow = freedom.TLSTransfer((ip_address("8.8.8.8"), 443), 1024, 1024)
        with patch("freedom.monotonic", return_value=0) as clock:
            defaults = history.timeouts(flow.endpoint)
            history.record(flow, 0.05, 0)
            fast = history.timeouts(flow.endpoint)
            self.assertEqual(fast, (0.4, 3))
            history.record(flow, 0.9, 0)
            self.assertGreater(history.timeouts(flow.endpoint)[0], fast[0])
            history.record(flow, 15, 0)
            self.assertEqual(history.timeouts(flow.endpoint), (3.5, freedom.DIRECT_TLS_TIMEOUT))
            clock.return_value = 121
            self.assertEqual(history.timeouts(flow.endpoint), defaults)
            with patch("freedom.existing_route_prefixes", return_value=[]):
                history.refresh()
            history.record(flow, 0.1, 0)
            self.assertFalse(history.timings)
            self.assertFalse(history.direct_services())

    def test_load_limits_new_work_and_recovers_gradually(self):
        endpoint = ip_address("192.0.2.1"), 443
        for cpu, memory, spare in ((0.95, None, None), (0, 16 * 1024**2, None), (0, None, 64)):
            with self.subTest(cpu=cpu, memory=memory, spare=spare), \
                    patch("freedom.monotonic", return_value=0) as clock, \
                    patch("freedom.process_time", return_value=0) as usage, \
                    patch("freedom.available_memory", return_value=memory) as ram, \
                    patch("freedom.spare_descriptors", return_value=spare) as sockets, \
                    patch("freedom.tcp_counters", side_effect=OSError):
                history = freedom.RouteHistory()
                flow = freedom.TLSTransfer(endpoint, 2048, 2048)
                history.record(flow, 0.02, 0)
                clock.return_value = 1
                usage.return_value = cpu
                history.sample_load()
                reduced = history.capacity
                self.assertLess(reduced, freedom.HANDSHAKE_LIMIT)
                self.assertGreaterEqual(reduced, 4)
                retries = [history.admit((endpoint[0], 1000 + i), "relay", 0) for i in range(freedom.RETRY_LIMIT)]
                self.assertLess(sum(map(bool, retries)), freedom.RETRY_LIMIT)
                self.assertTrue(history.admit(endpoint, "direct", 0))
                self.assertEqual(history.direct_services(), {endpoint})
                ram.return_value = sockets.return_value = None
                for _ in range(freedom.HANDSHAKE_LIMIT):
                    clock.return_value += 1
                    previous = history.capacity
                    history.sample_load()
                    self.assertLessEqual(history.capacity, previous + 4)
                self.assertEqual(history.capacity, freedom.HANDSHAKE_LIMIT)

    def test_transient_loss_and_local_failure_rates_expire(self):
        endpoint = ip_address("192.0.2.1"), 443
        other = endpoint[0], 8443
        with patch("freedom.monotonic", return_value=10) as clock, \
                patch("freedom.tcp_counters", side_effect=[(100, 10), (110, 11), (210, 20), (0, 0)]), \
                patch("freedom.available_memory", side_effect=ValueError), \
                patch("freedom.spare_descriptors", side_effect=OSError):
            history = freedom.RouteHistory()
            history.record(freedom.TLSTransfer(endpoint, 2048, 2048), 0.01, 0)
            fast = history.timeouts(endpoint)
            history.sample_load()
            history.sample_load()
            self.assertEqual(history.timeouts(endpoint), fast)
            history.sample_load()
            self.assertGreater(history.timeouts(endpoint)[1], fast[1])
            clock.return_value += 7
            history.sample_load()
            self.assertEqual(history.timeouts(endpoint), fast)
            self.assertEqual(history.events["retransmit_windows"], 1)
            for success in (False, True, False, True):
                history.finish(history.admit(endpoint, "direct", 0), success)
            self.assertLess(history.timeouts(endpoint)[0], history.timeouts(other)[0])
            clock.return_value += 21
            self.assertEqual(history.timeouts(endpoint), history.timeouts(other))

    def test_unrelated_successes_do_not_replace_a_destinations_health_history(self):
        history = freedom.RouteHistory()
        address = ip_address("192.0.2.1")
        endpoint = address, 443
        other = address, 8443
        with patch("freedom.monotonic", return_value=10) as clock:
            for ok in (False, True, False, True):
                history.finish(history.admit(endpoint, "direct", 0), ok)
            for _ in range(128):
                history.finish(history.admit(other, "direct", 0), True)
            self.assertEqual(history.timeouts(endpoint)[0], 1)
            self.assertEqual(history.timeouts(other)[0], freedom.SILENT_TLS_FALLBACK_DELAY)
            self.assertEqual(len(history.outcomes[other]), 64)
            clock.return_value += 20
            self.assertEqual(history.timeouts(endpoint), history.timeouts(other))
            for port in range(1000, 1513):
                history.finish(history.admit((address, port), "direct", 0), True)
            self.assertEqual(len(history.outcomes), 512)
            self.assertNotIn((address, 1000), history.outcomes)
            self.assertIn((address, 1512), history.outcomes)
            with patch("freedom.existing_route_prefixes", return_value=[]):
                history.refresh()
            self.assertFalse(history.outcomes)

    def test_native_load_samples(self):
        self.assertGreaterEqual(freedom.available_memory(), 0)
        self.assertTrue(all(value >= 0 for value in freedom.tcp_counters()))
        if freedom.os.name == "posix":
            spare = freedom.spare_descriptors()
            self.assertTrue(spare is None or spare > 0)
            with patch("resource.getrlimit", return_value=(256, 256)), \
                    patch("freedom.os.listdir", side_effect=OSError(freedom.errno.EMFILE, "full")):
                self.assertEqual(freedom.spare_descriptors(), 0)

    def test_route_monitor_retries_after_an_unreadable_snapshot(self):
        history = freedom.RouteHistory()
        history.recheck.set()
        stop = Mock()
        stop.wait.side_effect = [False, False, True]
        with TemporaryDirectory() as directory, patch("freedom.Event", return_value=stop), \
                patch.object(history, "sample_load"), patch.object(history, "report"), \
                patch("freedom.existing_route_prefixes", side_effect=[OSError, []]), \
                freedom.watch_routes(history, directory, {"route": {"rules": [{"action": "sniff"}]}}):
            pass
        self.assertEqual(history.events["route_read_errors"], 1)
        self.assertEqual(history.generation, 1)

    def test_missing_dynamic_rule_file_preserves_the_initial_config(self):
        history = freedom.RouteHistory()
        config = {"route": {"rules": [{"action": "sniff"}]}}
        with TemporaryDirectory() as directory, patch("freedom.sys.platform", "darwin"), \
                patch.object(Path, "write_text", side_effect=OSError), patch.object(history, "report"), \
                freedom.watch_routes(history, directory, config) as result:
            self.assertIs(result, config)
            self.assertEqual(history.events["service_rules_unavailable"], 1)

    def test_parallel_fallback_vetoes_a_shared_destination_until_it_closes(self):
        endpoint = ip_address("8.8.8.8"), 443
        history = freedom.RouteHistory()
        direct = freedom.TLSTransfer(endpoint, 512, 4096)
        alternate = freedom.TLSTransfer(endpoint, 2048, 4096, direct=False)
        history.record(direct, 0.08, 0)
        self.assertFalse(history.direct_services())
        direct.sent += 1024
        self.assertEqual(history.direct_services(), {endpoint})
        history.record(alternate, 0.2, 0)
        self.assertFalse(history.direct_services())
        self.assertFalse(history.timings)
        history.transfers.discard(alternate)
        self.assertEqual(history.direct_services(), {endpoint})
        direct.closed = True
        self.assertFalse(history.direct_services())

    def test_live_fallback_still_vetoes_a_service_after_512_flows(self):
        history = freedom.RouteHistory()
        endpoint = ip_address("192.0.2.1"), 443
        for _ in range(600):
            history.record(freedom.TLSTransfer(endpoint, 2048, 4096), 0.1, 0)
        self.assertEqual(history.direct_services(), {endpoint})
        fallback = freedom.TLSTransfer(endpoint, 2048, 4096, direct=False)
        history.record(fallback, 0.1, 0)
        self.assertEqual(len(history.transfers), 601)
        self.assertFalse(history.direct_services())
        history.transfers.remove(fallback)
        self.assertEqual(history.direct_services(), {endpoint})

    def test_new_handshake_trouble_overrides_old_streams_only_for_the_affected_service(self):
        endpoint = ip_address("192.0.2.1"), 443
        other = endpoint[0], 8443
        history = freedom.RouteHistory()
        with patch("freedom.monotonic", return_value=100) as clock:
            for peer in (endpoint, other):
                history.record(freedom.TLSTransfer(peer, 2048, 4096), 0.1, 0)
            history.note_short_wait(endpoint, 0, 95, True)
            self.assertEqual(history.direct_services(), {other})
            clock.return_value = 121
            self.assertEqual(history.direct_services(), {endpoint, other})
            history.finish(history.admit(endpoint, "direct", 0), False)
            self.assertEqual(history.direct_services(), {endpoint, other})
            history.finish(history.admit(endpoint, "direct", 0), False)
            clock.return_value = 124
            self.assertEqual(history.direct_services(), {other})
            history.finish(history.admit(endpoint, "direct", 0), True)
            self.assertEqual(history.direct_services(), {endpoint, other})

    def test_recent_direct_reply_isolates_a_slow_stream_on_the_same_service(self):
        history = freedom.RouteHistory()
        endpoint = ip_address("192.0.2.1"), 443
        with patch("freedom.monotonic", return_value=100) as clock:
            slow, live = [freedom.TLSTransfer(endpoint, 2048, 4096) for _ in range(2)]
            for flow in (slow, live):
                history.record(flow, 0.1, 0)
            slow.waiting_since = 100
            clock.return_value += freedom.RESPONSE_CHECK_DELAY
            history.check_progress()
            self.assertFalse(history.direct_services())
            live.last_received = clock.return_value
            self.assertEqual(history.direct_services(), {endpoint})
            self.assertTrue(slow.stalled)
            live.waiting_since = clock.return_value
            self.assertFalse(history.direct_services())
            live.waiting_since = None
            history.note_short_wait(endpoint, 0, clock.return_value - 5, True)
            self.assertFalse(history.direct_services())
            clock.return_value += freedom.RESPONSE_CHECK_DELAY
            self.assertFalse(history.direct_services())

    def test_unanswered_stream_loses_preference_but_remains_usable(self):
        client, left = socket.socketpair()
        peer, right = socket.socketpair()
        history = freedom.RouteHistory()
        flow = freedom.TLSTransfer((ip_address("192.0.2.1"), 8443), 1024, 1024)
        with client, peer, patch("freedom.monotonic", return_value=0) as clock:
            client.settimeout(3)
            peer.settimeout(3)
            stream = freedom.forward_streams(left, right, (history, flow, 0.1, 0))
            worker = Thread(target=asyncio.run, args=(stream,), daemon=True)
            worker.start()
            client.sendall(b"ping")
            self.assertEqual(read_bytes(peer, 4), b"ping")
            peer.sendall(b"pong")
            self.assertEqual(read_bytes(client, 4), b"pong")
            deadline = monotonic() + 2
            while not history.timings and monotonic() < deadline:
                sleep(0.01)
            clock.return_value = 60
            history.check_progress()
            self.assertFalse(history.events)
            self.assertEqual(history.direct_services(), {flow.endpoint})
            client.sendall(b"next")
            self.assertEqual(read_bytes(peer, 4), b"next")
            clock.return_value = 91
            history.check_progress()
            history.check_progress()
            self.assertTrue(history.recheck.is_set())
            self.assertFalse(history.direct_services())
            peer.sendall(b"late")
            self.assertEqual(read_bytes(client, 4), b"late")
            history.check_progress()
            self.assertEqual(history.direct_services(), {flow.endpoint})
            with patch("freedom.sys.stderr", new_callable=StringIO) as output:
                history.report()
                history.report()
            self.assertEqual(json.loads(output.getvalue().split(" ", 1)[1]),
                             {"active_tls": 1, "unanswered": 1, "resumed": 1})
        worker.join(3)
        self.assertFalse(worker.is_alive())
        self.assertFalse(history.transfers)

    def test_route_changes_do_not_restart_a_pending_reply_timer(self):
        def routes(paths, *, running):
            paths.add(("default", "lan", clock.return_value))
            return []

        with patch("freedom.monotonic", return_value=100) as clock, patch("freedom.existing_route_prefixes", routes):
            history = freedom.RouteHistory()
            flow = freedom.TLSTransfer((ip_address("192.0.2.1"), 443), 2048, 4096)
            history.record(flow, 0.1, 0)
            flow.waiting_since = clock.return_value
            clock.return_value += freedom.RESPONSE_CHECK_DELAY - 1
            history.refresh()
            clock.return_value += 1
            history.check_progress()
            self.assertTrue(flow.stalled)
            history.refresh()
            clock.return_value += 300
            history.check_progress()
            self.assertTrue(flow.stalled)
            self.assertEqual(history.events["unanswered"], 1)
            flow.received += 42
            flow.last_received = clock.return_value
            flow.waiting_since = None
            history.check_progress()
            self.assertEqual(history.events["resumed"], 1)
            self.assertFalse(history.direct_services())
            flow.sent += 42
            self.assertEqual(history.direct_services(), {flow.endpoint})

    def test_recovery_before_cooldown_expires_without_a_route_change(self):
        history = freedom.RouteHistory()
        address = ip_address("192.0.2.1")
        hello = b"\x16\x03\x01\x00\x07\x01\x00\x00\x03abc"
        upstream, peer = socket.socketpair()
        paths = []

        def connect(_handler, _host, _port, path, _timeout):
            paths.append(path)
            if len(paths) <= 4:
                raise ConnectionRefusedError
            peer.sendall(b"ready")
            return Mock(sock=upstream, close=upstream.close)

        with upstream, peer, patch.object(freedom, "relay_address", return_value=address), \
                patch.object(freedom.TLSFallbackHandler, "connect_egress", connect), \
                freedom.adaptive_tls_listener(history=history) as (port, _, secret):
            auth = b64encode(f"freedom:{secret}".encode()).decode()
            for expected in (b"", b"", b"ready"):
                with closing(HTTPConnection("127.0.0.1", port, timeout=3)) as client:
                    client.set_tunnel(str(address), 443, headers={"Proxy-Authorization": f"Basic {auth}"})
                    client.connect()
                    client.sock.sendall(hello)
                    self.assertEqual(read_bytes(client.sock, 5), expected)
            self.assertEqual(paths, ["direct", "fragmented"] * 2 + ["direct"])
            self.assertFalse(history.probes)

    def test_cooldowns_are_per_path_and_reset_after_recovery_or_route_change(self):
        history = freedom.RouteHistory()
        endpoint = ip_address("192.0.2.1"), 443
        with patch("freedom.monotonic", return_value=10) as clock:
            for _ in range(2):
                ticket = history.admit(endpoint, "direct", 0)
                self.assertTrue(ticket)
                history.finish(ticket, False)
            self.assertFalse(history.admit(endpoint, "direct", 0))
            self.assertTrue(history.admit((endpoint[0], 8443), "direct", 0))
            ticket = history.admit(endpoint, "fragmented", 0)
            self.assertTrue(ticket)
            history.finish(ticket, True)
            clock.return_value += 1
            ticket = history.admit(endpoint, "direct", 0)
            self.assertTrue(ticket)
            self.assertFalse(history.admit(endpoint, "direct", 0))
            history.finish(ticket, False)
            clock.return_value += 1
            self.assertFalse(history.admit(endpoint, "direct", 0))
            clock.return_value += 1
            ticket = history.admit(endpoint, "direct", 0)
            self.assertTrue(ticket)
            history.finish(ticket, True)
            self.assertFalse(history.failures)
            self.assertEqual(history.events["paths_recovered"], 1)
            for _ in range(2):
                ticket = history.admit(endpoint, "relay", 0)
                self.assertTrue(ticket)
                history.finish(ticket, False)
            self.assertFalse(history.admit(endpoint, "relay", 0))
            ticket = history.admit(endpoint, "fragmented", 0)
            self.assertTrue(ticket)
            with patch("freedom.existing_route_prefixes", return_value=[]):
                history.refresh()
            history.finish(ticket, False)
            self.assertEqual(history.retry_count, 0)
            self.assertFalse(history.failures)
            ticket = history.admit(endpoint, "relay", 1)
            self.assertTrue(ticket)
            history.finish(ticket, None)
            self.assertFalse(history.failures)

    def test_only_the_probe_owner_can_release_it_or_change_its_result(self):
        history = freedom.RouteHistory()
        endpoint = ip_address("192.0.2.1"), 443
        with patch("freedom.monotonic", return_value=10) as clock:
            cancelled, late, first, second = [history.admit(endpoint, "direct", 0) for _ in range(4)]
            history.finish(first, False)
            history.finish(second, False)
            probe = history.admit(endpoint, "direct", 0, recover=True)
            self.assertTrue(probe)
            clock.return_value += 1
            history.finish(cancelled, None)
            self.assertFalse(history.admit(endpoint, "direct", 0))
            history.finish(probe, False)
            self.assertFalse(history.admit(endpoint, "direct", 0, recover=True))
            clock.return_value += 0.25
            new = history.admit(endpoint, "direct", 0, recover=True)
            self.assertTrue(new)
            history.finish(new, True)
            history.finish(late, False)
            self.assertFalse(history.failures)
            self.assertFalse(history.active)

    def test_new_connections_can_share_the_result_of_a_pending_recovery(self):
        history = freedom.RouteHistory()
        endpoint = ip_address("192.0.2.1"), 443
        for _ in range(2):
            history.finish(history.admit(endpoint, "direct", 0), False)
        probe = history.admit(endpoint, "direct", 0, recover=True)
        waiting = Event()
        waiters = 0
        wait_for = history.lock.wait_for

        def wait(*args, **kwargs):
            nonlocal waiters
            waiters += 1
            if waiters == 15:
                waiting.set()
            return wait_for(*args, **kwargs)

        with patch.object(history.lock, "wait_for", side_effect=wait), ThreadPoolExecutor(15) as pool:
            clients = [pool.submit(history.admit, endpoint, "direct", 0, recover=True) for _ in range(15)]
            self.assertTrue(waiting.wait(2))
            sleep(0.8)
            history.finish(probe, True)
            for client in clients:
                ticket = client.result(timeout=1)
                self.assertTrue(ticket)
                history.finish(ticket, True)
        self.assertFalse(history.active)
        self.assertEqual(history.events["early_probes"], 1)
        self.assertEqual(history.events["recovery_waits"], 15)
        self.assertGreaterEqual(history.events["max_recovery_ms"], 700)
        self.assertEqual(history.events["max_queue_ms"], history.events["max_recovery_ms"])

    def test_recovery_wait_tracks_latency_and_loss_with_a_ceiling(self):
        endpoint = ip_address("192.0.2.1"), 443

        def wait_limit(latency, loss=False, age=0, deadline=None):
            with patch("freedom.monotonic", return_value=10) as clock:
                history = freedom.RouteHistory()
                if latency is not None:
                    history.record(freedom.TLSTransfer(endpoint, 1024, 1024), latency, 0)
                clock.return_value += age
                for _ in range(2):
                    history.finish(history.admit(endpoint, "direct", 0), False)
                probe = history.admit(endpoint, "direct", 0, recover=True)
                if loss:
                    history.loss_until = clock.return_value + 6
                with patch.object(history.lock, "wait_for", return_value=False) as wait:
                    self.assertIsNone(history.admit(endpoint, "direct", 0, recover=True, deadline=deadline))
                history.finish(probe, None)
                return wait.call_args.kwargs["timeout"]

        fast, slow = wait_limit(0.01), wait_limit(1)
        self.assertGreater(fast, 0.8)
        self.assertGreater(slow, fast)
        self.assertGreater(wait_limit(0.01, loss=True), fast)
        self.assertLessEqual(wait_limit(30, loss=True), 3.5)
        self.assertEqual(wait_limit(1, age=121), wait_limit(None))
        self.assertEqual(wait_limit(1, deadline=10.25), 0.25)

    def test_no_dial_after_the_recovery_deadline(self):
        history = freedom.RouteHistory()
        endpoint = ip_address("192.0.2.1"), 443
        with patch("freedom.monotonic", return_value=2):
            self.assertIsNone(history.admit(endpoint, "direct", 0, recover=True, deadline=2))
            self.assertFalse(history.active)
            self.assertTrue(history.admit(endpoint, "direct", 0))

    def test_four_busy_destinations_leave_retry_capacity_for_another(self):
        address = ip_address("192.0.2.1")
        for capacity in (freedom.HANDSHAKE_LIMIT, 12):
            for mode in ("concurrent", "starts", "workers"):
                with self.subTest(capacity=capacity, mode=mode), patch("freedom.monotonic", return_value=1) as clock:
                    history = freedom.RouteHistory()
                    history.capacity = capacity
                    workers = []
                    live = []
                    for _ in range(freedom.ENDPOINT_RETRY_LIMIT):
                        for port in range(1000, 1004):
                            ticket = history.admit((address, port), "fragmented", 0)
                            if not ticket:
                                continue
                            if mode == "workers":
                                release = history.reserve_worker(ticket)
                                if release:
                                    workers.append(release)
                            if mode == "concurrent":
                                live.append(ticket)
                            else:
                                history.finish(ticket, None)
                        if mode == "workers":
                            clock.return_value += 1
                    if mode == "concurrent":
                        clock.return_value += 1
                    self.assertGreaterEqual(max(len(workers), len(live), len(history.retries)), 4)
                    fifth = history.admit((address, 1004), "relay", 0)
                    self.assertTrue(fifth)
                    release = history.reserve_worker(fifth)
                    self.assertTrue(release)
                    release()
                    for release in workers:
                        release()
                    for ticket in [*live, fifth]:
                        history.finish(ticket, None)
                    self.assertFalse(history.dialing)
                    self.assertEqual(history.retry_count, 0)

    def test_one_destination_cannot_consume_the_retry_budget(self):
        history = freedom.RouteHistory()
        address = ip_address("192.0.2.1")
        with patch("freedom.monotonic", return_value=1) as clock:
            tickets = [history.admit((address, 443), "relay", 0) for _ in range(freedom.RETRY_LIMIT)]
            self.assertEqual(sum(map(bool, tickets)), freedom.ENDPOINT_RETRY_LIMIT)
            clock.return_value += 1
            self.assertFalse(history.admit((address, 443), "fragmented", 0))
            other = history.admit((address, 8443), "fragmented", 0)
            self.assertTrue(other)
            for ticket in filter(None, tickets):
                history.finish(ticket, None)
                history.finish(ticket, None)
            self.assertEqual(history.retry_count, 1)
            for _ in range(freedom.ENDPOINT_RETRY_LIMIT):
                history.finish(history.admit((address, 443), "fragmented", 0), True)
            self.assertFalse(history.admit((address, 443), "relay", 0))
            self.assertTrue(history.admit((address, 8443), "relay", 0))

    def test_retry_burst_is_bounded_without_throttling_first_attempts(self):
        history = freedom.RouteHistory()
        endpoint = ip_address("192.0.2.1"), 443
        with patch("freedom.monotonic", return_value=1) as clock, ThreadPoolExecutor(max_workers=12) as pool:
            attempts = pool.map(lambda i: history.admit((endpoint[0], 1000 + i), "relay", 0), range(500))
            admitted = list(filter(None, attempts))
            self.assertEqual(len(admitted), freedom.RETRY_LIMIT)
            self.assertTrue(history.admit(endpoint, "direct", 0))
            history.finish(admitted.pop(), None)
            self.assertFalse(history.admit(endpoint, "fragmented", 0))
            clock.return_value += 1
            ticket = history.admit(endpoint, "fragmented", 0)
            self.assertTrue(ticket)
            self.assertFalse(history.admit(endpoint, "relay", 0))
            history.finish(ticket, None)
            for ticket in admitted:
                history.finish(ticket, None)
            self.assertEqual(history.retry_count, 0)

    def test_slow_losing_dial_holds_its_worker_slot_until_it_really_finishes(self):
        release = Event()
        history = freedom.RouteHistory()
        address = ip_address("192.0.2.1")

        def slow_dial():
            release.wait(5)

        try:
            with patch("freedom.ENDPOINT_RETRY_LIMIT", 1), patch("freedom.monotonic", return_value=1) as clock:
                ticket = history.admit((address, 443), "relay", 0)
                with freedom.pending_tls_dial(slow_dial, history, ticket):
                    pass
                history.finish(ticket, None)
                clock.return_value += 1
                retry = history.admit((address, 443), "fragmented", 0)
                with freedom.pending_tls_dial(lambda: self.fail("extra dial"), history, retry) as result:
                    self.assertEqual(result, (None, None))
                history.finish(retry, None)
                other = history.admit((address, 8443), "relay", 0)
                with freedom.pending_tls_dial(lambda: None, history, other) as (ready, _):
                    self.assertIsNotNone(ready)
                history.finish(other, None)
        finally:
            release.set()
        deadline = monotonic() + 3
        while history.dialing and monotonic() < deadline:
            sleep(0.01)
        self.assertFalse(history.dialing)

    def test_dial_resource_failures_return_the_worker_slot(self):
        history = freedom.RouteHistory()
        endpoint = ip_address("192.0.2.1"), 443
        for name, error in (("socket.socketpair", OSError), ("Thread.start", RuntimeError)):
            ticket = history.admit(endpoint, "relay", 0)
            with self.subTest(name=name), patch("freedom." + name, side_effect=error), \
                    freedom.pending_tls_dial(lambda: None, history, ticket) as result:
                self.assertEqual(result, (None, None))
                self.assertFalse(history.dialing)
            history.finish(ticket, None)
            self.assertFalse(history.failures)

    def test_cancelled_handshakes_leave_room_while_direct_workers_finish(self):
        history = freedom.RouteHistory()
        history.capacity = 4
        address = ip_address("192.0.2.1")

        def reserve(port):
            ticket = history.admit((address, port), "direct", 0)
            release = history.reserve_worker(ticket)
            history.finish(ticket, None)
            return release

        with ExitStack() as workers:
            for _ in range(3):
                workers.callback(reserve(443))
            self.assertIsNone(reserve(443))
            workers.callback(reserve(8443))
        self.assertFalse(history.dialing)
        self.assertFalse(history.failures)

    def test_burst_waits_in_the_listen_queue_until_a_handshake_slot_is_free(self):
        history = freedom.RouteHistory()
        history.capacity = 2
        with patch("freedom.HANDSHAKE_LIMIT", 2), freedom.adaptive_tls_listener(history=history) as (port, _, secret), \
                ExitStack() as stack:
            auth = b64encode(f"freedom:{secret}".encode()).decode()
            request = f"CONNECT 192.0.2.1:443 HTTP/1.1\r\nProxy-Authorization: Basic {auth}\r\n\r\n".encode()
            clients = []
            for _ in range(3):
                client = stack.enter_context(socket.create_connection(("127.0.0.1", port), timeout=5))
                client.sendall(request)
                clients.append(client)
            for active in clients[:2]:
                self.assertEqual(read_bytes(active, 12), b"HTTP/1.0 200")
            client.settimeout(0.25)
            with self.assertRaises(socket.timeout):
                client.recv(1)
            clients[0].close()
            client.settimeout(5)
            self.assertEqual(read_bytes(client, 12), b"HTTP/1.0 200")
            self.assertEqual(history.events["accept_waits"], 1)
            self.assertGreaterEqual(history.events["max_queue_ms"], 150)

    def test_slow_destination_does_not_block_another_port_or_dial_cancelled_clients(self):
        address = ip_address("192.0.2.1")
        hello = b"\x16\x03\x01\x00\x07\x01\x00\x00\x03abc"
        for recovering in (False, True):
            history = freedom.RouteHistory()
            history.capacity = 8
            if recovering:
                for path in ("direct", "fragmented"):
                    history.failures[((address, 443), path)] = (2, monotonic() + 30, 0, None)
            started, resume = Event(), Event()
            ports = []

            def connect_egress(_handler, _host, port, _path, _timeout):
                ports.append(port)
                if port == 443:
                    started.set()
                    if not resume.wait(5):
                        raise TimeoutError
                upstream, origin = socket.socketpair()
                stack.callback(origin.close)
                origin.sendall(b"ok")
                return Mock(sock=upstream, close=upstream.close)

            def connect(port, send_hello=True):
                client = stack.enter_context(closing(HTTPConnection("127.0.0.1", listener, timeout=1)))
                client.set_tunnel(str(address), port, headers={"Proxy-Authorization": f"Basic {auth}"})
                client.connect()
                if send_hello:
                    client.sock.sendall(hello)
                return client

            with self.subTest(recovering=recovering), patch("freedom.relay_address", return_value=address), \
                    patch.object(freedom.TLSFallbackHandler, "connect_egress", connect_egress), \
                    freedom.adaptive_tls_listener(history=history) as (listener, _, secret), ExitStack() as stack:
                auth = b64encode(f"freedom:{secret}".encode()).decode()
                try:
                    lead = connect(443)
                    self.assertTrue(started.wait(1))
                    others = [connect(443, send_hello=recovering) for _ in range(history.capacity - 1)]
                    self.assertEqual(read_bytes(connect(8443).sock, 2), b"ok")
                    if recovering:
                        for client in others:
                            client.close()
                        with history.lock:
                            self.assertTrue(history.lock.wait_for(lambda: history.handshakes == 1, timeout=1))
                    else:
                        for client in others:
                            client.sock.sendall(hello)
                finally:
                    resume.set()
                self.assertEqual(read_bytes(lead.sock, 2), b"ok")
                if not recovering:
                    for client in others:
                        self.assertEqual(read_bytes(client.sock, 2), b"ok")
                with history.lock:
                    self.assertTrue(history.lock.wait_for(lambda: not history.handshakes, timeout=1))
                self.assertEqual(ports.count(443), 1 if recovering else history.capacity)
                self.assertFalse(history.active or history.dialing or history.probes)

    def test_checking_for_cancellation_preserves_early_data_and_socket_timeout(self):
        client, peer = socket.socketpair()
        with client, peer:
            client.settimeout(2)
            freedom.check_tls_client(client)
            peer.sendall(b"pending")
            freedom.check_tls_client(client)
            self.assertEqual(read_bytes(client, 7), b"pending")
            peer.shutdown(socket.SHUT_WR)
            self.assertEqual(client.recv(1), b"")
            with self.assertRaises(ConnectionAbortedError):
                freedom.check_tls_client(client)
            self.assertEqual(client.gettimeout(), 2)

    def test_only_half_closed_streams_expire_and_active_downloads_keep_draining(self):
        left, client = socket.socketpair()
        right, peer = socket.socketpair()
        with left, client, right, peer, patch("freedom.HALF_CLOSE_IDLE_TIMEOUT", 0.4):
            client.settimeout(3)
            peer.settimeout(3)
            worker = Thread(target=asyncio.run, args=(freedom.forward_streams(left, right),), daemon=True)
            worker.start()
            sleep(0.5)
            client.sendall(b"request")
            client.shutdown(socket.SHUT_WR)
            self.assertEqual(read_bytes(peer, 8), b"request")
            for _ in range(6):
                sleep(0.1)
                peer.sendall(b"data")
                self.assertEqual(read_bytes(client, 4), b"data")
            self.assertEqual(client.recv(1), b"")
            worker.join(timeout=2)
            self.assertFalse(worker.is_alive())

    def test_silent_direct_tls_starts_a_fragmented_attempt_and_can_still_win(self):
        hello = b"\x16\x03\x01\x00\x07\x01\x00\x00\x03abc"
        response = b"direct response"
        backup_started = Event()
        paths = []
        upstream, origin = socket.socketpair()

        def connect_egress(_handler, _host, _port, path, _timeout):
            if path == "direct":
                return Mock(sock=upstream, close=upstream.close)
            paths.append(path)
            backup_started.set()
            raise ConnectionRefusedError

        with upstream, origin, patch.object(freedom.TLSFallbackHandler, "connect_egress", connect_egress), \
                freedom.adaptive_tls_listener(Mock(ipv4_only=False)) as (port, _, secret), \
                closing(HTTPConnection("127.0.0.1", port, timeout=4)) as client:
            auth = b64encode(f"freedom:{secret}".encode()).decode()
            client.set_tunnel("8.8.8.8", 443, headers={"Proxy-Authorization": f"Basic {auth}"})
            client.connect()
            client.sock.sendall(hello)
            origin.settimeout(2)
            self.assertEqual(read_bytes(origin, len(hello)), hello)
            self.assertFalse(backup_started.wait(1.8))
            self.assertTrue(backup_started.wait(1.5))
            origin.sendall(response)
            self.assertEqual(read_bytes(client.sock, len(response)), response)
            self.assertEqual(paths, ["fragmented"])

    def test_partial_tls_record_can_finish_or_lose_to_another_path(self):
        response = b"\x16\x03\x03\x00\x04\x02\x00\x00\x00"
        for stalled in (False, True):
            with self.subTest(stalled=stalled):
                direct, origin = socket.socketpair()
                backup, alternate = socket.socketpair()
                client, peer = socket.socketpair()
                with client, peer, direct, origin, backup, alternate:
                    streams = {direct: bytearray(), backup: bytearray()}
                    origin.sendall(response[:2])
                    started = monotonic()
                    self.assertEqual(freedom.first_response(streams, client, 2, partial_timeout=0.05), (None, b""))
                    self.assertLess(monotonic() - started, 1)
                    origin.sendall(response[2:6])
                    self.assertEqual(freedom.first_response(streams, client, 0.05), (None, b""))
                    if stalled:
                        alternate.sendall(response)
                    else:
                        origin.sendall(response[6:])
                    winner, payload = freedom.first_response(streams, client, 1)
                    self.assertIs(winner, backup if stalled else direct)
                    self.assertEqual(payload, response)

    def test_pending_backup_dial_does_not_delay_ready_direct_tls(self):
        hello = b"\x16\x03\x01\x00\x07\x01\x00\x00\x03abc"
        response = b"direct response"
        for delayed_path in ("fragmented", "relay", "lookup", "status"):
            history = freedom.RouteHistory()
            with self.subTest(path=delayed_path):
                backup_started = Event()
                release_backup = Event()
                direct, origin = socket.socketpair()
                backup, backup_peer = socket.socketpair()

                def connect_egress(_handler, _host, _port, path, _timeout):
                    if path == "direct":
                        return Mock(sock=direct, close=direct.close)
                    if path != delayed_path:
                        raise ConnectionRefusedError
                    backup_started.set()
                    if not release_backup.wait(timeout=8):
                        raise TimeoutError
                    return Mock(sock=backup, close=backup.close)

                def resolve(host, *_):
                    if delayed_path == "lookup":
                        backup_started.set()
                        release_backup.wait(timeout=8)
                        return None
                    return host

                class Relay:
                    ipv4_only = False

                    @property
                    def available(self):
                        if delayed_path == "status":
                            origin.sendall(response)
                            backup_started.set()
                            raise OSError("status unavailable")
                        return True

                with direct, origin, backup, backup_peer, \
                        patch.object(freedom.TLSFallbackHandler, "connect_egress", connect_egress), \
                        patch("freedom.DIRECT_TLS_TIMEOUT", 2 if delayed_path == "status" else 0.3), \
                        patch("freedom.relay_destination", side_effect=resolve), \
                        freedom.adaptive_tls_listener(Relay(), history=history) as (port, _, secret), \
                        closing(HTTPConnection("127.0.0.1", port, timeout=5)) as client:
                    auth = b64encode(f"freedom:{secret}".encode()).decode()
                    client.set_tunnel("8.8.8.8", 443, headers={"Proxy-Authorization": f"Basic {auth}"})
                    client.connect()
                    client.sock.sendall(hello)
                    origin.settimeout(5)
                    try:
                        self.assertEqual(read_bytes(origin, len(hello)), hello)
                        self.assertTrue(backup_started.wait(timeout=6))
                        if delayed_path != "status":
                            origin.sendall(response)
                        client.sock.settimeout(1)
                        self.assertEqual(read_bytes(client.sock, len(response)), response)
                        pending = "fragmented" if delayed_path == "fragmented" else "relay"
                        self.assertNotIn(((ip_address("8.8.8.8"), 443), pending), history.failures)
                        self.assertEqual(history.retry_count, 0)
                    finally:
                        release_backup.set()
                    if delayed_path in ("fragmented", "relay"):
                        backup_peer.settimeout(3)
                        self.assertEqual(backup_peer.recv(1), b"")

    def test_ready_relay_does_not_wait_for_a_pending_fragmented_dial(self):
        hello = b"\x16\x03\x01\x00\x07\x01\x00\x00\x03abc"
        response = b"relay response"
        release_fragmented = Event()
        fragmented_started = Event()
        upstream, origin = socket.socketpair()

        def connect_egress(_handler, _host, _port, path, _timeout):
            if path == "relay":
                return Mock(sock=upstream, close=upstream.close)
            if path == "fragmented":
                fragmented_started.set()
                release_fragmented.wait(timeout=6)
            raise ConnectionRefusedError

        with upstream, origin, patch.object(freedom.TLSFallbackHandler, "connect_egress", connect_egress), \
                freedom.adaptive_tls_listener(Mock(ipv4_only=False)) as (port, _, secret), \
                closing(HTTPConnection("127.0.0.1", port, timeout=5)) as client:
            auth = b64encode(f"freedom:{secret}".encode()).decode()
            client.set_tunnel("8.8.8.8", 443, headers={"Proxy-Authorization": f"Basic {auth}"})
            client.connect()
            client.sock.sendall(hello)
            try:
                self.assertTrue(fragmented_started.wait(timeout=3))
                origin.settimeout(2.5)
                self.assertEqual(read_bytes(origin, len(hello)), hello)
                origin.sendall(response)
                self.assertEqual(read_bytes(client.sock, len(response)), response)
            finally:
                release_fragmented.set()

    def test_client_disconnect_stops_tls_failover(self):
        hello = b"\x16\x03\x01\x00\x07\x01\x00\x00\x03abc"
        upstream, origin = socket.socketpair()
        with upstream, origin, patch.object(freedom.TLSFallbackHandler, "connect_egress") as dial, \
                freedom.adaptive_tls_listener(Mock(ipv4_only=False)) as (port, _, secret):
            dial.return_value = Mock(sock=upstream, close=upstream.close)
            origin.settimeout(5)
            with closing(HTTPConnection("127.0.0.1", port, timeout=5)) as client:
                auth = b64encode(f"freedom:{secret}".encode()).decode()
                client.set_tunnel("8.8.8.8", 443, headers={"Proxy-Authorization": f"Basic {auth}"})
                client.connect()
                client.sock.sendall(hello)
                self.assertEqual(read_bytes(origin, len(hello)), hello)
            self.assertEqual(origin.recv(1), b"")
            dial.assert_called_once()

    @patch("freedom.socket.socket")
    def test_tun_uses_ipv6_only_when_the_system_has_an_outbound_route(self, socket):
        connection = socket.return_value.__enter__.return_value
        self.assertTrue(freedom.has_ipv6_route())
        connection.connect.side_effect = OSError("Network is unreachable")
        config = freedom.sing_box_config(False, system_routes=["203.0.113.0/24", "2001:db8::/48"],
                                        ipv6=freedom.has_ipv6_route())
        inbound = config["inbounds"][0]
        self.assertEqual(inbound["address"], ["198.18.0.1/30"])
        self.assertEqual(inbound["route_address"], ["0.0.0.0/1", "128.0.0.0/1"])
        self.assertIn("203.0.113.0/24", inbound["route_exclude_address"])
        self.assertTrue(all(":" not in prefix for prefix in inbound["route_exclude_address"]))

    @patch("freedom.require_command", return_value="ip")
    def test_linux_discovers_both_address_families_except_default_and_tun(self, _):
        routes = [
            b'[{"dst":"default"},{"dst":"203.0.113.0/24"},{"dst":"198.51.100.0/24","table":18443}]',
            b'[{"dst":"::/0"},{"dst":"2001:db8:a::/64"}]',
        ]
        with patch.object(freedom.sys, "platform", "linux"), patch("freedom.subprocess.check_output", side_effect=routes):
            self.assertEqual(freedom.existing_route_prefixes(), ["2001:db8:a::/64", "203.0.113.0/24"])

    def test_configured_direct_hosts_resolve_to_native_route_exclusions(self):
        records = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.89", 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::89", 0, 0, 0)),
        ]
        with TemporaryDirectory() as directory:
            config_file = Path(directory) / "direct-hosts"
            config_file.write_text("# Local hosts\nservice.example # keep native\nservice.example\n", encoding="utf-8")
            with patch("freedom.default_config_path", return_value=config_file) as path, \
                    patch("freedom.socket.getaddrinfo", return_value=records) as resolve:
                prefixes = freedom.read_direct_routes()
        path.assert_called_once_with("direct-hosts")
        resolve.assert_called_once_with("service.example", None, type=socket.SOCK_STREAM)
        self.assertEqual(prefixes, {"198.51.100.89/32", "2001:db8::89/128"})
        inbound = freedom.sing_box_config(False, system_routes=prefixes)["inbounds"][0]
        self.assertTrue(prefixes.issubset(inbound["route_exclude_address"]))

    def test_network_refresh_ignores_tun_and_transient_errors_but_not_new_gateway(self):
        cases = {
            "linux": [b'[{"dst":"default","dev":"lan","gateway":"192.0.2.1"}]', b'[]'],
            "win32": ["No Manual 0 0.0.0.0/0 12 192.0.2.1", ""],
            "darwin": ["Destination Gateway Flags Netif\ndefault 192.0.2.1 UG en0"],
        }
        extra = {
            "linux": b'[{"dst":"default","dev":"lan","gateway":"192.0.2.1"},'
                     b'{"dst":"0.0.0.0/1","table":18443,"dev":"tun0"}]',
            "win32": cases["win32"][0]+"\nNo Manual 0 198.18.0.1/32 99 Tun\nNo Manual 0 0.0.0.0/1 99 Tun",
            "darwin": cases["darwin"][0]+"\n198.18.0.2 198.18.0.1 U utun4\n0/1 198.18.0.1 U utun4",
        }
        for system, initial in cases.items():
            changed = (initial[0].replace(b"192.0.2.1", b"192.0.2.2") if system == "linux" else
                       initial[0].replace("192.0.2.1", "192.0.2.2"))
            samples = [*initial, extra[system], *initial[1:], OSError(), changed, *initial[1:]]
            with self.subTest(system=system), patch.object(freedom.sys, "platform", system), \
                    patch.dict(freedom.os.environ, SystemRoot="Windows"), patch("freedom.require_command", return_value="ip"), \
                    patch("freedom.subprocess.check_output", side_effect=samples):
                paths = set()
                self.assertEqual(freedom.existing_route_prefixes(paths), [])
                history = freedom.RouteHistory(paths)
                flow = freedom.TLSTransfer((ip_address("8.8.8.8"), 443), 2048, 2048)
                history.record(flow, 0.1, 0)
                history.refresh()
                history.refresh()
                self.assertEqual(history.direct_services(), {flow.endpoint})
                history.refresh()
                self.assertFalse(history.direct_services())
                self.assertEqual(history.generation, 1)
                flow.sent += 100
                self.assertFalse(history.direct_services())
                flow.received += 100
                self.assertEqual(history.direct_services(), {flow.endpoint})

    def test_native_snapshot_needs_distinct_live_connections_to_the_same_service(self):
        samples = {
            "darwin": "tcp4 0 0 192.0.2.1.50100 8.8.8.8.443 ESTABLISHED 4096 8192",
            "win32": "TCP [2001:db8::1]:50100 [2001:4860::1]:443 ESTABLISHED 1234",
        }
        for system, line in samples.items():
            with self.subTest(system=system), patch.object(freedom.sys, "platform", system), \
                    patch.dict(freedom.os.environ, SystemRoot="Windows"), patch("freedom.subprocess.check_output") as run:
                other = line.replace("50100", "50101")
                run.return_value = "\n".join([line, line, other.replace("443", "8443"),
                                              other.replace("ESTABLISHED", "SYN_SENT"),
                                              other.replace("4096", "0").replace("1234", "4567")])
                self.assertFalse(freedom.established_peer_routes())
                run.return_value += "\n" + other
                expected = "8.8.8.8/32" if system == "darwin" else "2001:4860::1/128"
                self.assertEqual(freedom.established_peer_routes(), {expected})
                run.side_effect = OSError()
                self.assertFalse(freedom.established_peer_routes())

    @unittest.skipUnless(freedom.sys.platform in ("darwin", "win32"), "Uses native netstat")
    def test_native_snapshot_reads_two_live_loopback_connections(self):
        with ExitStack() as sockets:
            server = sockets.enter_context(socket.socket())
            for port in range(35000, 35100):
                try:
                    server.bind(("127.0.0.1", port))
                    break
                except OSError:
                    continue
            server.listen()
            for _ in range(2):
                client = sockets.enter_context(socket.create_connection(server.getsockname(), timeout=3))
                peer = sockets.enter_context(server.accept()[0])
                peer.settimeout(3)
                for src, dst in ((client, peer), (peer, client)):
                    src.sendall(b"a" * 4096)
                    self.assertEqual(len(read_bytes(dst, 4096)), 4096)
            # Only substitute the test destination after reading the actual platform socket table.
            lookup = freedom.subprocess.check_output
            def snapshot(*args, **kwargs):
                delimiter = "." if freedom.sys.platform == "darwin" else ":"
                return lookup(*args, **kwargs).replace(f"127.0.0.1{delimiter}{port}", f"8.8.8.8{delimiter}{port}")
            with patch("freedom.subprocess.check_output", side_effect=snapshot):
                self.assertIn("8.8.8.8/32", freedom.established_peer_routes())

    def test_linux_learns_scoped_reconnects_and_expires_without_moving_live_flows(self):
        rules = b'[{"priority":0,"table":"local"},{"priority":32766,"table":"254"}]'
        flow = "0 0 192.0.2.1:51111 8.8.8.8:443 uid:42 sk:11 bytes_acked:4096 bytes_received:8192 lastrcv:10"
        tunnel = flow.replace("192.0.2.1", "198.18.0.1")
        inbound = {"address": ["198.18.0.1/30"], "route_address": ["0.0.0.0/0"]}
        for cold in (False, True):
            history = freedom.RouteHistory()
            snapshots = ["", rules, tunnel, tunnel] if cold else [flow, rules, flow, flow]
            snapshots += [flow.replace("sk:11", "sk:22").replace("lastrcv:10", "lastrcv:150000")]
            with self.subTest(cold=cold), patch("freedom.shutil.which", side_effect=lambda name, **_: name), \
                    patch("freedom.subprocess.check_output", side_effect=snapshots), \
                    patch("freedom.subprocess.run", return_value=Mock(returncode=0)) as run, \
                    patch("freedom.monotonic", return_value=0) as clock:
                def learned():
                    return [call.args[0] for call in run.call_args_list if "uidrange" in call.args[0]]

                with freedom.preserve_linux_tcp(inbound, history) as prune:
                    self.assertEqual(bool(learned()), not cold)
                    if cold:
                        history.record(freedom.TLSTransfer((ip_address("8.8.8.8"), 443), 4095, 8192), 0.1, 0)
                    clock.return_value = 3
                    prune()
                    self.assertEqual(len(learned()), 1)
                    self.assertEqual(learned()[0][-12:], ["iif", "lo", "uidrange", "42-42", "to", "8.8.8.8",
                                                            "ipproto", "tcp", "dport", "443", "goto", "32766"])
                    clock.return_value = 18
                    prune()
                    self.assertEqual(len(learned()), 1)
                    clock.return_value = 31
                    prune()
                    self.assertEqual([cmd[3] for cmd in learned()], ["add", "del"])
                    self.assertTrue(any("sport" in c.args[0] for c in run.call_args_list))
                commands = [c.args[0] for c in run.call_args_list]
                self.assertCountEqual([cmd[4:] for cmd in commands if cmd[3] == "add"],
                                      [cmd[4:] for cmd in commands if cmd[3] == "del"])

    def test_linux_unanswered_native_send_stops_renewing_the_preference(self):
        flow = "0 0 192.0.2.1:51111 8.8.8.8:443 uid:42 sk:11 bytes_acked:5121 bytes_received:4096 "
        for times, healthy in (("lastsnd:100 lastrcv:31000", True),
                               ("lastsnd:31000 lastrcv:31100", False),
                               ("lastsnd:31100 lastrcv:31000", True),
                               ("lastsnd:31000 lastrcv:20", True)):
            with self.subTest(times=times), patch("freedom.subprocess.check_output", return_value=flow + times):
                peers = {}
                sockets = freedom.linux_tcp_connections("ss", peers)
                self.assertEqual(peers[next(iter(sockets))][1], healthy)

    def test_linux_repeated_sends_do_not_keep_a_silent_route_alive(self):
        rules = b'[{"priority":32766,"table":"254"}]'
        flow = "0 0 192.0.2.1:51111 8.8.8.8:443 uid:42 sk:11 lastsnd:100 "
        samples = [flow + f"bytes_acked:{4096 + t} bytes_received:4096 lastrcv:{1000 * t + 200}"
                   for t in range(0, 41, 5)]
        samples.insert(1, rules)
        samples.append(flow + "bytes_acked:5000 bytes_received:5000 lastrcv:10")
        expected = {30: ["add"], 40: ["add", "del"], 45: ["add", "del", "add"]}
        with patch("freedom.shutil.which", side_effect=lambda name, **_: name), \
                patch("freedom.subprocess.check_output", side_effect=samples), \
                patch("freedom.subprocess.run", return_value=Mock(returncode=0)) as run, \
                patch("freedom.monotonic", return_value=0) as clock:
            with freedom.preserve_linux_tcp({"route_address": ["0.0.0.0/0"]}, freedom.RouteHistory()) as prune:
                for t in range(5, 46, 5):
                    clock.return_value = t
                    prune()
                    if t in expected:
                        actions = [c.args[0][3] for c in run.call_args_list if "uidrange" in c.args[0]]
                        self.assertEqual(actions, expected[t])

    def test_linux_reply_wait_ends_on_new_bytes_or_socket_reuse(self):
        flow = "0 0 192.0.2.1:51111 8.8.8.8:443 uid:42 sk:11 bytes_acked:4096 bytes_received:4096 lastsnd:50 "
        first = flow + "lastrcv:1000"
        later = flow + "lastrcv:41000"
        for sample in (later.replace("sk:11", "sk:22"), later.replace("received:4096", "received:5000")):
            with self.subTest(sample=sample), patch("freedom.subprocess.check_output", side_effect=[first, sample, ""]):
                pending, peers = {}, {}
                freedom.linux_tcp_connections("ss", peers, pending)
                sockets = freedom.linux_tcp_connections("ss", peers, pending)
                self.assertTrue(peers[next(iter(sockets))][1])
                self.assertEqual(len(pending), 1)
                freedom.linux_tcp_connections("ss", {}, pending)
                self.assertFalse(pending)

    def test_linux_pins_native_sockets_before_withdrawing_a_failed_preference(self):
        rules = b'[{"priority":32766,"table":"254"}]'
        flow = "0 0 192.0.2.1:51111 8.8.8.8:443 uid:42 sk:11 bytes_acked:4096 bytes_received:8192 lastrcv:10"
        sibling = flow.replace("51111", "51112").replace("sk:11", "sk:12")
        history = freedom.RouteHistory()
        endpoint = ip_address("8.8.8.8"), 443
        with patch("freedom.shutil.which", side_effect=lambda name, **_: name), \
                patch("freedom.subprocess.check_output", side_effect=[flow, rules, flow + "\n" + sibling]), \
                patch("freedom.subprocess.run", return_value=Mock(returncode=0)) as run, \
                patch("freedom.monotonic", return_value=100) as clock:
            with freedom.preserve_linux_tcp({"route_address": ["0.0.0.0/0"]}, history) as prune:
                for _ in range(2):
                    history.finish(history.admit(endpoint, "direct", 0), False)
                clock.return_value = 103
                prune()
                self.assertEqual([(call.args[0][3], "uidrange" in call.args[0]) for call in run.call_args_list],
                                 [("add", False), ("add", True), ("add", False), ("del", True)])

    def test_linux_relearns_a_preserved_socket_only_after_fresh_two_way_progress(self):
        rules = b'[{"priority":32766,"table":"254"}]'
        flow = "0 0 192.0.2.1:51111 8.8.8.8:443 uid:42 sk:11 bytes_acked:4096 bytes_received:8192 lastrcv:10"
        idle = flow.replace("lastrcv:10", "lastrcv:150000")
        sent = idle.replace("4096", "6144")
        reply = sent.replace("150000", "10").replace("8192", "9216")
        inbound = {"address": ["198.18.0.1/30"], "route_address": ["0.0.0.0/0"]}
        for case in ("resume", "reused", "changed", "conflict"):
            history = freedom.RouteHistory()
            last = reply.replace("sk:11", "sk:22") if case == "reused" else reply
            with self.subTest(case=case), patch("freedom.shutil.which", side_effect=lambda name, **_: name), \
                    patch("freedom.subprocess.check_output", side_effect=[flow, rules, idle, sent, last]), \
                    patch("freedom.subprocess.run", return_value=Mock(returncode=0)) as run, \
                    patch("freedom.monotonic", return_value=0) as clock:
                def actions():
                    return [c.args[0][3] for c in run.call_args_list if "uidrange" in c.args[0]]

                with freedom.preserve_linux_tcp(inbound, history) as prune:
                    self.assertEqual(actions(), ["add"])
                    for at in (150, 153):
                        clock.return_value = at
                        prune()
                        self.assertEqual(actions(), ["add", "del"])
                    if case == "changed":
                        history.generation += 1
                    elif case == "conflict":
                        history.transfers.add(freedom.TLSTransfer((ip_address("8.8.8.8"), 443), 1, 1, direct=False))
                    clock.return_value = 156
                    prune()
                    self.assertEqual(actions(), ["add", "del"] + (["add"] if case == "resume" else []))
                self.assertEqual(actions().count("add"), actions().count("del"))

    def test_linux_only_promotes_the_live_socket_after_recovering_from_missing_samples(self):
        rules = b'[{"priority":32766,"table":"254"}]'
        flow = "0 0 198.18.0.1:51111 8.8.8.8:443 uid:42 sk:11 bytes_acked:4096 bytes_received:8192 lastrcv:10"
        sibling = flow.replace("51111", "51112").replace("sk:11", "sk:12")
        inbound = {"address": ["198.18.0.1/30"], "route_address": ["0.0.0.0/0"]}
        history = freedom.RouteHistory()
        transfer = freedom.TLSTransfer((ip_address("8.8.8.8"), 443), 4095, 8192)
        samples = ["", rules, OSError(), flow.replace("4096", "300"), flow + "\n" + sibling, flow,
                   flow.replace("sk:11", "sk:13"), sibling, sibling]
        with patch("freedom.shutil.which", side_effect=lambda name, **_: name), \
                patch("freedom.subprocess.check_output", side_effect=samples), \
                patch("freedom.subprocess.run", return_value=Mock(returncode=0)) as run, \
                patch("freedom.monotonic", return_value=0) as clock:
            with freedom.preserve_linux_tcp(inbound, history) as prune:
                history.record(transfer, 0.1, 0)
                for at, actions in ((3, []), (6, []), (9, []), (12, ["add"]), (25, ["add", "del"]),
                                    (28, ["add", "del"]), (3628, ["add", "del"])):
                    clock.return_value = at
                    prune()
                    self.assertEqual([call.args[0][3] for call in run.call_args_list
                                      if "uidrange" in call.args[0]], actions)
                self.assertEqual(transfer.socket_id[1], "sk:11")

    def test_linux_preserves_only_established_tcp_flows_and_drops_reused_tuples(self):
        snapshot = ("0 0 192.0.2.2:49821 198.51.100.9:443 uid:1000 ino:1 sk:11\n"
                    "0 0 192.0.2.2:49822 10.0.0.9:443 uid:1000 ino:2 sk:12\n")
        rules = (b'[{"priority":0,"table":"local"},{"priority":18442,"src":"192.0.2.2",'
                 b'"dst":"198.51.100.9","ipproto":"ipproto-6","sport":49820,"dport":443,'
                 b'"goto":32765,"protocol":"242"},{"priority":32765,"table":91},'
                 b'{"priority":32766,"table":"main"}]')
        inbound = {"route_address": ["0.0.0.0/0"], "route_exclude_address": ["10.0.0.0/8"]}
        with patch("freedom.shutil.which", side_effect=lambda name, **_: name), patch(
            "freedom.subprocess.check_output", side_effect=[snapshot, rules, snapshot.replace("sk:11", "sk:22")]
        ), patch("freedom.subprocess.run", return_value=Mock(returncode=0)) as run, patch(
            "freedom.monotonic", side_effect=[0, 3, 3]
        ):
            with freedom.preserve_linux_tcp(inbound) as prune:
                self.assertEqual(run.call_count, 2)
                prune()
        commands = [item.args[0] for item in run.call_args_list]
        rule_args = ["pref", "18442", "protocol", "242", "from", "192.0.2.2", "to", "198.51.100.9",
                     "ipproto", "tcp", "sport", "49821", "dport", "443", "goto", "32765"]
        stale_args = ["49820" if arg == "49821" else arg for arg in rule_args]
        self.assertEqual(commands, [
            ["ip", "-4", "rule", "del", *stale_args],
            ["ip", "-4", "rule", "add", *rule_args],
            ["ip", "-4", "rule", "del", *rule_args],
        ])

    def test_linux_egress_mark_keeps_existing_policy_and_rolls_back_on_conflict(self):
        ipv4 = b'[{"priority":32766,"table":"254"}]'
        conflict = b'[{"priority":32765,"fwmark":"0","fwmask":"0xffffffff","table":"91"}]'
        for ipv6 in (ipv4, conflict):
            with self.subTest(ipv6=ipv6), patch.object(freedom.sys, "platform", "linux"), \
                    patch("freedom.shutil.which", return_value="ip"), \
                    patch("freedom.subprocess.check_output", side_effect=[ipv4, ipv6]), \
                    patch("freedom.subprocess.run", return_value=Mock(returncode=0)) as run:
                config = freedom.sing_box_config(False)
                with freedom.linux_system_egress(config) as result:
                    self.assertEqual(result["route"]["auto_detect_interface"], ipv6 == conflict)
                    self.assertEqual(result["route"].get("default_mark"),
                                     freedom.LINUX_EGRESS_MARK if ipv6 == ipv4 else None)
                self.assertTrue(config["route"]["auto_detect_interface"])
                calls = [entry.args[0][1:4] for entry in run.call_args_list]
                expected = [["-4", "rule", "add"], ["-6", "rule", "add"], ["-6", "rule", "del"],
                            ["-4", "rule", "del"]] if ipv6 == ipv4 else [["-4", "rule", "add"], ["-4", "rule", "del"]]
                self.assertEqual(calls, expected)

    def test_macos_route_prefixes_normalize_abbreviations_and_scoped_addresses(self):
        routes = ("Destination Gateway Flags Netif\ndefault 192.0.2.1 UG en0\n192.0.2 link#1 U en0\n"
                  "203.0.113/24 link#1 U en0\nfe80::%en0/64 link#1 U en0\n")
        with patch.object(freedom.sys, "platform", "darwin"), patch("freedom.subprocess.check_output", return_value=routes):
            self.assertEqual(freedom.existing_route_prefixes(), ["192.0.2.0/24", "203.0.113.0/24", "fe80::/64"])

    def test_windows_preserves_active_specific_routes(self):
        heading = "Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name\n"
        routes = [heading + "No  Manual  0  0.0.0.0/0       12  192.0.2.1\n"
                  "No  Manual  5  198.51.100.0/24  14  Ethernet\n",
                  heading + "No  Manual  0  ::/0            12  fe80::1\n"
                  "No  Manual  5  2001:db8:a::/64  14  Ethernet\n"]
        with patch.object(freedom.sys, "platform", "win32"), patch.dict(freedom.os.environ, {"SystemRoot": "Windows"}), patch(
            "freedom.subprocess.check_output", side_effect=routes
        ):
            self.assertEqual(freedom.existing_route_prefixes(), ["198.51.100.0/24", "2001:db8:a::/64"])

    def test_tun_bypasses_private_and_existing_system_routes(self):
        config = freedom.sing_box_config(False, system_routes=["198.51.100.0/24"])
        exclusions = [ip_network(prefix) for prefix in config["inbounds"][0]["route_exclude_address"]]
        for address in ("10.24.81.2", "172.20.4.8", "192.168.2.1", "100.65.0.10", "fd00::10", "198.51.100.12"):
            with self.subTest(address=address):
                self.assertTrue(any(ip_address(address) in prefix for prefix in exclusions))
        self.assertFalse(any(ip_address("203.0.113.2") in prefix for prefix in exclusions))
        self.assertEqual(config["inbounds"][0]["dns_mode"], "disabled")

    @patch("freedom.subprocess.run")
    def test_linux_decline_starts_no_installation(self, run):
        with patch("freedom.sys.stdin") as stdin, patch("builtins.input", return_value="n"):
            stdin.isatty.return_value = True
            with self.assertRaisesRegex(RuntimeError, "Installation declined"):
                freedom.install_linux_sudo()
        run.assert_not_called()

    @patch("freedom.subprocess.run")
    @patch("freedom.shutil.which", side_effect=lambda name, **_: name if name in {"su", "apt-get"} else None)
    def test_linux_installs_sudo_after_approval(self, which, run):
        with patch("freedom.sys.stdin") as stdin, patch("builtins.input", return_value="y") as ask:
            stdin.isatty.return_value = True
            freedom.install_linux_sudo()
        ask.assert_called_once()
        run.assert_called_once_with(["su", "-c", "apt-get update && apt-get install -y --no-install-recommends sudo", "root"], check=True)

    def test_noninteractive_installation_explains_how_to_approve(self):
        with patch("freedom.sys.stdin") as stdin, patch("builtins.input") as ask:
            stdin.isatty.return_value = False
            with self.assertRaisesRegex(RuntimeError, "interactive terminal"):
                freedom.confirm_install(["sing-box"])
        ask.assert_not_called()

    def test_existing_backend_does_not_prompt(self):
        with patch("freedom.shutil.which", return_value="sing-box"), patch(
            "freedom.compatible_sing_box", return_value=True
        ), patch("freedom.confirm_install") as confirm:
            self.assertEqual(freedom.ensure_sing_box(), "sing-box")
        confirm.assert_not_called()

    def test_missing_backend_is_installed_only_after_approval(self):
        with TemporaryDirectory() as home, patch("freedom.Path.home", return_value=Path(home)), patch(
            "freedom.shutil.which", return_value=None
        ), patch("freedom.architecture", return_value="amd64"), patch(
            "freedom.confirm_install"
        ) as confirm, patch("freedom.install_sing_box") as install:
            binary = freedom.ensure_sing_box()
        confirm.assert_called_once()
        runtime, asset, checksum, executable = install.call_args.args
        self.assertEqual(binary, str(runtime / executable))
        self.assertTrue(asset.startswith(runtime.name))
        self.assertIn(checksum, freedom.SING_BOX_SHA256.values())

    def test_macos_privileged_install_uses_application_support(self):
        with patch.object(freedom.sys, "platform", "darwin"), patch("freedom.shutil.which", return_value=None), patch(
            "freedom.Path.is_file", return_value=False
        ), patch("freedom.architecture", return_value="amd64"), patch(
            "freedom.confirm_install"
        ) as confirm, patch("freedom.install_sing_box") as install:
            binary = Path(freedom.ensure_sing_box(privileged=True))
        self.assertEqual(binary.parent.parent, Path("/Library/Application Support/Freedom"))
        confirm.assert_called_once()
        install.assert_called_once_with(binary.parent, f"{binary.parent.name}.tar.gz",
                                        freedom.SING_BOX_SHA256["darwin-amd64"], "sing-box")

    def test_macos_certificate_failure_retries_with_system_curl_and_checks_digest(self):
        data = b"test archive"
        url = "https://example.com/archive"

        def curl(args, *, env, check, capture_output, timeout):
            self.assertEqual(args[:2], ["/usr/bin/curl", "--disable"])
            self.assertEqual(args[args.index("--proto") + 1], "=https")
            self.assertEqual(args[args.index("--proto-redir") + 1], "=https")
            self.assertNotIn("--insecure", args)
            for name in ("CURL_CA_BUNDLE", "SSL_CERT_FILE", "SSL_CERT_DIR"):
                self.assertNotIn(name, env)
            Path(args[args.index("--output") + 1]).write_bytes(data)

        error = URLError(SSLCertVerificationError("certificate verify failed"))
        with TemporaryDirectory() as directory, patch.object(freedom.sys, "platform", "darwin"), patch(
            "freedom.urlopen", side_effect=error
        ), patch("freedom.subprocess.run", side_effect=curl), patch.dict(
            freedom.os.environ, dict.fromkeys(("CURL_CA_BUNDLE", "SSL_CERT_FILE", "SSL_CERT_DIR"), "invalid")
        ):
            output = Path(directory) / "archive"
            with self.assertRaisesRegex(RuntimeError, "Checksum verification failed"):
                freedom.download_verified(url, hashlib.sha256(b"different data").hexdigest(), output)
            self.assertFalse(output.exists())
            freedom.download_verified(url, hashlib.sha256(data).hexdigest(), output)
            self.assertEqual(output.read_bytes(), data)

    def test_download_rejects_a_wrong_checksum(self):
        with TemporaryDirectory() as directory, patch("freedom.urlopen") as open_url:
            response = open_url.return_value.__enter__.return_value
            response.geturl.return_value = "https://example.com/archive"
            response.read.return_value = b"unverified data"
            output = Path(directory) / "archive"
            digest = hashlib.sha256(b"expected bytes").hexdigest()
            with self.assertRaisesRegex(RuntimeError, "Checksum verification failed"):
                freedom.download_verified("https://example.com/archive", digest, output)
            self.assertFalse(output.exists())

    @patch("freedom.sleep")
    def test_download_retries_a_timeout_before_verifying_the_file(self, pause):
        with TemporaryDirectory() as directory, patch("freedom.urlopen") as open_url:
            request = open_url.return_value
            response = request.__enter__.return_value
            response.geturl.return_value = "https://example.com/archive"
            response.read.return_value = b"verified data"
            open_url.side_effect = [URLError(TimeoutError()), request]
            output = Path(directory) / "archive"
            digest = hashlib.sha256(b"verified data").hexdigest()
            freedom.download_verified("https://example.com/archive", digest, output)
            self.assertEqual(output.read_bytes(), b"verified data")
        self.assertEqual(open_url.call_count, 2)
        pause.assert_called_once_with(1)
