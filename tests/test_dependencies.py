from argparse import ArgumentTypeError
from base64 import b64encode
from contextlib import closing, suppress
import hashlib
from http.client import HTTPConnection
from ipaddress import ip_address, ip_network
from pathlib import Path
import socket
from ssl import SSLCertVerificationError
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import Mock, call, patch
from urllib.error import URLError

import freedom


class DependencyTests(unittest.TestCase):
    def test_tor_archive_matches_each_platform(self):
        for platform, cpu, target in (("linux", "amd64", "linux-x86_64"), ("darwin", "arm64", "macos-aarch64"),
                                      ("win32", "arm64", "windows-x86_64")):
            with self.subTest(platform=platform), patch.object(freedom.sys, "platform", platform), \
                    patch.object(freedom, "architecture", return_value=cpu):
                name, checksum = freedom.tor_archive_name()
                self.assertIn(target, name)
                self.assertEqual(checksum, freedom.TOR_SHA256[target])

    @patch("freedom.SSLContext")
    def test_automatic_profile_uses_only_public_supported_gateways(self, _):
        capability = {"transport": [{"type": "openvpn", "protocols": ["tcp"], "ports": ["80"]}]}
        gateways = {"gateways": [{"ip_address": ip, "capabilities": capability}
                                 for ip in ("1.1.1.1", "10.0.0.1", "2001:db8::1")]}
        with TemporaryDirectory() as path:
            profile = freedom.riseup_profile(Path(path), gateways, b"test certificate bundle", 1080)
            self.assertEqual(profile["endpoints"][0]["servers"], [{"server": "1.1.1.1", "server_port": 80}])
            self.assertEqual(profile["route"]["final"], "riseup")
            self.assertEqual(profile["outbounds"][0]["server_port"], 1080)

    def test_standalone_elevation_relaunches_the_executable(self):
        args = ["--spotify-proxy", "https://proxy.example:443", "--tls-mode", "packets"]
        with patch.object(freedom.sys, "frozen", True, create=True), patch.dict(freedom.os.environ):
            self.assertEqual(freedom.elevation_command(*args), [freedom.sys.executable, *args])
            self.assertEqual(freedom.os.environ["PYINSTALLER_RESET_ENVIRONMENT"], "1")

    def test_spotify_proxy_config_limits_relay_to_spotify(self):
        for url, protocol, port in (("https://proxy.example", "http", 443), ("socks5://127.0.0.1:1080", "socks", 1080)):
            with self.subTest(url=url):
                config = freedom.sing_box_config(False, freedom.parse_spotify_proxy(url))
                rule, sniff, quic, web, *_, fragment = config["route"]["rules"]
                outbound = config["outbounds"][-1]
                self.assertEqual(config["route"]["final"], "direct")
                self.assertEqual(rule["network"], "tcp")
                self.assertEqual(rule["process_name"], ["spotify", "Spotify", "Spotify.exe"])
                self.assertEqual(rule["outbound"], outbound["tag"])
                self.assertNotIn("tls_record_fragment", rule)
                self.assertNotIn("tls_fragment", rule)
                self.assertEqual(sniff["sniffer"], ["http", "tls", "quic"])
                self.assertEqual((quic["network"], quic["action"]), ("udp", "reject"))
                self.assertEqual(web["domain_suffix"], ["spotify.com", "scdn.co", "spotifycdn.com"])
                self.assertEqual(web["outbound"], outbound["tag"])
                self.assertNotIn("clash_mode", web)
                self.assertTrue(fragment["tls_record_fragment"])
                self.assertEqual((outbound["type"], outbound["server_port"]), (protocol, port))
                if protocol == "http":
                    self.assertEqual(outbound["tls"], {"enabled": True, "server_name": "proxy.example"})

    def test_spotify_proxy_rejects_untrusted_url_forms(self):
        for url in ("http://proxy.example:80", "socks5://proxy.example:443", "https://user@proxy.example",
                    "socks5://127.0.0.1", "https://proxy.example:", "https://proxy.example:0", "https://proxy.example:99999"):
            with self.subTest(url=url), self.assertRaises(ArgumentTypeError):
                freedom.parse_spotify_proxy(url)

    def test_ipv4_only_relay_rejects_spotify_ipv6_before_forwarding(self):
        relay = freedom.SpotifyRelay({"outbounds": [{"type": "direct", "tag": "direct"}], "ipv4_only": True})
        config = freedom.sing_box_config(False, spotify_relay=relay)
        _, reject, spotify, *web_rules = config["route"]["rules"]
        self.assertEqual(reject["ip_version"], 6)
        self.assertEqual(reject["action"], "reject")
        self.assertTrue(reject["no_drop"])
        for field in ("network", "process_name", "clash_mode"):
            self.assertEqual(reject[field], spotify[field])
        web = next(rule for rule in web_rules if rule.get("domain") == "open.spotify.com")
        self.assertEqual((web["ip_version"], web["override_address"]), (6, "open.spotify.com"))
        self.assertEqual((web["clash_mode"], web["outbound"], web["ip_version"]), ("SpotifyRelay", "spotify-proxy", 6))
        self.assertEqual(config["route"]["final"], "direct")
        self.assertNotIn("ipv4_only", relay.config)

    def test_spotify_relay_is_started_only_after_failure_and_selected_after_readiness(self):
        settings = {"outbounds": [{"type": "direct", "tag": "direct"}], "bootstrap": ["/opt/relay/bootstrap"]}
        settings["bootstrap_bypass"] = ["/opt/relay/transport"]
        relay = freedom.SpotifyRelay(settings)
        config = freedom.sing_box_config(False, tls_mode="direct", spotify_relay=relay)
        probe_rule, spotify_rule, transport_rule, *web_rules = config["route"]["rules"]
        self.assertEqual(probe_rule["auth_user"], "relay")
        self.assertEqual(spotify_rule["clash_mode"], "SpotifyRelay")
        self.assertIn("spotify", spotify_rule["process_name"])
        self.assertTrue(all(rule["clash_mode"] == "SpotifyRelay" for rule in web_rules))
        self.assertEqual((transport_rule["process_path"], transport_rule["outbound"]), (["/opt/relay/transport"], "direct"))
        self.assertEqual(config["route"]["final"], "direct")
        self.assertEqual(config["outbounds"][-1]["password"], relay.config["inbounds"][0]["users"][0]["password"])
        self.assertNotIn("bootstrap", relay.config)
        self.assertNotIn("bootstrap_bypass", relay.config)

        bootstrap, process = Mock(), Mock()
        bootstrap.poll.return_value = process.poll.return_value = None
        with patch.object(relay, "reachable", side_effect=[True, False, False, False, True]) as reachable, patch.object(
            relay, "set_mode", return_value=True
        ) as set_mode, patch("freedom.subprocess.Popen", side_effect=[bootstrap, process]) as popen, patch("freedom.stop_child") as stop:
            def tick():
                relay.next_probe = 0
                relay.update("sing-box", Path("relay.json"), {})

            for _ in range(2):
                tick()
                popen.assert_not_called()
            tick()
            self.assertEqual([entry.args[0] for entry in popen.call_args_list], [
                ["/opt/relay/bootstrap"], ["sing-box", "run", "-c", "relay.json"],
            ])
            tick()
            set_mode.assert_not_called()
            tick()
            set_mode.assert_called_once_with("SpotifyRelay")
            self.assertTrue(relay.active)
            tick()
            self.assertTrue(relay.active)
            self.assertEqual(reachable.call_count, 5)
            bootstrap.poll.return_value = 1
            tick()
            self.assertFalse(relay.active)
            self.assertEqual(set_mode.call_args_list, [call("SpotifyRelay"), call("Rule")])
            self.assertEqual(stop.call_args_list, [call(process, timeout=8), call(bootstrap, timeout=8)])

    @patch("freedom.HTTPSConnection")
    def test_web_player_failure_can_start_the_relay(self, https):
        relay = freedom.SpotifyRelay({"outbounds": [{"type": "direct", "tag": "direct"}]})
        connection = https.return_value
        connection.getresponse.side_effect = [Mock(status=status) for status in (200, 404, 403, 200, 404)]
        self.assertFalse(relay.reachable("direct"))
        self.assertEqual(connection.set_tunnel.call_args.args, ("open.spotify.com", 443))
        self.assertTrue(relay.reachable("relay"))

    @patch("freedom.subprocess.Popen")
    def test_built_in_spotify_relay_starts_and_waits_until_healthy(self, popen):
        popen.return_value.poll.return_value = None
        relay = freedom.SpotifyRelay({"outbounds": [{"type": "direct", "tag": "direct"}], "ipv4_only": True}, built_in=True)
        config = freedom.sing_box_config(False, spotify_relay=relay)
        web = next(rule for rule in config["route"]["rules"] if rule.get("domain") == "open.spotify.com")
        self.assertEqual(web["override_address"], "open.spotify.com")
        self.assertNotIn("ip_version", web)
        with patch.object(relay, "reachable", side_effect=[False, True]) as reachable, \
                patch.object(relay, "set_mode", return_value=True) as set_mode:
            for _ in range(2):
                relay.next_probe = 0
                relay.update("sing-box", Path("relay.json"), {})
            popen.assert_called_once()
            reachable.assert_called_once_with("relay")
            set_mode.assert_not_called()
            relay.next_probe = 0
            relay.update("sing-box", Path("relay.json"), {})
            set_mode.assert_called_once_with("SpotifyRelay")

    @patch("freedom.stop_child")
    @patch("freedom.subprocess.Popen")
    def test_macos_does_not_install_routes_if_the_built_in_relay_exits(self, popen, stop):
        relay = freedom.SpotifyRelay({"outbounds": [{"type": "direct", "tag": "direct"}]}, built_in=True)
        relay_process = Mock()
        relay_process.poll.return_value = 1
        probe_process = popen.return_value
        probe_process.__enter__.return_value = probe_process
        probe_process.poll.return_value = None
        popen.side_effect = [relay_process, probe_process]
        with patch.object(freedom.sys, "platform", "darwin"), patch("freedom.signal"):
            config = freedom.sing_box_config(False, spotify_relay=relay)
            with self.assertRaisesRegex(RuntimeError, "macOS kept its original routes"):
                freedom.run_sing_box("sing-box", config, relay)
        configs = [Path(entry.args[0][-1]).name for entry in popen.call_args_list]
        self.assertEqual(configs, ["spotify-relay.json", "spotify-check.json"])
        self.assertEqual(stop.call_args_list, [call(probe_process), call(relay_process, timeout=8)])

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
        for mode in ("records", "packets"):
            with self.subTest(mode=mode):
                rules = freedom.sing_box_config(proxy_only=False, tls_mode=mode)["route"]["rules"]
                self.assertEqual(rules[:-1], [sniff, reject])

    def test_automatic_tls_retries_only_the_client_hello(self):
        hello = b"\x16\x03\x01\x00\x07\x01\x00\x00\x03abc"
        client_data = b"later client data"
        server_response = b"server response"
        for direct_fails in (False, True):
            with self.subTest(direct_fails=direct_fails):
                observed = []
                workers = []

                def connect_egress(_handler, _target, path, _timeout):
                    upstream, server = socket.socketpair()

                    def receive():
                        with server:
                            server.settimeout(5)
                            first = freedom.read_bytes(server, len(hello))
                            if direct_fails and path == "direct":
                                server.settimeout(0.05)
                                later = b""
                                with suppress(TimeoutError):
                                    later = server.recv(len(client_data))
                            else:
                                server.sendall(server_response)
                                later = freedom.read_bytes(server, len(client_data))
                                server.sendall(later)
                            observed.append((path, first, later))

                    worker = Thread(target=receive, daemon=True)
                    workers.append(worker)
                    worker.start()
                    return Mock(sock=upstream, close=upstream.close)

                with patch.object(freedom.TLSFallbackHandler, "connect_egress", connect_egress), \
                        freedom.adaptive_tls_listener() as (port, _, secret), \
                        closing(HTTPConnection("127.0.0.1", port, timeout=5)) as client:
                    auth = b64encode(f"freedom:{secret}".encode()).decode()
                    client.set_tunnel("198.51.100.2", 443, headers={"Proxy-Authorization": f"Basic {auth}"})
                    client.connect()
                    client.sock.sendall(hello + client_data)
                    expected = server_response + client_data
                    self.assertEqual(freedom.read_bytes(client.sock, len(expected)), expected)
                    for worker in workers:
                        worker.join(timeout=5)
                    expected_paths = [("direct", hello, b""), ("fragmented", hello, client_data)] if direct_fails \
                        else [("direct", hello, client_data)]
                    self.assertEqual(observed, expected_paths)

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
