"""Exercise the listener and its CONNECT sockets entirely on loopback."""

from base64 import b64encode
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from ipaddress import ip_address
import socket
from threading import Event
from time import monotonic, sleep
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import freedom


HELLO = b"\x16\x03\x01\x00\x07\x01\x00\x00\x03abc"


class HandshakeTests(unittest.TestCase):
    def setUp(self):
        self.history = freedom.RouteHistory()
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch("freedom.relay_address", lambda host, _: ip_address(host)))
        self.relay = SimpleNamespace(available=False, ipv4_only=False, starting_until=0)
        self.port, egress, self.secret = self.stack.enter_context(
            freedom.adaptive_tls_listener(self.relay, history=self.history))
        self.backend = self.stack.enter_context(socket.socket())
        self.backend.bind(("127.0.0.1", egress))
        self.backend.listen(64)
        self.backend.settimeout(2)

    def client(self, target, hello=HELLO):
        auth = b64encode(f"freedom:{self.secret}".encode()).decode()
        client = self.stack.enter_context(closing(HTTPConnection("127.0.0.1", self.port, timeout=1)))
        client.set_tunnel("192.0.2.1", target, headers={"Proxy-Authorization": f"Basic {auth}"})
        client.connect()
        client.sock.sendall(hello)
        return client

    def accept_direct(self, target, path="direct"):
        stream = self.stack.enter_context(self.backend.accept()[0])
        stream.settimeout(1)
        data = b""
        while not data.endswith(b"\r\n\r\n"):
            chunk = stream.recv(4096)
            self.assertTrue(chunk)
            data += chunk
        self.assertTrue(data.startswith(f"CONNECT 192.0.2.1:{target} ".encode()))
        self.assertIn(b"Basic " + b64encode(f"{path}:{self.secret}".encode()), data)
        return stream

    def read_hello(self, stream):
        stream.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
        with stream.makefile("rb") as reader:
            self.assertEqual(reader.read(len(HELLO)), HELLO)

    def answer(self, stream):
        self.read_hello(stream)
        stream.sendall(b"ok")

    def check_reply(self, client):
        with client.sock.makefile("rb") as reader:
            self.assertEqual(reader.read(2), b"ok")

    def check_fresh_connection(self, target=8443):
        client = self.client(target)
        self.answer(self.accept_direct(target))
        self.check_reply(client)
        return client

    def reset_paths(self, count):
        clients = [self.client(443) for _ in range(count)]
        for path in ("direct", "fragmented"):
            streams = [self.accept_direct(443, path) for _ in clients]
            for stream in streams:
                self.read_hello(stream)
                stream.close()
        return clients

    def parked_client(self):
        self.relay.starting_until = monotonic() + 5
        client, = self.reset_paths(1)
        with self.history.lock:
            self.assertTrue(self.history.lock.wait_for(lambda: self.history.events["relay_waits"], timeout=1))
        return client

    def test_relay_startup_keeps_the_first_client_after_both_paths_reset(self):
        self.relay.starting_until = monotonic() + 4
        clients = self.reset_paths(2)
        with self.history.lock:
            self.assertTrue(self.history.lock.wait_for(
                lambda: self.history.events["relay_waits"] == 2, timeout=1))
            self.assertFalse(self.history.handshake_load or self.history.active)
        clients[1].close()
        self.check_fresh_connection()
        with self.history.lock:
            self.assertTrue(self.history.lock.wait_for(lambda: self.history.handshakes == 1, timeout=1))
        self.relay.available = True
        self.answer(self.accept_direct(443, "relay"))
        self.check_reply(clients[0])
        self.close_pending(clients)

    def test_parked_client_uses_a_recovered_direct_path_before_relay_startup(self):
        client = self.parked_client()
        client.sock.sendall(b"early")
        fresh = self.check_fresh_connection(443)
        recovered = self.accept_direct(443)
        self.answer(recovered)
        self.check_reply(client)
        client.sock.sendall(b"next")
        with recovered.makefile("rb") as reader:
            self.assertEqual(reader.read(9), b"earlynext")
        self.close_pending([client, fresh])

    def test_route_change_retries_a_parked_handshake_over_direct(self):
        client = self.parked_client()
        with patch("freedom.existing_route_prefixes", return_value=[]):
            self.history.refresh()
        self.answer(self.accept_direct(443))
        self.check_reply(client)
        self.close_pending([client])

    def test_direct_recovery_can_win_while_the_relay_is_silent(self):
        self.relay.available = True
        client, = self.reset_paths(1)
        relay = self.accept_direct(443, "relay")
        self.read_hello(relay)
        fresh = self.check_fresh_connection(443)
        self.backend.settimeout(0.7)
        self.answer(self.accept_direct(443))
        self.check_reply(client)
        self.assertEqual(relay.recv(1), b"")
        self.close_pending([client, fresh])
        self.assertEqual(self.history.retry_count, 0)

    def test_failed_direct_recovery_can_still_use_the_starting_relay(self):
        client = self.parked_client()
        fresh = self.check_fresh_connection(443)
        self.accept_direct(443).close()
        with self.history.lock:
            self.assertTrue(self.history.lock.wait_for(lambda: self.history.events["relay_waits"] == 2, timeout=1))
            self.assertFalse(self.history.handshake_load)
        self.relay.available = True
        self.answer(self.accept_direct(443, "relay"))
        self.check_reply(client)
        self.close_pending([client, fresh])

    def test_silent_recovery_releases_its_slot_until_the_relay_is_ready(self):
        with patch("freedom.DIRECT_TLS_TIMEOUT", 0.4):
            client = self.parked_client()
            fresh = self.check_fresh_connection(443)
            self.read_hello(self.accept_direct(443))
            with self.history.lock:
                self.assertTrue(self.history.lock.wait_for(lambda: self.history.events["relay_waits"] == 2, timeout=2))
                self.assertFalse(self.history.handshake_load or self.history.active)
            self.relay.available = True
            self.answer(self.accept_direct(443, "relay"))
            self.check_reply(client)
            self.close_pending([client, fresh])

    def test_relay_burst_waits_for_retry_budget_after_resets(self):
        self.relay.available = True
        clients = self.reset_paths(6)
        first = [self.accept_direct(443, "relay") for _ in range(2)]
        with self.history.lock:
            self.assertTrue(self.history.lock.wait_for(
                lambda: self.history.events["recovery_waits"] == 4, timeout=1))
            self.assertEqual(len(self.history.retries), freedom.ENDPOINT_RETRY_LIMIT)
            self.assertEqual(self.history.retry_count, 2)
            self.assertEqual(sum(self.history.handshake_load.values()), 2)
        self.check_fresh_connection()
        for stream in first:
            self.answer(stream)
        for _ in range(4):
            self.answer(self.accept_direct(443, "relay"))
        for client in clients:
            self.check_reply(client)
        self.close_pending(clients)
        self.assertFalse(self.history.events["limited_retries"])

    def test_recent_resets_allow_earlier_relay_while_direct_can_still_win(self):
        self.relay.available = True
        self.history.capacity = 4
        endpoint = ip_address("192.0.2.1"), 443
        for path in ("direct", "fragmented"):
            self.history.failures[endpoint, path] = (1, monotonic() - 2, 0, None)
        busy = self.history.admit(endpoint, "relay", 0)
        with patch("freedom.SILENT_TLS_FALLBACK_DELAY", 0.05):
            client = self.client(443)
            direct = self.accept_direct(443)
            self.accept_direct(443, "fragmented")
            with self.history.lock:
                self.assertTrue(self.history.lock.wait_for(
                    lambda: self.history.events["limited_retries"], timeout=2.5))
            self.history.finish(busy, True)
            self.backend.settimeout(3.5)
            self.accept_direct(443, "relay")
            self.answer(direct)
            self.check_reply(client)
        self.assertNotIn((endpoint, "direct"), self.history.failures)

    def test_relay_startup_deadline_releases_parked_clients(self):
        self.relay.starting_until = monotonic() + 0.4
        clients = self.reset_paths(1)
        self.assertEqual(clients[0].sock.recv(1), b"")
        self.close_pending(clients)
        self.assertEqual(self.history.events["relay_waits"], 1)
        self.assertFalse(self.history.handshake_load or self.history.active)

    def test_short_client_waits_advance_backups_without_penalizing_direct(self):
        self.relay.available = True
        endpoint = ip_address("192.0.2.1"), 443
        # The first two clients give up before the usual fallback delay.
        for attempt in range(2):
            client = self.client(443)
            first = self.accept_direct(443)
            first.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
            with first.makefile("rb") as reader:
                self.assertEqual(reader.read(len(HELLO)), HELLO)
            if attempt:
                self.backend.settimeout(0.7)
                self.accept_direct(443, "fragmented")
            sleep(0.3)
            self.close_pending([client])
            self.assertFalse(self.history.failures)
            self.check_fresh_connection()

        client = self.client(443)
        direct = self.accept_direct(443)
        self.accept_direct(443, "fragmented")
        self.accept_direct(443, "relay")
        self.answer(direct)
        self.check_reply(client)
        self.close_pending([client])
        self.assertNotIn(endpoint, self.history.short_waits)
        self.assertEqual(self.history.events["short_client_waits"], 2)
        self.assertFalse(self.history.retry_count)

    def test_short_waits_expire_and_do_not_follow_a_route_change(self):
        endpoint = ip_address("192.0.2.1"), 443
        with patch("freedom.monotonic", return_value=10):
            self.history.note_short_wait(endpoint, 0, 9.95, False)
            self.history.note_short_wait(endpoint, 0, 5, False)
            self.history.note_short_wait(endpoint, 0, 10 - freedom.DIRECT_TLS_TIMEOUT - 1, True)
            self.assertFalse(self.history.short_waits)
            for port in range(513):
                self.history.note_short_wait((endpoint[0], port + 1), 0, 9.4, True)
        self.assertEqual(len(self.history.short_waits), 512)
        self.assertNotIn((endpoint[0], 1), self.history.short_waits)
        self.assertEqual(self.history.short_waits[endpoint][0], 30)
        with patch("freedom.existing_route_prefixes", return_value=[]):
            self.history.refresh()
        self.history.note_short_wait(endpoint, 0, monotonic() - 0.5, True)
        self.assertFalse(self.history.short_waits)

    def test_silent_retry_uses_client_deadline_until_direct_recovers(self):
        endpoint = ip_address("192.0.2.1"), 443
        self.relay.available = True
        self.history.note_short_wait(endpoint, 0, monotonic() - 5, True)
        self.history.note_short_wait(endpoint, 0, monotonic() - 8, True)
        self.assertLess(self.history.short_waits[endpoint][1], 1)
        self.assertFalse(self.history.failures)
        started = monotonic()
        client = self.client(443)
        direct = self.accept_direct(443)
        self.accept_direct(443, "fragmented")
        self.accept_direct(443, "relay")
        self.answer(direct)
        self.check_reply(client)
        self.close_pending([client])
        # An overlapping client that gives up late must not undo the recovery.
        self.history.note_short_wait(endpoint, 0, started, True)
        self.assertFalse(self.history.short_waits or self.history.failures)

    def test_partial_tls_reply_does_not_teach_a_short_client_wait(self):
        client = self.client(443)
        first = self.accept_direct(443)
        first.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
        with first.makefile("rb") as reader:
            self.assertEqual(reader.read(len(HELLO)), HELLO)
        first.sendall(b"\x16\x03")
        sleep(0.3)
        self.close_pending([client])
        self.assertFalse(self.history.short_waits or self.history.failures)

    def recovering_clients(self, counts, leads=None):
        clients = []
        for port, count in enumerate(counts, 440):
            for path in ("direct", "fragmented"):
                key = (ip_address("192.0.2.1"), port), path
                self.history.failures[key] = (2, monotonic() + 30, 0, None)
            clients.append(self.client(port))
            stream = self.accept_direct(port)
            if leads is not None:
                leads.append(stream)
            clients.extend(self.client(port) for _ in range(count - 1))
        self.assertEqual(self.history.handshakes, sum(counts))
        return clients

    def close_pending(self, clients):
        for client in reversed(clients):
            client.close()
        with self.history.lock:
            self.assertTrue(self.history.lock.wait_for(
                lambda: not self.history.handshakes and not self.history.dialing, timeout=2))
        self.assertFalse(self.history.active or self.history.probes)
        self.assertFalse(self.history.handshake_load)
        self.assertFalse(self.history.events["busy_workers"])

    def check_recovery(self, *counts):
        clients = self.recovering_clients(counts)
        self.check_fresh_connection()
        self.assertGreaterEqual(self.history.handshakes, len(clients))
        self.assertEqual(self.history.events["early_probes"], len(counts))
        self.close_pending(clients)

    def test_two_recovering_destinations_leave_room_for_new_connections(self):
        self.check_recovery(24, 24)

    def test_three_recovering_destinations_leave_room_for_new_connections(self):
        self.check_recovery(16, 16, 16)

    def test_recovery_waiters_release_slots_for_healthy_connections(self):
        for capacity in (4, 8, 24, 48):
            with self.subTest(capacity=capacity):
                self.history.capacity = capacity
                self.history.events.clear()
                counts = [2] if capacity == 4 else [capacity // 4] * 3
                counts += [1] * (capacity - sum(counts))
                clients = self.recovering_clients(counts)
                with self.history.lock:
                    self.assertTrue(self.history.lock.wait_for(
                        lambda: self.history.events["recovery_waits"] == capacity - len(counts), timeout=1))
                    self.assertEqual(sum(self.history.handshake_load.values()), len(counts))
                    self.assertEqual(self.history.direct_workers(), len(counts))
                self.check_fresh_connection()
                self.assertEqual(len(self.history.probes), len(counts))
                self.close_pending(clients)

    def test_recovery_checks_leave_the_last_quarter_for_healthy_connections(self):
        for capacity in (4, 8, 24, 48):
            with self.subTest(capacity=capacity):
                self.history.capacity = capacity
                spare = capacity // 4
                clients = self.recovering_clients([1] * (capacity - spare))
                key = (ip_address("192.0.2.1"), 600), "direct"
                self.history.failures[key] = (2, monotonic() - 1, 0, None)
                extra = self.client(600)
                healthy, streams = [], []
                for port in range(700, 700 + spare):
                    healthy.append(self.client(port))
                    streams.append(self.accept_direct(port))
                self.assertEqual(self.history.direct_workers(), capacity)
                self.assertNotIn(key, self.history.probes)
                for stream, client in zip(streams, healthy):
                    self.answer(stream)
                    self.check_reply(client)
                clients[0].close()
                self.answer(self.accept_direct(600))
                self.check_reply(extra)
                self.close_pending(clients)

    def test_recovery_wait_resumes_only_when_a_slot_is_free(self):
        self.history.capacity = 8
        leads = []
        clients = self.recovering_clients([2], leads)
        with self.history.lock:
            self.assertTrue(self.history.lock.wait_for(
                lambda: self.history.events["recovery_waits"] == 1, timeout=1))
        for port in range(500, 504):
            clients.append(self.client(port))
            self.accept_direct(port)
        with self.history.lock:
            self.history.capacity = 4
        self.answer(leads[0])
        self.check_reply(clients[0])
        with self.history.lock:
            self.assertTrue(self.history.lock.wait_for(lambda: self.history.handshakes == 5, timeout=1))
            self.assertEqual(sum(self.history.handshake_load.values()), 4)
        clients[2].close()
        self.answer(self.accept_direct(440))
        self.check_reply(clients[1])
        self.close_pending(clients)
        self.assertGreater(self.history.events["max_recovery_ms"], 0)
        self.assertGreaterEqual(self.history.events["max_queue_ms"], self.history.events["max_recovery_ms"])

    def test_cancelled_wait_preserves_the_active_recovery_slot(self):
        clients = self.recovering_clients([2])
        with self.history.lock:
            self.assertTrue(self.history.lock.wait_for(
                lambda: self.history.events["recovery_waits"] == 1, timeout=1))
        clients[1].close()
        with self.history.lock:
            self.assertTrue(self.history.lock.wait_for(lambda: self.history.handshakes == 1, timeout=1))
            self.assertEqual(sum(self.history.handshake_load.values()), 1)
            self.assertIn("max_recovery_ms", self.history.events)
            self.assertEqual(len(self.history.probes), 1)
        self.close_pending(clients)

    def test_saturated_recovery_queues_leave_intake_during_a_capacity_drop(self):
        clients = self.recovering_clients([36] * 4)
        with self.assertRaisesRegex(OSError, "503"):
            self.client(440)
        self.apply_pressure()
        self.assertEqual(self.history.capacity, 24)
        self.check_fresh_connection()
        self.assertEqual(self.history.events["queue_overflows"], 1)
        self.assertFalse(self.history.events["accept_waits"])
        self.close_pending(clients)

    def test_healthy_burst_runs_in_parallel_during_recovery(self):
        slow = self.recovering_clients([36])
        clients = [self.client(8443) for _ in range(12)]
        # All twelve CONNECTs must reach the backend before we answer any.
        streams = [self.accept_direct(8443) for _ in clients]
        # Expired recovery waiters would otherwise make a serial listener pass.
        self.assertEqual(self.history.handshakes, len(slow) + len(clients))
        for stream in streams:
            self.answer(stream)
        for client in clients:
            self.check_reply(client)
        self.assertEqual(self.history.events["early_probes"], 1)
        self.close_pending(slow)

    def test_fresh_destination_before_the_old_queue_limit(self):
        self.check_recovery(95)

    def test_full_queue_does_not_block_a_fresh_destination(self):
        self.check_recovery(96)

    def test_two_busy_queues_do_not_block_a_fresh_destination(self):
        self.check_recovery(48, 48)

    def test_incomplete_hellos_leave_room_for_a_fresh_connection(self):
        clients = [self.client(port, HELLO[:size]) for port, size in enumerate((2, 1, 7) * 16, 400)]
        self.check_fresh_connection()
        self.apply_pressure()
        self.assertEqual(self.history.capacity, 24)
        self.check_fresh_connection()
        clients[0].sock.sendall(HELLO[2:])
        self.answer(self.accept_direct(400))
        self.check_reply(clients[0])
        self.close_pending(clients)
        self.assertFalse(self.history.failures)
        self.check_fresh_connection()

    def apply_pressure(self, samples=7):
        capacities = []
        with patch("freedom.process_time", return_value=0.95), \
                patch("freedom.available_memory", return_value=None), \
                patch("freedom.spare_descriptors", return_value=None), \
                patch("freedom.tcp_counters", return_value=None):
            for _ in range(samples):
                self.history.cpu_sample = monotonic() - 1, 0
                self.history.sample_load()
                capacities.append(self.history.capacity)
        return capacities

    def test_sustained_load_preserves_a_slot_while_capacity_decreases(self):
        clients = []
        for _ in range(24):
            clients.append(self.client(443))
            self.accept_direct(443)
        self.assertEqual(self.apply_pressure(), [44, 40, 36, 32, 28, 25, 25])
        self.check_fresh_connection()
        self.close_pending(clients)
        self.assertEqual(self.apply_pressure(1), [24])

    def test_burst_during_capacity_drop_with_a_full_queue(self):
        clients = self.recovering_clients([96])
        self.apply_pressure()
        self.assertEqual(self.history.capacity, 24)
        for port in range(500, 512):
            clients.append(self.client(port))
            self.accept_direct(port)
        self.assertEqual(self.history.handshakes, len(clients))
        self.close_pending(clients)

    def test_full_pool_classifies_new_connection_before_a_slot_opens(self):
        self.history.capacity = 4
        clients = []
        for port in range(400, 404):
            clients.append(self.client(port))
            self.accept_direct(port)

        queued = Event()
        wait = self.history.wait_for_client

        def observe(*args):
            queued.set()
            return wait(*args)

        with patch.object(self.history, "wait_for_client", side_effect=observe):
            fresh = self.client(8443)
            self.assertTrue(queued.wait(1))
            self.assertEqual(sum(self.history.dialing.values()), 4)
            clients[0].close()
            self.answer(self.accept_direct(8443))
            self.check_reply(fresh)
        self.close_pending(clients)

    def test_small_pool_does_not_serialize_a_usable_path_behind_one_probe(self):
        self.history.capacity = 4
        key = (ip_address("192.0.2.1"), 443), "direct"
        self.history.failures[key] = (2, monotonic() - 1, 0, None)
        lead = self.client(443)
        self.accept_direct(443)
        self.assertIn(key, self.history.probes)
        client = self.client(443)
        self.answer(self.accept_direct(443, "fragmented"))
        self.check_reply(client)
        self.assertIn(key, self.history.probes)
        self.check_fresh_connection()
        self.close_pending([lead])

    def test_reduced_capacity_absorbs_short_bursts_without_503(self):
        for capacity in (4, 8, 24):
            with self.subTest(capacity=capacity):
                self.history.capacity = capacity
                self.check_recovery(2 * capacity + 1)
                self.history.events.clear()

    def test_queue_limits_reject_only_excess_waiters(self):
        self.history.capacity = 8
        # One check and one recovery waiter per peer. Hit the peer limit and the shared limit.
        for counts, port in (([24], 440), ([16, 12], 441)):
            clients = self.recovering_clients(counts)
            with self.assertRaisesRegex(OSError, "503"):
                self.client(port)
            self.check_fresh_connection()
            self.close_pending(clients)
        self.assertEqual(self.history.events["queue_overflows"], 2)

    def test_queue_wait_timeout_is_reported_separately_from_overflow(self):
        self.history.capacity = 4
        clients = self.recovering_clients([2])
        with patch.object(freedom.TLSFallbackHandler, "timeout", 0.2):
            pending = self.client(440)
            self.assertEqual(pending.sock.recv(1), b"")
        self.close_pending(clients)
        self.assertEqual(self.history.events["queue_timeouts"], 1)
        self.assertGreater(self.history.events["max_queue_ms"], 0)
        self.assertFalse(self.history.events["queue_overflows"])

    def test_borrowers_leave_capacity_for_new_destinations(self):
        clients = []
        for port in [443] * 36 + [444] * 9:
            clients.append(self.client(port))
            self.accept_direct(port)
        queued = self.client(444)
        for port in (445, 446, 447):
            clients.append(self.client(port))
            self.accept_direct(port)
        self.assertEqual(sum(self.history.dialing.values()), self.history.capacity)
        for client in clients[-4:]:
            client.close()
        self.answer(self.accept_direct(444))
        self.check_reply(queued)
        for client in clients:
            client.close()

    def test_reduced_capacity_lends_idle_slots_and_prefers_the_less_busy_queue(self):
        self.history.capacity = 8
        clients = []
        for port in (443, 443, 443, 443, 444, 444):
            clients.append(self.client(port))
            self.accept_direct(port)

        queued = Event()
        wait = self.history.wait_for_client

        def observe(*args):
            if waiting.call_count == 2:
                queued.set()
            return wait(*args)

        with patch.object(self.history, "wait_for_client", side_effect=observe) as waiting:
            clients.extend([self.client(443), self.client(444)])
            self.assertTrue(queued.wait(1))
            # Both spare slots remain available to new destinations.
            for port in (445, 446):
                clients.append(self.client(port))
                self.accept_direct(port)
            for client in clients[-2:]:
                client.close()
            clients[0].close()
            self.accept_direct(444)
            clients[1].close()
            self.accept_direct(443)
        for client in clients:
            client.close()

    def test_abandoned_connects_close_before_backend_responds(self):
        clients, pending = [], []
        for port in range(400, 448):
            clients.append(self.client(port))
            pending.append(self.accept_direct(port))
        for client in clients[::2]:
            client.sock.sendall(b"early data")
        for client in clients:
            client.close()
        with self.history.lock:
            self.assertTrue(self.history.lock.wait_for(
                lambda: not self.history.handshakes and not self.history.dialing, timeout=1))
        for stream in pending:
            self.assertEqual(stream.recv(1), b"")
        self.assertFalse(self.history.active or self.history.failures)
        self.check_fresh_connection()
        self.assertFalse(self.history.events["busy_workers"])

    def test_early_data_only_reaches_the_selected_stream_once(self):
        client = self.client(443)
        stream = self.accept_direct(443)
        data = bytes(range(256)) * 300
        client.sock.sendall(data)
        stream.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
        with stream.makefile("rb") as reader:
            self.assertEqual(reader.read(len(HELLO)), HELLO)
            stream.sendall(b"ok")
            with client.sock.makefile("rb") as reply:
                self.assertEqual(reply.read(2), b"ok")
            client.sock.shutdown(socket.SHUT_WR)
            self.assertEqual(reader.read(), data)

    def test_cancel_during_partial_reply_when_shutdown_does_not_wake_read(self):
        with patch.object(freedom.EgressSocket, "shutdown", return_value=None):
            client = self.client(443)
            stream = self.accept_direct(443)
            stream.sendall(b"HTTP/1.1 20")
            client.close()
            with self.history.lock:
                self.assertTrue(self.history.lock.wait_for(
                    lambda: not self.history.handshakes and not self.history.dialing, timeout=1))
            self.assertEqual(stream.recv(1), b"")
        self.assertFalse(self.history.active or self.history.failures)
