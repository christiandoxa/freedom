"""Linux-only, isolated dual-stack soak. Run via unshare --net, never on the host network."""

from base64 import b64encode
from contextlib import ExitStack, suppress
import hashlib
from http.client import HTTPResponse
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import signal
import socket
from socketserver import BaseRequestHandler, ThreadingTCPServer
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic, sleep

from proxy_smoke import SCRIPT, tls_contexts
from tun_smoke import APP

# These addresses exist only on the far end of the isolated virtual link.
TARGETS = ("8.8.8.8", "2001:4860::8")
TUN = ("198.18.0.1", "fdfe:dcba:9876::1")
PORT = 8443
PAYLOAD = b"echo" * 1024
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def ip(*args):
    subprocess.run(["ip", *args], check=True, timeout=5)


def check_network(*expected):
    if os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net"):
        raise RuntimeError("Use a new, isolated network namespace.")
    # Some kernels create down, unnumbered tunnel devices even in a new namespace.
    interfaces = json.loads(subprocess.check_output(["ip", "-j", "address", "show"], timeout=5))
    configured = {row["ifname"] for row in interfaces
                  if "UP" in row["flags"] or row.get("addr_info") or row["ifname"] == "lo"}
    if configured != {"lo", *expected}:
        raise RuntimeError("Unexpected network interface in the test namespace.")


def isolated():
    check_network()
    ip("link", "set", "lo", "up")


def configure(interface, suffix):
    ip("addr", "add", f"192.0.2.{suffix}/24", "dev", interface)
    ip("-6", "addr", "add", f"fd01::{suffix}/64", "dev", interface, "nodad")
    ip("link", "set", interface, "up")


class Echo(BaseRequestHandler):
    def handle(self):
        with suppress(OSError), self.server.context.wrap_socket(self.request, server_side=True) as stream:
            while data := stream.recv(16384):
                if data == b"close":
                    break
                stream.sendall(data)


def accept_key(key):
    return b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()


class Live(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        self.request = self.server.context.wrap_socket(self.request, server_side=True)
        super().setup()

    def do_GET(self):
        self.close_connection = True
        with suppress(OSError):
            if self.path == "/stream":
                self.send_response_only(200)
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                started = monotonic()
                number = 0
                while True:
                    self.wfile.write(b"1000\r\n" + number.to_bytes(8, "big") + PAYLOAD[8:] + b"\r\n")
                    number += 1
                    # Catch up after backpressure instead of delaying every later sample.
                    sleep(max(0, started + number - monotonic()))
            assert self.path == "/chat" and self.headers["Upgrade"] == "websocket"
            self.send_response_only(101)
            self.send_header("Connection", "Upgrade")
            self.send_header("Upgrade", "websocket")
            self.send_header("Sec-WebSocket-Accept", accept_key(self.headers["Sec-WebSocket-Key"]))
            self.end_headers()
            # The fixture only exchanges short, complete binary frames.
            while header := self.rfile.read(2):
                assert header[0] == 0x82 and 128 <= header[1] < 254
                mask = self.rfile.read(4)
                body = self.rfile.read(header[1] - 128)
                self.wfile.write(bytes((0x82, len(body))) + masked(body, mask))

    def finish(self):
        with self.connection:
            super().finish()


def masked(data, mask):
    return bytes(value ^ mask[i % 4] for i, value in enumerate(data))


def chat_roundtrip(stream):
    message, mask = os.urandom(64), os.urandom(4)
    stream.sendall(b"\x82\xc0" + mask + masked(message, mask))
    with stream.makefile("rb") as reader:
        assert reader.read(66) == b"\x82\x40" + message


def live_sessions(stack, tls):
    chat, media = [stack.enter_context(connect(tls, address, port=PORT + 1)) for address in TARGETS]
    assert [s.getsockname()[0] for s in (chat, media)] == list(TUN)
    key = b64encode(os.urandom(16)).decode()
    chat.sendall(("GET /chat HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                  f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n").encode())
    with HTTPResponse(chat) as upgrade:
        upgrade.begin()
        assert upgrade.status == 101 and upgrade.getheader("Sec-WebSocket-Accept") == accept_key(key)
    media.sendall(b"GET /stream HTTP/1.1\r\nHost: localhost\r\n\r\n")
    response = stack.enter_context(HTTPResponse(media))
    response.begin()
    assert response.status == 200 and response.chunked
    return chat, response


def serve(directory):
    isolated()
    print("ready", flush=True)
    if not sys.stdin.readline():
        return
    configure("origin0", 1)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(Path(directory) / "origin.pem", Path(directory) / "origin-key.pem")
    with ExitStack() as stack:
        for address in TARGETS:
            ipv6 = ":" in address
            ip("addr", "add", address + ("/128" if ipv6 else "/32"), "dev", "lo")
            class Server(ThreadingTCPServer):
                address_family = socket.AF_INET6 if ipv6 else socket.AF_INET
                daemon_threads = True
            for port, handler in ((PORT, Echo), (PORT + 1, Live)):
                server = stack.enter_context(Server((address, port), handler))
                server.context = context
                Thread(target=server.serve_forever, daemon=True).start()
        print("listening", flush=True)
        sys.stdin.read()


def run_freedom():
    check_network("client0")
    paths = set()
    routes = APP["existing_route_prefixes"](paths)
    assert routes is not None
    history = APP["RouteHistory"](paths)
    with APP["adaptive_tls_listener"](system_routes=routes, history=history) as listener:
        config = APP["sing_box_config"](False, "auto", routes, adaptive_tls=listener)
        return APP["run_sing_box"](os.environ["FREEDOM_TEST_BACKEND"], config, history=history)


def exchange(stream):
    stream.sendall(PAYLOAD)
    result = bytearray()
    while len(result) < len(PAYLOAD):
        part = stream.recv(len(PAYLOAD) - len(result))
        if not part:
            raise EOFError("Unexpected close")
        result.extend(part)
    assert result == PAYLOAD


def connect(context, address, uid=65534, *, port=PORT, timeout=6):
    # Let Linux attribute the client socket to an ordinary, unprivileged user.
    os.seteuid(uid)
    try:
        raw = socket.create_connection((address, port), timeout=timeout)
    finally:
        os.seteuid(0)
    with raw:
        return context.wrap_socket(raw, server_hostname="localhost")


def resources(pid):
    proc = Path(f"/proc/{pid}")
    rss = next(int(line.split()[1]) for line in (proc / "status").read_text().splitlines() if line.startswith("VmRSS:"))
    sockets = 0
    for fd in (proc / "fd").iterdir():
        try:
            sockets += os.readlink(fd).startswith("socket:")
        except FileNotFoundError:
            pass
    return {"rss_kib": rss, "sockets": sockets}


def report(start, pid, stats):
    children = Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
    backend = next(child for child in children if (Path("/proc") / child / "comm").read_text().strip() == "sing-box")
    print(json.dumps(dict(elapsed=round(monotonic() - start, 2), freedom=resources(pid),
                          backend=resources(backend), **stats)), flush=True)


def rules():
    return [subprocess.check_output(["ip", family, "-j", "rule", "show"]) for family in ("-4", "-6")]


def learned():
    return [rule for table in rules() for rule in json.loads(table)
            if rule.get("priority") == APP["LINUX_PRESERVE_PRIORITY"] and rule.get("uid_start") == 65534
            and rule.get("dport") == PORT]


def tunnel_ready():
    # A source guard references the routing table before the backend installs its routes.
    for address, source in zip(TARGETS, TUN):
        lookup = subprocess.run(["ip", "-j", "route", "get", address, "uid", "65534", "ipproto", "tcp",
                                 "dport", str(PORT)], capture_output=True, timeout=3)
        if lookup.returncode or not any(row.get("prefsrc") == source for row in json.loads(lookup.stdout)):
            return False
    return True


def impair_link(tls, stream, chat, outage):
    # Only the test veth in the private namespace receives a queue discipline.
    def netem(handle, *args):
        subprocess.run(["tc", "qdisc", "replace", "dev", "client0", "root", "handle", handle, "netem", *args],
                       check=True, timeout=5)

    def counters():
        queues = json.loads(subprocess.check_output(["tc", "-j", "-s", "qdisc", "show", "dev", "client0"]))
        return next(q for q in queues if q["kind"] == "netem")

    netem("1:", "delay", "80ms")
    try:
        start = monotonic()
        exchange(stream)
        delay = monotonic() - start
        assert delay >= 0.07
        netem("2:", "loss", "8%")
        for _ in range(12):
            for _ in range(12):
                exchange(stream)
            dropped = counters()["drops"]
            if dropped:
                break
        assert dropped > 0
        netem("3:", "loss", "100%")
        subprocess.run(["tc", "qdisc", "add", "dev", "client0", "clsact"], check=True, timeout=5)
        subprocess.run(["tc", "filter", "add", "dev", "client0", "ingress", "matchall", "action", "drop"],
                       check=True, timeout=5)
        before = counters()
        stream.sendall(PAYLOAD)
        start = monotonic()
        try:
            with connect(tls, TARGETS[0], 65533, timeout=1):
                raise AssertionError("A new handshake succeeded during the outage")
        except OSError:
            pass
        sleep(max(0, outage - (monotonic() - start)))
        after = counters()
        assert after["drops"] > before["drops"] and after["packets"] == before["packets"]
        ingress = json.loads(subprocess.check_output(["tc", "-s", "-j", "filter", "show", "dev", "client0",
                                                      "ingress"], timeout=5))
        incoming = sum(entry.get("options", {}).get("rule_hit", 0) for entry in ingress)
        assert incoming, "No incoming traffic tested during the outage"
    finally:
        subprocess.run(["tc", "qdisc", "del", "dev", "client0", "clsact"], check=False, timeout=5,
                       stderr=subprocess.DEVNULL)
        subprocess.run(["tc", "qdisc", "del", "dev", "client0", "root"], check=True, timeout=5)
    start = monotonic()
    with connect(tls, TARGETS[0], 65533) as replacement:
        exchange(replacement)
    recovery = monotonic() - start
    assert recovery < 3
    # The original TCP stream can still be waiting on a retransmission timer.
    timeout = stream.gettimeout()
    stream.settimeout(max(timeout, 2 * outage))
    with stream.makefile("rb") as reader:
        assert reader.read(len(PAYLOAD)) == PAYLOAD
    stream.settimeout(timeout)
    existing = monotonic() - start
    chat_roundtrip(chat)
    print(json.dumps(dict(delayed_ms=round(delay * 1000), dropped=dropped, outage_seconds=outage,
                          incoming_drops=incoming, outgoing_drops=after["drops"] - before["drops"],
                          existing_reply_ms=round(existing * 1000, 2),
                          new_connection_ms=round(recovery * 1000, 2), outage_recovered=True)), flush=True)


def main(duration, faults=False):
    isolated()
    print(json.dumps({"duration": duration, "sha256": hashlib.sha256(SCRIPT.read_bytes()).hexdigest()}), flush=True)
    with TemporaryDirectory() as directory, ExitStack() as stack:
        _, tls = tls_contexts(directory, days=7)
        command = [sys.executable, "-B", str(Path(__file__).resolve())]
        server = stack.enter_context(subprocess.Popen(["unshare", "--net", *command, "serve", directory],
                                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True))
        stack.callback(server.terminate)
        assert server.stdout.readline().strip() == "ready"
        ip("link", "add", "client0", "type", "veth", "peer", "name", "origin0", "netns", str(server.pid))
        configure("client0", 2)
        server.stdin.write("start\n")
        server.stdin.flush()
        assert server.stdout.readline().strip() == "listening"
        for family, gateway in (("-4", "192.0.2.1"), ("-6", "fd01::1")):
            ip(family, "route", "add", "default", "via", gateway, "dev", "client0")
        before = rules()
        worker = stack.enter_context(subprocess.Popen([*command, "freedom"], start_new_session=True))
        stack.callback(worker.terminate)
        until = monotonic() + 15
        while not tunnel_ready():
            assert worker.poll() is None and monotonic() < until, "TUN unavailable"
            sleep(0.2)
        with ExitStack() as active:
            streams = [active.enter_context(connect(tls, address)) for address in TARGETS]
            assert [s.getsockname()[0] for s in streams] == list(TUN)
            chat, media = live_sessions(active, tls)
            start = monotonic()
            last_chat = start
            stats = dict(rounds=0, native=0, tunnel=0, scoped=0, reconnects=0, changes=0,
                         max_connect_ms=0, websocket=0, max_chat_gap_s=0, chunks=0)
            interval = 5
            change_every = 1800 if duration >= 3600 else min(120, max(20, duration // 5))
            next_sample = start
            while True:
                for stream in streams:
                    exchange(stream)
                elapsed = monotonic() - start
                # Leave the chat idle longer than the route lifetime during extended runs.
                if duration < 240 or not 5 < elapsed % 300 < 185 or elapsed >= duration:
                    chat_roundtrip(chat)
                    stats["websocket"] += 1
                    stats["max_chat_gap_s"] = max(stats["max_chat_gap_s"], round(monotonic() - last_chat, 1))
                    last_chat = monotonic()
                while stats["chunks"] <= int(elapsed):
                    assert media.read(4096) == stats["chunks"].to_bytes(8, "big") + PAYLOAD[8:]
                    stats["chunks"] += 1
                if elapsed >= duration:
                    break
                if elapsed >= (stats["changes"] + 1) * change_every:
                    assert len(learned()) == 2, "Expected learned routes for both address families"
                    action = "add" if stats["changes"] % 2 == 0 else "del"
                    ip("route", action, "203.0.113.0/24", "dev", "client0")
                    stats["changes"] += 1
                    # The old connections stay open, but need new traffic to earn a new rule.
                    until = monotonic() + 12
                    while learned():
                        assert monotonic() < until, "Old network rules remained active"
                        sleep(0.25)
                for address in TARGETS:
                    with connect(tls, address, 65533) as other:
                        assert other.getsockname()[0] in TUN, "Another user inherited the learned path"
                        exchange(other)
                        stats["scoped"] += 1
                    begin = monotonic()
                    with connect(tls, address) as stream:
                        exchange(stream)
                        latency = round((monotonic() - begin) * 1000, 2)
                        stats["max_connect_ms"] = max(stats["max_connect_ms"], latency)
                        stats["tunnel" if stream.getsockname()[0] in TUN else "native"] += 1
                        if stats["rounds"] % 12 == 0:
                            stream.sendall(b"close")
                            assert stream.recv(1) == b""
                            with connect(tls, address) as replacement:
                                exchange(replacement)
                                stats["reconnects"] += 1
                stats["rounds"] += 1
                if faults and stats["rounds"] == 1:
                    impair_link(tls, streams[0], chat, APP["RESPONSE_CHECK_DELAY"] + 3 if duration >= 600 else 2)
                if monotonic() >= next_sample or duration < 120:
                    report(start, worker.pid, stats)
                    next_sample = monotonic() + 60
                sleep(max(0, min(interval, duration - (monotonic() - start))))
            report(start, worker.pid, stats)
        worker.send_signal(signal.SIGINT)
        assert worker.wait(timeout=15) == 0 and before == rules(), "Policy was not restored"
        assert stats["native"] and stats["reconnects"] and stats["scoped"] == stats["rounds"] * 2
        assert stats["tunnel"] >= 2 * (1 + stats["changes"])
        assert stats["chunks"] >= duration and stats["websocket"] >= 2
        if duration >= 240:
            assert stats["max_chat_gap_s"] >= 180
        print(json.dumps({"completed": True, "routes_restored": True, **stats}), flush=True)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run the test with assertions enabled.")
    if sys.argv[1:2] == ["serve"]:
        serve(sys.argv[2])
    elif sys.argv[1:2] == ["freedom"]:
        raise SystemExit(run_freedom())
    else:
        main(int(sys.argv[1]) if len(sys.argv) > 1 else 86400, "--faults" in sys.argv[2:])
