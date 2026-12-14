from contextlib import contextmanager
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic, sleep


SCRIPT = Path(__file__).resolve().parents[1] / "freedom.py"
ADDRESS = ("127.0.0.1", 18443)
BODY = b"response from the origin\n"


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        body = self.server.response_body
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def wait_for_listener(process):
    deadline = monotonic() + 10
    while process.poll() is None and monotonic() < deadline:
        try:
            with socket.create_connection(ADDRESS, timeout=0.2):
                return
        except OSError:
            sleep(0.1)
    raise AssertionError("Freedom did not open its HTTP proxy.")


def verify_request(origin_port, tls=None):
    if tls is None:
        connection = http.client.HTTPConnection(*ADDRESS, timeout=5)
        path = f"http://127.0.0.1:{origin_port}/check"
    else:
        connection = http.client.HTTPSConnection(*ADDRESS, timeout=5, context=tls)
        connection.set_tunnel("127.0.0.1", origin_port)
        path = "/check"
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        assert response.status == 200, response.status
        assert response.read() == BODY
    finally:
        connection.close()


def tls_contexts(directory, days=1):
    certificate = Path(directory) / "origin.pem"
    key = Path(directory) / "origin-key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", str(days),
         "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
         "-keyout", str(key), "-out", str(certificate)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(certificate, key)
    return server, ssl.create_default_context(cafile=certificate)


@contextmanager
def serve_origin(tls=None, body=BODY):
    with ThreadingHTTPServer(("127.0.0.1", 0), Origin) as origin:
        origin.response_body = body
        if tls is not None:
            origin.socket = tls.wrap_socket(origin.socket, server_side=True)
        server = Thread(target=origin.serve_forever, daemon=True)
        server.start()
        try:
            yield origin.server_port
        finally:
            origin.shutdown()
            server.join()


def main():
    executable = os.environ.get("FREEDOM_TEST_EXECUTABLE")
    command = [str(Path(executable).resolve())] if executable else [sys.executable, str(SCRIPT)]
    with TemporaryDirectory() as directory:
        server_tls, client_tls = tls_contexts(directory)
        with serve_origin() as http_port, serve_origin(server_tls) as https_port:
            proxy = subprocess.Popen([*command, "--proxy-only"])
            try:
                wait_for_listener(proxy)
                verify_request(http_port)
                verify_request(https_port, tls=client_tls)
                print("HTTP and HTTPS proxy requests passed.")
            finally:
                if proxy.poll() is None:
                    if sys.platform == "win32":
                        subprocess.run(["taskkill.exe", "/F", "/T", "/PID", str(proxy.pid)], check=True)
                    else:
                        proxy.terminate()
                    proxy.wait(timeout=5)

    with socket.socket() as probe:
        probe.settimeout(1)
        assert probe.connect_ex(ADDRESS) != 0, "Freedom left its proxy listener open."


if __name__ == "__main__":
    main()
