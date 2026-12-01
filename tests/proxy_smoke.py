import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import subprocess
import sys
from threading import Thread
from time import monotonic, sleep


SCRIPT = Path(__file__).resolve().parents[1] / "freedom.py"
ADDRESS = ("127.0.0.1", 18443)
BODY = b"response from the origin\n"


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)


def wait_for_listener(process):
    deadline = monotonic() + 10
    while process.poll() is None and monotonic() < deadline:
        try:
            with socket.create_connection(ADDRESS, timeout=0.2):
                return
        except OSError:
            sleep(0.1)
    raise AssertionError("Freedom did not open its HTTP proxy.")


def verify_request(origin_port, tunnel):
    connection = http.client.HTTPConnection(*ADDRESS, timeout=5)
    try:
        if tunnel:
            connection.set_tunnel("127.0.0.1", origin_port)
        path = "/check" if tunnel else f"http://127.0.0.1:{origin_port}/check"
        connection.request("GET", path)
        response = connection.getresponse()
        assert response.status == 200, response.status
        assert response.read() == BODY
    finally:
        connection.close()


def main():
    with ThreadingHTTPServer(("127.0.0.1", 0), Origin) as origin:
        server = Thread(target=origin.serve_forever, daemon=True)
        server.start()
        try:
            proxy = subprocess.Popen([sys.executable, str(SCRIPT), "--proxy-only"])
            try:
                wait_for_listener(proxy)
                verify_request(origin.server_port, tunnel=False)
                verify_request(origin.server_port, tunnel=True)
                print("HTTP forwarding and CONNECT passed.")
            finally:
                if proxy.poll() is None:
                    if sys.platform == "win32":
                        subprocess.run(["taskkill.exe", "/F", "/T", "/PID", str(proxy.pid)], check=True)
                    else:
                        proxy.terminate()
                    proxy.wait(timeout=5)
        finally:
            origin.shutdown()
            server.join()

    with socket.socket() as probe:
        probe.settimeout(1)
        assert probe.connect_ex(ADDRESS) != 0, "Freedom left its proxy listener open."


if __name__ == "__main__":
    main()
