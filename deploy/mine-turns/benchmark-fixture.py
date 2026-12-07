"""One fixed bounded bulk-transfer payload, available only on the server TUN."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path

SIZE = 1024 * 1024
BODY = b""
READY = b"ToTS fixture\n"


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def setup(self):
        super().setup()
        self.connection.settimeout(30)

    def do_GET(self):
        if self.path not in ("/ready", "/download"):
            self.send_error(404)
            return
        body = READY if self.path == "/ready" else BODY
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass


class ConcurrentFixture(ThreadingHTTPServer):
    request_queue_size = 64


if __name__ == "__main__":
    payload = Path("/state/fixture.bin")
    if not payload.exists():
        payload.write_bytes(os.urandom(SIZE))
    BODY = payload.read_bytes()
    if len(BODY) != SIZE:
        raise SystemExit("fixture payload has an invalid size")
    ConcurrentFixture(("10.77.0.1", 18080), Fixture).serve_forever()
