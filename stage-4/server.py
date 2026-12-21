"""HTTP front of the Exposure service. Standard library only.

    PORT      TCP port to listen on (default 8080)
    DATA_DIR  directory of the durable state (default /data, created if missing)
"""
from __future__ import annotations

import gc
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from service import Service

MAX_BODY = 256 * 1024 * 1024
DASHBOARD_CSP = ("default-src 'none'; script-src 'self' 'unsafe-inline'; "
                 "style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; "
                 "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        """A client that hangs up mid-request is routine; anything else is worth a trace."""
        if isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            return
        super().handle_error(request, client_address)


def header_text(value):
    """http.server decodes header bytes as Latin-1; recover the UTF-8 text a client sent so a
    key is measured in characters, not bytes."""
    if value is None:
        return None
    try:
        return value.encode("latin-1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return value


def make_handler(service: Service):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True
        server_version = "exposure"

        def log_message(self, *args):  # silence per-request logging
            pass

        def _read_body(self) -> bytes:
            if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
                chunks = []
                while True:
                    size = int(self.rfile.readline().split(b";")[0].strip() or b"0", 16)
                    if size == 0:
                        while self.rfile.readline().strip():
                            pass
                        break
                    chunks.append(self.rfile.read(size))
                    self.rfile.readline()
                return b"".join(chunks)
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if length <= 0:
                return b""
            if length > MAX_BODY:
                length = MAX_BODY
            return self.rfile.read(length)

        def _serve(self):
            try:
                raw = self._read_body()
            except Exception:  # pylint: disable=broad-except
                raw = b""
            status, body = service.handle(
                self.command, self.path, self.headers.get("Authorization"),
                header_text(self.headers.get("Idempotency-Key")), raw)
            self.send_response(status)
            if status == 200 and self.path.partition("?")[0] == "/dashboard":
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                # the page is self-contained: refuse to load anything from another host
                self.send_header("Content-Security-Policy", DASHBOARD_CSP)
                self.send_header("X-Content-Type-Options", "nosniff")
            elif status != 204:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body and self.command != "HEAD":
                self.wfile.write(body)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = _serve

    return Handler


def data_dir() -> str:
    wanted = os.environ.get("DATA_DIR") or "/data"
    for candidate in (wanted, os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")):
        try:
            os.makedirs(candidate, exist_ok=True)
            probe = os.path.join(candidate, ".probe")
            with open(probe, "w", encoding="utf-8") as handle:
                handle.write("ok")
            os.remove(probe)
            return candidate
        except OSError:
            continue
    raise SystemExit("no writable data directory")


def main() -> None:
    try:
        port = int(os.environ.get("PORT", "8080"))
    except ValueError:
        port = 8080
    service = Service(data_dir())          # recovery completes before the port opens
    # The state is a large, long-lived graph with no cycles worth collecting: a full
    # collection of it costs tens of milliseconds, so keep the collector out of requests.
    gc.collect()
    gc.freeze()
    gc.set_threshold(100_000, 50, 1_000)
    httpd = Server(("0.0.0.0", port), make_handler(service))
    print(f"exposure listening on :{port}", file=sys.stderr, flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
