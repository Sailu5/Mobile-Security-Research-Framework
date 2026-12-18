
"""Local authenticated control API for the MSRF network interceptor."""

from __future__ import annotations

import hmac
import json
import threading
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


class _ControlHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class ControlServer:
    """Expose interceptor commands through a localhost-only HTTP API."""

    def __init__(
        self,
        command_handler: Callable[[str, str, dict[str, Any]], dict[str, Any]],
        token: str,
        host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        if host not in {"127.0.0.1", "localhost"}:
            raise ValueError("The MSRF control API must bind to localhost.")

        if not token:
            raise ValueError("A non-empty authentication token is required.")

        self._command_handler = command_handler
        self._token = token
        self._host = host
        self._requested_port = port
        self._server: _ControlHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    @property
    def address(self) -> tuple[str, int] | None:
        """Return the actual listening address, if the server is running."""
        with self._lock:
            if self._server is None:
                return None
            host, port = self._server.server_address[:2]
            return str(host), int(port)

    def start(self) -> tuple[str, int]:
        """Start the API server on a background thread."""
        with self._lock:
            if self._server is not None:
                host, port = self._server.server_address[:2]
                return str(host), int(port)

            owner = self

            class Handler(BaseHTTPRequestHandler):
                def log_message(self, format: str, *args: Any) -> None:
                    # Avoid writing request details or credentials to stderr.
                    return

                def _send_json(
                    self,
                    status: int,
                    payload: dict[str, Any],
                ) -> None:
                    body = json.dumps(payload).encode("utf-8")
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(body)

                def _authorized(self) -> bool:
                    supplied = self.headers.get("Authorization", "")
                    expected = f"Bearer {owner._token}"
                    return hmac.compare_digest(supplied, expected)

                def _read_json(self) -> dict[str, Any]:
                    raw_length = self.headers.get("Content-Length", "0")

                    try:
                        length = int(raw_length)
                    except (TypeError, ValueError):
                        raise ValueError("Invalid Content-Length.") from None

                    if length < 0 or length > 1_048_576:
                        raise ValueError("Request body is too large.")

                    if length == 0:
                        return {}

                    try:
                        payload = json.loads(self.rfile.read(length))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        raise ValueError("Request body must contain valid JSON.") from None

                    if not isinstance(payload, dict):
                        raise ValueError("JSON body must be an object.")

                    return payload

                def _dispatch(
                    self,
                    method: str,
                    payload: dict[str, Any] | None = None,
                ) -> None:
                    if not self._authorized():
                        self._send_json(401, {"error": "Unauthorized"})
                        return

                    try:
                        result = owner._command_handler(
                            method,
                            self.path.split("?", 1)[0],
                            payload or {},
                        )
                        self._send_json(200, result)
                    except ValueError as exc:
                        self._send_json(400, {"error": str(exc)})
                    except LookupError as exc:
                        self._send_json(404, {"error": str(exc)})
                    except Exception:
                        self._send_json(
                            500,
                            {"error": "Internal control API error."},
                        )

                def do_GET(self) -> None:
                    self._dispatch("GET")

                def do_POST(self) -> None:
                    if not self._authorized():
                        self._send_json(401, {"error": "Unauthorized"})
                        return

                    try:
                        payload = self._read_json()
                    except ValueError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return

                    self._dispatch("POST", payload)

            server = _ControlHTTPServer(
                (self._host, self._requested_port),
                Handler,
            )

            thread = threading.Thread(
                target=server.serve_forever,
                name="msrf-control-api",
                daemon=True,
            )

            self._server = server
            self._thread = thread
            thread.start()

            host, port = server.server_address[:2]
            return str(host), int(port)

    def stop(self) -> None:
        """Stop the API server and release its listening socket."""
        with self._lock:
            server = self._server
            thread = self._thread

            self._server = None
            self._thread = None

        if server is None:
            return

        # shutdown() waits for serve_forever, so do not call it while
        # holding the server lock.
        server.shutdown()
        server.server_close()

        if thread is not None and thread.is_alive():
            thread.join(timeout=3)
