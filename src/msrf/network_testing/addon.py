
"""Live HTTP traffic event capture for MSRF.

Captures HTTP metadata and bounded textual request/response bodies.
Sensitive headers, URL parameters and common body secrets are redacted.
Binary bodies are not stored.
"""
from __future__ import annotations

import json
import re
import asyncio
import threading
import secrets
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from msrf.network_testing.control_server import ControlServer


_SENSITIVE_NAMES = {
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "api-key", "access_token", "refresh_token", "token",
    "password", "passwd", "secret", "session", "sessionid", "auth",
    "code", "key", "client_secret", "csrf", "csrf_token",
}

_MAX_FILE_BYTES = 5 * 1024 * 1024
_MAX_BODY_BYTES = 64 * 1024

_TEXT_MIME_TYPES = {
    "application/json",
    "application/xml",
    "application/xhtml+xml",
    "application/javascript",
    "application/x-www-form-urlencoded",
    "application/graphql",
}
_DEFAULT_MAX_PENDING = 50
_DEFAULT_INTERCEPT_TIMEOUT = 120

def _redact_headers(headers) -> dict[str, str]:
    """Return headers with sensitive values masked."""
    result = {}

    for name, value in headers.items():
        if name.lower() in _SENSITIVE_NAMES:
            result[name] = "[REDACTED]"
        else:
            result[name] = str(value)

    return result


def _redact_url(url: str) -> str:
    """Redact sensitive query parameters and URL credentials."""
    try:
        parts = urlsplit(url)

        query = [
            (key, "[REDACTED]" if key.lower() in _SENSITIVE_NAMES else value)
            for key, value in parse_qsl(parts.query, keep_blank_values=True)
        ]

        hostname = parts.hostname or ""
        if ":" in hostname and not hostname.startswith("["):
            hostname = f"[{hostname}]"

        netloc = hostname
        if parts.port:
            netloc += f":{parts.port}"

        return urlunsplit((
            parts.scheme,
            netloc,
            parts.path,
            urlencode(query),
            parts.fragment,
        ))
    except (ValueError, TypeError):
        return "[URL REDACTED]"



def _header_value(headers, name: str, default: str = "") -> str:
    """Read an HTTP header without depending on header-name casing."""
    try:
        value = headers.get(name)
        if value is not None:
            return str(value)
    except (AttributeError, TypeError):
        pass

    try:
        for key, value in headers.items():
            if str(key).lower() == name.lower():
                return str(value)
    except (AttributeError, TypeError):
        pass

    return default


def _mime_type(headers) -> str:
    """Return the normalized media type without charset parameters."""
    value = _header_value(headers, "content-type")
    return value.split(";", 1)[0].strip().lower()



def _is_text_mime(mime_type: str) -> bool:
    """Identify content types suitable for textual body capture."""
    return (
        mime_type.startswith("text/")
        or mime_type in _TEXT_MIME_TYPES
        or mime_type.endswith("+json")
        or mime_type.endswith("+xml")
    )


def _redact_body_text(text: str, mime_type: str) -> str:
    """Redact sensitive values from common textual body formats."""
    if mime_type in {"application/json"} or mime_type.endswith("+json"):
        try:
            data = json.loads(text)

            def redact(value):
                if isinstance(value, dict):
                    return {
                        key: (
                            "[REDACTED]"
                            if str(key).lower() in _SENSITIVE_NAMES
                            else redact(item)
                        )
                        for key, item in value.items()
                    }
                if isinstance(value, list):
                    return [redact(item) for item in value]
                return value

            return json.dumps(redact(data), ensure_ascii=False, indent=2)
        except (ValueError, TypeError):
            pass

    if mime_type == "application/x-www-form-urlencoded":
        pairs = parse_qsl(text, keep_blank_values=True)
        return urlencode([
            (
                key,
                "[REDACTED]" if key.lower() in _SENSITIVE_NAMES else value,
            )
            for key, value in pairs
        ])

    # Fallback for plain text, XML and HTML key/value patterns.
    sensitive_names = "|".join(
        re.escape(name) for name in sorted(_SENSITIVE_NAMES, key=len, reverse=True)
    )
    pattern = re.compile(
        rf"""(?i)(["']?(?:{sensitive_names})["']?\s*[:=]\s*)"""
        rf"""(["']?)[^&\s,;"'<>}}]+"""
    )
    text = pattern.sub(r"\1\2[REDACTED]", text)

    # Also redact sensitive XML element contents.
    for name in _SENSITIVE_NAMES:
        text = re.sub(
            rf"(?is)(<{re.escape(name)}(?:\s[^>]*)?>).*?(</{re.escape(name)}\s*>)",
            r"\1[REDACTED]\2",
            text,
        )

    return text


def _capture_body(message, mime_type: str) -> dict:
    """Capture a bounded textual body, excluding binary content."""
    if not _is_text_mime(mime_type):
        return {
            "body": "",
            "body_truncated": False,
            "body_note": "Body not captured: unsupported or binary MIME type.",
        }

    try:
        getter = getattr(message, "get_text", None)
        if callable(getter):
            text = getter(strict=False)
        else:
            raw = getattr(message, "raw_content", None) or b""
            if isinstance(raw, str):
                text = raw
            else:
                text = raw.decode("utf-8", errors="replace")

        if text is None:
            text = ""

        encoded = text.encode("utf-8")
        truncated = len(encoded) > _MAX_BODY_BYTES

        if truncated:
            encoded = encoded[:_MAX_BODY_BYTES]
            text = encoded.decode("utf-8", errors="ignore")

        text = _redact_body_text(text, mime_type)

        return {
            "body": text,
            "body_truncated": truncated,
            "body_note": (
                "Body truncated at 64 KB."
                if truncated
                else ""
            ),
        }

    except (ValueError, TypeError, UnicodeError):
        return {
            "body": "",
            "body_truncated": False,
            "body_note": "Body could not be decoded safely.",
        }



class MSRFTrafficAddon:
    """mitmproxy addon for traffic capture and live HTTP interception."""

    def __init__(self) -> None:
        self._event_file: Path | None = None
        self._lock = threading.Lock()
        self._max_bytes = _MAX_FILE_BYTES
        self._event_loop: asyncio.AbstractEventLoop | None = None

        # Interception is disabled by default.
        self._intercept_enabled = False
        self._max_pending = _DEFAULT_MAX_PENDING
        self._intercept_timeout = _DEFAULT_INTERCEPT_TIMEOUT

        # Each entry contains the live flow and its decision event.
        # All access to this dictionary must happen on mitmproxy's event loop.
        self._pending: dict[str, dict] = {}
        self._control_server = None
        self._control_file: Path | None = None

    def load(self, loader) -> None:
        loader.add_option(
            "msrf_events",
            str,
            "",
            "Path to the MSRF traffic events JSONL file.",
        )
        loader.add_option(
            "msrf_control_file",
            str,
            "",
            "Path to the MSRF control API metadata file.",
        )

    def configure(self, updated) -> None:
        from mitmproxy import ctx

        if "msrf_events" in updated:
            value = str(ctx.options.msrf_events).strip()
            self._event_file = Path(value) if value else None

            if self._event_file:
                self._event_file.parent.mkdir(
                    parents=True,
                    exist_ok=True,
                )

        if "msrf_control_file" in updated:
            value = str(ctx.options.msrf_control_file).strip()
            self._control_file = Path(value) if value else None

            if self._control_file:
                self._control_file.parent.mkdir(
                    parents=True,
                    exist_ok=True,
                )
    def running(self) -> None:
        """Start the local control API when mitmproxy is ready."""
        self._event_loop = asyncio.get_running_loop()

        if self._control_file is None:
            return

        token = secrets.token_urlsafe(32)

        self._control_server = ControlServer(
            command_handler=self.handle_control_command,
            token=token,
        )

        host, port = self._control_server.start()

        metadata = {
            "host": host,
            "port": port,
            "token": token,
        }

        temp_file = self._control_file.with_suffix(
            self._control_file.suffix + ".tmp"
        )

        try:
            temp_file.write_text(
                json.dumps(metadata),
                encoding="utf-8",
            )
            temp_file.replace(self._control_file)

        except OSError:
            self._control_server.stop()
            self._control_server = None
            raise

    def _call_on_event_loop(self, callback, *args):
        """Schedule a callback safely on mitmproxy's event loop."""
        loop = self._event_loop

        if loop is None or loop.is_closed():
            return False

        try:
            loop.call_soon_threadsafe(callback, *args)
            return True
        except RuntimeError:
            return False


    def handle_control_command(
        self,
        method: str,
        path: str,
        payload: dict,
    ) -> dict:
        """Execute a control API command safely on the mitmproxy event loop."""
        loop = self._event_loop

        if loop is None or not loop.is_running():
            raise RuntimeError("The mitmproxy event loop is not available.")

        future = asyncio.run_coroutine_threadsafe(
            self._handle_control_command_async(method, path, payload),
            loop,
        )

        try:
            return future.result(timeout=5)
        except TimeoutError:
            future.cancel()
            raise RuntimeError("The control command timed out.") from None


    async def _handle_control_command_async(
        self,
        method: str,
        path: str,
        payload: dict,
    ) -> dict:
        """Handle API commands on the mitmproxy event loop."""

        if method == "GET" and path == "/health":
            return {"status": "ok"}

        if method == "GET" and path == "/intercept/status":
            pending = self.pending_requests()
            return {
                "enabled": self._intercept_enabled,
                "pending_count": len(pending),
            }

        if method == "GET" and path == "/intercept/pending":
            return {
                "requests": self.pending_requests(),
            }

        if method == "POST" and path == "/intercept/toggle":
            enabled = payload.get("enabled")

            if not isinstance(enabled, bool):
                raise ValueError("'enabled' must be true or false.")

            self.set_interception(enabled)

            return {
                "success": True,
                "enabled": self._intercept_enabled,
            }

        if method in {"POST"} and path in {
            "/intercept/forward",
            "/intercept/drop",
        }:
            flow_id = payload.get("flow_id")

            if not isinstance(flow_id, str) or not flow_id.strip():
                raise ValueError("'flow_id' is required.")

            if path == "/intercept/forward":
                success = self.forward(flow_id)
                action = "forwarded"
            else:
                success = self.drop(flow_id)
                action = "dropped"

            if not success:
                raise LookupError(f"Pending request not found: {flow_id}")

            return {
                "success": True,
                "flow_id": flow_id,
                "action": action,
            }

        raise LookupError(f"Unsupported API endpoint: {method} {path}")


    async def request(self, flow) -> None:
        """Capture a request and optionally pause it for interception."""
        request = flow.request
        mime_type = _mime_type(request.headers)

        # Preserve existing traffic logging.
        self._write_event({
            "event": "request",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "flow_id": str(flow.id),
            "method": request.method,
            "url": _redact_url(request.pretty_url),
            "scheme": request.scheme,
            "host": request.pretty_host,
            "port": request.port,
            "mime_type": mime_type,
            "headers": _redact_headers(request.headers),
            **_capture_body(request, mime_type),
        })

        # Normal proxy behavior when interception is disabled.
        if not self._intercept_enabled:
            return

        flow_id = str(flow.id)

        # Do not intercept duplicate or excessive pending requests.
        if (
            flow_id in self._pending
            or len(self._pending) >= self._max_pending
        ):
            return

        decision = asyncio.Event()

        pending = {
            "flow": flow,
            "decision": decision,
            "action": "forward",
            "created_at": datetime.now(timezone.utc).isoformat(),
        }

        self._pending[flow_id] = pending

        flow.intercept()

        try:
            # Wait without blocking mitmproxy's event loop.
            await asyncio.wait_for(
                decision.wait(),
                timeout=self._intercept_timeout,
            )

        except asyncio.TimeoutError:
            # Fail open: forward if no decision arrives in time.
            pending["action"] = "forward"

        finally:
            self._pending.pop(flow_id, None)

            if pending["action"] == "drop":
                try:
                    if flow.killable:
                        flow.kill()
                    elif flow.intercepted:
                        flow.resume()
                except Exception:
                    if flow.intercepted:
                        flow.resume()
            elif flow.intercepted:
                flow.resume()

    def set_interception(self, enabled: bool) -> None:
        """Enable interception or release all currently pending requests."""
        self._intercept_enabled = bool(enabled)

        if not self._intercept_enabled:
            self._release_pending()

    def _release_pending(self) -> None:
        """Release pending requests using the safe forward decision."""
        for pending in list(self._pending.values()):
            pending["action"] = "forward"
            pending["decision"].set()

    def pending_requests(self) -> list[dict]:
        """Return sanitized snapshots of pending requests."""
        result = []

        for flow_id, pending in self._pending.items():
            flow = pending["flow"]
            request = flow.request
            mime_type = _mime_type(request.headers)

            result.append({
                "flow_id": flow_id,
                "method": request.method,
                "url": _redact_url(request.pretty_url),
                "headers": _redact_headers(request.headers),
                **_capture_body(request, mime_type),
                "created_at": pending["created_at"],
            })

        return result

    def _is_event_loop_thread(self) -> bool:
        try:
            return asyncio.get_running_loop() is self._event_loop
        except RuntimeError:
            return False

    def _resolve_pending(self, flow_id: str, action: str) -> bool:
        """Resolve a pending request on mitmproxy's event loop."""
        pending = self._pending.get(str(flow_id))

        if pending is None:
            return False

        if action not in {"forward", "drop"}:
            return False

        pending["action"] = action
        pending["decision"].set()
        return True

    def forward(self, flow_id: str) -> bool:
        """Forward a pending request safely."""
        if self._is_event_loop_thread():
            return self._resolve_pending(str(flow_id), "forward")

        return self._call_on_event_loop(
            self._resolve_pending,
            str(flow_id),
            "forward",
        )


    def drop(self, flow_id: str) -> bool:
        """Drop a pending request safely."""
        if self._is_event_loop_thread():
            return self._resolve_pending(str(flow_id), "drop")

        return self._call_on_event_loop(
            self._resolve_pending,
            str(flow_id),
            "drop",
        )

    async def done(self) -> None:
        """Release pending requests and stop the control API."""
        self._intercept_enabled = False
        self._release_pending()

        if self._control_server is not None:
            self._control_server.stop()
            self._control_server = None

        if self._control_file is not None:
            try:
                self._control_file.unlink(missing_ok=True)
            except OSError:
                pass

    def response(self, flow) -> None:
        """Record an HTTP response, including its textual body."""
        response = flow.response
        if response is None:
            return

        request = flow.request
        started = request.timestamp_start
        ended = response.timestamp_end

        duration_ms = None
        if started is not None and ended is not None:
            duration_ms = round((ended - started) * 1000, 2)

        mime_type = _mime_type(response.headers)

        self._write_event({
            "event": "response",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "flow_id": str(flow.id),
            "method": request.method,
            "url": _redact_url(request.pretty_url),
            "status_code": response.status_code,
            "reason": response.reason,
            "mime_type": mime_type,
            "content_type": _header_value(response.headers, "content-type"),
            "content_length": len(response.raw_content or b""),
            "headers": _redact_headers(response.headers),
            "duration_ms": duration_ms,
            **_capture_body(response, mime_type),
        })

    def error(self, flow) -> None:
        self._write_event({
            "event": "error",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "flow_id": str(flow.id),
            "url": _redact_url(flow.request.pretty_url),
            "error": str(flow.error) if flow.error else "Unknown flow error",
        })

    def _write_event(self, event: dict) -> None:
        """Append one event, rotating the file when it reaches its limit."""
        path = self._event_file
        if path is None:
            return

        try:
            line = json.dumps(event, ensure_ascii=False) + "\n"
            encoded = line.encode("utf-8")

            with self._lock:
                path.parent.mkdir(parents=True, exist_ok=True)

                if (
                    path.exists()
                    and path.stat().st_size + len(encoded) > self._max_bytes
                ):
                    backup = path.with_suffix(path.suffix + ".1")

                    if backup.exists():
                        backup.unlink()

                    path.replace(backup)

                with path.open("a", encoding="utf-8") as handle:
                    handle.write(line)

        except OSError:
            # Logging failures must not interrupt proxy traffic.
            return

def test_event_loop_scheduler_accepts_command_from_another_thread():
    addon = MSRFTrafficAddon()

    async def scenario():
        loop = asyncio.get_running_loop()
        addon._event_loop = loop

        result = loop.create_future()
        scheduled = []

        def schedule_command():
            scheduled.append(
                addon._call_on_event_loop(
                    result.set_result,
                    "executed",
                )
            )

        worker = threading.Thread(target=schedule_command)
        worker.start()
        worker.join()

        assert scheduled == [True]

        received = await asyncio.wait_for(result, timeout=1)
        assert received == "executed"

    asyncio.run(scenario())


addons = [MSRFTrafficAddon()]