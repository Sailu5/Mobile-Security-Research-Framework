
"""Read and correlate MSRF HTTP traffic events written by the mitmproxy addon."""

from __future__ import annotations

import contextlib
import json
from collections import OrderedDict
from pathlib import Path
from typing import Any


class TrafficHistory:
    """Read JSONL traffic events and pair requests with their responses."""

    def __init__(self, event_file: str | Path, limit: int = 500) -> None:
        self.event_file = Path(event_file)
        self.limit = max(1, limit)

    def load(self) -> list[dict[str, Any]]:
        """Return recent traffic entries, newest first."""
        if not self.event_file.is_file():
            return []

        flows: dict[str, dict[str, Any]] = {}

        try:
            with self.event_file.open("r", encoding="utf-8") as stream:
                for line in stream:
                    line = line.strip()
                    if not line:
                        continue

                    try:
                        event = json.loads(line)
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        # Ignore incomplete or malformed lines safely.
                        continue

                    if not isinstance(event, dict):
                        continue

                    flow_id = event.get("flow_id")
                    event_type = event.get("event")

                    if not isinstance(flow_id, str) or not flow_id:
                        continue

                    entry = flows.setdefault(
                        flow_id,
                        {
                            "flow_id": flow_id,
                            "request": None,
                            "response": None,
                            "method": "",
                            "url": "",
                            "host": "",
                            "timestamp": "",
                            "status_code": None,
                            "duration_ms": None,
                        },
                    )

                    if event_type == "request":
                        entry["request"] = event
                        entry["method"] = event.get("method", "")
                        entry["url"] = event.get("url", "")
                        entry["host"] = event.get("host", "")
                        entry["timestamp"] = event.get("timestamp", "")

                    elif event_type == "response":
                        entry["response"] = event
                        entry["status_code"] = event.get("status_code")
                        entry["duration_ms"] = event.get("duration_ms")

        except OSError:
            return []

        entries = list(flows.values())
        entries.sort(
            key=lambda item: item.get("timestamp") or "",
            reverse=True,
        )
        return entries[: self.limit]


class SessionTrafficHistory:
    """Maintain bounded HTTP history in memory for one GUI session."""

    def __init__(
        self,
        event_file: str | Path,
        limit: int = 500,
    ) -> None:
        self.event_file = Path(event_file)
        self.limit = max(1, limit)
        self._flows: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._offset = 0
        self._pending = b""

        # Ignore events from previous application sessions.
        with contextlib.suppress(OSError):
            self._offset = self.event_file.stat().st_size

    def poll(self) -> list[dict[str, Any]]:
        """Read new events and return the current session history."""
        if not self.event_file.is_file():
            return self.load()

        try:
            size = self.event_file.stat().st_size

            # Handle file truncation or rotation.
            if size < self._offset:
                self._offset = 0
                self._pending = b""

            with self.event_file.open("rb") as stream:
                stream.seek(self._offset)
                chunk = stream.read()
                self._offset = stream.tell()

        except OSError:
            with contextlib.suppress(OSError):
                self._offset = self.event_file.stat().st_size
            return self.load()

        data = self._pending + chunk
        lines = data.split(b"\n")

        if data.endswith(b"\n"):
            self._pending = b""
        else:
            self._pending = lines.pop() if lines else data

        for raw_line in lines:
            self._process_line(raw_line)

        return self.load()

    def _process_line(self, raw_line: bytes) -> None:
        if not raw_line.strip():
            return

        try:
            event = json.loads(raw_line.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return

        if not isinstance(event, dict):
            return

        flow_id = event.get("flow_id")
        event_type = event.get("event")

        if not isinstance(flow_id, str) or not flow_id:
            return

        entry = self._flows.setdefault(
            flow_id,
            {
                "flow_id": flow_id,
                "request": None,
                "response": None,
                "method": "",
                "url": "",
                "host": "",
                "timestamp": "",
                "status_code": None,
                "duration_ms": None,
            },
        )

        if event_type == "request":
            entry["request"] = event
            entry["method"] = event.get("method", "")
            entry["url"] = event.get("url", "")
            entry["host"] = event.get("host", "")
            entry["timestamp"] = event.get("timestamp", "")

        elif event_type == "response":
            entry["response"] = event
            entry["status_code"] = event.get("status_code")
            entry["duration_ms"] = event.get("duration_ms")

        # Keep the number of stored flows bounded.
        while len(self._flows) > self.limit:
            self._flows.popitem(last=False)

    def load(self) -> list[dict[str, Any]]:
        """Return current session entries, newest first."""
        entries = list(self._flows.values())
        entries.sort(
            key=lambda item: item.get("timestamp") or "",
            reverse=True,
        )
        return entries

    def clear(self) -> None:
        """Clear memory history without deleting the transport file."""
        self._flows.clear()
        self._pending = b""

        try:
            self._offset = self.event_file.stat().st_size
        except OSError:
            self._offset = 0
