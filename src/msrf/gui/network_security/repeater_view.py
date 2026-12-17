
"""HTTP Repeater for independently resending captured requests."""

from __future__ import annotations

import json
import re
import time
from typing import Any

import httpx

from PyQt6.QtWidgets import (
    QComboBox,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from PyQt6.QtCore import Qt
from msrf.network_testing.addon import _redact_headers


_MAX_RESPONSE_BYTES = 1024 * 1024
_TIMEOUT_SECONDS = 30.0

_SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
}


def _redact_response_headers(headers: dict[str, str]) -> dict[str, str]:
    """Use MSRF's standard sensitive-header redaction."""
    return _redact_headers(headers)


def send_http_request(
    method: str,
    url: str,
    headers: dict[str, str],
    body: str,
) -> dict[str, Any]:
    """Send one independent HTTP request and return a bounded response."""
    method = method.strip().upper()

    if not re.fullmatch(r"[A-Z]+", method):
        raise ValueError("Enter a valid HTTP method using letters A-Z.")

    try:
        parsed_url = httpx.URL(url.strip())
    except (httpx.InvalidURL, ValueError) as exc:
        raise ValueError(f"Invalid URL: {exc}") from exc

    if parsed_url.scheme not in {"http", "https"} or not parsed_url.host:
        raise ValueError("URL must be a valid HTTP or HTTPS address.")

    if not isinstance(headers, dict):
        raise ValueError("Headers must be a JSON object.")

    clean_headers: dict[str, str] = {}

    # Let HTTPX manage transport-specific headers itself.
    excluded_headers = {
        "host",
        "content-length",
        "connection",
        "transfer-encoding",
        "proxy-connection",
        "keep-alive",
        "te",
        "trailer",
        "upgrade",
        "accept-encoding",
    }

    for key, value in headers.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise ValueError("Header names and values must be strings.")

        if not key.strip():
            raise ValueError("Header names cannot be empty.")

        if key.lower() not in excluded_headers:
            clean_headers[key] = value

    started = time.perf_counter()
    response_body = bytearray()
    truncated = False

    # Do not inherit environment proxy settings implicitly.
    # TLS certificate verification remains enabled.
    with httpx.Client(
        timeout=httpx.Timeout(_TIMEOUT_SECONDS),
        follow_redirects=True,
        verify=True,
        trust_env=False,
    ) as client:
        with client.stream(
            method,
            str(parsed_url),
            headers=clean_headers,
            content=body.encode("utf-8") if body else None,
        ) as response:
            for chunk in response.iter_bytes():
                remaining = _MAX_RESPONSE_BYTES - len(response_body)

                if remaining <= 0:
                    truncated = True
                    break

                response_body.extend(chunk[:remaining])

                if len(chunk) > remaining:
                    truncated = True
                    break

            try:
                decoded_body = response_body.decode(
                    response.encoding or "utf-8",
                    errors="replace",
                )
            except LookupError:
                decoded_body = response_body.decode(
                    "utf-8",
                    errors="replace",
                )

            result = {
                "status_code": response.status_code,
                "reason": response.reason_phrase,
                "headers": _redact_response_headers(
                    dict(response.headers)
                ),
                "body": decoded_body,
                "truncated": truncated,
                "duration_ms": round(
                    (time.perf_counter() - started) * 1000,
                    2,
                ),
                "final_url": str(response.url),
            }

    return result


class RepeaterView(QWidget):
    """Edit and independently resend HTTP requests from history."""

    def __init__(self, main_window, history_view, parent=None) -> None:
        super().__init__(parent)

        self.main_window = main_window
        self.history_view = history_view

        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)

        controls = QHBoxLayout()

        self.load_button = QPushButton("Load selected history request")
        self.load_button.clicked.connect(self.load_from_history)

        self.send_button = QPushButton("Send")
        self.send_button.clicked.connect(self.send_request)

        controls.addWidget(self.load_button)
        controls.addWidget(self.send_button)
        controls.addStretch(1)

        layout.addLayout(controls)

        request_box = QGroupBox("REQUEST")
        request_layout = QVBoxLayout(request_box)

        method_url = QHBoxLayout()

        self.method = QComboBox()
        self.method.addItems(
            ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
        )

        self.url = QLineEdit()
        self.url.setPlaceholderText("https://example.com/api/endpoint")

        method_url.addWidget(self.method)
        method_url.addWidget(self.url, 1)

        request_layout.addLayout(method_url)

        request_layout.addWidget(QLabel("Headers (JSON)"))

        self.headers = QPlainTextEdit()
        self.headers.setPlaceholderText(
            '{\n  "Content-Type": "application/json"\n}'
        )
        self.headers.setMaximumHeight(150)
        request_layout.addWidget(self.headers)

        request_layout.addWidget(QLabel("Request body"))

        self.body = QPlainTextEdit()
        self.body.setPlaceholderText("Request body...")
        request_layout.addWidget(self.body, 1)

        response_box = QGroupBox("RESPONSE")
        response_layout = QVBoxLayout(response_box)

        self.response_status = QLabel("No response yet")
        response_layout.addWidget(self.response_status)

        response_layout.addWidget(QLabel("Response headers"))

        self.response_headers = QPlainTextEdit()
        self.response_headers.setReadOnly(True)
        self.response_headers.setMaximumHeight(150)
        response_layout.addWidget(self.response_headers)

        response_layout.addWidget(QLabel("Response body"))

        self.response_body = QPlainTextEdit()
        self.response_body.setReadOnly(True)
        response_layout.addWidget(self.response_body, 1)

        splitter = QSplitter()
        splitter.setOrientation(Qt.Orientation.Vertical)
        splitter.addWidget(request_box)
        splitter.addWidget(response_box)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([500,500])

        layout.addWidget(splitter, 1)

    def load_from_history(self) -> None:
        """Load a copy of the selected HTTP History request."""
        entry = self.history_view.selected_entry()

        if entry is None:
            self.response_status.setText(
                "Select a request in HTTP History first."
            )
            return

        request = entry.get("request") or {}

        self.method.setCurrentText(
            str(request.get("method") or entry.get("method") or "GET")
        )
        self.url.setText(
            str(request.get("url") or entry.get("url") or "")
        )

        captured_headers = request.get("headers") or {}

        self.headers.setPlainText(
            json.dumps(
                captured_headers,
                indent=2,
                ensure_ascii=False,
            )
        )

        self.body.setPlainText(str(request.get("body") or ""))

        self.response_status.setText(
            "Request loaded. Review redacted values before sending."
        )
        self.response_headers.clear()
        self.response_body.clear()

    def send_request(self) -> None:
        """Validate the editor and send the request in a worker."""
        method = self.method.currentText()
        url = self.url.text().strip()
        body = self.body.toPlainText()

        try:
            headers = json.loads(self.headers.toPlainText() or "{}")
        except json.JSONDecodeError as exc:
            self.response_status.setText(
                f"Invalid headers JSON: {exc}"
            )
            return

        if not isinstance(headers, dict):
            self.response_status.setText(
                "Headers must be a JSON object."
            )
            return

        if not url:
            self.response_status.setText("Enter a request URL.")
            return

        self.send_button.setEnabled(False)
        self.response_status.setText("Sending request...")
        self.response_headers.clear()
        self.response_body.clear()

        self.main_window.submit(
            lambda: send_http_request(method, url, headers, body),
            on_result=self._show_response,
            on_error=self._show_error,
            label="Send Repeater request",
        )

    def _show_response(self, result: dict[str, Any]) -> None:
        self.send_button.setEnabled(True)

        truncated_note = (
            " | Body truncated at 1 MB"
            if result.get("truncated")
            else ""
        )

        self.response_status.setText(
            f"HTTP {result['status_code']} {result['reason']} "
            f"| {result['duration_ms']} ms"
            f"{truncated_note}"
        )

        self.response_headers.setPlainText(
            json.dumps(
                result.get("headers") or {},
                indent=2,
                ensure_ascii=False,
            )
        )

        self.response_body.setPlainText(result.get("body") or "")

    def _show_error(self, error: str) -> None:
        self.send_button.setEnabled(True)
        self.response_status.setText(f"Request failed: {error}")
