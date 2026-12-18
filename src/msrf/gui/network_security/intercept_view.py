
"""Live HTTP request interception controls for the Network Security workspace."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

_API_TIMEOUT = 5.0


class InterceptAPIClient:
    """Authenticated client for the local MSRF proxy control API."""

    def __init__(self, control_file) -> None:
        self.control_file = control_file

    def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if not self.control_file.is_file():
            raise RuntimeError(
                "Proxy control information is unavailable. "
                "Start the network proxy first."
            )

        try:
            metadata = json.loads(
                self.control_file.read_text(encoding="utf-8")
            )
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(
                f"Could not read proxy control information: {exc}"
            ) from exc

        host = metadata.get("host")
        port = metadata.get("port")
        token = metadata.get("token")

        if (
            not isinstance(host, str)
            or host != "127.0.0.1"
            or not isinstance(port, int)
            or not 1 <= port <= 65535
            or not isinstance(token, str)
            or not token
        ):
            raise RuntimeError("Proxy control information is invalid.")

        url = f"http://{host}:{port}{path}"
        body = None

        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
        }

        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"

        request = urllib.request.Request(
            url,
            data=body,
            headers=headers,
            method=method,
        )

        try:
            opener = urllib.request.build_opener(
                urllib.request.HTTPHandler()
            )

            with opener.open(
                request,
                timeout=_API_TIMEOUT,
            ) as response:
                result = json.loads(
                    response.read().decode("utf-8")
                )
        except urllib.error.HTTPError as exc:
            try:
                error_data = json.loads(
                    exc.read().decode("utf-8")
                )
                message = error_data.get("error", str(exc))
            except (ValueError, AttributeError):
                message = str(exc)

            raise RuntimeError(
                f"Proxy control API error: {message}"
            ) from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(
                f"Could not connect to proxy control API: {exc.reason}"
            ) from exc
        except (TimeoutError, OSError) as exc:
            raise RuntimeError(
                f"Proxy control API communication failed: {exc}"
            ) from exc
        except (ValueError, UnicodeDecodeError) as exc:
            raise RuntimeError(
                "Proxy control API returned invalid JSON."
            ) from exc

        if not isinstance(result, dict):
            raise RuntimeError("Unexpected proxy control API response.")

        return result

    def snapshot(self) -> dict[str, Any]:
        status = self._request("GET", "/intercept/status")
        pending = self._request("GET", "/intercept/pending")

        return {
            "status": status,
            "requests": pending.get("requests", []),
        }

    def set_enabled(self, enabled: bool) -> dict[str, Any]:
        self._request(
            "POST",
            "/intercept/toggle",
            {"enabled": enabled},
        )
        return self.snapshot()

    def resolve(
        self,
        flow_id: str,
        action: str,
    ) -> dict[str, Any]:
        if action not in {"forward", "drop"}:
            raise ValueError("Unsupported interception action.")

        self._request(
            "POST",
            f"/intercept/{action}",
            {"flow_id": flow_id},
        )
        return self.snapshot()


class InterceptView(QWidget):
    """Inspect and resolve HTTP requests paused by the MSRF proxy."""

    def __init__(self, main_window, parent=None) -> None:
        super().__init__(parent)

        self.main_window = main_window
        self.client = InterceptAPIClient(
            main_window.config.logs_dir / "msrf-control.json"
        )
        self._requests: dict[str, dict[str, Any]] = {}

        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)

        controls = QHBoxLayout()

        self.enable_button = QPushButton("Enable Interception")
        self.enable_button.clicked.connect(
            lambda: self.set_interception(True)
        )

        self.disable_button = QPushButton("Disable Interception")
        self.disable_button.clicked.connect(
            lambda: self.set_interception(False)
        )

        self.refresh_button = QPushButton("Refresh")
        self.refresh_button.clicked.connect(self.refresh)

        controls.addWidget(self.enable_button)
        controls.addWidget(self.disable_button)
        controls.addWidget(self.refresh_button)
        controls.addStretch(1)

        layout.addLayout(controls)

        self.status_label = QLabel(
            "Proxy status: Not checked. Start the proxy and refresh."
        )
        layout.addWidget(self.status_label)

        pending_box = QGroupBox("PENDING REQUESTS")
        pending_layout = QVBoxLayout(pending_box)

        self.pending_list = QListWidget()
        self.pending_list.currentItemChanged.connect(
            self._show_selected_request
        )
        pending_layout.addWidget(self.pending_list)

        details_box = QGroupBox("REQUEST DETAILS")
        details_layout = QVBoxLayout(details_box)

        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        self.details.setPlaceholderText(
            "Select a pending request to inspect its details."
        )
        details_layout.addWidget(self.details)

        actions = QHBoxLayout()

        self.forward_button = QPushButton("Forward")
        self.forward_button.clicked.connect(
            lambda: self.resolve_selected("forward")
        )

        self.drop_button = QPushButton("Drop")
        self.drop_button.clicked.connect(
            lambda: self.resolve_selected("drop")
        )

        actions.addWidget(self.forward_button)
        actions.addWidget(self.drop_button)
        actions.addStretch(1)

        details_layout.addLayout(actions)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(pending_box)
        splitter.addWidget(details_box)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 2)

        layout.addWidget(splitter, 1)

        self._set_action_buttons(False)

    def _set_action_buttons(self, enabled: bool) -> None:
        self.forward_button.setEnabled(enabled)
        self.drop_button.setEnabled(enabled)

    def refresh(self) -> None:
        self.refresh_button.setEnabled(False)
        self.status_label.setText("Refreshing interception status...")

        self.main_window.submit(
            self.client.snapshot,
            on_result=self._show_snapshot,
            on_error=self._show_error,
            label="Refresh intercepted requests",
        )

    def set_interception(self, enabled: bool) -> None:
        self.enable_button.setEnabled(False)
        self.disable_button.setEnabled(False)
        self.refresh_button.setEnabled(False)

        action = "Enabling" if enabled else "Disabling"
        self.status_label.setText(f"{action} interception...")

        self.main_window.submit(
            lambda: self.client.set_enabled(enabled),
            on_result=self._show_snapshot,
            on_error=self._show_error,
            label=f"{action} HTTP interception",
        )

    def resolve_selected(self, action: str) -> None:
        item = self.pending_list.currentItem()

        if item is None:
            return

        flow_id = item.data(Qt.ItemDataRole.UserRole)

        if not flow_id:
            return

        self._set_action_buttons(False)
        self.status_label.setText(
            f"{action.capitalize()}ing selected request..."
        )

        self.main_window.submit(
            lambda: self.client.resolve(str(flow_id), action),
            on_result=self._show_snapshot,
            on_error=self._show_error,
            label=f"{action.capitalize()} intercepted request",
        )

    def _show_snapshot(self, result: dict[str, Any]) -> None:
        self.enable_button.setEnabled(True)
        self.disable_button.setEnabled(True)
        self.refresh_button.setEnabled(True)

        status = result.get("status") or {}
        requests = result.get("requests") or []

        enabled = bool(status.get("enabled"))
        pending_count = status.get("pending_count", len(requests))

        state = "Enabled" if enabled else "Disabled"
        self.status_label.setText(
            f"Interception: {state} | Pending requests: {pending_count}"
        )

        selected_flow = None
        current = self.pending_list.currentItem()

        if current is not None:
            selected_flow = current.data(Qt.ItemDataRole.UserRole)

        self.pending_list.clear()
        self._requests.clear()

        for request in requests:
            if not isinstance(request, dict):
                continue

            flow_id = request.get("flow_id")

            if not flow_id:
                continue

            flow_id = str(flow_id)
            self._requests[flow_id] = request

            method = str(request.get("method") or "HTTP")
            url = str(request.get("url") or "(URL unavailable)")

            item = QListWidgetItem(f"{method}  {url}")
            item.setData(Qt.ItemDataRole.UserRole, flow_id)
            self.pending_list.addItem(item)

            if flow_id == selected_flow:
                self.pending_list.setCurrentItem(item)

        if self.pending_list.currentItem() is None:
            self.details.clear()
            self._set_action_buttons(False)

    def _show_selected_request(
        self,
        current: QListWidgetItem | None,
        previous: QListWidgetItem | None = None,
    ) -> None:
        if current is None:
            self.details.clear()
            self._set_action_buttons(False)
            return

        flow_id = current.data(Qt.ItemDataRole.UserRole)
        request = self._requests.get(str(flow_id))

        if request is None:
            self._set_action_buttons(False)
            return

        self.details.setPlainText(
            json.dumps(
                request,
                indent=2,
                ensure_ascii=False,
            )
        )
        self._set_action_buttons(True)

    def _show_error(self, message: str) -> None:
        self.enable_button.setEnabled(True)
        self.disable_button.setEnabled(True)
        self.refresh_button.setEnabled(True)
        self._set_action_buttons(
            self.pending_list.currentItem() is not None
        )
        self.status_label.setText(f"Intercept error: {message}")
