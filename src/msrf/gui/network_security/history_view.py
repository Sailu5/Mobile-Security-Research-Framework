
"""GUI view for captured HTTP traffic in MSRF."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from msrf.network_testing.history import SessionTrafficHistory


class HistoryView(QWidget):
    """Display HTTP request and response metadata captured by MSRF."""
    def clear_history(self) -> None:
        """Clear the current session's HTTP history."""
        self.history.clear()
        self._entries.clear()

        self.table.setRowCount(0)
        self.request_details.clear()
        self.response_details.clear()

        self.status_label.setText("Captured HTTP flows: 0")
    def __init__(
        self,
        event_file: str | Path,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)

        self.history = SessionTrafficHistory(event_file)
        self._entries: list[dict[str, Any]] = []

        self._build_ui()

        self.timer = QTimer(self)
        self.timer.setInterval(2000)
        self.timer.timeout.connect(self.refresh)
        self.timer.start()

        self.refresh()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)

        heading = QLabel("HTTP Traffic History")
        layout.addWidget(heading)

        toolbar = QHBoxLayout()

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText(
            "Search method, host, URL or status..."
        )
        self.search_input.textChanged.connect(self.refresh)

        self.refresh_button = QPushButton("Refresh")
        self.refresh_button.clicked.connect(self.refresh)

        self.auto_refresh = QCheckBox("Auto refresh")
        self.auto_refresh.setChecked(True)
        self.auto_refresh.toggled.connect(self._toggle_auto_refresh)
        self.clear_button = QPushButton("Clear History")
        self.clear_button.clicked.connect(self.clear_history)

        toolbar.addWidget(self.clear_button)

        toolbar.addWidget(self.search_input, 1)
        toolbar.addWidget(self.refresh_button)
        toolbar.addWidget(self.auto_refresh)

        layout.addLayout(toolbar)

        self.status_label = QLabel("Waiting for captured traffic...")
        layout.addWidget(self.status_label)

        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(
            ["Method", "Host", "URL", "Status","MIME Type", "Duration (ms)"]
        )
        self.table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.table.setSelectionMode(
            QAbstractItemView.SelectionMode.SingleSelection
        )
        self.table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self.table.setSortingEnabled(False)
        self.table.verticalHeader().setVisible(False)

        header = self.table.horizontalHeader()
        header.setSectionResizeMode(
            0, QHeaderView.ResizeMode.ResizeToContents
        )
        header.setSectionResizeMode(
            1, QHeaderView.ResizeMode.ResizeToContents
        )
        header.setSectionResizeMode(
            2, QHeaderView.ResizeMode.Stretch
        )
        header.setSectionResizeMode(
            3, QHeaderView.ResizeMode.ResizeToContents
        )
        header.setSectionResizeMode(
            4, QHeaderView.ResizeMode.ResizeToContents
        )
        header.setSectionResizeMode(
            5, QHeaderView.ResizeMode.ResizeToContents
        )

        self.table.itemSelectionChanged.connect(self._show_details)

        # Request and Response panels displayed horizontally.
        self.details_splitter = QSplitter(Qt.Orientation.Horizontal)

        request_box = QGroupBox("REQUEST")
        request_layout = QVBoxLayout(request_box)

        self.request_details = QPlainTextEdit()
        self.request_details.setReadOnly(True)
        self.request_details.setPlaceholderText("Request details")

        request_layout.addWidget(self.request_details)

        response_box = QGroupBox("RESPONSE")
        response_layout = QVBoxLayout(response_box)

        self.response_details = QPlainTextEdit()
        self.response_details.setReadOnly(True)
        self.response_details.setPlaceholderText("Response details")

        response_layout.addWidget(self.response_details)

        self.details_splitter.addWidget(request_box)
        self.details_splitter.addWidget(response_box)
        self.details_splitter.setStretchFactor(0, 1)
        self.details_splitter.setStretchFactor(1, 1)

        # History table above, side-by-side details below.
        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.addWidget(self.table)
        splitter.addWidget(self.details_splitter)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)

        layout.addWidget(splitter)

    def _toggle_auto_refresh(self, enabled: bool) -> None:
        if enabled:
            self.timer.start()
        else:
            self.timer.stop()

    def refresh(self) -> None:
        """Reload captured events and update the history table."""
        selected_flow = None
        current_row = self.table.currentRow()

        if current_row >= 0:
            item = self.table.item(current_row, 0)
            if item is not None:
                selected_flow = item.data(Qt.ItemDataRole.UserRole)

        entries = self.history.poll()
        query = self.search_input.text().strip().lower()

        if query:
            entries = [
                entry
                for entry in entries
                if query in " ".join(
                    str(value or "")
                    for value in (
                        entry.get("method"),
                        entry.get("host"),
                        entry.get("url"),
                        entry.get("status_code"),
                    )
                ).lower()
            ]

        self._entries = entries
        self.table.setRowCount(0)

        selected_row = -1

        for row, entry in enumerate(entries):
            self.table.insertRow(row)

            duration = entry.get("duration_ms")

            duration_text = (
                f"{duration:.2f}"
                if isinstance(duration, (int, float))
                else ""
            )

            request = entry.get("request") or {}
            response = entry.get("response") or {}

            # Prefer response MIME type, falling back to request MIME type.
            mime_type = (
                response.get("mime_type")
                or request.get("mime_type")
                or ""
            )

            values = [
                entry.get("method", ""),
                entry.get("host", ""),
                entry.get("url", ""),
                entry.get("status_code") or "",
                mime_type,
                duration_text,
            ]

            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))

                if column == 0:
                    item.setData(
                        Qt.ItemDataRole.UserRole,
                        entry.get("flow_id"),
                    )

                self.table.setItem(row, column, item)

            if entry.get("flow_id") == selected_flow:
                selected_row = row

        if selected_row >= 0:
            self.table.selectRow(selected_row)
        elif entries:
            self.table.selectRow(0)
        else:
            self.request_details.clear()
            self.response_details.clear()

        self.status_label.setText(
            f"Captured HTTP flows: {len(entries)}"
        )


    def _format_event_details(
        self,
        event: dict[str, Any] | None,
        event_type: str,
    ) -> str:
        """Format HTTP event metadata, headers and body for display."""
        if not event:
            return (
                "Response not received yet."
                if event_type == "RESPONSE"
                else "No request details available."
            )

        lines = []

        if event_type == "REQUEST":
            lines.append(
                f'{event.get("method", "")} {event.get("url", "")}'
            )
        else:
            status = event.get("status_code", "")
            reason = event.get("reason", "")
            lines.append(f"HTTP {status} {reason}".strip())

            duration = event.get("duration_ms")
            if duration is not None:
                lines.append(f"Duration: {duration} ms")

        mime_type = event.get("mime_type") or "Unknown"
        lines.append(f"MIME Type: {mime_type}")

        lines.append("")
        lines.append("HEADERS")
        lines.append("-" * 50)

        headers = event.get("headers") or {}

        if headers:
            lines.append(
                json.dumps(headers, indent=2, ensure_ascii=False)
            )
        else:
            lines.append("No headers available.")

        lines.append("")
        lines.append("BODY")
        lines.append("-" * 50)

        body = event.get("body") or ""

        if body:
            lines.append(body)
        else:
            lines.append("No textual body captured.")

        note = event.get("body_note")
        if note:
            lines.append("")
            lines.append(f"Note: {note}")

        return "\n".join(lines)

    def _show_details(self) -> None:
        """Display request and response details for the selected flow."""
        row = self.table.currentRow()

        if row < 0:
            return

        item = self.table.item(row, 0)
        if item is None:
            return

        flow_id = item.data(Qt.ItemDataRole.UserRole)

        entry = next(
            (
                candidate
                for candidate in self._entries
                if candidate.get("flow_id") == flow_id
            ),
            None,
        )

        if entry is None:
            return

        request = entry.get("request") or {}
        response = entry.get("response") or {}

        self.request_details.setPlainText(
            self._format_event_details(request, "REQUEST")
        )

        self.response_details.setPlainText(
            self._format_event_details(response, "RESPONSE")
        )

    def selected_entry(self) -> dict[str, Any] | None:
        """Return a copy of the currently selected HTTP history entry."""
        row = self.table.currentRow()

        if row < 0:
            return None

        item = self.table.item(row, 0)
        if item is None:
            return None

        flow_id = item.data(Qt.ItemDataRole.UserRole)

        entry = next(
            (
                candidate
                for candidate in self._entries
                if candidate.get("flow_id") == flow_id
            ),
            None,
        )

        if entry is None:
            return None

        return json.loads(json.dumps(entry))
