
"""Proxy controls for the Network Security workspace."""

from __future__ import annotations

import json

from PyQt6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)


class ProxyView(QWidget):
    def __init__(self, main_window, parent=None) -> None:
        super().__init__(parent)
        self.main_window = main_window

        layout = QVBoxLayout(self)

        controls = QHBoxLayout()
        controls.addWidget(QLabel("Mode:"))

        self.mode = QComboBox()
        self.mode.addItems(["regular", "transparent", "wireguard", "socks5"])
        controls.addWidget(self.mode)

        start = QPushButton("Start capture")
        stop = QPushButton("Stop capture")
        status = QPushButton("Status")

        controls.addWidget(start)
        controls.addWidget(stop)
        controls.addWidget(status)
        controls.addStretch(1)

        layout.addLayout(controls)

        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        layout.addWidget(self.output, 1)

        start.clicked.connect(self.start_capture)
        stop.clicked.connect(self.stop_capture)
        status.clicked.connect(self.check_status)

    def _show_result(self, result) -> None:
        self.output.appendPlainText(
            json.dumps(result, indent=2, default=str)
        )

    def _show_error(self, error: str) -> None:
        self.output.appendPlainText(f"Error: {error}")

    def start_capture(self) -> None:
        mode = self.mode.currentText()
        self.output.appendPlainText(f"Starting proxy ({mode})...")
        self.main_window.submit(
            lambda: self.main_window.engine("proxy").start_capture(mode=mode),
            on_result=self._show_result,
            on_error=self._show_error,
            label="Start network proxy",
        )

    def stop_capture(self) -> None:
        self.output.appendPlainText("Stopping proxy...")
        self.main_window.submit(
            lambda: self.main_window.engine("proxy").stop_capture(),
            on_result=self._show_result,
            on_error=self._show_error,
            label="Stop network proxy",
        )

    def check_status(self) -> None:
        self.main_window.submit(
            lambda: self.main_window.engine("proxy").status(),
            on_result=self._show_result,
            on_error=self._show_error,
            quiet=True,
            label="Check network proxy status",
        )
