
"""Android network setup controls for the Network Security workspace."""

from __future__ import annotations

import json

from PyQt6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)


class NetworkView(QWidget):
    def __init__(self, main_window, parent=None) -> None:
        super().__init__(parent)
        self.main_window = main_window

        layout = QVBoxLayout(self)

        description = QLabel(
            "Configure Android device networking and local interception."
        )
        layout.addWidget(description)

        controls = QHBoxLayout()

        actions = [
            ("Host IPs", "host_ips"),
            ("Install CA on device", "install_ca"),
            ("Setup local interception", "setup_local"),
            ("Setup anywhere (WireGuard)", "setup_anywhere"),
        ]

        for label, method in actions:
            button = QPushButton(label)
            button.clicked.connect(
                lambda checked=False, name=method: self.run_action(name)
            )
            controls.addWidget(button)

        controls.addStretch(1)
        layout.addLayout(controls)

        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        layout.addWidget(self.output, 1)

    def run_action(self, method: str) -> None:
        self.output.appendPlainText(f"Running {method}...")

        def work():
            engine = self.main_window.engine("network")
            return getattr(engine, method)()

        self.main_window.submit(
            work,
            on_result=lambda result: self.output.appendPlainText(
                json.dumps(result, indent=2, default=str)
            ),
            on_error=lambda error: self.output.appendPlainText(
                f"Error: {error}"
            ),
            label=f"Network: {method}",
        )
