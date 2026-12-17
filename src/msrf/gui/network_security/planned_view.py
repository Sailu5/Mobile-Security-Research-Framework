
"""Honest placeholder for network features not implemented yet."""

from PyQt6.QtWidgets import QLabel, QVBoxLayout, QWidget


class PlannedView(QWidget):
    def __init__(self, feature_name: str, description: str, parent=None):
        super().__init__(parent)

        layout = QVBoxLayout(self)

        title = QLabel(feature_name)
        title.setStyleSheet("font-size: 18px; font-weight: bold;")

        status = QLabel("Not implemented yet")
        status.setStyleSheet("color: #b36b00; font-weight: bold;")

        details = QLabel(description)
        details.setWordWrap(True)

        layout.addWidget(title)
        layout.addWidget(status)
        layout.addWidget(details)
        layout.addStretch(1)
