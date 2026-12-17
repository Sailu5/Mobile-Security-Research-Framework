
"""Unified Network Security workspace."""

from __future__ import annotations

from PyQt6.QtWidgets import QTabWidget, QVBoxLayout, QWidget

from .network_security.history_view import HistoryView
from .network_security.proxy_view import ProxyView
from .network_security.network_view import NetworkView
from .network_security.planned_view import PlannedView
from .network_security.repeater_view import RepeaterView
from .network_security.intercept_view import InterceptView

class NetworkSecurityView(QWidget):
    """Container for all Network Security features."""

    def __init__(self, main_window, parent=None) -> None:
        super().__init__(parent)

        self.main_window = main_window

        layout = QVBoxLayout(self)

        self.sections = QTabWidget()
        self.sections.setDocumentMode(True)

        layout.addWidget(self.sections)

        # 1. Proxy
        self.proxy_view = ProxyView(main_window, self)
        self.sections.addTab(self.proxy_view, "Proxy")

        # 2. HTTP History - existing implementation
        self.history_view = HistoryView(
            main_window.config.logs_dir / "traffic-events.jsonl",
            self,
        )
        self.sections.addTab(self.history_view, "HTTP History")

        # 3. Intercept - future implementation
        self.intercept_view = InterceptView(main_window, self)
        self.sections.addTab(self.intercept_view, "Intercept")

        # 4. Repeater - future implementation
        self.repeater_view = RepeaterView(
            main_window,
            self.history_view,
            self,
        )
        self.sections.addTab(self.repeater_view, "Repeater")

        # 5. Android Network
        self.network_view = NetworkView(main_window, self)
        self.sections.addTab(self.network_view, "Network")
