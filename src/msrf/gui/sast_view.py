"""Static-analysis (SAST) view: tabular results plus an APK file browser.

Presents the full output of every MobSF analyzer as sortable tables (findings,
permissions, certificate, manifest, network, code analysis, binary/NDK,
trackers, URLs/domains, secrets, components) and lets the user browse the app's
internal files and view their contents. All engine calls run on worker threads
so the UI stays smooth.
"""

from __future__ import annotations
import json
import plistlib

from typing import Any

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QBrush, QColor, QFont
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
    QStackedWidget,
)

from . import theme
from .table_tools import install_copy_menu


def _sev_brush(severity: str) -> QBrush | None:
    color = theme.SEVERITY_COLORS.get(str(severity).lower())
    return QBrush(QColor(color)) if color else None


class _Table(QTableWidget):
    """A read-only, sortable results table."""

    def __init__(self, headers: list[str]) -> None:
        super().__init__(0, len(headers))
        self.setHorizontalHeaderLabels(headers)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setAlternatingRowColors(True)
        self.setSortingEnabled(True)
        self.verticalHeader().setVisible(False)
        self.horizontalHeader().setSectionResizeMode(
            len(headers) - 1, QHeaderView.ResizeMode.Stretch
        )
        self.setWordWrap(False)
        self._sorted_once = False
        install_copy_menu(self)  # right-click: copy rows as TSV / JSON / Markdown

    def fill(self, rows: list[list[Any]], sev_col: int | None = None) -> None:
        self.setSortingEnabled(False)
        self.setRowCount(0)
        for row in rows:
            r = self.rowCount()
            self.insertRow(r)
            for c, value in enumerate(row):
                is_sev = sev_col is not None and c == sev_col
                item = theme.SeverityItem(str(value)) if is_sev else QTableWidgetItem(str(value))
                if is_sev:
                    brush = _sev_brush(value)
                    if brush:
                        item.setForeground(brush)
                        f = item.font()
                        f.setBold(True)
                        item.setFont(f)
                self.setItem(r, c, item)
        if sev_col is not None and not self._sorted_once:
            # Default view: most severe first. Later header clicks are kept.
            self.horizontalHeader().setSortIndicator(sev_col, Qt.SortOrder.AscendingOrder)
            self._sorted_once = True
        self.setSortingEnabled(True)
        self.resizeColumnsToContents()
        self.horizontalHeader().setSectionResizeMode(
            self.columnCount() - 1, QHeaderView.ResizeMode.Stretch
        )


class SASTView(QWidget):
    """The Static (SAST) tab."""

    def __init__(self, host) -> None:
        super().__init__()
        self.host = host
        self._hash: str | None = None
        self._build()

    # -- construction ----------------------------------------------------

    def _build(self) -> None:
        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 8, 8, 8)
        lay.setSpacing(6)

        bar = QHBoxLayout()
        self.path = QLineEdit()
        self.path.setPlaceholderText("Select an APK or IPA to analyse…")
        open_btn = QPushButton("Open…")
        self.scan_btn = QPushButton("Analyze")
        self.scan_btn.setObjectName("primary")
        self.onestep_btn = QPushButton("One-Step Assessment")
        self.onestep_btn.setToolTip(
            "Scan, collect findings and generate a PDF report in one step")
        self.export_btn = QPushButton("Export report")
        self.export_btn.setEnabled(False)
        bar.addWidget(QLabel("Application:"))
        bar.addWidget(self.path, 1)
        bar.addWidget(open_btn)
        bar.addWidget(self.scan_btn)
        bar.addWidget(self.onestep_btn)
        bar.addWidget(self.export_btn)
        lay.addLayout(bar)

        self.summary = QLabel("No analysis yet. Analysis runs in-process; no server or login required.")
        self.summary.setStyleSheet("padding:4px;")
        lay.addWidget(self.summary)

                # Platform selector
        platform_bar = QHBoxLayout()
        self.android_btn = QPushButton("Android")
        self.ios_btn = QPushButton("iOS")

        self.android_btn.setCheckable(True)
        self.ios_btn.setCheckable(True)
        self.android_btn.setChecked(True)

        platform_bar.addWidget(self.android_btn)
        platform_bar.addWidget(self.ios_btn)
        platform_bar.addStretch(1)
        lay.addLayout(platform_bar)

        # Keep self.tabs as the Android workspace for existing tests/API.
        self.tabs = QTabWidget()

        # Dedicated iOS workspace.
        self.ios_tabs = QTabWidget()

        # Switch between the two report workspaces.
        self.platform_stack = QStackedWidget()
        self.platform_stack.addWidget(self.tabs)
        self.platform_stack.addWidget(self.ios_tabs)

        lay.addWidget(self.platform_stack, 1)

        self.android_btn.clicked.connect(
            lambda: self._select_platform("android")
        )
        self.ios_btn.clicked.connect(
            lambda: self._select_platform("ios")
        )

        self.t_overview = _Table(["Property", "Value"])
        self.t_findings = _Table(["Severity", "Category", "Issue", "Description"])
        self.t_perms = _Table(["Permission", "Status", "Info"])
        self.t_cert = _Table(["Severity", "Finding", "Detail"])
        self.t_manifest = _Table(["Severity", "Issue", "Description"])
        self.t_network = _Table(["Severity", "Finding"])
        self.t_code = _Table(["Severity", "Rule", "Standards", "Files"])
        self.t_binary = _Table(["File", "Check", "Severity", "Description"])
        self.t_trackers = _Table(["Tracker", "Categories"])
        self.t_urls = _Table(["Type", "Value", "Location"])
        self.t_secrets = _Table(["Possible hardcoded secret"])
        self.t_components = _Table(["Type", "Name", "Exported"])
        self.t_api = _Table(["API usage", "Files"])
        self.t_malware = _Table(["Permission", "Type", "Description"])
        self.t_apkid = _Table(["DEX", "Type", "Value"])
        self.t_behaviour = _Table(["Severity", "Behaviour", "Files"])
        self.t_sbom = _Table(["Package / dependency"])
        self.t_niap = _Table(["Requirement", "Detail"])
        self.t_permmap = _Table(["Permission", "Files"])
        self.t_ios = _Table(["Section", "Property", "Value"])
        self.t_strings = _Table(["Source", "String"])
        self.raw_view = QPlainTextEdit()
        self.raw_view.setReadOnly(True)
        self.raw_view.setFont(QFont("Consolas", 9))
        self.raw_view.setPlaceholderText("Full raw MobSF report (JSON) appears here after analysis.")

        self.tabs.addTab(self.t_overview, "Overview")
        self.tabs.addTab(self.t_findings, "Findings")
        self.tabs.addTab(self.t_perms, "Permissions")
        self.tabs.addTab(self.t_cert, "Certificate")
        self.tabs.addTab(self.t_manifest, "Manifest")
        self.tabs.addTab(self.t_network, "Network")
        self.tabs.addTab(self.t_code, "Code Analysis")
        self.tabs.addTab(self.t_binary, "Binary / NDK")
        self.tabs.addTab(self.t_api, "API")
        self.tabs.addTab(self.t_malware, "Malware Perms")
        self.tabs.addTab(self.t_apkid, "APKID")
        self.tabs.addTab(self.t_behaviour, "Behaviour")
        self.tabs.addTab(self.t_niap, "NIAP")
        self.tabs.addTab(self.t_permmap, "Perm Mapping")
        self.tabs.addTab(self.t_trackers, "Trackers")
        self.tabs.addTab(self.t_urls, "URLs / Domains / Email")
        self.tabs.addTab(self.t_secrets, "Secrets")
        self.tabs.addTab(self.t_sbom, "SBOM")
        self.tabs.addTab(self.t_strings, "Strings")
        self.tabs.addTab(self.t_components, "Components")
        self.tabs.addTab(self.t_ios, "iOS")
        self.tabs.addTab(self._build_files_tab(), "Files")
        self.tabs.addTab(self.raw_view, "Raw JSON")
        self._build_ios_tabs()

        open_btn.clicked.connect(self._open)
        self.scan_btn.clicked.connect(self._scan)
        self.onestep_btn.clicked.connect(self._one_step)
        self.export_btn.clicked.connect(self._export)

    def _select_platform(self, platform: str) -> None:
        is_android = platform == "android"

        self.platform_stack.setCurrentIndex(0 if is_android else 1)
        self.android_btn.setChecked(is_android)
        self.ios_btn.setChecked(not is_android)

    def _build_ios_tabs(self) -> None:
        self.ios_overview = _Table(["Property", "Value"])
        self.ios_findings = _Table(
            ["Category", "Severity", "Issue", "Description"]
        )
        self.ios_permissions = _Table(
            ["Privacy Key", "Status", "Usage Description", "Detail"]
        )
        self.ios_certificate = _Table(
            ["Check", "Status", "Severity", "Description"]
        )
        self.ios_manifest = _Table(
            ["Section", "Property", "Value"]
        )
        self.ios_network = _Table(
            ["Category", "Severity", "Finding", "Detail"]
        )
        self.ios_code = _Table(
            ["Severity", "Rule", "Standards", "Files"]
        )
        self.ios_binary = _Table(
            ["Library / Binary", "Check", "Status", "Severity", "Description"]
        )
        self.ios_api = _Table(
            ["API", "Description", "Files"]
        )
        self.ios_trackers = _Table(
            ["Tracker", "Categories"]
        )
        self.ios_urls = _Table(
            ["Type", "Value", "Location"]
        )
        self.ios_secrets = _Table(
            ["Extracted value", "Source / Detail"]
        )
        self.ios_strings = _Table(
            ["Source", "String"]
        )
        self.ios_files = _Table(
            ["Category", "File", "Description"]
        )

        self.ios_raw_json = QPlainTextEdit()
        self.ios_raw_json.setReadOnly(True)
        self.ios_raw_json.setLineWrapMode(
            QPlainTextEdit.LineWrapMode.NoWrap
        )

        sections = [
            (self.ios_overview, "Overview"),
            (self.ios_findings, "Findings"),
            (self.ios_permissions, "Permissions"),
            (self.ios_certificate, "Certificate & Signing"),
            (self.ios_manifest, "Manifest"),
            (self.ios_network, "Network Security"),
            (self.ios_code, "Code Analysis"),
            (self.ios_binary, "Binary & Libraries"),
            (self.ios_api, "API Analysis"),
            (self.ios_trackers, "Trackers"),
            (self.ios_urls, "URLs / Domains / Email"),
            (self.ios_secrets, "Secrets"),
            (self.ios_strings, "Strings"),
            (self.ios_raw_json, "Raw JSON"),
        ]

        for widget, title in sections:
            self.ios_tabs.addTab(widget, title)
            self.ios_tabs.addTab(self.ios_files, "Files")
            self.ios_tabs.addTab(self.ios_raw_json, "Raw JSON")


    def _build_files_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        splitter = QSplitter(Qt.Orientation.Horizontal)
        self.file_tree = QTreeWidget()
        self.file_tree.setHeaderLabels(["Internal files"])
        self.file_tree.setColumnCount(1)
        self.viewer = QPlainTextEdit()
        self.viewer.setReadOnly(True)
        self.viewer.setPlaceholderText("Select a file to view its contents.")
        self.viewer.setFont(QFont("Consolas", 10))
        splitter.addWidget(self.file_tree)
        splitter.addWidget(self.viewer)
        splitter.setSizes([340, 720])
        lay.addWidget(splitter)
        self.file_tree.itemSelectionChanged.connect(self._open_file)
        return w

    # -- actions ---------------------------------------------------------

    def _open(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Select application", "", "Mobile apps (*.apk *.ipa);;All files (*)"
        )
        if path:
            self.path.setText(path)

    def _scan(self) -> None:
        p = self.path.text().strip()
        if not p:
            return
        self.summary.setText("Analyzing… running all MobSF analyzers in-process.")
        self.scan_btn.setEnabled(False)
        self.host.status(f"Analyzing {p} …")
        self.host.submit(
            lambda: self.host.engine("sast").scan(p),
            on_result=self._scanned,
            on_error=self._scan_failed,
            label=f"SAST scan: {p.rsplit('/', 1)[-1]}", params={"app": p},
        )

    def _one_step(self) -> None:
        p = self.path.text().strip()
        if not p:
            return
        self.summary.setText("One-Step Assessment: scan, collect findings, generate a report…")
        self.scan_btn.setEnabled(False)
        self.onestep_btn.setEnabled(False)
        self.host.status("One-Step Assessment running…")
        self.host.submit(
            lambda: self.host.engine("workflow").static_assessment(p, report_format="pdf"),
            on_result=self._one_step_done,
            on_error=self._scan_failed,
            label=f"One-Step: {p.rsplit('/', 1)[-1]}", params={"app": p},
        )

    def _one_step_done(self, res: dict) -> None:
        self.scan_btn.setEnabled(True)
        self.onestep_btn.setEnabled(True)
        self.summary.setText(
            f"One-Step done: score {res.get('security_score')}/100, "
            f"{res.get('findings_imported')} findings, report: {res.get('report')}"
        )
        self.host.status(f"One-Step report: {res.get('report')}", 12000)
        # Load the full report into the tables and refresh Findings.
        if res.get("scan_hash"):
            self._hash = res["scan_hash"]
            self.host.submit(
                lambda: self.host.engine("sast").report(res["scan_hash"]),
                on_result=self._populate,
            )
        if hasattr(self.host, "findings_view"):
            self.host.findings_view.refresh()

    def _scan_failed(self, err: str) -> None:
        self.scan_btn.setEnabled(True)
        self.onestep_btn.setEnabled(True)
        self.summary.setText(f"Analysis failed: {err}")
        self.host.status("Analysis failed")

    def _scanned(self, summary: dict) -> None:
        self._hash = summary.get("hash")
        self.host.submit(
            lambda: self.host.engine("sast").report(self._hash),
            on_result=self._populate,
            on_error=self._scan_failed,
        )


    def _populate(self, ctx: dict) -> None:
        """Route the report to the correct platform workspace."""
        self.scan_btn.setEnabled(True)
        self.export_btn.setEnabled(True)

        scan_type = str(ctx.get("scan_type", "")).lower()

        if scan_type == "ipa":
            self._populate_ios(ctx)
        else:
            self._populate_android(ctx)


    def _populate_android(self, ctx: dict) -> None:
        """Populate the existing Android SAST workspace."""
        self.scan_btn.setEnabled(True)
        self.export_btn.setEnabled(True)

        appsec = ctx.get("appsec") or {}
        self.summary.setText(
            f"{ctx.get('file_name')}  ·  {ctx.get('package_name')}  ·  "
            f"security score {appsec.get('security_score')}/100  ·  "
            f"HIGH {len(appsec.get('high', []) or [])}  "
            f"WARN {len(appsec.get('warning', []) or [])}  "
            f"INFO {len(appsec.get('info', []) or [])}"
        )

        self._fill_overview(ctx)
        self._fill_findings(appsec)
        self._fill_permissions(ctx)
        self._fill_certificate(ctx)
        self._fill_manifest(ctx)
        self._fill_network(ctx)
        self._fill_code(ctx)
        self._fill_binary(ctx)
        self._fill_api(ctx)
        self._fill_malware(ctx)
        self._fill_apkid(ctx)
        self._fill_behaviour(ctx)
        self._fill_niap(ctx)
        self._fill_permmap(ctx)
        self._fill_trackers(ctx)
        self._fill_urls(ctx)
        self._fill_secrets(ctx)
        self._fill_sbom(ctx)
        self._fill_strings(ctx)
        self._fill_components(ctx)
        self._fill_ios(ctx)
        self._fill_files(ctx.get("files") or [])

        import json as _json
        self.raw_view.setPlainText(_json.dumps(ctx, indent=2, default=str))

        self.host.status(
            f"Analysis complete: score {appsec.get('security_score')}/100", 8000
        )

        # Auto-collect findings into the central Findings store.
        if self._hash and hasattr(self.host, "import_scan_findings"):
            self.host.import_scan_findings(self._hash)


    def _populate_ios(self, ctx: dict) -> None:
        """Populate the iOS SAST workspace."""
        self.scan_btn.setEnabled(True)
        self.export_btn.setEnabled(True)

        appsec = ctx.get("appsec") or {}

        self.summary.setText(
            f"{ctx.get('file_name')}  ·  {ctx.get('bundle_id')}  ·  "
            f"security score {appsec.get('security_score')}/100  ·  "
            f"HIGH {len(appsec.get('high', []) or [])}  "
            f"WARN {len(appsec.get('warning', []) or [])}  "
            f"INFO {len(appsec.get('info', []) or [])}"
        )

        self._select_platform("ios")
        self._fill_ios_overview(ctx)

        self._fill_ios_findings(appsec)
        self._fill_ios_permissions(ctx.get("permissions") or {})
        self._fill_ios_certificate(ctx)
        self._fill_ios_manifest(ctx)
        self._fill_ios_network(ctx)
        self._fill_ios_code(ctx)
        self._fill_ios_binary(ctx)
        self._fill_ios_api(ctx)
        self._fill_ios_trackers(ctx)
        self._fill_ios_urls(ctx)
        self._fill_ios_secrets(ctx)
        self._fill_ios_strings(ctx)
        self._fill_ios_files(ctx)
        self._fill_ios_raw_json(ctx)

        self.host.status(
            f"iOS analysis complete: score "
            f"{appsec.get('security_score')}/100",
            8000,
        )



    def _fill_ios_overview(self, ctx: dict) -> None:
        """Display the main metadata from an IPA report."""

        table = self.ios_overview
        appsec = ctx.get("appsec") or {}
        binary_info = ctx.get("binary_info") or {}

        rows = [
            ("File name", ctx.get("file_name") or appsec.get("file_name")),
            ("App name", ctx.get("app_name") or appsec.get("app_name")),
            ("Bundle ID", ctx.get("bundle_id")),
            ("App type", ctx.get("app_type")),
            ("Version", ctx.get("app_version") or appsec.get("version_name")),
            ("Build", ctx.get("build")),
            ("SDK", ctx.get("sdk_name")),
            ("Platform", ctx.get("platform")),
            ("Minimum iOS version", ctx.get("min_os_version")),
            ("Supported platforms", ctx.get("bundle_supported_platforms")),
            ("Binary information / Architecture", binary_info),
            ("File size", ctx.get("size")),
            ("MD5", ctx.get("md5") or appsec.get("hash")),
            ("SHA1", ctx.get("sha1")),
            ("SHA256", ctx.get("sha256")),
            ("Security score", appsec.get("security_score")),
        ]

        # Prevent Qt sorting from moving rows while their cells are populated.
        sorting_enabled = table.isSortingEnabled()
        table.setSortingEnabled(False)

        try:
            table.setRowCount(0)

            for key, value in rows:
                if value is None or value == "":
                    value = "Not available"

                row = table.rowCount()
                table.insertRow(row)

                table.setItem(row, 0, QTableWidgetItem(str(key)))
                table.setItem(row, 1, QTableWidgetItem(_clean(value)))

        finally:
            table.setSortingEnabled(sorting_enabled)

    def _fill_ios_findings(self, appsec: dict) -> None:
        """Populate iOS findings from MobSF appsec data."""

        table = self.ios_findings

        severity_order = (
            ("high", "HIGH"),
            ("warning", "WARNING"),
            ("info", "INFO"),
            ("secure", "SECURE"),
            ("hotspot", "HOTSPOT"),
        )

        rows = []

        for category, severity in severity_order:
            entries = appsec.get(category) or []

            # MobSF normally returns a list, but handle unexpected values safely.
            if isinstance(entries, dict):
                entries = [entries]
            elif not isinstance(entries, (list, tuple)):
                entries = [entries]

            for entry in entries:
                if isinstance(entry, dict):
                    section = (
                        entry.get("section")
                        or entry.get("category")
                        or entry.get("source")
                        or "General"
                    )
                    title = (
                        entry.get("title")
                        or entry.get("name")
                        or entry.get("issue")
                        or "Untitled finding"
                    )
                    description = (
                        entry.get("description")
                        or entry.get("detail")
                        or entry.get("details")
                        or ""
                    )
                else:
                    section = "General"
                    title = entry
                    description = ""

                rows.append([
                    _clean(section),
                    severity,
                    _clean(title),
                    _clean(description),
                ])

        table.fill(rows, sev_col=1)


    def _fill_ios_permissions(self, permissions: dict) -> None:
        """Populate iOS privacy permissions from MobSF report data."""

        table = self.ios_permissions
        rows = []

        if not isinstance(permissions, dict):
            permissions = {}

        for privacy_key, details in permissions.items():
            if isinstance(details, dict):
                status = details.get("status") or "Not available"
                usage = details.get("info") or "Not available"
                description = details.get("description") or "Not available"
            else:
                status = "Not available"
                usage = str(details) if details else "Not available"
                description = "Not available"

            rows.append([
                _clean(privacy_key),
                _clean(status),
                _clean(usage),
                _clean(description),
            ])

        table.fill(rows)


    def _fill_ios_certificate(self, ctx: dict) -> None:
        """Populate iOS binary-signing and certificate/key file analysis."""

        table = self.ios_certificate
        rows = []

        # Binary-level security and code-signature checks.
        dylib_analysis = ctx.get("dylib_analysis") or []

        if isinstance(dylib_analysis, dict):
            dylib_analysis = [dylib_analysis]

        for binary in dylib_analysis:
            if not isinstance(binary, dict):
                continue

            binary_name = binary.get("name") or "Unknown binary"

            for check_name, result in binary.items():
                if check_name == "name" or not isinstance(result, dict):
                    continue

                status_value = next(
                    (
                        value for key, value in result.items()
                        if key not in ("severity", "description")
                    ),
                    None,
                )

                severity = result.get("severity") or "info"
                description = result.get("description") or ""

                if isinstance(status_value, bool):
                    status = "Present" if status_value else "Absent"
                elif status_value is None:
                    status = "Not available"
                else:
                    status = str(status_value)

                rows.append([
                    _clean(binary_name),
                    _clean(check_name.replace("_", " ").title()),
                    status,
                    _clean(severity).upper(),
                    _clean(description),
                ])

        # Certificate/key files detected inside the IPA.
        file_analysis = ctx.get("file_analysis") or []

        if isinstance(file_analysis, dict):
            file_analysis = [file_analysis]

        for section in file_analysis:
            if not isinstance(section, dict):
                continue

            issue = section.get("issue") or "File analysis"
            files = section.get("files") or []

            if isinstance(files, dict):
                files = [files]

            for file_entry in files:
                if not isinstance(file_entry, dict):
                    continue

                file_path = file_entry.get("file_path") or "Unknown file"

                rows.append([
                    _clean(issue),
                    "Detected file",
                    "Found",
                    "INFO",
                    _clean(file_path),
                ])

        table.fill(rows, sev_col=3)


    def _fill_ios_manifest(self, ctx: dict) -> None:
        """Populate iOS manifest information from the MobSF IPA report."""

        table = self.ios_manifest
        rows = []

        # Parse Info.plist XML.
        info_plist = ctx.get("info_plist")
        plist_data = {}

        if isinstance(info_plist, dict):
            plist_data = info_plist
        elif isinstance(info_plist, (str, bytes)):
            try:
                raw = (
                    info_plist.encode("utf-8")
                    if isinstance(info_plist, str)
                    else info_plist
                )
                plist_data = plistlib.loads(raw)
            except (ValueError, TypeError, plistlib.InvalidFileException):
                plist_data = {}

        if isinstance(plist_data, dict):
            for key, value in plist_data.items():
                rows.append([
                    "Info.plist",
                    _clean(key),
                    _clean(value),
                ])

        # Registered custom URL schemes.
        url_types = ctx.get("bundle_url_types") or []

        if isinstance(url_types, dict):
            url_types = [url_types]

        for index, url_type in enumerate(url_types):
            if not isinstance(url_type, dict):
                continue

            url_name = url_type.get("CFBundleURLName") or "Unnamed URL type"
            schemes = url_type.get("CFBundleURLSchemes") or []

            if not isinstance(schemes, (list, tuple)):
                schemes = [schemes]

            for scheme in schemes:
                rows.append([
                    "URL Type",
                    _clean(url_name),
                    _clean(scheme),
                ])

        # Supported Apple platforms.
        platforms = ctx.get("bundle_supported_platforms") or []

        if not isinstance(platforms, (list, tuple)):
            platforms = [platforms]

        for platform in platforms:
            rows.append([
                "Supported Platform",
                "Platform",
                _clean(platform),
            ])

        # Entitlements, only when MobSF actually provides them.
        entitlements = ctx.get("entitlements")

        if isinstance(entitlements, dict):
            for key, value in entitlements.items():
                rows.append([
                    "Entitlements",
                    _clean(key),
                    _clean(value),
                ])
        elif entitlements:
            rows.append([
                "Entitlements",
                "Available data",
                _clean(entitlements),
            ])
        else:
            rows.append([
                "Entitlements",
                "Availability",
                "Not provided by MobSF report",
            ])

        table.fill(rows)


    def _fill_ios_network(self, ctx: dict) -> None:
        """Populate iOS ATS, domain, URL and Firebase analysis."""

        table = self.ios_network
        rows = []

        # App Transport Security findings.
        ats_analysis = ctx.get("ats_analysis") or {}
        ats_findings = (
            ats_analysis.get("ats_findings", [])
            if isinstance(ats_analysis, dict)
            else []
        )

        if isinstance(ats_findings, dict):
            ats_findings = [ats_findings]

        for finding in ats_findings:
            if not isinstance(finding, dict):
                continue

            rows.append([
                "App Transport Security",
                _clean(finding.get("severity") or "INFO").upper(),
                _clean(finding.get("issue") or "ATS finding"),
                _clean(finding.get("description") or ""),
            ])

        # Detected domains.
        domains = ctx.get("domains") or {}

        if isinstance(domains, dict):
            for domain, details in domains.items():
                if isinstance(details, dict):
                    description = details.get("description") or details
                    severity = details.get("severity") or "INFO"
                else:
                    description = details
                    severity = "INFO"

                rows.append([
                    "Domain",
                    _clean(severity).upper(),
                    _clean(domain),
                    _clean(description),
                ])

        elif isinstance(domains, (list, tuple)):
            for domain in domains:
                rows.append([
                    "Domain",
                    "INFO",
                    _clean(domain),
                    "",
                ])

        # Extracted URL candidates and their source files.
        url_groups = ctx.get("urls") or []

        if isinstance(url_groups, dict):
            url_groups = [url_groups]

        for group in url_groups:
            if not isinstance(group, dict):
                continue

            source_path = group.get("path") or "Unknown source"
            extracted_urls = group.get("urls") or []

            if not isinstance(extracted_urls, (list, tuple)):
                extracted_urls = [extracted_urls]

            for url in extracted_urls:
                rows.append([
                    "Extracted URL candidate",
                    "INFO",
                    _clean(url),
                    _clean(source_path),
                ])

        # Firebase endpoints.
        firebase_urls = ctx.get("firebase_urls") or []

        if isinstance(firebase_urls, dict):
            firebase_urls = [firebase_urls]

        for firebase in firebase_urls:
            if isinstance(firebase, dict):
                value = (
                    firebase.get("url")
                    or firebase.get("name")
                    or firebase.get("value")
                    or str(firebase)
                )
                severity = firebase.get("severity") or "INFO"
                description = firebase.get("description") or ""
            else:
                value = firebase
                severity = "INFO"
                description = ""

            rows.append([
                "Firebase",
                _clean(severity).upper(),
                _clean(value),
                _clean(description),
            ])

        table.fill(rows, sev_col=1)


    def _fill_ios_code(self, ctx: dict) -> None:
        """Populate iOS code-analysis findings returned by MobSF."""

        table = self.ios_code
        code_analysis = ctx.get("code_analysis") or {}

        if not isinstance(code_analysis, dict):
            code_analysis = {}

        findings = code_analysis.get("findings") or {}
        rows = []

        if isinstance(findings, dict):
            for category, items in findings.items():
                if isinstance(items, dict):
                    items = [items]
                elif not isinstance(items, (list, tuple)):
                    items = [items]

                for item in items:
                    if isinstance(item, dict):
                        severity = item.get("severity") or "INFO"
                        rule = (
                            item.get("rule")
                            or item.get("title")
                            or item.get("issue")
                            or category
                        )
                        standards = (
                            item.get("standards")
                            or item.get("owasp")
                            or item.get("cwe")
                            or ""
                        )
                        files = (
                            item.get("files")
                            or item.get("file_path")
                            or item.get("path")
                            or ""
                        )
                    else:
                        severity = "INFO"
                        rule = item
                        standards = ""
                        files = ""

                    rows.append([
                        _clean(severity).upper(),
                        _clean(rule),
                        _clean(standards),
                        _clean(files),
                    ])

        elif isinstance(findings, (list, tuple)):
            for item in findings:
                if not isinstance(item, dict):
                    continue

                rows.append([
                    _clean(item.get("severity") or "INFO").upper(),
                    _clean(
                        item.get("rule")
                        or item.get("title")
                        or item.get("issue")
                        or "Code analysis finding"
                    ),
                    _clean(
                        item.get("standards")
                        or item.get("owasp")
                        or item.get("cwe")
                        or ""
                    ),
                    _clean(
                        item.get("files")
                        or item.get("file_path")
                        or item.get("path")
                        or ""
                    ),
                ])

        if not rows:
            rows.append([
                "INFO",
                "No code-analysis findings returned by MobSF",
                "",
                "Analysis data unavailable or empty",
            ])

        table.fill(rows, sev_col=0)


    def _fill_ios_binary(self, ctx: dict) -> None:
        """Populate iOS binary, Mach-O, dylib and library analysis."""

        table = self.ios_binary
        rows = []

        # Main executable architecture information.
        binary_info = ctx.get("binary_info") or {}

        if isinstance(binary_info, dict) and binary_info:
            for key, value in binary_info.items():
                rows.append([
                    "Main executable",
                    _clean(key),
                    _clean(value),
                    "INFO",
                    "Binary information reported by MobSF",
                ])

        # Binary and Mach-O analysis.
        for section_name in ("binary_analysis", "macho_analysis"):
            section = ctx.get(section_name) or {}

            if isinstance(section, dict):
                findings = section.get("findings") or {}
                summary = section.get("summary") or {}

                for category, items in (
                    list(findings.items()) if isinstance(findings, dict) else []
                ):
                    if isinstance(items, dict):
                        items = [items]
                    elif not isinstance(items, (list, tuple)):
                        items = [items]

                    for item in items:
                        if isinstance(item, dict):
                            rows.append([
                                section_name,
                                _clean(category),
                                _clean(item.get("status") or item.get("value") or ""),
                                _clean(item.get("severity") or "INFO").upper(),
                                _clean(
                                    item.get("description")
                                    or item.get("issue")
                                    or item.get("title")
                                    or item
                                ),
                            ])
                        else:
                            rows.append([
                                section_name,
                                _clean(category),
                                _clean(item),
                                "INFO",
                                "",
                            ])

                if isinstance(summary, dict):
                    for key, value in summary.items():
                        rows.append([
                            section_name,
                            f"Summary: {_clean(key)}",
                            _clean(value),
                            "INFO",
                            "MobSF analysis summary",
                        ])

                if not findings and not summary:
                    rows.append([
                        section_name,
                        "Analysis result",
                        "No results returned",
                        "INFO",
                        "MobSF returned no data for this section",
                    ])

            else:
                rows.append([
                    section_name,
                    "Analysis result",
                    "No results returned",
                    "INFO",
                    "MobSF returned no data for this section",
                ])

        # Individual dynamic library / binary security checks.
        dylib_analysis = ctx.get("dylib_analysis") or []

        if isinstance(dylib_analysis, dict):
            dylib_analysis = [dylib_analysis]

        if isinstance(dylib_analysis, (list, tuple)):
            for binary in dylib_analysis:
                if not isinstance(binary, dict):
                    continue

                binary_name = (
                    binary.get("name")
                    or binary.get("path")
                    or "Unknown binary"
                )

                for check_name, result in binary.items():
                    if check_name in ("name", "path"):
                        continue

                    if isinstance(result, dict):
                        status_value = next(
                            (
                                value
                                for key, value in result.items()
                                if key not in ("severity", "description")
                            ),
                            "",
                        )

                        if isinstance(status_value, bool):
                            status = "Yes" if status_value else "No"
                        else:
                            status = _clean(status_value)

                        rows.append([
                            _clean(binary_name),
                            _clean(check_name),
                            status,
                            _clean(result.get("severity") or "INFO").upper(),
                            _clean(result.get("description") or ""),
                        ])
                    else:
                        rows.append([
                            _clean(binary_name),
                            _clean(check_name),
                            _clean(result),
                            "INFO",
                            "",
                        ])

        if not dylib_analysis:
            rows.append([
                "Dynamic libraries",
                "Analysis result",
                "No results returned",
                "INFO",
                "MobSF returned no dynamic library analysis",
            ])

        # Framework analysis.
        framework_analysis = ctx.get("framework_analysis") or []

        if isinstance(framework_analysis, dict):
            framework_analysis = [framework_analysis]

        if isinstance(framework_analysis, (list, tuple)):
            if not framework_analysis:
                rows.append([
                    "Framework analysis",
                    "Analysis result",
                    "No results returned",
                    "INFO",
                    "MobSF returned no framework analysis results",
                ])
            else:
                for framework in framework_analysis:
                    if isinstance(framework, dict):
                        name = (
                            framework.get("name")
                            or framework.get("framework")
                            or "Detected framework"
                        )
                        description = framework.get("description") or framework
                    else:
                        name = _clean(framework)
                        description = ""

                    rows.append([
                        "Framework",
                        _clean(name),
                        "Detected",
                        "INFO",
                        _clean(description),
                    ])

        # Detected libraries.
        libraries = ctx.get("libraries") or []

        if isinstance(libraries, dict):
            libraries = [libraries]

        if isinstance(libraries, (list, tuple)):
            if not libraries:
                rows.append([
                    "Libraries",
                    "Detection result",
                    "No libraries returned",
                    "INFO",
                    "MobSF did not return detected library information",
                ])
            else:
                for library in libraries:
                    if isinstance(library, dict):
                        name = (
                            library.get("name")
                            or library.get("library")
                            or library.get("package")
                            or "Unknown library"
                        )
                        version = library.get("version") or ""
                        description = library.get("description") or ""
                    else:
                        name = _clean(library)
                        version = ""
                        description = ""

                    rows.append([
                        "Library",
                        _clean(name),
                        _clean(version) or "Version unknown",
                        "INFO",
                        _clean(description),
                    ])

        table.fill(rows, sev_col=3)


    def _fill_ios_api(self, ctx: dict) -> None:
        """Populate iOS API analysis returned by MobSF."""

        table = self.ios_api
        api_data = ctx.get("ios_api") or {}
        rows = []

        if isinstance(api_data, dict):
            for api_name, details in api_data.items():
                if isinstance(details, dict):
                    description = (
                        details.get("description")
                        or details.get("detail")
                        or details.get("details")
                        or ""
                    )

                    files = (
                        details.get("files")
                        or details.get("file_path")
                        or details.get("path")
                        or ""
                    )

                    name = (
                        details.get("api")
                        or details.get("name")
                        or details.get("method")
                        or api_name
                    )

                elif isinstance(details, (list, tuple)):
                    name = api_name
                    description = ""
                    files = ", ".join(_clean(item) for item in details)

                else:
                    name = api_name
                    description = details
                    files = ""

                rows.append([
                    _clean(name),
                    _clean(description),
                    _clean(files),
                ])

        elif isinstance(api_data, (list, tuple)):
            for item in api_data:
                if isinstance(item, dict):
                    rows.append([
                        _clean(
                            item.get("api")
                            or item.get("name")
                            or item.get("method")
                            or "Unknown API"
                        ),
                        _clean(
                            item.get("description")
                            or item.get("detail")
                            or item.get("details")
                            or ""
                        ),
                        _clean(
                            item.get("files")
                            or item.get("file_path")
                            or item.get("path")
                            or ""
                        ),
                    ])
                else:
                    rows.append([
                        _clean(item),
                        "",
                        "",
                    ])

        if not rows:
            rows.append([
                "No API analysis data returned by MobSF",
                "API analysis results are unavailable or empty.",
                "",
            ])

        table.fill(rows)


    def _fill_ios_trackers(self, ctx: dict) -> None:
        """Populate iOS tracker analysis returned by MobSF."""

        table = self.ios_trackers
        tracker_data = ctx.get("trackers") or {}

        if not isinstance(tracker_data, dict):
            tracker_data = {}

        detected = tracker_data.get("detected_trackers", 0)
        total = tracker_data.get("total_trackers", 0)
        trackers = tracker_data.get("trackers") or []

        rows = []

        if isinstance(trackers, dict):
            trackers = list(trackers.values())

        if isinstance(trackers, (list, tuple)):
            for tracker in trackers:
                if isinstance(tracker, dict):
                    name = (
                        tracker.get("name")
                        or tracker.get("tracker")
                        or tracker.get("company")
                        or "Unknown tracker"
                    )

                    categories = (
                        tracker.get("categories")
                        or tracker.get("category")
                        or tracker.get("network_signature")
                        or ""
                    )

                    if isinstance(categories, (list, tuple)):
                        categories = ", ".join(
                            _clean(category) for category in categories
                        )

                    rows.append([
                        _clean(name),
                        _clean(categories),
                    ])

        if not rows:
            rows.append([
                f"No trackers detected ({detected}/{total} signatures checked)",
                "No tracker details returned by MobSF",
            ])

        table.fill(rows)


    def _fill_ios_urls(self, ctx: dict) -> None:
        """Populate iOS URLs, domains and email addresses."""

        table = self.ios_urls
        rows = []

        # Extracted URLs and their source files.
        url_groups = ctx.get("urls") or []

        if isinstance(url_groups, dict):
            url_groups = [url_groups]

        for group in url_groups:
            if not isinstance(group, dict):
                continue

            source = group.get("path") or "Unknown source"
            urls = group.get("urls") or []

            if not isinstance(urls, (list, tuple)):
                urls = [urls]

            for url in urls:
                rows.append([
                    "URL candidate",
                    _clean(url),
                    _clean(source),
                ])

        # Detected domains.
        domains = ctx.get("domains") or {}

        if isinstance(domains, dict):
            for domain, details in domains.items():
                rows.append([
                    "Domain",
                    _clean(domain),
                    _clean(details),
                ])

        elif isinstance(domains, (list, tuple)):
            for domain in domains:
                rows.append([
                    "Domain",
                    _clean(domain),
                    "",
                ])

        # Extracted email addresses and their source files.
        email_groups = ctx.get("emails") or []

        if isinstance(email_groups, dict):
            email_groups = [email_groups]

        for group in email_groups:
            if not isinstance(group, dict):
                continue

            source = group.get("path") or "Unknown source"
            emails = group.get("emails") or []

            if not isinstance(emails, (list, tuple)):
                emails = [emails]

            for email in emails:
                rows.append([
                    "Email",
                    _clean(email),
                    _clean(source),
                ])

        if not rows:
            rows.append([
                "No URL, domain or email data returned by MobSF",
                "",
                "",
            ])

        table.fill(rows)


    def _fill_ios_secrets(self, ctx: dict) -> None:
        """Populate potential iOS secret candidates returned by MobSF."""

        table = self.ios_secrets
        secrets = ctx.get("secrets") or []
        rows = []

        if isinstance(secrets, dict):
            secrets = [secrets]

        if isinstance(secrets, (list, tuple)):
            for item in secrets:
                if isinstance(item, dict):
                    value = (
                        item.get("value")
                        or item.get("secret")
                        or item.get("match")
                        or item.get("data")
                        or ""
                    )

                    source = (
                        item.get("file_path")
                        or item.get("path")
                        or item.get("file")
                        or item.get("description")
                        or ""
                    )

                    if not value:
                        value = str(item)

                else:
                    value = item
                    source = ""

                rows.append([
                    _clean(value),
                    _clean(source),
                ])

        if not rows:
            rows.append([
                "No secret candidates returned by MobSF",
                "",
            ])

        table.fill(rows)


    def _fill_ios_strings(self, ctx: dict) -> None:
        """Populate extracted iOS strings returned by MobSF."""

        table = self.ios_strings
        strings = ctx.get("strings") or []
        rows = []

        if isinstance(strings, dict):
            strings = [strings]

        if isinstance(strings, (list, tuple)):
            for item in strings:
                if isinstance(item, dict):
                    value = (
                        item.get("string")
                        or item.get("value")
                        or item.get("text")
                        or ""
                    )

                    source = (
                        item.get("file_path")
                        or item.get("path")
                        or item.get("file")
                        or ""
                    )

                    if not value:
                        value = str(item)

                else:
                    value = item
                    source = ""

                rows.append([
                    _clean(source),
                    _clean(value),
                ])

        if not rows:
            rows.append([
                "",
                "No extracted strings returned by MobSF",
            ])

        table.fill(rows)


    def _fill_ios_files(self, ctx: dict) -> None:
        """Populate iOS file inventory and file-analysis findings."""

        table = self.ios_files
        rows = []

        # File inventory.
        files = ctx.get("files") or []

        if isinstance(files, dict):
            files = list(files.keys())

        if isinstance(files, (list, tuple)):
            for file_path in files:
                rows.append([
                    "IPA File",
                    _clean(file_path),
                    "",
                ])

        # MobSF file-analysis findings.
        file_analysis = ctx.get("file_analysis") or []

        if isinstance(file_analysis, dict):
            file_analysis = [file_analysis]

        if isinstance(file_analysis, (list, tuple)):
            for group in file_analysis:
                if not isinstance(group, dict):
                    continue

                category = (
                    group.get("issue")
                    or group.get("title")
                    or group.get("name")
                    or "File analysis"
                )

                description = (
                    group.get("description")
                    or group.get("detail")
                    or ""
                )

                file_paths = (
                    group.get("files")
                    or group.get("file_path")
                    or group.get("path")
                    or []
                )

                if not isinstance(file_paths, (list, tuple)):
                    file_paths = [file_paths]

                for file_path in file_paths:
                    rows.append([
                        _clean(category),
                        _clean(file_path),
                        _clean(description),
                    ])

        if not rows:
            rows.append([
                "No file data returned by MobSF",
                "",
                "",
            ])

        table.fill(rows)


    def _fill_ios_raw_json(self, ctx: dict) -> None:
        """Display the complete MobSF iOS report as formatted JSON."""

        try:
            formatted_json = json.dumps(
                ctx,
                indent=4,
                ensure_ascii=False,
                default=str,
            )
        except (TypeError, ValueError) as exc:
            formatted_json = json.dumps(
                {
                    "error": "Unable to format the MobSF report",
                    "details": str(exc),
                },
                indent=4,
            )

        self.ios_raw_json.setPlainText(formatted_json)



    def _export(self) -> None:
        if not self._hash:
            return

        default_name = f"{self._hash}.json"
        file_path, _ = QFileDialog.getSaveFileName(
            self,
            "Export SAST Report",
            default_name,
            "JSON Reports (*.json)",
        )

        if not file_path:
            return

        if not file_path.lower().endswith(".json"):
            file_path += ".json"

        scan_hash = self._hash
        self.host.submit(
            lambda: self.host.engine("sast").export(scan_hash, file_path),
            on_result=lambda d: self.host.status(
                f"Report exported: {d.get('report')}", 8000
            ),
            on_error=lambda e: self.host.status(
                f"Export failed: {e}", 8000
            ),
        )

    # -- table population ------------------------------------------------

    def _fill_overview(self, ctx: dict) -> None:
        rows = [
            ["File name", ctx.get("file_name")],
            ["Size", ctx.get("size")],
            ["App name", ctx.get("app_name")],
            ["Package", ctx.get("package_name")],
            ["Main activity", ctx.get("main_activity")],
            ["Min SDK", ctx.get("min_sdk")],
            ["Target SDK", ctx.get("target_sdk")],
            ["Max SDK", ctx.get("max_sdk")],
            ["Version", f"{ctx.get('version_name')} ({ctx.get('version_code')})"],
            ["MD5", ctx.get("md5")],
            ["SHA1", ctx.get("sha1")],
            ["SHA256", ctx.get("sha256")],
            ["Security score", (ctx.get("appsec") or {}).get("security_score")],
        ]
        self.t_overview.fill(rows)

    def _fill_findings(self, appsec: dict) -> None:
        rows = []
        for sev in ("high", "warning", "info"):
            for it in appsec.get(sev, []) or []:
                rows.append([sev, it.get("section", ""), it.get("title", ""), _clean(it.get("description"))])
        self.t_findings.fill(rows, sev_col=0)

    def _fill_permissions(self, ctx: dict) -> None:
        rows = [
            [name, (m or {}).get("status", ""), (m or {}).get("info", "")]
            for name, m in (ctx.get("permissions") or {}).items()
        ]
        self.t_perms.fill(rows, sev_col=1)

    def _fill_certificate(self, ctx: dict) -> None:
        rows = []
        for f in (ctx.get("certificate_analysis") or {}).get("certificate_findings") or []:
            if isinstance(f, list | tuple) and len(f) >= 3:
                rows.append([f[0], f[1], _clean(f[2])])
            elif isinstance(f, list | tuple) and len(f) == 2:
                rows.append([f[0], f[1], ""])
        self.t_cert.fill(rows, sev_col=0)

    def _fill_manifest(self, ctx: dict) -> None:
        rows = [
            [f.get("severity"), f.get("title"), _clean(f.get("description"))]
            for f in (ctx.get("manifest_analysis") or {}).get("manifest_findings") or []
        ]
        self.t_manifest.fill(rows, sev_col=0)

    def _fill_network(self, ctx: dict) -> None:
        rows = [
            [f.get("severity"), _clean(f.get("description"))]
            for f in (ctx.get("network_security") or {}).get("network_findings") or []
        ]
        self.t_network.fill(rows, sev_col=0)

    def _fill_code(self, ctx: dict) -> None:
        rows = []
        for rule, data in (ctx.get("code_analysis") or {}).get("findings", {}).items():
            meta = (data or {}).get("metadata") or {}
            standards = ", ".join(
                str(meta[k]) for k in ("cwe", "owasp-mobile", "masvs") if meta.get(k)
            )
            files = (data or {}).get("files") or {}
            rows.append(
                [meta.get("severity", "info"), rule, standards, f"{len(files)} file(s)"]
            )
        self.t_code.fill(rows, sev_col=0)

    def _fill_binary(self, ctx: dict) -> None:
        rows = []
        binary = ctx.get("binary_analysis") or []
        if isinstance(binary, dict):  # iOS shape -> surfaced in the iOS tab
            binary = []
        for so in binary:
            if not isinstance(so, dict):
                continue
            name = so.get("name")
            for check in ("nx", "pie", "stack_canary", "relocation_readonly", "rpath", "runpath", "fortify", "symbol"):
                c = so.get(check)
                if isinstance(c, dict) and c.get("severity"):
                    rows.append([name, check, c.get("severity"), _clean(c.get("description"))])
        self.t_binary.fill(rows, sev_col=2)

    def _fill_api(self, ctx: dict) -> None:
        rows = []
        for name, data in (ctx.get("android_api") or {}).items():
            meta = (data or {}).get("metadata") or {}
            files = (data or {}).get("files") or {}
            rows.append([meta.get("description", name), f"{len(files)} file(s)"])
        self.t_api.fill(rows)

    def _fill_malware(self, ctx: dict) -> None:
        mp = ctx.get("malware_permissions") or {}
        rows = []
        for p in mp.get("top_malware_permissions") or []:
            rows.append([p, "top-abused", ""])
        for p in mp.get("other_abused_permissions") or []:
            rows.append([p, "abused", ""])
        self.t_malware.fill(rows, sev_col=1)


    def _fill_strings(self, ctx: dict) -> None:
        strings = ctx.get("strings") or []
        rows = []

        if isinstance(strings, dict):
            # Android report format
            for source in ("strings_apk_res", "strings_so", "strings_code"):
                for s in (strings.get(source) or [])[:1500]:
                    val = (
                        s if isinstance(s, str)
                        else next(iter(s.values()), "") if isinstance(s, dict)
                        else str(s)
                    )
                    rows.append([
                        source.replace("strings_", ""),
                        _clean(val)[:200],
                    ])

        elif isinstance(strings, list):
            # iOS report format
            for s in strings[:1500]:
                rows.append(["iOS", _clean(s)[:200]])

        self.t_strings.fill(rows)


    def _fill_trackers(self, ctx: dict) -> None:
        rows = [
            [t.get("name"), t.get("categories")]
            for t in (ctx.get("trackers") or {}).get("trackers") or []
        ]
        self.t_trackers.fill(rows)

    def _fill_urls(self, ctx: dict) -> None:
        rows = []
        for d, meta in (ctx.get("domains") or {}).items():
            bad = "malware" if (meta or {}).get("bad") == "yes" else "domain"
            rows.append([bad, d, (meta or {}).get("geolocation", {}).get("country_short", "")])
        for u in ctx.get("urls") or []:
            for link in u.get("urls", []):
                rows.append(["url", link, u.get("path", "")])
        for em in ctx.get("emails") or []:
            if isinstance(em, dict):
                for addr in em.get("emails", []):
                    rows.append(["email", addr, em.get("path", "")])
            else:
                rows.append(["email", str(em), ""])
        for fb in ctx.get("firebase_urls") or []:
            val = fb.get("url") if isinstance(fb, dict) else fb
            rows.append(["firebase", str(val), "open" if (isinstance(fb, dict) and fb.get("open")) else ""])
        self.t_urls.fill(rows, sev_col=0)

    def _fill_apkid(self, ctx: dict) -> None:
        rows = []
        for dexname, data in (ctx.get("apkid") or {}).items():
            for key, vals in (data or {}).items():
                vals = vals if isinstance(vals, list) else [vals]
                for v in vals:
                    rows.append([dexname, key, str(v)])
        self.t_apkid.fill(rows)

    def _fill_behaviour(self, ctx: dict) -> None:
        rows = []
        for _bid, data in (ctx.get("behaviour") or {}).items():
            meta = (data or {}).get("metadata") or {}
            files = (data or {}).get("files") or {}
            rows.append([meta.get("severity", "info"), meta.get("description", _bid), f"{len(files)} file(s)"])
        self.t_behaviour.fill(rows, sev_col=0)

    def _fill_niap(self, ctx: dict) -> None:
        rows = []
        for req, data in (ctx.get("niap_analysis") or {}).items():
            detail = data.get("description") if isinstance(data, dict) else data
            rows.append([req, _clean(detail)])
        self.t_niap.fill(rows)

    def _fill_permmap(self, ctx: dict) -> None:
        rows = []
        for perm, data in (ctx.get("permission_mapping") or {}).items():
            files = data if isinstance(data, list | dict) else [data]
            n = len(files) if hasattr(files, "__len__") else 0
            rows.append([perm, f"{n} location(s)"])
        self.t_permmap.fill(rows)

    def _fill_sbom(self, ctx: dict) -> None:
        pkgs = (ctx.get("sbom") or {}).get("sbom_packages") or []
        rows = []
        for p in pkgs:
            rows.append([p.get("name", str(p)) if isinstance(p, dict) else str(p)])
        self.t_sbom.fill(rows)

    def _fill_ios(self, ctx: dict) -> None:
        """Surface iOS-specific analyzer output (defensive across shapes)."""
        rows: list[list[Any]] = []

        def add(section, obj):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    rows.append([section, k, _clean(v)[:160]])
            elif isinstance(obj, list):
                for i, v in enumerate(obj):
                    rows.append([section, str(i), _clean(v)[:160]])
            elif obj:
                rows.append([section, "", _clean(obj)[:160]])

        add("Info.plist", ctx.get("info_plist"))
        add("ATS", ctx.get("ats_analysis"))
        add("Binary info", ctx.get("binary_info"))
        add("Mach-O", ctx.get("macho_analysis"))
        add("Dylib", ctx.get("dylib_analysis"))
        add("Frameworks", ctx.get("framework_analysis"))
        add("App Store", ctx.get("appstore_details"))
        self.t_ios.fill(rows)

    def _fill_secrets(self, ctx: dict) -> None:
        self.t_secrets.fill([[s] for s in ctx.get("secrets") or []])

    def _fill_components(self, ctx: dict) -> None:
        exported = set(ctx.get("exported_activities") or [])
        rows = []
        for label in ("activities", "services", "receivers", "providers"):
            for name in ctx.get(label) or []:
                rows.append([label[:-1], name, "yes" if name in exported else ""])
        self.t_components.fill(rows)

    # -- file browser ----------------------------------------------------

    def _fill_files(self, files: list[str]) -> None:
        self.file_tree.clear()
        self.viewer.clear()
        root_nodes: dict[str, QTreeWidgetItem] = {}
        for path in sorted(files):
            parts = path.split("/")
            parent = None
            key = ""
            for i, part in enumerate(parts):
                key = f"{key}/{part}"
                nodes = root_nodes
                if key not in nodes:
                    item = QTreeWidgetItem([part])
                    if i == len(parts) - 1:
                        item.setData(0, Qt.ItemDataRole.UserRole, path)
                    if parent is None:
                        self.file_tree.addTopLevelItem(item)
                    else:
                        parent.addChild(item)
                    nodes[key] = item
                parent = nodes[key]

    def _open_file(self) -> None:
        items = self.file_tree.selectedItems()
        if not items or not self._hash:
            return
        rel = items[0].data(0, Qt.ItemDataRole.UserRole)
        if not rel:
            return  # a directory node
        self.viewer.setPlainText(f"Loading {rel} …")
        self.host.submit(
            lambda: self.host.engine("sast").file_content(self._hash, rel),
            on_result=self._show_file,
            on_error=lambda e: self.viewer.setPlainText(f"Cannot open: {e}"),
        )

    def _show_file(self, res: dict) -> None:
        header = f"# {res.get('path')}  ({res.get('size')} bytes)"
        if res.get("decoded") == "android-binary-xml":
            header += "  [decoded from Android binary XML]"
        elif res.get("binary"):
            header += "  [binary, hex view]"
        if res.get("truncated"):
            header += "  [truncated]"
        self.viewer.setPlainText(header + "\n\n" + res.get("content", ""))


def _clean(text: Any) -> str:
    return " ".join(str(text or "").split())
