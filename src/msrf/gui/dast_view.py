"""Dynamic-analysis (DAST) view with dropdown-driven techniques.

Surfaces the dynamic techniques msrf supports: device/app/process
enumeration, frida-server provisioning, the full inbuilt Frida hook library, and
objection runtime operations. The user picks a target (built-in simulator or a
real device), a technique from a dropdown, fills any needed fields, and runs it.
"""
from __future__ import annotations

import json
from typing import Any

from PyQt6 import sip
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QComboBox,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

# Enumerate techniques the built-in simulator can answer (dast method -> sim method).
_SIM_EQUIVALENT = {"devices": "status", "applications": "applications", "processes": "processes"}


class DastView(QWidget):
    def __init__(self, host) -> None:
        super().__init__()
        self.host = host
        self._techniques: list[dict[str, Any]] = []
        self._build()

    def _build(self) -> None:
        lay = QVBoxLayout(self)
        lay.setContentsMargins(8, 8, 8, 8)

        box = QGroupBox("Dynamic technique")
        form = QVBoxLayout(box)

        r1 = QHBoxLayout()
        r1.addWidget(QLabel("Target:"))
        self.device = QComboBox()
        self.device.addItem("Simulator (no device needed)", "sim")
        r1.addWidget(self.device)

        self.refresh_targets_btn = QPushButton("Refresh Targets")
        r1.addWidget(self.refresh_targets_btn)
        r1.addWidget(QLabel("Package:"))
        self.package = QLineEdit("jakhar.aseem.diva")
        r1.addWidget(self.package, 1)
        form.addLayout(r1)

        r2 = QHBoxLayout()
        r2.addWidget(QLabel("Technique:"))
        self.technique = QComboBox()
        self.technique.setMinimumWidth(360)
        r2.addWidget(self.technique, 1)
        self.run_btn = QPushButton("Run technique")
        self.run_btn.setObjectName("primary")
        r2.addWidget(self.run_btn)
        form.addLayout(r2)

        # Show additional parameter input only when required.
        self.command_row = QWidget()
        r3 = QHBoxLayout(self.command_row)
        r3.setContentsMargins(0, 0, 0, 0)

        self.command_label = QLabel("Parameter:")
        r3.addWidget(self.command_label)

        self.command = QLineEdit()
        r3.addWidget(self.command, 1)

        form.addWidget(self.command_row)
        self.command_row.hide()

        lay.addWidget(box)



        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        self.output.setFont(QFont("Consolas", 10))
        lay.addWidget(self.output, 1)

        self.technique.currentIndexChanged.connect(self._technique_changed)
        self.run_btn.clicked.connect(self._run)

        self.refresh_targets_btn.clicked.connect(self._refresh_targets)


        self._load_techniques()
        self._refresh_targets()

    def _load_techniques(self) -> None:
        # Static techniques first; Frida hooks are appended once loaded.
        base = [
            {"label": "Enumerate: devices", "engine": "dast", "method": "devices"},
            {"label": "Enumerate: applications", "engine": "dast", "method": "applications"},
            {"label": "Enumerate: processes", "engine": "dast", "method": "processes"},
            {"label": "Provision frida-server on device", "engine": "dast", "method": "provision_frida_server"},
            {"label": "Objection: disable SSL pinning", "engine": "runtime", "method": "disable_ssl_pinning", "pkg": True},
            {"label": "Objection: disable root detection", "engine": "runtime", "method": "disable_root_detection", "pkg": True},
            {"label": "Objection: list keystore", "engine": "runtime", "method": "keystore_list", "pkg": True},
            {"label": "Objection: list classes", "engine": "runtime", "method": "list_classes", "pkg": True},
            {"label": "Objection: run command", "engine": "runtime", "method": "run_command", "pkg": True, "cmd": True},
            # On-device techniques (adb): need a real connected device.
            {"label": "Device: capture logcat", "engine": "dast", "method": "logcat"},
            {"label": "Device: dumpsys (all)", "engine": "dast", "method": "dumpsys"},
            {"label": "Device: dumpsys (service)", "engine": "dast", "method": "dumpsys", "cmd": True, "cmd_arg": "service"},
            {"label": "Device: screenshot", "engine": "dast", "method": "screenshot"},
            {"label": "Device: install APK", "engine": "dast", "method": "install_app", "cmd": True, "cmd_arg": "apk_path"},
            {"label": "Device: pull APK(s)", "engine": "dast", "method": "pull_apk", "pkg": True},
            {"label": "Device: start activity", "engine": "dast", "method": "start_activity", "pkg": True, "cmd": True, "cmd_arg": "activity"},
            {"label": "Device: send deeplink", "engine": "dast", "method": "deeplink", "cmd": True, "cmd_arg": "uri"},
        ]
        self._techniques = base
        for t in base:
            self.technique.addItem(t["label"], t)

        def add_hooks(tpls):
            for t in sorted(tpls, key=lambda x: (x["category"], x["name"])):
                spec = {
                    "label": f"Frida hook: {t['name']} ({t['category']})",
                    "engine": "hooks",
                    "method": "test",
                    "template": t["name"],
                    "params": t.get("params", {}),
                }
                self._techniques.append(spec)
                self.technique.addItem(spec["label"], spec)

        def add_mobsf_scripts(res):
            for s in res.get("scripts", []):
                spec = {
                    "label": f"MobSF [{s['platform']}/{s['category']}] {s['name']}",
                    "engine": "hooks",
                    "method": "rpc" if s["category"] == "rpc" else "test",
                    "mobsf_script": s["id"],
                }
                self._techniques.append(spec)
                self.technique.addItem(spec["label"], spec)

        self.host.submit(
            lambda: self.host.engine("hooks").list_templates()["templates"],
            on_result=add_hooks,
        )
        self.host.submit(
            lambda: self.host.engine("hooks").mobsf_scripts(),
            on_result=add_mobsf_scripts,
        )
    def _refresh_targets(self) -> None:
        self.refresh_targets_btn.setEnabled(False)
        self.output.appendPlainText("\n--- Refreshing ADB and Frida targets ---")
        def on_result(data):
            self.device.clear()
            self.device.addItem("Simulator (no device needed)", "sim")

            adb_devices = data.get("adb_devices", [])
            frida_devices = data.get("frida_devices", [])

            frida_by_id = {d["id"]: d for d in frida_devices}

            for adb in adb_devices:
                serial = adb["serial"]
                frida_device = frida_by_id.get(serial)

                model = adb.get("model") or serial
                state = adb.get("state", "unknown")

                target = {
                    "adb_serial": serial,
                    "frida_id": frida_device["id"] if frida_device else None,
                }

                label = f"{model} [{serial}] - ADB: {state}"
                label += " | Frida: available" if frida_device else " | Frida: not matched"

                self.device.addItem(label, target)

            adb_ids = {d["serial"] for d in adb_devices}

            for frida_device in frida_devices:
                if frida_device["id"] in adb_ids:
                    continue

                target = {
                    "adb_serial": None,
                    "frida_id": frida_device["id"],
                }
                label = (
                    f"{frida_device['name']} "
                    f"[Frida: {frida_device['id']}]"
                )
                self.device.addItem(label, target)

            if data.get("adb_error"):
                self.output.appendPlainText(
                    f"ADB discovery error: {data['adb_error']}"
                )

            if data.get("frida_error"):
                self.output.appendPlainText(
                    f"Frida discovery error: {data['frida_error']}"
                )

            self.output.appendPlainText(
                f"ADB devices: {len(adb_devices)} | "
                f"Frida devices: {len(frida_devices)}"
            )
            self.refresh_targets_btn.setEnabled(True)

        def on_error(error):
            self.output.appendPlainText(f"Target discovery error: {error}")
            self.refresh_targets_btn.setEnabled(True)

        self.host.submit(
            lambda: self.host.engine("dast").targets(),
            on_result=on_result,
            on_error=on_error,
            label="Refresh ADB and Frida targets",
        )


    def _technique_changed(self) -> None:
        spec = self.technique.currentData() or {}
        requires_input = bool(spec.get("cmd"))

        self.command_row.setVisible(requires_input)

        if requires_input:
            arg_name = spec.get("cmd_arg", "command")
            self.command_label.setText(
                f"{arg_name.replace('_', ' ').title()}:"
            )
            self.command.clear()
            self.command.setPlaceholderText(
                f"Enter {arg_name.replace('_', ' ')}"
            )
        else:
            self.command.clear()

    def _run(self) -> None:
        spec = self.technique.currentData()
        if not spec:
            return

        selected = self.device.currentData()
        pkg = self.package.text().strip()

        self.output.appendPlainText(f"\n--- {spec['label']} ---")

        engine = spec["engine"]
        method = spec["method"]
        kwargs: dict[str, Any] = {}

        is_simulator = selected == "sim"
        target = selected if isinstance(selected, dict) else {}

        adb_serial = target.get("adb_serial")
        frida_id = target.get("frida_id")

        if is_simulator and engine != "hooks":
            sim_method = _SIM_EQUIVALENT.get(method)
            if not sim_method:
                self.output.appendPlainText(
                    "This technique needs a real device or the emulator. "
                    "Select a connected target."
                )
                return

            engine, method = "sim", sim_method

        elif engine == "hooks":
            if not is_simulator and not frida_id:
                self.output.appendPlainText(
                    "The selected target has no matching Frida device ID. "
                    "Refresh targets or select a Frida-enabled device."
                )
                return

            kwargs["device_id"] = "sim" if is_simulator else frida_id
            kwargs["package"] = pkg

            if spec.get("mobsf_script"):
                if spec.get("method") == "rpc":
                    kwargs["rpc_method"] = "getLoadedClasses"
                else:
                    kwargs["mobsf_script"] = spec["mobsf_script"]
            else:
                kwargs["template"] = spec["template"]
                if spec.get("params"):
                    defaults = {
                        "CLASS": pkg + ".MainActivity",
                        "METHOD": "onCreate",
                        "FILTER": pkg,
                    }
                    kwargs["params"] = {
                        k: defaults.get(k, "")
                        for k in spec["params"]
                    }

        elif engine == "runtime":
            if not frida_id:
                self.output.appendPlainText(
                    "The selected target has no matching Frida device ID. "
                    "Objection requires a Frida-enabled target."
                )
                return

            kwargs["device_id"] = frida_id
            if spec.get("pkg"):
                kwargs["package"] = pkg
            if spec.get("cmd"):
                kwargs[spec.get("cmd_arg", "command")] = (
                    self.command.text().strip()
                )

        elif engine == "dast":
            if method in ("applications", "processes"):
                if not frida_id:
                    self.output.appendPlainText(
                        "This operation requires a matching Frida device ID."
                    )
                    return
                kwargs["device_id"] = frida_id

            elif method == "provision_frida_server":
                if not adb_serial:
                    self.output.appendPlainText(
                        "Frida-server provisioning requires an ADB-connected device."
                    )
                    return
                kwargs["serial"] = adb_serial

            elif method != "devices":
                if not adb_serial:
                    self.output.appendPlainText(
                        "This operation requires an ADB-connected device."
                    )
                    return
                kwargs["serial"] = adb_serial

            if spec.get("pkg"):
                kwargs["package"] = pkg

            if spec.get("cmd"):
                kwargs[spec.get("cmd_arg", "command")] = (
                    self.command.text().strip()
                )

        def show_result(data):
            if sip.isdeleted(self):
                return
            self.output.appendPlainText(
                json.dumps(data, indent=2, default=str)
            )

        def show_error(error):
            if sip.isdeleted(self):
                return
            self.output.appendPlainText(f"error: {error}")

        self.host.submit(
            lambda: getattr(self.host.engine(engine), method)(**kwargs),
            on_result=show_result,
            on_error=show_error,
            label=f"DAST: {spec['label']}",
            params=kwargs or None,
        )
