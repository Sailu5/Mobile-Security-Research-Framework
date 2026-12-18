# Mobile Security Research Framework (MSRF)

**An integrated framework for Android application security analysis, dynamic instrumentation, and network security testing.**

[![Python](https://img.shields.io/badge/Python-3.12%2B-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-GPL--3.0--only-green.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)]()

MSRF is a mobile application security research framework that brings together static analysis, dynamic analysis, Frida-based runtime instrumentation, emulator integration, and network traffic inspection through a unified interface.

This repository is a modified version of the original Mobile Security Research Framework, with additional development and improvements focused on Android application security testing and practical testing workflows.

## Project Origin and Contributions

This project is based on the original [Mobile Security Research Framework](https://github.com/keyuraghao/Mobile-Security-Research-Framework), developed by **Keyur Aghao**.

This repository contains additional modifications, improvements, and features developed by **Sailaja Cherlopalli**.

The original project attribution and applicable GPL-3.0-only licensing terms are preserved. Please refer to the [LICENSE](LICENSE) file for the complete license.

**Modified repository:**

https://github.com/Sailu5/Mobile-Security-Research-Framework

**Original repository:**

https://github.com/keyuraghao/Mobile-Security-Research-Framework

---
## Screenshots

### Dashboard
![MSRF Dashboard](docs/screenshots/1_Dashboard.png)

### Static Application Security Testing (SAST)
![SAST Findings](docs/screenshots/2_sast_findings.png)

### Frida Hooks
![Frida Hooks](docs/screenshots/5_frida_hooks.png)

### Dynamic Application Security Testing (DAST)
![DAST](docs/screenshots/6_dast.png)

### Emulator
![Emulator](docs/screenshots/7_emulator.png)

### Application Data
![Application Data](docs/screenshots/8_AppData.png)

### Network Security - HTTP History
![HTTP History](docs/screenshots/8_history.png)

### Findings
![Findings](docs/screenshots/9_findings.png)

### Help
![Help](docs/screenshots/10_help.png)

## Key Features

### 1. Static Application Security Testing (SAST)

Analyze Android application packages to identify potentially insecure implementation patterns and configuration issues.

Features include:

- APK analysis.
- Application manifest inspection.
- Permission analysis.
- Security configuration checks.
- Static code and string inspection.
- Findings collection and review.
- Integration with MobSF for static analysis.

### 2. Dynamic Application Security Testing (DAST)

Perform runtime security analysis of mobile applications using supported dynamic testing integrations.

Features include:

- MobSF dynamic analysis integration.
- Application runtime testing workflows.
- Dynamic findings review.
- Frida script integration where supported.
- Support for Android application testing environments.

### 3. Frida-Based Runtime Instrumentation

Use Frida to inspect and interact with Android application runtime behavior.

Features include:

- Frida hook management.
- Runtime method inspection and instrumentation.
- Java API interaction through Frida Java Bridge.
- Custom hook script support.
- Anti-Frida-related testing and bypass research scripts.
- Hook script bundling through `frida-compile`.

Frida-based testing should be performed only on applications and devices you are authorized to assess.

### 4. Android Emulator Integration

Integrate Android emulators into the mobile application testing workflow.

Features include:

- Emulator detection and management.
- Connected device inspection through ADB.
- Application installation and testing support.
- Emulator-based runtime analysis.
- Integration with supported dynamic testing workflows.

### 5. Network Security Testing

MSRF includes an integrated Network Security workspace for inspecting and testing Android application network communication.

The workspace brings together the following capabilities:

| Component | Purpose |
|---|---|
| Proxy | Configure and manage the traffic interception proxy. |
|HTTP History | Inspect captured HTTP and HTTPS requests and responses. |
| Intercept | Inspect intercepted requests and use available forward/drop controls. |
| Repeater | Modify and resend requests for manual testing. |
| Network | Access network-testing configuration and related operations. |

Network testing integrates with mitmproxy and supports traffic inspection from configured Android devices and emulators.

Additional capabilities include:

- HTTP and HTTPS traffic capture.
- Request and response inspection.
- Request interception and forwarding controls.
- Manual request modification and replay.
- Session-based traffic history.
- Sensitive-value redaction where supported by the traffic-processing layer.

Traffic history is maintained for the active MSRF session rather than intended as permanent traffic storage.

### 6. MobSF Integration

MSRF supports integration with Mobile Security Framework (MobSF) for mobile application security analysis.

Supported workflows include:

- APK upload.
- Static analysis.
- Dynamic analysis operations supported by the configured MobSF instance.
- Report retrieval.
- JSON report access.
- PDF report download.
- Scan management.

MobSF functionality depends on the availability and configuration of the MobSF service.

### 7. Findings and Reporting

Review security observations produced by supported analysis workflows.

Features include:

- Findings collection.
- Severity-based review.
- Analysis result inspection.
- Report generation and export through supported reporting functionality.

Available export formats depend on the configured reporting components.

### 8. CLI and MCP Integration

MSRF provides command-line functionality and an MCP server entry point.

The CLI can be used to access framework operations without relying exclusively on the graphical interface.

The MCP integration provides an interface for supported framework operations through compatible MCP clients.

---

## Architecture

MSRF is organized into engines, GUI components, and supporting integrations.

| Component | Responsibility |
|---|---|
| SAST Engine | Static application security analysis. |
| DAST Engine | Dynamic application testing integration. |
| Hooks Engine | Frida-based runtime instrumentation. |
| Emulator Engine | Android emulator and device workflows. |
| Proxy Engine | Proxy lifecycle and traffic capture integration. |
| Network Testing | Traffic processing, history, and interception support. |
| MobSF Integration | MobSF API and in-process analysis integration. |
| GUI | Unified graphical interface. |
| CLI | Command-line framework operations. |
| MCP Server | MCP interface for supported framework operations. |

---

## Requirements

### Software requirements

- Python 3.12 or later.
- Git.
- Node.js and npm for Frida hook bundling.
- Android Debug Bridge (ADB) for Android device and emulator workflows.

### Optional integrations

Depending on the feature being used, MSRF may require:

- Android SDK and Android Emulator.
- Frida and Frida tools.
- Frida Java Bridge.
- mitmproxy.
- MobSF.
- Objection.
- JADX and other supported analysis utilities.
- PyQt6 for the graphical interface.

Some integrations require separate installation and configuration. Installing MSRF does not automatically install every external security tool or service.

---

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/Sailu5/Mobile-Security-Research-Framework.git
cd Mobile-Security-Research-Framework
```

### 2. Create a virtual environment

**Windows PowerShell:**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**Linux / macOS:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Upgrade pip

```bash
python -m pip install --upgrade pip
```

### 4. Install MSRF

Install the project in editable mode with development dependencies:

```bash
python -m pip install -e ".[dev]"
```

### 5. Verify installation

```bash
python -m msrf --help
```

To launch the graphical interface:

```bash
python -m msrf ui
```

The available commands can be inspected through the CLI help output.

---

## Running MSRF

### Graphical interface

```bash
python -m msrf ui
```

Use the graphical interface to access the available analysis and testing workflows.

### Command-line interface

```bash
python -m msrf --help
```

Use the help output to identify supported commands and their arguments.

### MCP server

The project provides the `msrf-mcp` entry point when installed. Refer to the available command options and MCP configuration requirements before connecting an MCP client.

---

## Frida Hook Bundling

MSRF supports bundling Frida scripts with `frida-compile`.

Install the Node.js dependencies from the project root:

```bash
npm install
```

The repository includes a PowerShell helper for compiling hook scripts.

Example:

```powershell
.\bundle-frida-hook.ps1 `
  -InputPath .\src\msrf\data\frida_templates\anti_frida_bypass.js `
  -OutputPath .\anti_frida_bypass.bundle.js
```

The helper checks whether the source uses the Java API and adds the Frida Java Bridge import when needed.

Generated bundles are local build artifacts and should not be committed unless they are intentionally maintained as project source assets.

---

## Network Security Testing Workflow

A typical Android network testing workflow is:

1. Start MSRF.
2. Open the Network Security workspace.
3. Configure and start the proxy.
4. Configure the Android emulator or device to use the proxy.
5. Install and launch the application under test.
6. Generate application network activity.
7. Inspect captured traffic in HTTP History.
8. Use Intercept to inspect and control supported intercepted requests.
9. Use Repeater to modify and resend requests.
10. Review the observed behavior and document security findings.

HTTPS inspection may require configuring the appropriate proxy certificate on the test device. Application certificate pinning and other application-level protections may affect traffic visibility.

Only intercept and modify traffic in authorized testing environments.

---

## Development and Testing

### Run the test suite

Install development dependencies:

```bash
python -m pip install -e ".[dev]"
```

Run all tests:

```bash
pytest -q
```

Run a specific test module:

```bash
pytest tests/test_network_testing_addon.py -q
```

Run GUI tests:

```bash
pytest tests/test_gui.py -q
```

### Compile-check the Python source

```bash
python -m compileall -q src/msrf
```

Tests and compile checks should be run after making changes to the framework.

---

## Project Structure

```text
Mobile-Security-Research-Framework/
│
├── src/
│   └── msrf/
│       ├── data/
│       │   └── frida_templates/
│       │
│       ├── engines/
│       │
│       ├── gui/
│       │   └── network_security/
│       │       ├── history_view.py
│       │       ├── intercept_view.py
│       │       ├── network_view.py
│       │       ├── proxy_view.py
│       │       └── repeater_view.py
│       │
│       ├── network_testing/
│       │   ├── addon.py
│       │   ├── control_server.py
│       │   └── history.py
│       │
│       ├── cli.py
│       ├── config.py
│       ├── mobsf_client.py
│       └── mobsf_direct.py
│
├── tests/
│
├── packaging/
│
├── bundle-frida-hook.ps1
├── package.json
├── package-lock.json
├── pyproject.toml
├── README.md
└── LICENSE
```

The structure above highlights the main source areas; additional modules and resources are present in the repository.

---

## Security and Responsible Use

MSRF is intended for mobile application security research, authorized security assessments, and educational testing.

Use the framework only against applications, devices, networks, and services for which you have explicit permission.

The user is responsible for ensuring that their testing activities comply with applicable laws, organizational policies, and third-party terms of service.

Do not use the framework to access, intercept, modify, or disrupt systems without authorization.

---

## License

This project is distributed under the **GNU General Public License v3.0 only (GPL-3.0-only)**, subject to the terms in the [LICENSE](LICENSE) file.

Original project attribution and applicable third-party license notices must be preserved.

---

## Acknowledgements

- **Keyur Aghao** — Original Mobile Security Research Framework.
- **Frida** — Dynamic instrumentation toolkit.
- **MobSF** — Mobile Security Framework.
- **mitmproxy** — Interactive HTTPS proxy.
- **Android SDK** — Android development and testing tools.
- The open-source security community and maintainers of the tools integrated into this project.

---

## Repository

**Modified repository:**

https://github.com/Sailu5/Mobile-Security-Research-Framework

**Original upstream project:**

https://github.com/keyuraghao/Mobile-Security-Research-Framework

Contributions and suggestions are welcome through the repository's issue and contribution workflows.