"""Hooks engine: Frida JavaScript payload generation and testing.

Generates Frida hook scripts from a bundled, parameterised template library and
runs them against a target application (by default the intentionally-vulnerable
DIVA app) to confirm a payload loads and fires before it is used in a real
assessment. All instrumentation is for AUTHORISED testing only.
"""
from __future__ import annotations

import contextlib
import json
import re
import shutil
import subprocess
import tempfile
import time
from importlib.resources import files
from pathlib import Path
from typing import Any

from django.db.models import manager

from ..config import Config
from ..exceptions import EngineError, ToolNotFoundError
from ..registry import register
from ..sim import SIM_DEVICE_ID, FridaScriptSimulator
from .base import Engine, action

try:
    import frida
except Exception:  # pragma: no cover
    frida = None  # type: ignore[assignment]

#: Default dummy target: the DIVA (Damn Insecure and Vulnerable App) package.
DEFAULT_DUMMY_PACKAGE = "jakhar.aseem.diva"

_PARAM_RE = re.compile(r"\{\{(\w+)\}\}")
_MOBSF_RPC_SOURCE = r"""
rpc.exports = {
    getLoadedClasses: function(pattern) {
        var classes = Java.enumerateLoadedClassesSync();

        if (pattern) {
            var regex = new RegExp(pattern.replace(/^\/|\/[gimsuy]*$/g, ""), "i");
            classes = classes.filter(function(name) {
                return regex.test(name);
            });
        }

        return classes.sort();
    },

    getMethods: function(className, pattern) {
        var klass = Java.use(className);
        var methods = klass.class.getDeclaredMethods();
        var names = [];

        try {
            methods.forEach(function(method) {
                var name = method.getName();
                if (!pattern || new RegExp(
                    pattern.replace(/^\/|\/[gimsuy]*$/g, ""), "i"
                ).test(name)) {
                    names.push(name);
                }
            });
        } finally {
            klass.$dispose();
        }

        return Array.from(new Set(names)).sort();
    },

    getImplementations: function(className, methodName) {
        var klass = Java.use(className);
        var results = [];

        try {
            var overloads = klass[methodName].overloads;

            overloads.forEach(function(overload) {
                var args = overload.argumentTypes.map(function(type) {
                    return type.className;
                });

                results.push(
                    className + "." + methodName +
                    "(" + args.join(", ") + "): " +
                    overload.returnType.className
                );
            });
        } finally {
            klass.$dispose();
        }

        return results;
    }
};
"""
def _compile_java_bridge(source: str) -> str:
    """Bundle frida-java-bridge into Java-based Frida scripts."""

    # Native-only scripts do not need the Java bridge.
    if not re.search(r"\bJava\s*\.", source):
        return source

    project_root = Path(__file__).resolve().parents[3]

    node = shutil.which("node")
    compiler = (
        project_root
        / "node_modules"
        / "frida-compile"
        / "dist"
        / "cli.js"
    )

    if not node:
        raise EngineError("hooks", "Node.js was not found in PATH.")

    if not compiler.is_file():
        raise EngineError(
            "hooks",
            f"frida-compile was not found: {compiler}",
        )

    with tempfile.TemporaryDirectory(
        prefix=".msrf-frida-",
        dir=project_root,
    ) as temp_dir:
        temp_path = Path(temp_dir)
        entry = temp_path / "entry.js"
        output = temp_path / "bundle.js"

        wrapper = (
            "import Java from 'frida-java-bridge';\n"
            "globalThis.Java = Java;\n"
        )

        entry.write_text(
            wrapper + source,
            encoding="utf-8",
        )

        result = subprocess.run(
            [
                node,
                str(compiler),
                str(entry),
                "-o",
                str(output),
                "-B",
                "iife",
                "-T",
                "none",
                "-S",
            ],
            cwd=project_root,
            capture_output=True,
            text=True,
            timeout=120,
        )

        if result.returncode != 0:
            diagnostic = "\n".join(
                part.strip()
                for part in (result.stderr, result.stdout)
                if part and part.strip()
            )

            if not diagnostic:
                diagnostic = (
                    f"frida-compile exited with code "
                    f"{result.returncode} without output."
                )
            raise EngineError(
                "hooks",
                "Frida Java bridge compilation failed:\n"
                + diagnostic,
            )

        return output.read_text(encoding="utf-8")


@register
class HooksEngine(Engine):
    """Generate and test Frida instrumentation payloads."""

    name = "hooks"
    summary = "Generate Frida JS payloads from templates and test them on a dummy app."

    def __init__(self, config: Config) -> None:
        super().__init__(config)
        self._templates_root = files("msrf.data.frida_templates")

    # -- template library -------------------------------------------------

    def _manifest(self) -> dict[str, Any]:
        raw = (self._templates_root / "manifest.json").read_text(encoding="utf-8")
        return json.loads(raw)["templates"]

    def _template_source(self, file_name: str) -> str:
        return (self._templates_root / file_name).read_text(encoding="utf-8")

    @action("List available Frida payload templates and their parameters.")
    def list_templates(self) -> dict[str, Any]:
        manifest = self._manifest()
        return {
            "templates": [
                {
                    "name": name,
                    "summary": meta["summary"],
                    "platform": meta.get("platform", "android"),
                    "category": meta.get("category", "other"),
                    "params": meta.get("params", {}),
                }
                for name, meta in sorted(manifest.items())
                if not meta.get("hidden")
            ]
        }

    @action("List MobSF's bundled Frida script library (Android + iOS, ~118 scripts).")
    def mobsf_scripts(self, platform: str | None = None) -> dict[str, Any]:
        """List every MobSF-bundled Frida script (by ``<platform>/<category>/<name>``).

        Args:
            platform: Optional filter, ``android`` or ``ios``.
        """
        from .. import mobsf_scripts as ms

        scripts = ms.list_scripts(platform)
        return {"count": len(scripts), "scripts": scripts}

    @action("Show the source of a MobSF Frida script by its id.")
    def mobsf_script_source(self, script_id: str) -> dict[str, Any]:
        from .. import mobsf_scripts as ms

        return {"id": script_id, "script": ms.read_script(script_id)}

    # -- generation -------------------------------------------------------

    @action("Render a Frida payload from a template; optionally save it to disk.")
    def generate(
        self,
        template: str,
        params: dict[str, str] | None = None,
        out_path: str | None = None,
    ) -> dict[str, Any]:
        """Generate a Frida script from a named template.

        Args:
            template: Template name from :meth:`list_templates`.
            params: Values for the template placeholders (e.g. ``{"CLASS": "..."}``).
            out_path: Optional path to write the rendered script; defaults to
                ``<workspace>/hooks/<template>.js``.
        """
        rendered = self._render(template, params)
        target = (
            Path(out_path).expanduser()
            if out_path
            else self.config.workspace / "hooks" / f"{template}.js"
        )
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(rendered, encoding="utf-8")
        return {"template": template, "path": str(target), "script": rendered}

    def _render(self, template: str, params: dict[str, str] | None) -> str:
        """Render a template to a script string without touching the disk."""
        manifest = self._manifest()
        if template not in manifest:
            raise EngineError(
                "hooks",
                f"Unknown template {template!r}. Available: {', '.join(sorted(manifest))}",
            )
        meta = manifest[template]
        source = self._template_source(meta["file"])
        params = params or {}

        required = set(meta.get("params", {}))
        missing = required - set(params)
        if missing:
            raise EngineError(
                "hooks",
                f"Template {template!r} requires params: {', '.join(sorted(missing))}",
            )
        rendered = _PARAM_RE.sub(lambda m: str(params.get(m.group(1), m.group(0))), source)
        leftover = _PARAM_RE.findall(rendered)
        if leftover:
            raise EngineError(
                "hooks", f"Unresolved placeholders: {', '.join(sorted(set(leftover)))}"
            )
        return rendered

    @action("Save a Frida script (any JavaScript source) to a file on disk.")
    def save_script(self, script: str, out_path: str) -> dict[str, Any]:
        """Write ``script`` to ``out_path`` (``.js`` appended if missing).

        Lets the user keep a typed or edited hook anywhere they like, so it can
        be reused later with ``test --script-path`` or ``combine``.
        """
        if not script.strip():
            raise EngineError("hooks", "Refusing to save an empty script.")
        target = Path(out_path).expanduser()
        if target.suffix.lower() != ".js":
            target = target.with_suffix(".js")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(script, encoding="utf-8")
        return {"path": str(target), "bytes": len(script.encode("utf-8"))}

    @action("Combine several hooks into one script that hooks many functions at once.")
    def combine(self, specs: list[dict[str, Any]], out_path: str | None = None) -> dict[str, Any]:
        """Build a single Frida script from several hook ``specs``.

        Each spec is one of:
          * ``{"template": <name>, "params": {...}}`` render a library template,
          * ``{"class": <FQCN>, "method": <name>}`` shorthand for the
            ``hook-method`` template (hook one method of one class),
          * ``{"source": <raw JS>}`` include raw JavaScript verbatim.

        The rendered blocks are concatenated (each keeps its own ``Java.perform``)
        so one injection can instrument many methods across many classes at once.
        Optionally saved to ``out_path``.
        """
        if not specs:
            raise EngineError("hooks", "Provide at least one hook spec to combine.")
        blocks: list[str] = []
        labels: list[str] = []
        for i, spec in enumerate(specs, start=1):
            if "source" in spec:
                blocks.append(str(spec["source"]))
                labels.append(spec.get("label", f"raw#{i}"))
            elif "class" in spec and "method" in spec:
                blocks.append(self._render(
                    "hook-method",
                    {"CLASS": str(spec["class"]), "METHOD": str(spec["method"])},
                ))
                labels.append(f"{spec['class']}.{spec['method']}")
            elif "template" in spec:
                blocks.append(self._render(spec["template"], spec.get("params")))
                labels.append(spec["template"])
            else:
                raise EngineError(
                    "hooks",
                    f"Spec #{i} must have 'template', 'class'+'method', or 'source'.",
                )
        header = (
            "/*\n * msrf :: combined hook set (" + str(len(blocks)) + " hooks)\n * "
            + "\n * ".join(labels)
            + "\n */\n"
        )
        combined = header + "\n\n".join(blocks) + "\n"
        result: dict[str, Any] = {"count": len(blocks), "hooks": labels, "script": combined}
        if out_path is not None:
            saved = self.save_script(combined, out_path)
            result["path"] = saved["path"]
        return result


    # -- testing ----------------------------------------------------------
    @action(
        "Run MobSF Android RPC inspection against a target application.",
        mutating=True,
    )

    def _get_frida_device(self, device_id: str | None = None):
        """Connect to the rooted Android emulator's Frida Server."""

        if frida is None:
            raise ToolNotFoundError(
                "frida",
                "Install with pip install frida."
            )

        adb = shutil.which("adb")
        if not adb:
            raise EngineError("hooks", "ADB executable not found.")

        # The UI's emulator ID is an ADB serial, not necessarily
        # a Frida device ID.
        serial = device_id or "emulator-5554"

        try:
            subprocess.run(
                [adb, "-s", serial, "forward",
                 "tcp:27042", "tcp:27042"],
                check=True,
                capture_output=True,
                text=True,
                timeout=15,
            )

            manager = frida.get_device_manager()
            address = "127.0.0.1:27042"

            # Reuse an existing remote connection if available.
            device = next(
                (
                    d for d in manager.enumerate_devices()
                    if d.id == address
                ),
                None,
            )

            if device is None:
                device = manager.add_remote_device(address)

            # Verify actual communication with Frida Server.
            device.enumerate_processes()

            return device

        except Exception as exc:
            raise EngineError(
                "hooks",
                "Unable to establish Frida Server connection: "
                f"{type(exc).__name__}: {exc}"
            ) from exc

    def rpc(
        self,
        rpc_method: str = "getLoadedClasses",
        rpc_args: list[Any] | None = None,
        package: str = DEFAULT_DUMMY_PACKAGE,
        device_id: str | None = None,
        spawn: bool = True,
    ) -> dict[str, Any]:
        """Execute one of the MobSF Android RPC inspection exports."""

        allowed = {
            "getLoadedClasses",
            "getMethods",
            "getImplementations",
        }
        if rpc_method not in allowed:
            raise EngineError(
                "hooks",
                f"Unsupported RPC method: {rpc_method}",
            )

        if frida is None:
            raise ToolNotFoundError(
                "frida",
                "Install with 'pip install frida'.",
            )

        args = rpc_args or []

        expected = {
            "getLoadedClasses": (0, 1),
            "getMethods": (1, 2),
            "getImplementations": (2, 2),
        }
        minimum, maximum = expected[rpc_method]
        if not minimum <= len(args) <= maximum:
            raise EngineError(
                "hooks",
                f"{rpc_method} expects {minimum}"
                + (f" to {maximum}" if maximum != minimum else "")
                + " argument(s).",
            )

        if device_id:
            manager = frida.get_device_manager()
            device = manager.get_device_by_id(device_id, 10000)
        else:
            device = frida.get_usb_device(timeout=10)

        pid = None
        session = None
        resumed = False
        script = None

        try:
            if spawn:
                pid = device.spawn([package])
                session = device.attach(pid)
            else:
                session = device.attach(package)

            source = _compile_java_bridge(_MOBSF_RPC_SOURCE)
            script = session.create_script(source)
            script.load()

            if spawn and pid is not None:
                device.resume(pid)
                resumed = True

            exports = script.exports_sync
            rpc_function = getattr(exports, rpc_method)
            result = rpc_function(*args)

            return {
                "package": package,
                "rpc_method": rpc_method,
                "arguments": args,
                "result": result,
                "count": len(result) if isinstance(result, list) else 1,
                "loaded": True,
            }

        except frida.ProcessNotFoundError as exc:
            raise EngineError(
                "hooks",
                f"App {package!r} not found on device. ({exc})",
            ) from exc
        except frida.ServerNotRunningError as exc:
            raise EngineError(
                "hooks",
                "frida-server is not running on the device.",
            ) from exc
        except Exception as exc:
            raise EngineError(
                "hooks",
                f"RPC execution failed: {type(exc).__name__}: {exc}",
            ) from exc
        finally:
            if script is not None:
                with contextlib.suppress(Exception):
                    script.unload()

            if session is not None:
                with contextlib.suppress(Exception):
                    session.detach()

            if spawn and pid is not None and not resumed:
                with contextlib.suppress(Exception):
                    device.kill(pid)
    @action(
        "Test a Frida payload against a target app (default: DIVA) and capture output.",
        mutating=True,
    )
    def test(
        self,
        template: str | None = None,
        script_path: str | None = None,
        mobsf_script: str | None = None,
        source: str | None = None,
        params: dict[str, str] | None = None,
        package: str = DEFAULT_DUMMY_PACKAGE,
        device_id: str | None = None,
        spawn: bool = True,
        duration: float = 6.0,
    ) -> dict[str, Any]:
        """Inject a payload into ``package`` and collect its messages.

        Provide either ``template`` (rendered with ``params``) or ``script_path``
        (a pre-written ``.js`` file). The target defaults to the bundled dummy
        app (DIVA); override ``package`` to test elsewhere.

        Args:
            template: Template name to render and inject.
            script_path: Path to an existing script to inject instead.
            params: Params for ``template``.
            package: Target application identifier.
            device_id: Frida device id; defaults to the USB device.
            spawn: Spawn the app fresh (True) or attach to a running instance.
            duration: Seconds to collect messages before detaching.

        Returns:
            Captured messages, plus a ``loaded`` flag and any error payloads.
            When ``device_id`` is ``"sim"`` the built-in simulator runs the
            payload in-process (no frida, no device required).
        """
        if not template and not script_path and not mobsf_script and not source:
            raise EngineError(
                "hooks", "Provide 'template', 'script_path', 'mobsf_script', or 'source'."
            )

        if source:
            # Raw JavaScript passed directly (typed/edited/combined in the GUI).
            pass
        elif mobsf_script:
            from .. import mobsf_scripts

            source = mobsf_scripts.read_script(mobsf_script)
            if "{{CLASSES}}" in source:
                import json

                classes = [f"{package}.MainActivity"]
                source = source.replace(
                    "{{CLASSES}}",
                    json.dumps(classes),
                )
        elif script_path:
            source = Path(script_path).expanduser().read_text(encoding="utf-8")
        else:
            source = self._render(template, params)  # type: ignore[arg-type]

        # Built-in simulator: no external device or frida needed.
        if device_id == SIM_DEVICE_ID:
            simulator = FridaScriptSimulator()
            report = simulator.validate(source)
            messages = simulator.simulate(source) if report["ok"] else []
            return {
                "device": SIM_DEVICE_ID,
                "package": package,
                "template": template,
                "simulated": True,
                "validation": report,
                "loaded": report["ok"],
                "message_count": len(messages),
                "messages": messages,
                "errors": [],
            }

        if frida is None:
            raise ToolNotFoundError("frida", "Install with 'pip install frida'.")

        device = self._get_frida_device(device_id)

        messages: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []

        def on_message(message: dict[str, Any], data: Any) -> None:
            mtype = message.get("type")
            if mtype == "send":
                messages.append(message.get("payload"))
            elif mtype == "log":
                # Many MobSF scripts report via console.log.
                messages.append(message.get("payload"))
            elif mtype == "error":
                errors.append(message)

        pid = None
        session = None
        resumed = False
        try:
            if spawn:
                pid = device.spawn([package])
                session = device.attach(pid)
            else:
                session = device.attach(package)
            source = _compile_java_bridge(source)
            script = session.create_script(source)
            script.on("message", on_message)
            script.load()
            loaded = True
            if spawn and pid is not None:
                device.resume(pid)
                resumed = True
            time.sleep(duration)
        except frida.ProcessNotFoundError as exc:
            raise EngineError(
                "hooks",
                f"App {package!r} not found on device. Is it installed? ({exc})",
            ) from exc
        except frida.ServerNotRunningError as exc:
            raise EngineError(
                "hooks",
                "frida-server is not running on the device. "
                "Run 'dast provision-frida-server' first.",
            ) from exc
        except Exception as exc:
            import traceback
            raise EngineError("hooks", f"Injection failed: {type(exc).__name__}\n"
                              f"{traceback.format_exc()}",) from exc
        finally:
            if session is not None:
                with contextlib.suppress(Exception):
                    session.detach()
            # A spawned app is created suspended; if we never resumed it (an
            # error before resume), kill it so it is not left frozen on device.
            if spawn and pid is not None and not resumed:
                with contextlib.suppress(Exception):
                    device.kill(pid)

        return {
            "package": package,
            "template": template or mobsf_script,
            "loaded": loaded,
            "message_count": len(messages),
            "messages": messages,
            "errors": errors,
        }
