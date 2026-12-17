
from __future__ import annotations

import json
import sys
from types import SimpleNamespace

import pytest

from msrf.config import load_config
from msrf.engines import proxy as proxy_mod
from msrf.engines.proxy import ProxyEngine


@pytest.fixture()
def engine(tmp_path):
    config = load_config(workspace=tmp_path)
    config.ensure_dirs()
    return ProxyEngine(config)


def test_preflight_reports_missing_mitmdump(monkeypatch, engine):
    monkeypatch.setattr(proxy_mod, "which", lambda _tool: None)

    result = engine.preflight()

    assert result["ready"] is False


def test_start_capture_builds_command_and_metadata(monkeypatch, engine):
    launched = []

    class FakeProcess:
        pid = 12345

        def poll(self):
            return None


    monkeypatch.setattr(
        proxy_mod, "spawn",
        lambda args, stdout=None: launched.append(args) or FakeProcess(),
    )
    monkeypatch.setattr(proxy_mod.time, "sleep", lambda _seconds: None)

    result = engine.start_capture()

    assert result["started"] is True
    assert launched
    assert launched[0][0] == sys.executable
    assert launched[0][1] == "-c"
    assert "from mitmproxy.tools.main import mitmdump" in launched[0][2]
    assert "--listen-port" in launched[0]
    assert f"msrf_control_file={engine._control_file}" in launched[0]
    assert "8080" not in launched[0] or "--listen-port" in launched[0]

    metadata = json.loads(engine._meta_file.read_text(encoding="utf-8"))
    assert metadata["pid"] == 12345
    assert engine._pid_file.read_text().strip() == "12345"
    assert metadata["control_file"] == str(engine._control_file)


def test_start_capture_does_not_launch_second_process(monkeypatch, engine):
    engine._pid_file.write_text("12345", encoding="utf-8")
    monkeypatch.setattr(engine, "_read_pid", lambda: 12345)
    monkeypatch.setattr(engine, "is_running", lambda: True)

    def unexpected_launch(*_args, **_kwargs):
        pytest.fail("A second proxy process must not be launched")

    monkeypatch.setattr(proxy_mod, "spawn", unexpected_launch)

    result = engine.start_capture()

    assert result["already_running"] is True




def test_status_without_metadata_is_safe(engine):
    result = engine.status()

    assert isinstance(result, dict)
    assert result["running"] is False


def test_stop_capture_handles_missing_pid(engine):
    result = engine.stop_capture()

    assert isinstance(result, dict)
    assert result["stopped"] is False

def test_stop_capture_terminates_parent_and_children(monkeypatch, engine):
    terminated = []
    killed = []

    class FakeProcess:
        def __init__(self, pid):
            self.pid = pid

        def children(self, recursive=False):
            assert recursive is True
            return [child]

        def terminate(self):
            terminated.append(self.pid)

        def kill(self):
            killed.append(self.pid)

    child = FakeProcess(23704)
    parent = FakeProcess(4376)

    class FakePsutil:
        class NoSuchProcess(Exception):
            pass

        @staticmethod
        def Process(pid):
            assert pid == 4376
            return parent

        @staticmethod
        def wait_procs(processes, timeout):
            return processes, []

    monkeypatch.setattr(proxy_mod, "psutil", FakePsutil)
    monkeypatch.setattr(engine, "_read_pid", lambda: 4376)
    monkeypatch.setattr(engine, "is_running", lambda: True)

    engine._pid_file.write_text("4376", encoding="utf-8")
    engine._control_file.write_text(
        '{"host": "127.0.0.1", "port": 12345, "token": "test"}',
        encoding="utf-8",
    )

    result = engine.stop_capture()

    assert result["stopped"] is True
    assert set(terminated) == {4376, 23704}
    assert killed == []
    assert not engine._pid_file.exists()
    assert not engine._control_file.exists()



def test_status_handles_metadata(engine):
    engine._meta_file.write_text(
        json.dumps({"pid": 12345, "mode": "regular"}),
        encoding="utf-8",
    )
    monkeypatch_result = SimpleNamespace(pid=12345)

    # No real process is started by this test.
    engine._pid_file.write_text(str(monkeypatch_result.pid), encoding="utf-8")

    result = engine.status()

    assert isinstance(result, dict)
