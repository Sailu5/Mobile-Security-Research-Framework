import json

import pytest

from msrf import mobsf_direct
from msrf.config import load_config
from msrf.engines.sast import SASTEngine
from msrf.exceptions import EngineError


def test_scan_saves_report_and_returns_summary(tmp_path, monkeypatch):
    config = load_config(workspace=tmp_path)
    engine = SASTEngine(config)

    context = {
        "hash": "test-scan-hash",
        "file_name": "sample.apk",
        "scan_type": "apk",
        "appsec": {
            "security_score": 85,
            "high": [{"title": "Finding 1"}],
            "warning": [{"title": "Finding 2"}, {"title": "Finding 3"}],
            "info": [],
        },
    }

    def fake_analyze(app_path, env, prepare, *, rescan=False):
        return context

    monkeypatch.setattr("msrf.engines.sast.mobsf_direct.analyze", fake_analyze)

    result = engine.scan("sample.apk")

    assert result == {
        "hash": "test-scan-hash",
        "file_name": "sample.apk",
        "scan_type": "apk",
        "security_score": 85,
        "high": 1,
        "warning": 2,
        "info": 0,
    }

    report_path = engine._report_path("test-scan-hash")
    assert report_path.is_file()
    assert json.loads(report_path.read_text()) == context


def test_report_returns_saved_report(tmp_path):
    config = load_config(workspace=tmp_path)
    engine = SASTEngine(config)

    context = {
        "hash": "saved-hash",
        "file_name": "sample.apk",
        "appsec": {"security_score": 90},
    }

    config.reports_dir.mkdir(parents=True, exist_ok=True)
    engine._report_path("saved-hash").write_text(json.dumps(context))

    assert engine.report("saved-hash") == context


def test_scorecard_returns_appsec_data(tmp_path):
    config = load_config(workspace=tmp_path)
    engine = SASTEngine(config)

    appsec = {"security_score": 90, "high": [], "warning": []}
    context = {"hash": "score-hash", "appsec": appsec}

    config.reports_dir.mkdir(parents=True, exist_ok=True)
    engine._report_path("score-hash").write_text(json.dumps(context))

    assert engine.scorecard("score-hash") == appsec



def test_scan_does_not_save_report_when_analysis_fails(tmp_path, monkeypatch):
    config = load_config(workspace=tmp_path)
    engine = SASTEngine(config)

    def fake_analyze(app_path, env, prepare, *, rescan=False):
        raise RuntimeError("Simulated MobSF analysis failure")

    monkeypatch.setattr("msrf.engines.sast.mobsf_direct.analyze", fake_analyze)

    with pytest.raises(RuntimeError, match="Simulated MobSF analysis failure"):
        engine.scan("sample.apk")

    report_files = list(config.reports_dir.glob("*.json"))
    assert report_files == []
def test_unsupported_file_does_not_initialize_mobsf(tmp_path, monkeypatch):
    unsupported_file = tmp_path / "sample.txt"
    unsupported_file.write_text("not an APK or IPA")

    def fail_if_configured(*args, **kwargs):
        pytest.fail("MobSF should not initialize for unsupported files")

    monkeypatch.setattr(
        mobsf_direct,
        "ensure_configured",
        fail_if_configured,
    )

    with pytest.raises(EngineError, match="Unsupported file type"):
        mobsf_direct.analyze(
            unsupported_file,
            env={},
            prepare=lambda: None,
        )
def test_export_writes_report_to_requested_path(tmp_path):
    config = load_config(workspace=tmp_path)
    engine = SASTEngine(config)

    context = {
        "hash": "export-hash",
        "file_name": "sample.apk",
        "appsec": {"security_score": 90},
    }

    config.reports_dir.mkdir(parents=True, exist_ok=True)
    engine._report_path("export-hash").write_text(json.dumps(context))

    target = tmp_path / "exports" / "custom-report.json"

    result = engine.export("export-hash", str(target))

    assert result == {"report": str(target)}
    assert target.is_file()
    assert json.loads(target.read_text()) == context