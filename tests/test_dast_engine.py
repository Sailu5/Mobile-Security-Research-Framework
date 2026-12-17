
import httpx
import pytest

from msrf.config import load_config
from msrf.engines.dast import DASTEngine
from msrf.exceptions import EngineError
from msrf.mobsf_client import MobSFClient


def make_mock_client(config, handler):
    transport = httpx.MockTransport(handler)
    client = MobSFClient(
        config.mobsf.url,
        "test-key",
        engine="dast",
    )
    client.close()
    client._client = httpx.Client(
        base_url=client.base_url,
        headers={"Authorization": client.api_key},
        transport=transport,
    )
    return client


def test_dynamic_apps_calls_correct_endpoint(tmp_path, monkeypatch):
    config = load_config(workspace=tmp_path)
    engine = DASTEngine(config)
    monkeypatch.setattr(engine, "_ensure_mobsf_running", lambda: {})
    requests = []
    def handler(request):
        requests.append(request)
        return httpx.Response(200, json={"apps": ["sample.apk"]})

    monkeypatch.setattr(
        engine.server,
        "client",
        lambda engine="sast": make_mock_client(config, handler),
    )

    result = engine.dynamic_apps()

    assert result == {"apps": ["sample.apk"]}
    assert requests[0].method == "GET"
    assert requests[0].url.path == "/api/v1/dynamic/get_apps"


@pytest.mark.parametrize(
    ("method_name", "endpoint"),
    [
        ("dynamic_start", "/api/v1/dynamic/start_analysis"),
        ("dynamic_stop", "/api/v1/dynamic/stop_analysis"),
        ("dynamic_report", "/api/v1/dynamic/report_json"),
    ],
)
def test_dynamic_operations_call_correct_endpoint(
    tmp_path, monkeypatch, method_name, endpoint
):
    config = load_config(workspace=tmp_path)
    engine = DASTEngine(config)
    monkeypatch.setattr(engine, "_ensure_mobsf_running", lambda: {})
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(200, json={"status": "ok"})

    monkeypatch.setattr(
        engine.server,
        "client",
        lambda engine="sast": make_mock_client(config, handler),
    )

    result = getattr(engine, method_name)("test-scan-hash")

    assert result == {"status": "ok"}
    assert requests[0].method == "POST"
    assert requests[0].url.path == endpoint
    assert requests[0].read().decode() == "hash=test-scan-hash"


def test_dynamic_start_preserves_dast_error(tmp_path, monkeypatch):
    config = load_config(workspace=tmp_path)
    engine = DASTEngine(config)

    def handler(request):
        return httpx.Response(500, text="MobSF dynamic error")

    monkeypatch.setattr(
        engine.server,
        "client",
        lambda engine="sast": make_mock_client(config, handler),
    )

    with pytest.raises(EngineError) as exc:
        engine.dynamic_start("test-scan-hash")

    assert exc.value.engine == "dast"
