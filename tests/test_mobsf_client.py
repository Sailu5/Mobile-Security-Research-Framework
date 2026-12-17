import httpx
import pytest

from msrf.config import load_config
from msrf.engines.sast import MobSFServer
from msrf.exceptions import EngineError
from msrf.mobsf_client import MobSFClient


def test_server_client_preserves_sast_engine(tmp_path):
    config = load_config(workspace=tmp_path)
    server = MobSFServer(config)

    client = server.client(engine="sast")
    try:
        assert client.engine == "sast"
    finally:
        client.close()


def test_server_client_preserves_dast_engine(tmp_path):
    config = load_config(workspace=tmp_path)
    server = MobSFServer(config)

    client = server.client(engine="dast")
    try:
        assert client.engine == "dast"
    finally:
        client.close()


def test_post_http_error_preserves_engine():
    def handler(request):
        return httpx.Response(500, text="MobSF test error")

    transport = httpx.MockTransport(handler)
    client = MobSFClient(
        "http://mobsf.test",
        "test-key",
        engine="dast",
    )
    client._client.close()
    client._client = httpx.Client(
        base_url=client.base_url,
        headers={"Authorization": client.api_key},
        transport=transport,
    )

    try:
        with pytest.raises(EngineError) as exc:
            client._post("/api/v1/dynamic/start_analysis")

        assert exc.value.engine == "dast"
    finally:
        client.close()


def test_pdf_error_preserves_engine(tmp_path):
    def handler(request):
        return httpx.Response(
            200,
            text="PDF generation failed",
            headers={"content-type": "text/plain"},
        )

    transport = httpx.MockTransport(handler)
    client = MobSFClient(
        "http://mobsf.test",
        "test-key",
        engine="dast",
    )
    client._client.close()
    client._client = httpx.Client(
        base_url=client.base_url,
        headers={"Authorization": client.api_key},
        transport=transport,
    )

    try:
        with pytest.raises(EngineError) as exc:
            client.download_pdf("test-hash", tmp_path / "report.pdf")

        assert exc.value.engine == "dast"
    finally:
        client.close()
