
from __future__ import annotations

import json

import httpx
import pytest

from msrf.gui.network_security import repeater_view
from msrf.gui.network_security.repeater_view import (
    RepeaterView,
    send_http_request,
)


def test_send_http_request_success(monkeypatch):
    original_client = httpx.Client

    def handler(request):
        assert request.method == "POST"
        assert request.url.path == "/api/test"
        assert request.content == b'{"name":"tester"}'

        return httpx.Response(
            201,
            headers={"Content-Type": "application/json"},
            json={"result": "created"},
        )

    monkeypatch.setattr(
        repeater_view.httpx,
        "Client",
        lambda **kwargs: original_client(
            transport=httpx.MockTransport(handler),
            **kwargs,
        ),
    )

    result = send_http_request(
        "POST",
        "https://example.com/api/test",
        {"Content-Type": "application/json"},
        '{"name":"tester"}',
    )

    assert result["status_code"] == 201
    assert result["body"] == '{"result":"created"}'
    assert result["truncated"] is False
    assert result["duration_ms"] >= 0


def test_send_http_request_redacts_response_headers(monkeypatch):
    original_client = httpx.Client

    def handler(request):
        return httpx.Response(
            200,
            headers={
                "Set-Cookie": "session=secret",
                "Content-Type": "text/plain",
            },
            content=b"OK",
        )

    monkeypatch.setattr(
        repeater_view.httpx,
        "Client",
        lambda **kwargs: original_client(
            transport=httpx.MockTransport(handler),
            **kwargs,
        ),
    )

    result = send_http_request(
        "GET",
        "https://example.com/",
        {},
        "",
    )

    assert result["headers"]["set-cookie"] == "[REDACTED]"
    assert result["headers"]["content-type"] == "text/plain"


@pytest.mark.parametrize(
    "method",
    ["", "GET /", "123", "GET!"],
)
def test_send_http_request_rejects_invalid_method(method):
    with pytest.raises(ValueError):
        send_http_request(method, "https://example.com/", {}, "")


@pytest.mark.parametrize(
    "url",
    [
        "",
        "example.com",
        "ftp://example.com/file",
        "https:///missing-host",
    ],
)
def test_send_http_request_rejects_invalid_url(url):
    with pytest.raises(ValueError):
        send_http_request("GET", url, {}, "")


def test_send_http_request_rejects_invalid_headers():
    with pytest.raises(ValueError):
        send_http_request(
            "GET",
            "https://example.com/",
            {"X-Test": 123},
            "",
        )


def test_send_http_request_rejects_transport_headers(monkeypatch):
    original_client = httpx.Client
    captured_headers = {}

    def handler(request):
        captured_headers.update(dict(request.headers))
        return httpx.Response(200, content=b"OK")

    monkeypatch.setattr(
        repeater_view.httpx,
        "Client",
        lambda **kwargs: original_client(
            transport=httpx.MockTransport(handler),
            **kwargs,
        ),
    )

    send_http_request(
        "GET",
        "https://example.com/",
        {
            "Host": "attacker.example",
            "Connection": "keep-alive",
            "X-Test": "allowed",
        },
        "",
    )

    assert captured_headers["host"] == "example.com"
    assert captured_headers["x-test"] == "allowed"



def test_send_http_request_limits_response_body(monkeypatch):
    original_client = httpx.Client
    large_body = b"A" * (1024 * 1024 + 100)

    def handler(request):
        return httpx.Response(200, content=large_body)

    monkeypatch.setattr(
        repeater_view.httpx,
        "Client",
        lambda **kwargs: original_client(
            transport=httpx.MockTransport(handler),
            **kwargs,
        ),
    )

    result = send_http_request(
        "GET",
        "https://example.com/",
        {},
        "",
    )

    assert result["truncated"] is True
    assert len(result["body"].encode("utf-8")) == 1024 * 1024


class FakeHistory:
    def selected_entry(self):
        return {
            "method": "POST",
            "url": "https://example.com/api",
            "request": {
                "method": "POST",
                "url": "https://example.com/api",
                "headers": {
                    "Content-Type": "application/json",
                    "Authorization": "[REDACTED]",
                },
                "body": '{"name":"tester"}',
            },
        }


class FakeMainWindow:
    def submit(self, fn, **kwargs):
        self.fn = fn
        self.kwargs = kwargs


@pytest.fixture
def qapp():
    from PyQt6.QtWidgets import QApplication

    app = QApplication.instance() or QApplication([])
    yield app


def test_repeater_loads_selected_history_request(qapp):
    view = RepeaterView(FakeMainWindow(), FakeHistory())

    view.load_from_history()

    assert view.method.currentText() == "POST"
    assert view.url.text() == "https://example.com/api"

    headers = json.loads(view.headers.toPlainText())

    assert headers["Authorization"] == "[REDACTED]"
    assert view.body.toPlainText() == '{"name":"tester"}'


def test_repeater_handles_missing_history_selection(qapp):
    class EmptyHistory:
        def selected_entry(self):
            return None

    view = RepeaterView(FakeMainWindow(), EmptyHistory())

    view.load_from_history()

    assert "Select a request" in view.response_status.text()


def test_repeater_send_uses_background_worker(qapp):
    main_window = FakeMainWindow()
    view = RepeaterView(main_window, FakeHistory())

    view.method.setCurrentText("POST")
    view.url.setText("https://example.com/api")
    view.headers.setPlainText('{"Content-Type": "application/json"}')
    view.body.setPlainText('{"name":"tester"}')

    view.send_request()

    assert view.send_button.isEnabled() is False
    assert callable(main_window.fn)
    assert main_window.kwargs["label"] == "Send Repeater request"


def test_repeater_rejects_invalid_headers_json(qapp):
    view = RepeaterView(FakeMainWindow(), FakeHistory())

    view.url.setText("https://example.com/")
    view.headers.setPlainText("{invalid")

    view.send_request()

    assert "Invalid headers JSON" in view.response_status.text()
