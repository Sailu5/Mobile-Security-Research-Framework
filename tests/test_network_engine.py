
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from msrf.config import load_config
from msrf.engines import network as network_mod
from msrf.engines.network import NetworkEngine
from msrf.exceptions import EngineError


@pytest.fixture()
def engine(tmp_path):
    config = load_config(workspace=tmp_path)
    config.ensure_dirs()
    return NetworkEngine(config)


def test_install_ca_pushes_certificate(monkeypatch, engine, tmp_path):
    cert = tmp_path / "mitmproxy-ca-cert.pem"
    cert.write_text("fake certificate", encoding="utf-8")

    calls = []
    monkeypatch.setattr(engine, "_ca_cert_path", lambda: cert)
    monkeypatch.setattr(
        network_mod.dev, "resolve_serial", lambda serial: serial or "emulator-5554"
    )
    monkeypatch.setattr(
        network_mod.dev,
        "push",
        lambda source, remote, serial=None:
            calls.append((source, remote, serial)),
    )

    result = engine.install_ca()

    assert result["device"] == "emulator-5554"
    assert result["pushed_to"] == "/sdcard/Download/mitmproxy-ca-cert.pem"
    assert calls == [
        (cert, "/sdcard/Download/mitmproxy-ca-cert.pem", "emulator-5554")
    ]


def test_install_ca_raises_when_certificate_missing(monkeypatch, engine, tmp_path):
    missing_cert = tmp_path / "missing.pem"
    monkeypatch.setattr(engine, "_ca_cert_path", lambda: missing_cert)

    with pytest.raises(EngineError, match="CA cert not found"):
        engine.install_ca()


def test_set_device_proxy_uses_host_and_port(monkeypatch, engine):
    calls = []

    monkeypatch.setattr(
        network_mod.dev, "resolve_serial", lambda serial: serial or "emulator-5554"
    )
    monkeypatch.setattr(engine, "_primary_ip", lambda: "192.168.1.124")
    monkeypatch.setattr(
        network_mod.dev,
        "set_global_http_proxy",
        lambda proxy, serial=None: calls.append((proxy, serial)),
    )

    result = engine.set_device_proxy()

    assert result == {
        "device": "emulator-5554",
        "proxy": f"192.168.1.124:{engine.config.proxy.listen_port}",
    }
    assert calls == [
        (f"192.168.1.124:{engine.config.proxy.listen_port}", "emulator-5554")
    ]


def test_set_device_proxy_requires_host_when_ip_unavailable(monkeypatch, engine):
    monkeypatch.setattr(
        network_mod.dev, "resolve_serial", lambda serial: serial or "emulator-5554"
    )
    monkeypatch.setattr(engine, "_primary_ip", lambda: None)

    with pytest.raises(EngineError, match="Could not determine host IP"):
        engine.set_device_proxy()


def test_clear_device_proxy(monkeypatch, engine):
    calls = []

    monkeypatch.setattr(
        network_mod.dev, "resolve_serial", lambda serial: serial or "emulator-5554"
    )
    monkeypatch.setattr(
        network_mod.dev,
        "clear_global_http_proxy",
        lambda serial=None: calls.append(serial),
    )

    result = engine.clear_device_proxy()

    assert result == {"device": "emulator-5554", "proxy": "cleared"}
    assert calls == ["emulator-5554"]


def test_setup_local_with_reverse(monkeypatch, engine):
    calls = []

    monkeypatch.setattr(
        network_mod.dev, "resolve_serial", lambda serial: serial or "emulator-5554"
    )
    monkeypatch.setattr(
        network_mod.dev,
        "reverse",
        lambda remote, local, serial=None:
            calls.append(("reverse", remote, local, serial)),
    )
    monkeypatch.setattr(
        network_mod.dev,
        "set_global_http_proxy",
        lambda proxy, serial=None:
            calls.append(("proxy", proxy, serial)),
    )

    result = engine.setup_local(use_reverse=True)
    port = engine.config.proxy.listen_port

    assert result["device"] == "emulator-5554"
    assert result["proxy_target"] == f"127.0.0.1:{port}"
    assert calls == [
        ("reverse", port, port, "emulator-5554"),
        ("proxy", f"127.0.0.1:{port}", "emulator-5554"),
    ]


def test_setup_local_with_wifi(monkeypatch, engine):
    calls = []

    monkeypatch.setattr(
        network_mod.dev, "resolve_serial", lambda serial: serial or "emulator-5554"
    )
    monkeypatch.setattr(engine, "_primary_ip", lambda: "192.168.1.124")
    monkeypatch.setattr(
        network_mod.dev,
        "set_global_http_proxy",
        lambda proxy, serial=None: calls.append((proxy, serial)),
    )

    result = engine.setup_local()

    expected = f"192.168.1.124:{engine.config.proxy.listen_port}"
    assert result["proxy_target"] == expected
    assert calls == [(expected, "emulator-5554")]


def test_setup_local_fails_when_host_ip_unavailable(monkeypatch, engine):
    monkeypatch.setattr(
        network_mod.dev, "resolve_serial", lambda serial: serial or "emulator-5554"
    )
    monkeypatch.setattr(engine, "_primary_ip", lambda: None)

    with pytest.raises(EngineError, match="Could not determine host IP"):
        engine.setup_local()


def test_setup_anywhere_starts_wireguard_capture(monkeypatch, engine):
    calls = []

    monkeypatch.setattr(
        engine.proxy,
        "start_capture",
        lambda **kwargs: calls.append(kwargs) or {"started": True},
    )
    monkeypatch.setattr(engine, "_wireguard_conf", lambda: None)

    result = engine.setup_anywhere(show_qr=False)

    assert calls == [{"mode": "wireguard"}]
    assert result["proxy"] == {"started": True}
    assert result["wireguard_conf"] is None
    assert "WireGuard UDP port" in result["note"]


def test_setup_anywhere_returns_wireguard_config(monkeypatch, engine, tmp_path):
    conf = {
        "path": tmp_path / "wireguard.conf",
        "text": "[Interface]\nPrivateKey = test",
    }

    monkeypatch.setattr(
        engine.proxy, "start_capture", lambda **kwargs: {"started": True}
    )
    monkeypatch.setattr(engine, "_wireguard_conf", lambda: conf)
    monkeypatch.setattr(engine, "_ascii_qr", lambda text: "FAKE QR")

    result = engine.setup_anywhere(show_qr=True)

    assert result["wireguard_conf_path"] == str(conf["path"])
    assert result["wireguard_conf"] == conf["text"]
    assert result["qr"] == "FAKE QR"


def test_host_ips_collects_interface_addresses(monkeypatch, engine):
    fake_addrs = {
        "Ethernet": [
            SimpleNamespace(family=network_mod.socket.AF_INET, address="192.168.1.124"),
            SimpleNamespace(family=network_mod.socket.AF_INET6, address="::1"),
        ]
    }

    monkeypatch.setattr(
        network_mod,
        "psutil",
        SimpleNamespace(net_if_addrs=lambda: fake_addrs),
    )
    monkeypatch.setattr(engine, "_primary_ip", lambda: "192.168.1.124")

    result = engine.host_ips()

    assert result["primary"] == "192.168.1.124"
    assert result["interfaces"] == {
        "Ethernet": ["192.168.1.124"]
    }
