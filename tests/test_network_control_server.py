
import json
import urllib.error
import urllib.request

import asyncio

from msrf.network_testing.addon import MSRFTrafficAddon
from msrf.network_testing.control_server import ControlServer


TOKEN = "test-msrf-token"


def make_server():
    def command_handler(method, path, payload):
        if method == "GET" and path == "/health":
            return {"status": "ok"}
        return {"error": "Not found"}

    return ControlServer(
        command_handler=command_handler,
        token=TOKEN,
    )


def test_control_server_starts_on_localhost():
    server = make_server()

    try:
        host, port = server.start()

        assert host == "127.0.0.1"
        assert port > 0
        assert server.address == (host, port)
    finally:
        server.stop()


def test_health_endpoint_accepts_valid_token():
    server = make_server()

    try:
        host, port = server.start()

        request = urllib.request.Request(
            f"http://{host}:{port}/health",
            headers={"Authorization": f"Bearer {TOKEN}"},
        )

        with urllib.request.urlopen(request, timeout=5) as response:
            result = json.loads(response.read().decode("utf-8"))

        assert result == {"status": "ok"}
    finally:
        server.stop()


def test_control_server_rejects_invalid_token():
    server = make_server()

    try:
        host, port = server.start()

        request = urllib.request.Request(
            f"http://{host}:{port}/health",
            headers={"Authorization": "Bearer wrong-token"},
        )

        try:
            urllib.request.urlopen(request, timeout=5)
            assert False, "Expected unauthorized response."
        except urllib.error.HTTPError as error:
            assert error.code == 401
    finally:
        server.stop()


def test_control_server_stops_cleanly():
    server = make_server()

    server.start()
    assert server.address is not None

    server.stop()

    assert server.address is None


def test_addon_control_api_lifecycle(tmp_path):
    addon = MSRFTrafficAddon()
    control_file = tmp_path / "msrf-control.json"
    addon._control_file = control_file

    def check_health(metadata):
        request = urllib.request.Request(
            f"http://{metadata['host']}:{metadata['port']}/health",
            headers={
                "Authorization": f"Bearer {metadata['token']}"
            },
        )

        with urllib.request.urlopen(request, timeout=5) as response:
            return json.loads(response.read().decode("utf-8"))

    async def scenario():
        addon.running()

        try:
            # The addon should publish its API connection details.
            assert control_file.is_file()

            metadata = json.loads(
                control_file.read_text(encoding="utf-8")
            )

            assert metadata["host"] == "127.0.0.1"
            assert metadata["port"] > 0
            assert len(metadata["token"]) > 20

            # Run the HTTP request in another thread because the
            # API handler schedules commands on this event loop.
            result = await asyncio.to_thread(
                check_health,
                metadata,
            )

            assert result == {"status": "ok"}

        finally:
            await addon.done()

        assert addon._control_server is None
        assert not control_file.exists()

    asyncio.run(scenario())
