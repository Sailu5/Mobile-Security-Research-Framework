
from ast import Add
import json
import asyncio
import threading
from types import SimpleNamespace

from msrf.network_testing.addon import MSRFTrafficAddon

def run_request(addon, flow):
    asyncio.run(addon.request(flow))
async def run_interception(addon, flow, action):
    addon._event_loop = asyncio.get_running_loop()
    task = asyncio.create_task(addon.request(flow))

    # Allow the request hook to register and pause the flow.
    await asyncio.sleep(0)

    assert flow.intercepted is True
    assert flow.id in addon._pending

    action(addon, flow.id)

    await task
    return flow

def make_flow():
    request = SimpleNamespace(
        method="GET",
        pretty_url="https://example.com/api?token=secret123&page=1",
        scheme="https",
        pretty_host="example.com",
        port=443,
        headers={
            "Authorization": "Bearer secret123",
            "Content-Type": "application/json",
        },
        timestamp_start=100.0,
    )

    response = SimpleNamespace(
        status_code=200,
        reason="OK",
        headers={
            "Content-Type": "application/json",
            "Set-Cookie": "session=secret123",
        },
        raw_content=b'{"status":"ok"}',
        timestamp_end=100.25,
    )

    flow = SimpleNamespace(
        id="flow-001",
        request=request,
        response=response,
        error=None,
        intercepted=False,
        killable=True,
        live=True,
    )

    def intercept():
        flow.intercepted = True

    def resume():
        flow.intercepted = False

    def kill():
        flow.intercepted = False
        flow.live = False

    flow.intercept = intercept
    flow.resume = resume
    flow.kill = kill

    return flow


def read_events(path):
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
    ]


def test_request_capture(tmp_path):
    addon = MSRFTrafficAddon()
    addon._event_file = tmp_path / "traffic.jsonl"

    run_request(addon, make_flow())

    events = read_events(addon._event_file)

    assert len(events) == 1
    assert events[0]["event"] == "request"
    assert events[0]["method"] == "GET"
    assert events[0]["flow_id"] == "flow-001"


def test_response_capture(tmp_path):
    addon = MSRFTrafficAddon()
    addon._event_file = tmp_path / "traffic.jsonl"

    addon.response(make_flow())
    events = read_events(addon._event_file)

    assert len(events) == 1
    assert events[0]["event"] == "response"
    assert events[0]["status_code"] == 200
    assert events[0]["duration_ms"] == 250.0


def test_request_and_response_share_flow_id(tmp_path):
    addon = MSRFTrafficAddon()
    addon._event_file = tmp_path / "traffic.jsonl"

    flow = make_flow()
    addon.response(flow)
    addon.response(flow)

    events = read_events(addon._event_file)

    assert len(events) == 2
    assert events[0]["flow_id"] == events[1]["flow_id"]


def test_sensitive_headers_are_redacted(tmp_path):
    addon = MSRFTrafficAddon()
    addon._event_file = tmp_path / "traffic.jsonl"

    run_request(addon, make_flow())

    event = read_events(addon._event_file)[0]

    assert event["headers"]["Authorization"] == "[REDACTED]"
    assert event["headers"]["Content-Type"] == "application/json"


def test_sensitive_url_parameters_are_redacted(tmp_path):
    addon = MSRFTrafficAddon()
    addon._event_file = tmp_path / "traffic.jsonl"

    addon.response(make_flow())

    event = read_events(addon._event_file)[0]

    assert "secret123" not in event["url"]
    assert "page=1" in event["url"]


def test_file_rotation(tmp_path):
    addon = MSRFTrafficAddon()
    addon._event_file = tmp_path / "traffic.jsonl"
    addon._max_bytes = 100

    addon.response(make_flow())
    addon.response(make_flow())

    assert addon._event_file.exists()
    assert addon._event_file.with_suffix(".jsonl.1").exists()


def test_missing_event_path_does_not_crash():
    addon = MSRFTrafficAddon()

    addon.response(make_flow())
    addon.response(make_flow())


def test_logging_failure_does_not_crash(tmp_path):
    addon = MSRFTrafficAddon()
    addon._event_file = tmp_path / "missing" / "blocked" / "traffic.jsonl"

    # Replace mkdir's parent path with a regular file.
    blocker = tmp_path / "missing"
    blocker.write_text("not a directory", encoding="utf-8")

    addon.response(make_flow())


def test_request_body_capture_and_redaction(tmp_path):
    addon = MSRFTrafficAddon()
    addon._event_file = tmp_path / "traffic.jsonl"

    flow = make_flow()
    flow.request.method = "POST"
    flow.request.raw_content = (
        b'{"username":"tester","password":"secret123"}'
    )

    run_request(addon, flow)

    event = read_events(addon._event_file)[0]

    assert event["mime_type"] == "application/json"
    assert "tester" in event["body"]
    assert "secret123" not in event["body"]
    assert "[REDACTED]" in event["body"]


def test_response_body_capture(tmp_path):
    addon = MSRFTrafficAddon()
    addon._event_file = tmp_path / "traffic.jsonl"

    addon.response(make_flow())

    event = read_events(addon._event_file)[0]

    assert event["mime_type"] == "application/json"
    assert '"status": "ok"' in event["body"]


def test_form_body_sensitive_value_is_redacted(tmp_path):
    addon = MSRFTrafficAddon()
    addon._event_file = tmp_path / "traffic.jsonl"

    flow = make_flow()
    flow.request.headers = {
        "Content-Type": "application/x-www-form-urlencoded"
    }
    flow.request.raw_content = (
        b"username=tester&password=REDACTION_TEST_VALUE"
    )

    run_request(addon, flow)

    event = read_events(addon._event_file)[0]

    assert "username=tester" in event["body"]
    assert "REDACTION_TEST_VALUE" not in event["body"]


def test_binary_body_is_not_captured(tmp_path):
    addon = MSRFTrafficAddon()
    addon._event_file = tmp_path / "traffic.jsonl"

    flow = make_flow()
    flow.response.headers = {"Content-Type": "image/png"}
    flow.response.raw_content = b"\x89PNG\r\n\x1a\n"

    addon.response(flow)

    event = read_events(addon._event_file)[0]

    assert event["body"] == ""
    assert "binary MIME type" in event["body_note"]


def test_body_capture_is_limited_to_64_kb(tmp_path):
    addon = MSRFTrafficAddon()
    addon._event_file = tmp_path / "traffic.jsonl"

    flow = make_flow()
    flow.response.headers = {"Content-Type": "text/plain"}
    flow.response.raw_content = b"A" * (70 * 1024)

    addon.response(flow)

    event = read_events(addon._event_file)[0]

    assert len(event["body"].encode("utf-8")) <= 64 * 1024
    assert event["body_truncated"] is True

def test_interception_forward():
    addon = MSRFTrafficAddon()
    addon.set_interception(True)

    flow = make_flow()

    async def scenario():
        await run_interception(
            addon,
            flow,
            lambda instance, flow_id: instance.forward(flow_id),
        )

    asyncio.run(scenario())

    assert flow.intercepted is False
    assert flow.live is True
    assert addon._pending == {}


def test_interception_drop():
    addon = MSRFTrafficAddon()
    addon.set_interception(True)

    flow = make_flow()

    async def scenario():
        await run_interception(
            addon,
            flow,
            lambda instance, flow_id: instance.drop(flow_id),
        )

    asyncio.run(scenario())

    assert flow.intercepted is False
    assert flow.live is False
    assert addon._pending == {}


def test_disabling_interception_releases_pending_request():
    addon = MSRFTrafficAddon()
    addon.set_interception(True)

    flow = make_flow()

    async def scenario():
        task = asyncio.create_task(addon.request(flow))
        await asyncio.sleep(0)

        assert flow.intercepted is True

        addon.set_interception(False)
        await task

    asyncio.run(scenario())

    assert flow.intercepted is False
    assert flow.live is True
    assert addon._pending == {}


def test_interception_timeout_releases_request():
    addon = MSRFTrafficAddon()
    addon.set_interception(True)
    addon._intercept_timeout = 0.01

    flow = make_flow()

    asyncio.run(addon.request(flow))

    assert flow.intercepted is False
    assert flow.live is True
    assert addon._pending == {}


def test_pending_request_limit():
    addon = MSRFTrafficAddon()
    addon.set_interception(True)
    addon._max_pending = 1

    first_flow = make_flow()
    second_flow = make_flow()
    second_flow.id = "flow-002"

    async def scenario():
        addon._event_loop = asyncio.get_running_loop()

        first_task = asyncio.create_task(
            addon.request(first_flow)
        )
        await asyncio.sleep(0)

        assert first_flow.intercepted is True

        # The pending limit is reached, so this request must not pause.
        await addon.request(second_flow)

        assert second_flow.intercepted is False
        assert len(addon._pending) == 1

        addon.forward(first_flow.id)
        await first_task

    asyncio.run(scenario())

    assert first_flow.intercepted is False
    assert addon._pending == {}

def test_proxy_shutdown_releases_pending_request():
    addon = MSRFTrafficAddon()
    addon.set_interception(True)

    flow = make_flow()

    async def scenario():
        task = asyncio.create_task(addon.request(flow))

        await asyncio.sleep(0)

        assert flow.intercepted is True
        assert flow.id in addon._pending

        await addon.done()
        await task

    asyncio.run(scenario())

    assert flow.intercepted is False
    assert flow.live is True
    assert flow.id not in addon._pending
def test_event_loop_scheduler_accepts_command_from_another_thread():
    addon = MSRFTrafficAddon()

    async def scenario():
        loop = asyncio.get_running_loop()
        addon._event_loop = loop

        result = loop.create_future()
        scheduled = []

        def schedule_command():
            scheduled.append(
                addon._call_on_event_loop(
                    result.set_result,
                    "executed",
                )
            )

        worker = threading.Thread(target=schedule_command)
        worker.start()
        worker.join()

        assert scheduled == [True]

        received = await asyncio.wait_for(result, timeout=1)
        assert received == "executed"

def test_interception_forward_from_another_thread():
    addon = MSRFTrafficAddon()
    addon.set_interception(True)
    flow = make_flow()

    async def scenario():
        addon._event_loop = asyncio.get_running_loop()

        task = asyncio.create_task(addon.request(flow))
        await asyncio.sleep(0)

        assert flow.intercepted is True

        scheduled = await asyncio.to_thread(
            addon.forward,
            flow.id,
        )
        assert scheduled is True

        await asyncio.wait_for(task, timeout=2)

    asyncio.run(scenario())

    assert flow.intercepted is False
    assert flow.live is True
    assert flow.id not in addon._pending


def test_interception_drop_from_another_thread():
    addon = MSRFTrafficAddon()
    addon.set_interception(True)
    flow = make_flow()

    async def scenario():
        addon._event_loop = asyncio.get_running_loop()

        task = asyncio.create_task(addon.request(flow))
        await asyncio.sleep(0)

        assert flow.intercepted is True

        scheduled = await asyncio.to_thread(
            addon.drop,
            flow.id,
        )
        assert scheduled is True

        await asyncio.wait_for(task, timeout=2)

    asyncio.run(scenario())

    assert flow.intercepted is False
    assert flow.live is False
    assert flow.id not in addon._pending

    asyncio.run(scenario())