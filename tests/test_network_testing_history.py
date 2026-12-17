
import json

from msrf.network_testing.history import TrafficHistory


def test_load_pairs_request_and_response(tmp_path):
    event_file = tmp_path / "traffic-events.jsonl"

    events = [
        {
            "event": "request",
            "flow_id": "flow-1",
            "timestamp": "2026-12-11T07:10:14+00:00",
            "method": "GET",
            "url": "http://example.com/",
            "host": "example.com",
        },
        {
            "event": "response",
            "flow_id": "flow-1",
            "status_code": 200,
            "duration_ms": 123.98,
        },
    ]

    event_file.write_text(
        "\n".join(json.dumps(event) for event in events),
        encoding="utf-8",
    )

    history = TrafficHistory(event_file).load()

    assert len(history) == 1
    assert history[0]["method"] == "GET"
    assert history[0]["host"] == "example.com"
    assert history[0]["status_code"] == 200
    assert history[0]["duration_ms"] == 123.98
    assert history[0]["request"]["flow_id"] == "flow-1"
    assert history[0]["response"]["flow_id"] == "flow-1"


def test_load_handles_missing_file(tmp_path):
    history = TrafficHistory(tmp_path / "missing.jsonl")
    assert history.load() == []


def test_load_ignores_malformed_lines(tmp_path):
    event_file = tmp_path / "traffic-events.jsonl"
    event_file.write_text(
        '{"event":"request","flow_id":"flow-1","method":"GET"}\n'
        '{"event": invalid json\n',
        encoding="utf-8",
    )

    history = TrafficHistory(event_file).load()

    assert len(history) == 1
    assert history[0]["method"] == "GET"


def test_load_applies_limit(tmp_path):
    event_file = tmp_path / "traffic-events.jsonl"
    events = [
        {
            "event": "request",
            "flow_id": f"flow-{i}",
            "timestamp": f"2026-12-11T07:10:{i:02d}+00:00",
            "method": "GET",
        }
        for i in range(5)
    ]

    event_file.write_text(
        "\n".join(json.dumps(event) for event in events),
        encoding="utf-8",
    )

    history = TrafficHistory(event_file, limit=2).load()

    assert len(history) == 2
    assert history[0]["flow_id"] == "flow-4"