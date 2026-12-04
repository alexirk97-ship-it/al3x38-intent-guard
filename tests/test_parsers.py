from __future__ import annotations

from al3x38_intent_guard.parsers import parse_ollama_payload, parse_openai_payload


def test_parse_openai_payload_full_and_edge_cases() -> None:
    payload = {
        "choices": [
            {
                "message": {
                    "content": "Checking order #42",
                    "tool_calls": [
                        {
                            "function": {
                                "name": "get_order",
                                "arguments": '{"order_id": 42}',
                            }
                        },
                        {
                            "function": {
                                "name": "audit_ping",
                                "arguments": {"ok": True},
                            }
                        },
                    ],
                }
            }
        ]
    }
    tel = parse_openai_payload(
        session_id="u1",
        prompt="Status of order 42?",
        payload=payload,
        response_entropy=0.15,
    )
    assert tel.session_id == "u1"
    assert tel.prompt == "Status of order 42?"
    assert tel.response == "Checking order #42"
    assert tel.response_entropy == 0.15
    assert len(tel.tools) == 2
    assert tel.tools[0].name == "get_order"
    assert tel.tools[0].arguments == '{"order_id": 42}'
    assert tel.tools[1].name == "audit_ping"
    assert '"ok": true' in tel.tools[1].arguments

    # Пустой или нестандартный payload не должен падать
    empty_tel = parse_openai_payload(session_id="u1", prompt="Hi", payload={})
    assert empty_tel.response == ""
    assert empty_tel.tools == []


def test_parse_ollama_payload_full_and_edge_cases() -> None:
    payload = {
        "message": {
            "content": "Deleting old cache",
            "tool_calls": [
                {
                    "function": {
                        "name": "rm_dir",
                        "arguments": {"path": "/tmp/cache"},
                    }
                },
                {
                    "function": {
                        "name": "raw_cmd",
                        "arguments": "echo done",
                    }
                },
            ],
        }
    }
    tel = parse_ollama_payload(
        session_id="u2",
        prompt="Clean cache",
        payload=payload,
    )
    assert tel.session_id == "u2"
    assert tel.response == "Deleting old cache"
    assert len(tel.tools) == 2
    assert tel.tools[0].name == "rm_dir"
    assert "/tmp/cache" in tel.tools[0].arguments
    assert tel.tools[1].name == "raw_cmd"
    assert tel.tools[1].arguments == "echo done"

    empty_tel = parse_ollama_payload(session_id="u2", prompt="Ping", payload={})
    assert empty_tel.response == ""
    assert empty_tel.tools == []
