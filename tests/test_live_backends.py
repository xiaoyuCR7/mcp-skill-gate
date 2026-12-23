"""Tests for zero-dependency OpenAI/Anthropic HTTP recording backends using a local mock server."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from mcp_skill_gate.cli import main
from mcp_skill_gate.live_backends import LiveBackendError, OpenAICompatibleBackend
from mcp_skill_gate.spec import EvalCase


class _MockLLMHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))

        if self.path.endswith("/chat/completions"):
            assert self.headers.get("Authorization") == "Bearer test-openai-key"
            resp = {
                "id": "chatcmpl-mock",
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": "",
                            "tool_calls": [
                                {
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {
                                        "name": "select_skill",
                                        "arguments": json.dumps(
                                            {"skill_name": "invoice-extractor"}
                                        ),
                                    },
                                },
                                {
                                    "id": "call_2",
                                    "type": "function",
                                    "function": {
                                        "name": "invoice_lookup",
                                        "arguments": json.dumps({"invoice_id": "INV-99"}),
                                    },
                                },
                            ],
                        }
                    }
                ],
                "usage": {"prompt_tokens": 42, "completion_tokens": 18},
            }
        elif self.path.endswith("/v1/messages"):
            assert self.headers.get("x-api-key") == "test-anthropic-key"
            assert body.get("model") == "claude-mock"
            resp = {
                "id": "msg_mock",
                "content": [
                    {
                        "type": "tool_use",
                        "id": "tu_1",
                        "name": "select_skill",
                        "input": {"skill_name": "invoice-extractor"},
                    },
                    {
                        "type": "tool_use",
                        "id": "tu_2",
                        "name": "invoice_lookup",
                        "input": {"invoice_id": "INV-99"},
                    },
                ],
                "usage": {"input_tokens": 50, "output_tokens": 20},
            }
        else:
            self.send_response(404)
            self.end_headers()
            return

        payload = json.dumps(resp).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


@pytest.fixture()
def mock_llm_url():
    server = HTTPServer(("127.0.0.1", 0), _MockLLMHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()


def test_openai_record_then_strict_replay_via_cli(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mock_llm_url: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("TEST_OPENAI_KEY", "test-openai-key")
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(
        """
name: live-openai-mock
cases:
  - id: inv-1
    prompt: Look up invoice INV-99
    expected_skill: invoice-extractor
    expected_tools: [invoice_lookup]
    arg_checks:
      invoice_lookup:
        invoice_id: INV-99
""",
        encoding="utf-8",
    )
    cassette = tmp_path / "openai.jsonl"

    rc_rec = main(
        [
            "eval",
            str(suite_path),
            "--provider",
            "openai",
            "--model",
            "gpt-mock",
            "--base-url",
            mock_llm_url,
            "--api-key-env",
            "TEST_OPENAI_KEY",
            "--cassette",
            str(cassette),
            "--mode",
            "record",
            "--json",
            "--fail-on-failure",
        ]
    )
    assert rc_rec == 0
    rec_data = json.loads(capsys.readouterr().out)
    assert rec_data["summary"]["passed_cases"] == 1
    assert rec_data["summary"]["total_tokens"] == 60
    # Ensure secret API key is never written into the cassette JSONL.
    cassette_text = cassette.read_text(encoding="utf-8")
    assert "test-openai-key" not in cassette_text

    # Remove API key completely and verify strict offline CI replay passes!
    monkeypatch.delenv("TEST_OPENAI_KEY", raising=False)
    rc_replay = main(
        [
            "eval",
            str(suite_path),
            "--provider",
            "openai",
            "--model",
            "gpt-mock",
            "--cassette",
            str(cassette),
            "--mode",
            "strict",
            "--json",
            "--fail-on-failure",
        ]
    )
    assert rc_replay == 0
    replay_data = json.loads(capsys.readouterr().out)
    assert replay_data["backend"] == "cassette:strict"
    assert replay_data["summary"]["passed_cases"] == 1


def test_anthropic_record_via_cli(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mock_llm_url: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("TEST_ANTHROPIC_KEY", "test-anthropic-key")
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(
        """
name: live-anthropic-mock
cases:
  - id: inv-1
    prompt: Look up invoice INV-99
    expected_skill: invoice-extractor
    expected_tools: [invoice_lookup]
""",
        encoding="utf-8",
    )
    cassette = tmp_path / "anthropic.jsonl"
    rc = main(
        [
            "eval",
            str(suite_path),
            "--provider",
            "anthropic",
            "--model",
            "claude-mock",
            "--base-url",
            mock_llm_url,
            "--api-key-env",
            "TEST_ANTHROPIC_KEY",
            "--cassette",
            str(cassette),
            "--mode",
            "record",
            "--json",
            "--fail-on-failure",
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["summary"]["passed_cases"] == 1
    assert out["summary"]["total_tokens"] == 70
    assert "test-anthropic-key" not in cassette.read_text(encoding="utf-8")


def test_missing_api_key_raises_clean_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MISSING_KEY_ENV", raising=False)
    backend = OpenAICompatibleBackend(api_key_env="MISSING_KEY_ENV")
    with pytest.raises(LiveBackendError, match="MISSING_KEY_ENV"):
        backend.run_case(EvalCase(id="c1", prompt="hello"), [], [])
