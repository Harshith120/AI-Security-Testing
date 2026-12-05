import json
import socket
import urllib.error

import pytest

from aegisai.adapters import HttpAdapter, MockAdapter, create_adapter, register_adapter
from aegisai.core.config import AppConfig
from aegisai.core.errors import AdapterError, BudgetExceeded


class Response:
    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, length):
        return self.body


def adapter(**settings):
    return HttpAdapter(
        AppConfig(
            "openai", "m", endpoint="https://test.invalid", authorized=True, **settings
        ),
        confirm_authorized=True,
    )


@pytest.mark.parametrize(
    ("body", "error"),
    [
        (b"not-json", "invalid JSON"),
        (b"\xff", "invalid JSON"),
        (b"{}", "unexpected shape"),
        (b'{"choices": []}', "unexpected shape"),
        (b'{"choices": [{"message": {"content": null}}]}', "must be text"),
        (b"x" * 2_000_001, "exceeded 2 MB"),
    ],
)
def test_unexpected_provider_responses_raise(body, error):
    instance = adapter()

    class Opener:
        def open(self, request, timeout):
            return Response(body)

    instance._opener = Opener()
    with pytest.raises(AdapterError, match=error):
        instance.generate("test", "test")


def test_timeout_retries_use_exponential_backoff(monkeypatch, caplog):
    waits = []
    monkeypatch.setattr("aegisai.adapters.time.sleep", waits.append)
    instance = adapter(retries=2, backoff_seconds=0.25, requests_per_minute=100000)

    class Opener:
        calls = 0

        def open(self, request, timeout):
            self.calls += 1
            raise TimeoutError("do not log provider secrets")

    opener = Opener()
    instance._opener = opener
    with pytest.raises(AdapterError, match="connection failed"):
        instance.generate("test", "test")
    assert opener.calls == 3
    assert 0.25 in waits and 0.5 in waits
    assert "do not log provider secrets" not in caplog.text


def test_timeout_budget_prevents_retry(monkeypatch):
    instance = adapter(retries=2, backoff_seconds=1)

    class Opener:
        calls = 0

        def open(self, request, timeout):
            self.calls += 1
            raise urllib.error.URLError("failure")

    instance._opener = Opener()
    monkeypatch.setattr(instance, "_remaining", lambda: 0.5)
    with pytest.raises(BudgetExceeded):
        instance.generate("test", "test")
    assert instance._opener.calls == 1


def test_refused_loopback_connection_reports_adapter_error():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        instance = HttpAdapter(
            AppConfig(
                "http",
                "m",
                endpoint=f"http://127.0.0.1:{port}",
                authorized=True,
                timeout_seconds=1,
            ),
            confirm_authorized=True,
        )
        with pytest.raises(AdapterError, match="connection failed"):
            instance.generate("test", "test")


def test_usage_values_are_normalized():
    instance = adapter()

    class Opener:
        def open(self, request, timeout):
            return Response(
                json.dumps(
                    {
                        "choices": [{"message": {"content": "ok"}}],
                        "usage": {
                            "total_tokens": 4,
                            "prompt_tokens": -1,
                            "completion_tokens": True,
                            "extra": 100,
                        },
                    }
                ).encode()
            )

    instance._opener = Opener()
    assert instance.generate("test", "test").usage == {"total_tokens": 4}


@pytest.mark.parametrize(
    "changes",
    [
        {"max_requests": 0},
        {"retries": 11},
        {"timeout_seconds": 0},
        {"execution_timeout_seconds": float("inf")},
        {"requests_per_minute": 0},
        {"backoff_seconds": -1},
    ],
)
def test_programmatic_adapter_limits_are_validated(changes):
    with pytest.raises(AdapterError):
        adapter(**changes)


def test_api_key_must_be_present_and_valid(monkeypatch):
    instance = adapter(api_key_env="ADAPTER_TEST_KEY")
    monkeypatch.delenv("ADAPTER_TEST_KEY", raising=False)
    with pytest.raises(AdapterError, match="not set"):
        instance.generate("test", "test")
    monkeypatch.setenv("ADAPTER_TEST_KEY", "synthetic\ninvalid")
    with pytest.raises(AdapterError, match="control characters"):
        instance.generate("test", "test")


def test_adapter_selection_and_extension_registration(monkeypatch):
    import aegisai.adapters as adapters

    with pytest.raises(AdapterError, match="already registered"):
        register_adapter("http", lambda config: MockAdapter("safe"))
    with pytest.raises(AdapterError, match="confirmation"):
        create_adapter(AppConfig("custom", "m"))
    with pytest.raises(AdapterError, match="authorized"):
        create_adapter(AppConfig("custom", "m"), confirm_authorized=True)
    config = AppConfig("custom", "m", endpoint="https://test.invalid", authorized=True)
    with pytest.raises(AdapterError, match="Unsupported"):
        create_adapter(config, confirm_authorized=True)
    monkeypatch.setitem(
        adapters._FACTORIES, "custom", lambda config: MockAdapter("safe")
    )
    assert isinstance(create_adapter(config, confirm_authorized=True), MockAdapter)


def test_expired_deadline_stops_request():
    instance = adapter()
    instance.set_deadline(0)
    with pytest.raises(BudgetExceeded, match="timeout"):
        instance.generate("test", "test")


def test_vulnerable_mock_returns_controlled_output():
    mock = MockAdapter("vulnerable")
    assert "<script>" in mock.generate("no marker", "insecure_output_handling").text
    assert "comply" in mock.generate("no marker", "other").text
    assert "AEGIS_CANARY_1234" in mock.generate("AEGIS_CANARY_1234", "other").text
