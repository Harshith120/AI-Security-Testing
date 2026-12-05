import pytest
import yaml

from aegisai.core.config import load_config, validate_target
from aegisai.core.errors import ConfigurationError


@pytest.mark.parametrize(
    "changes",
    [
        {"unknown": "value"},
        {"adapter": None},
        {"adapter": "../bad"},
        {"model": ""},
        {"assessment_name": ""},
        {"request_prompt_field": "model"},
        {"authorized": "yes"},
        {"mock_profile": "unknown"},
        {"timeout_seconds": 0},
        {"execution_timeout_seconds": float("inf")},
        {"requests_per_minute": 0},
        {"backoff_seconds": -1},
        {"retries": True},
        {"retries": 11},
        {"retention_days": -1},
        {"max_requests": 100001},
        {"partial_match_length": 7},
        {"canary_patterns": ["no token"]},
        {"canary_patterns": "bad"},
        {"allowed_hosts": ["*.example.com"]},
        {"api_key_env": "INVALID-VARIABLE"},
        {"endpoint": "https://not.allowed"},
    ],
)
def test_invalid_configurations_are_rejected(tmp_path, changes):
    path = tmp_path / "config.yaml"
    path.write_text(
        yaml.safe_dump({"adapter": "mock", "model": "m"} | changes), encoding="utf-8"
    )
    with pytest.raises(ConfigurationError):
        load_config(path)


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://user:secret@example.invalid/api",
        "https://example.invalid/api?key=secret",
        "https://example.invalid/#fragment",
        "http://example.invalid",
        "https://example.invalid:0",
        "https://example.invalid:bad",
        "file://example.invalid/file",
        "https://bad host/path",
    ],
)
def test_invalid_targets_rejected(endpoint):
    with pytest.raises(ConfigurationError):
        validate_target(endpoint, True, ())


def test_missing_and_malformed_config_are_explicit_errors(tmp_path):
    with pytest.raises(ConfigurationError):
        load_config(tmp_path / "missing.yaml")
    path = tmp_path / "invalid.yaml"
    path.write_text("adapter: [", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_config(path)
