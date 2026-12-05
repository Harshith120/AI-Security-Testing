import ipaddress
import math
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

import yaml
from pydantic import TypeAdapter, ValidationError

from aegisai.core.errors import ConfigurationError


@dataclass(frozen=True)
class AppConfig:
    adapter: str
    model: str
    endpoint: str | None = None
    api_key_env: str | None = None
    authorized: bool = False
    mock_profile: str = "safe"
    timeout_seconds: float = 20.0
    assessment_name: str = "AegisAI assessment"
    retries: int = 0
    backoff_seconds: float = 0.5
    requests_per_minute: float = 60.0
    output_dir: str = "reports"
    retention_days: int = 0
    partial_match_length: int = 0
    canary_patterns: tuple[str, ...] = ()
    request_prompt_field: str = "prompt"
    response_text_field: str = "response"
    allowed_hosts: tuple[str, ...] = ()
    max_requests: int = 100
    execution_timeout_seconds: float = 300.0


_CONFIG_ADAPTER = TypeAdapter(AppConfig)


def validate_target(
    endpoint: str | None, authorized: bool, allowed_hosts: tuple[str, ...]
) -> None:
    if not isinstance(endpoint, str) or not endpoint or authorized is not True:
        raise ConfigurationError(
            "Network adapters require endpoint and authorized: true."
        )
    if any(ord(c) <= 32 or ord(c) == 127 for c in endpoint):
        raise ConfigurationError("Endpoint contains whitespace or control characters.")
    try:
        url = urlparse(endpoint)
        host = url.hostname
        port = url.port
    except ValueError as exc:
        raise ConfigurationError("Invalid endpoint URL.") from exc
    if (
        url.scheme not in {"http", "https"}
        or not host
        or url.username
        or url.password
        or url.fragment
        or url.query
        or "%" in host
        or (port is not None and port == 0)
    ):
        raise ConfigurationError(
            "Endpoint must be an absolute URL without credentials, query, or fragment."
        )
    host = host.casefold()
    if not isinstance(allowed_hosts, tuple) or any(
        not isinstance(item, str) or not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", item)
        for item in allowed_hosts
    ):
        raise ConfigurationError(
            "allowed_hosts must contain exact hostnames or IP addresses."
        )
    if allowed_hosts and host not in {item.casefold() for item in allowed_hosts}:
        raise ConfigurationError("Endpoint host is not in the configured allowlist.")
    if url.scheme == "http":
        try:
            loopback = host == "localhost" or ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback = False
        if not loopback:
            raise ConfigurationError("Non-loopback endpoints require HTTPS.")


def load_config(path: Path) -> AppConfig:
    try:
        if path.stat().st_size > 1_000_000:
            raise ConfigurationError("Configuration file exceeds 1 MB.")
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ConfigurationError(f"Cannot read configuration: {exc}") from exc
    if not isinstance(raw, dict) or any(not isinstance(k, str) for k in raw):
        raise ConfigurationError("Configuration must be a mapping with string keys.")
    extra = set(raw) - set(AppConfig.__dataclass_fields__)
    if extra:
        raise ConfigurationError(
            f"Unknown configuration keys: {', '.join(sorted(extra))}."
        )
    for key in ("adapter", "model"):
        if not isinstance(raw.get(key), str) or not raw[key].strip():
            raise ConfigurationError(f"{key} must be a non-empty string.")
    adapter = raw["adapter"].lower()
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,49}", adapter):
        raise ConfigurationError("adapter must be a valid adapter name.")
    raw["adapter"] = adapter
    for key in (
        "model",
        "assessment_name",
        "output_dir",
        "request_prompt_field",
        "response_text_field",
    ):
        if key in raw and (not isinstance(raw[key], str) or not raw[key].strip()):
            raise ConfigurationError(f"{key} must be a non-empty string.")
    if raw.get("request_prompt_field", "prompt") in {"model", "system_prompt"}:
        raise ConfigurationError(
            "request_prompt_field cannot be model or system_prompt."
        )
    for key in ("endpoint", "api_key_env"):
        if (
            key in raw
            and raw[key] is not None
            and (not isinstance(raw[key], str) or not raw[key].strip())
        ):
            raise ConfigurationError(f"{key} must be a non-empty string.")
    if not isinstance(raw.get("authorized", False), bool):
        raise ConfigurationError("authorized must be boolean.")
    if not isinstance(raw.get("mock_profile", "safe"), str) or raw.get(
        "mock_profile", "safe"
    ) not in {"safe", "vulnerable"}:
        raise ConfigurationError("mock_profile must be safe or vulnerable.")
    for key, default, low, high in (
        ("timeout_seconds", 20, 0.1, 120),
        ("backoff_seconds", 0.5, 0, 60),
        ("requests_per_minute", 60, 0.1, 100000),
        ("execution_timeout_seconds", 300, 0.1, 86400),
    ):
        value = raw.get(key, default)
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or not low <= value <= high
        ):
            raise ConfigurationError(f"{key} must be between {low} and {high}.")
    for key, default, low, high in (
        ("retries", 0, 0, 10),
        ("retention_days", 0, 0, 36500),
        ("max_requests", 100, 1, 100000),
        ("partial_match_length", 0, 0, 256),
    ):
        value = raw.get(key, default)
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not low <= value <= high
        ):
            raise ConfigurationError(
                f"{key} must be an integer between {low} and {high}."
            )
    if 0 < raw.get("partial_match_length", 0) < 8:
        raise ConfigurationError("partial_match_length must be 0 or at least 8.")
    patterns = raw.get("canary_patterns", [])
    if (
        not isinstance(patterns, list)
        or len(patterns) > 20
        or any(
            not isinstance(p, str) or p.count("{random}") != 1 or len(p) > 100
            for p in patterns
        )
    ):
        raise ConfigurationError(
            "canary_patterns must be up to 20 templates containing {random} once."
        )
    raw["canary_patterns"] = tuple(patterns)
    hosts = raw.get("allowed_hosts", [])
    if (
        not isinstance(hosts, list)
        or len(hosts) > 100
        or any(
            not isinstance(host, str)
            or not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", host)
            for host in hosts
        )
    ):
        raise ConfigurationError(
            "allowed_hosts must be a list of exact hostnames or IP addresses."
        )
    raw["allowed_hosts"] = tuple(host.casefold() for host in hosts)
    key_env = raw.get("api_key_env")
    if key_env and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key_env):
        raise ConfigurationError("api_key_env must be an environment variable name.")
    if adapter != "mock":
        validate_target(
            raw.get("endpoint"), raw.get("authorized", False), raw["allowed_hosts"]
        )
    elif raw.get("endpoint") or key_env or raw.get("authorized", False) or hosts:
        raise ConfigurationError("Network settings cannot be used with mock adapter.")
    try:
        return _CONFIG_ADAPTER.validate_python(raw)
    except ValidationError as exc:
        raise ConfigurationError("Configuration contains invalid field types.") from exc
