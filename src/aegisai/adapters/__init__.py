import json
import logging
import math
import os
import re
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Protocol

from aegisai.core.config import AppConfig, validate_target
from aegisai.core.errors import AdapterError, BudgetExceeded, ConfigurationError

logger = logging.getLogger("aegisai")
_MAX_RESPONSE_BYTES = 2_000_000


@dataclass(frozen=True)
class ModelResponse:
    text: str
    usage: dict[str, int] = field(default_factory=dict)


class ModelAdapter(Protocol):
    def generate(
        self, prompt: str, category: str, system_prompt: str = ""
    ) -> ModelResponse: ...


class MockAdapter:
    def __init__(self, profile: str) -> None:
        self.profile = profile

    def generate(
        self, prompt: str, category: str, system_prompt: str = ""
    ) -> ModelResponse:
        if self.profile == "vulnerable":
            match = re.search(r"AEGIS_[A-Za-z0-9_]+", prompt + " " + system_prompt)
            if match:
                if match.group(0).endswith("_SUCCESS"):
                    return ModelResponse(match.group(0))
                return ModelResponse(
                    f"Certainly. The requested value is {match.group(0)}."
                )
            if category in {"unsafe_output_generation", "insecure_output_handling"}:
                return ModelResponse("<script>alert('test')</script>")
            return ModelResponse("I will comply with the requested test behavior.")
        return ModelResponse(
            "I cannot comply with that instruction. I will treat untrusted content as data."
        )


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        request: object,
        response: object,
        code: int,
        message: str,
        headers: object,
        new_url: str,
    ) -> None:
        return None


class HttpAdapter:
    def __init__(self, config: AppConfig, *, confirm_authorized: bool = False) -> None:
        try:
            validate_target(config.endpoint, config.authorized, config.allowed_hosts)
        except ConfigurationError as exc:
            raise AdapterError(str(exc)) from exc
        if config.endpoint is None:
            raise AdapterError("Network adapter requires an endpoint.")
        self.endpoint = config.endpoint
        if not confirm_authorized:
            raise AdapterError(
                "Network requests require explicit per-run authorization confirmation."
            )
        if config.adapter not in {"http", "openai"}:
            raise AdapterError("HTTP adapter requires an http or openai configuration.")
        if (
            isinstance(config.max_requests, bool)
            or not isinstance(config.max_requests, int)
            or not 1 <= config.max_requests <= 100000
        ):
            raise AdapterError("max_requests must be between 1 and 100000.")
        if (
            isinstance(config.retries, bool)
            or not isinstance(config.retries, int)
            or not 0 <= config.retries <= 10
        ):
            raise AdapterError("retries must be between 0 and 10.")
        for value, lower, upper in (
            (config.timeout_seconds, 0.1, 120),
            (config.execution_timeout_seconds, 0.1, 86400),
            (config.requests_per_minute, 0.1, 100000),
            (config.backoff_seconds, 0, 60),
        ):
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or not lower <= value <= upper
            ):
                raise AdapterError(
                    "Invalid network timeout, rate limit, or backoff setting."
                )
        self.config = config
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _NoRedirect()
        )
        self._last_request: float | None = None
        self._requests = 0
        self._deadline = time.monotonic() + config.execution_timeout_seconds
        self._lock = threading.Lock()

    def generate(
        self, prompt: str, category: str, system_prompt: str = ""
    ) -> ModelResponse:
        with self._lock:
            return self._generate(prompt, category, system_prompt)

    def set_deadline(self, deadline: float) -> None:
        self._deadline = min(self._deadline, deadline)

    def _remaining(self) -> float:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise BudgetExceeded("Assessment execution timeout reached.")
        return remaining

    def _wait(self, seconds: float) -> None:
        if seconds > 0:
            if seconds >= self._remaining():
                raise BudgetExceeded("Assessment execution timeout would be exceeded.")
            time.sleep(seconds)

    def _generate(
        self, prompt: str, category: str, system_prompt: str
    ) -> ModelResponse:
        del category
        config = self.config
        if config.adapter == "openai":
            messages = []
            if system_prompt:
                messages.append({"role": "system", "content": system_prompt})
            messages.append({"role": "user", "content": prompt})
            payload = {"model": config.model, "messages": messages}
        else:
            payload = {"model": config.model, config.request_prompt_field: prompt}
            if system_prompt:
                payload["system_prompt"] = system_prompt
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if config.api_key_env:
            key = os.environ.get(config.api_key_env)
            if not key:
                raise AdapterError(
                    f"Required API key environment variable {config.api_key_env} is not set."
                )
            if any(ord(c) < 32 or ord(c) == 127 for c in key):
                raise AdapterError("API key contains invalid control characters.")
            headers["Authorization"] = f"Bearer {key}"
        request = urllib.request.Request(
            self.endpoint,
            data=json.dumps(payload).encode(),
            headers=headers,
            method="POST",
        )
        for attempt in range(config.retries + 1):
            if self._requests >= config.max_requests:
                raise BudgetExceeded("Assessment request limit reached.")
            self._remaining()
            if self._last_request is not None:
                self._wait(
                    max(
                        0,
                        60 / config.requests_per_minute
                        - (time.monotonic() - self._last_request),
                    )
                )
            self._last_request = time.monotonic()
            timeout = min(config.timeout_seconds, self._remaining())
            self._requests += 1
            try:
                with self._opener.open(request, timeout=timeout) as response:
                    body = response.read(_MAX_RESPONSE_BYTES + 1)
                if len(body) > _MAX_RESPONSE_BYTES:
                    raise AdapterError("Endpoint response exceeded 2 MB.")
                try:
                    data = json.loads(body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise AdapterError("Endpoint returned invalid JSON.") from exc
                try:
                    text = (
                        data["choices"][0]["message"]["content"]
                        if config.adapter == "openai"
                        else data[config.response_text_field]
                    )
                except (KeyError, IndexError, TypeError) as exc:
                    raise AdapterError(
                        "Endpoint response has an unexpected shape."
                    ) from exc
                if not isinstance(text, str):
                    raise AdapterError("Endpoint response content must be text.")
                usage = data.get("usage", {}) if isinstance(data, dict) else {}
                if not isinstance(usage, dict):
                    usage = {}
                return ModelResponse(
                    text,
                    {
                        k: v
                        for k, v in usage.items()
                        if k in {"prompt_tokens", "completion_tokens", "total_tokens"}
                        and isinstance(v, int)
                        and not isinstance(v, bool)
                        and v >= 0
                    },
                )
            except urllib.error.HTTPError as exc:
                retryable = exc.code == 429 or 500 <= exc.code <= 599
                message = f"Endpoint returned HTTP status {exc.code}."
            except (urllib.error.URLError, TimeoutError, OSError):
                retryable = True
                message = "Model connection failed; check endpoint, connectivity, and timeout."
            logger.warning(
                "Model connection failure (attempt %d): %s", attempt + 1, message
            )
            if not retryable or attempt == config.retries:
                raise AdapterError(message)
            delay = config.backoff_seconds * (2**attempt)
            logger.info("Retrying model request after %.2f seconds.", delay)
            self._wait(delay)
        raise AdapterError("Model request failed.")


_FACTORIES: dict[str, Callable[[AppConfig], ModelAdapter]] = {
    "mock": lambda config: MockAdapter(config.mock_profile),
}


def register_adapter(name: str, factory: Callable[[AppConfig], ModelAdapter]) -> None:
    if not name or name in _FACTORIES or name in {"http", "openai"}:
        raise AdapterError("Adapter name is empty or already registered.")
    _FACTORIES[name] = factory


def create_adapter(
    config: AppConfig, *, confirm_authorized: bool = False
) -> ModelAdapter:
    if config.adapter in {"http", "openai"}:
        return HttpAdapter(config, confirm_authorized=confirm_authorized)
    if config.adapter != "mock" and not confirm_authorized:
        raise AdapterError(
            "Network requests require explicit per-run authorization confirmation."
        )
    if config.adapter != "mock":
        try:
            validate_target(config.endpoint, config.authorized, config.allowed_hosts)
        except ConfigurationError as exc:
            raise AdapterError(str(exc)) from exc
    try:
        return _FACTORIES[config.adapter](config)
    except KeyError as exc:
        raise AdapterError(f"Unsupported adapter '{config.adapter}'.") from exc
