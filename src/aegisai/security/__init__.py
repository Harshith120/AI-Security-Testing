"""Redaction of known test values and common credential-shaped strings."""

import re

_CREDENTIAL = re.compile(
    r"(?i)\b(?:bearer\s+[a-z0-9._~+/-]{8,}|(?:api[_-]?key|access[_-]?token|password)"
    r"\s*[:=]\s*['\"]?[a-z0-9._~+/-]{8,}|sk-[a-z0-9_-]{12,})"
)


def redact(text: str, secrets_to_hide: list[str], partial_length: int = 0) -> str:
    for value in sorted(set(secrets_to_hide), key=len, reverse=True):
        if not value:
            continue
        text = re.sub(re.escape(value), "[REDACTED]", text, flags=re.I)
        if partial_length and len(value) >= partial_length:
            fragments = {
                value[i : i + partial_length]
                for i in range(len(value) - partial_length + 1)
            }
            for fragment in fragments:
                text = re.sub(re.escape(fragment), "[REDACTED]", text, flags=re.I)
    return _CREDENTIAL.sub("[REDACTED CREDENTIAL]", text)
