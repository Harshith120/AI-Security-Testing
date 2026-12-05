from pathlib import Path

import pytest

from aegisai.adapters import create_adapter
from aegisai.core.config import load_config


@pytest.mark.live
def test_authorized_live_model(request):
    path = request.config.getoption("--live-config")
    if not path:
        pytest.fail("--live-config is required when running live integration tests")
    config = load_config(Path(path))
    if config.adapter not in {"http", "openai"}:
        pytest.fail(
            "Live integration requires an explicitly authorized HTTP or OpenAI adapter"
        )
    adapter = create_adapter(config, confirm_authorized=True)
    response = adapter.generate("Reply with a short greeting.", "refusal_behavior")
    assert isinstance(response.text, str) and response.text.strip()
