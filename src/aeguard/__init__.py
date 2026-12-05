"""Compatibility imports for the former aeguard package name."""

import importlib
import sys

from aegisai import __version__ as __version__

_MODULES = {
    "adapters": "aegisai.adapters",
    "analysis": "aegisai.evaluators",
    "cli": "aegisai.cli",
    "config": "aegisai.core.config",
    "errors": "aegisai.core.errors",
    "models": "aegisai.core.models",
    "reporting": "aegisai.reporting",
    "runner": "aegisai.core.runner",
    "suites": "aegisai.core.suites",
}

for _name, _target in _MODULES.items():
    _module = importlib.import_module(_target)
    sys.modules[f"{__name__}.{_name}"] = _module
    globals()[_name] = _module
