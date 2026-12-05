import pytest


def pytest_addoption(parser):
    parser.addoption(
        "--run-live",
        action="store_true",
        default=False,
        help="Run the authorized external-model integration test",
    )
    parser.addoption(
        "--live-config",
        default=None,
        help="Configuration file for an explicitly authorized live target",
    )


def pytest_collection_modifyitems(config, items):
    if not config.getoption("--run-live"):
        skip = pytest.mark.skip(
            reason="Live integration requires --run-live and --live-config"
        )
        for item in items:
            if "live" in item.keywords:
                item.add_marker(skip)
