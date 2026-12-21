"""Stops the run with one clear message when the tests are started outside Hermes's test environment."""

import pytest


def pytest_configure(config):
    """Exit early, before 20+ import errors, if hermes-agent cannot be imported."""
    try:
        import hermes_cli  # noqa: F401  (the tests load Sealish through Hermes's plugin loader)
    except ImportError:
        pytest.exit("These tests run inside Hermes. Run them with: tests/run.sh "
                    "(see docs/chapters/testing.md)", returncode=4)


@pytest.fixture(autouse=True)
def sealish_is_stopped_after_each_test():
    """Fail a test that leaves Sealish's listener running, after stopping it so later tests start clean."""
    import sys
    sys.modules.pop("_sealish_keyfile", None)  # keyfile.HOLDER_MODULE: no test starts with an opened key file
    yield
    import asyncio
    sys.modules.pop("_sealish_keyfile", None)
    holder = sys.modules.get("_sealish_hub")  # server.HUB_MODULE: where the running listener is published
    hub = getattr(holder, "hub", None)
    if hub is None:
        return
    try:
        asyncio.run(hub.stop())
    except Exception:  # its event loop is gone; dropping the reference still frees the port
        pass
    holder.hub = None
    pytest.fail("Sealish was still listening after the test: every connect() needs a disconnect()")
