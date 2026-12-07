"""Shared pieces of the notification tests: the Hermes home with Sealish loaded, and the real ntfy program.

Tests that need an ntfy server run the real program (never a stand-in for the server itself). They are skipped
when no ntfy program with a server is found: set SEALISH_TEST_NTFY to one, or put `ntfy` on PATH.
"""

import os
import shutil
import sys
from pathlib import Path

import pytest

TESTS = Path(__file__).resolve().parents[1]  # Sealish's tests folder (not a package)
for path in (str(TESTS), str(Path(__file__).resolve().parent)):
    if path not in sys.path:
        sys.path.insert(0, path)
from test_sealish import env  # noqa: E402,F401  (the fixture: a Hermes home with Sealish loaded and enabled)


def _has_server(program: str) -> bool:
    """Whether this ntfy program can run a server (some builds only send and subscribe)."""
    import subprocess
    try:
        done = subprocess.run([program, "serve", "--help"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0 and "ntfy serve" in done.stdout + done.stderr


@pytest.fixture(scope="session")
def ntfy_program() -> str:
    """Path of a real ntfy program with a server in it; skips the test when there is none on this machine."""
    candidates = [os.environ.get("SEALISH_TEST_NTFY", ""), str(TESTS.parent / "personal_garbage" / "bin" / "ntfy"),
                  shutil.which("ntfy") or ""]
    for candidate in candidates:
        if candidate and Path(candidate).is_file() and _has_server(candidate):
            return candidate
    pytest.skip("no ntfy program with a server on this machine (set SEALISH_TEST_NTFY, see docs/chapters/testing.md)")
