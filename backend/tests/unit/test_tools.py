"""Tests for bounded execution of third-party analysis commands."""

from __future__ import annotations

import sys
import time

from blindspot.analysis.tools import run_command


def test_run_command_returns_successful_output():
    rc, out, err = run_command(
        [sys.executable, "-c", "print('blindspot-tool-ok')"], timeout_s=5,
    )
    assert rc == 0
    assert out.strip() == "blindspot-tool-ok"
    assert not err


def test_run_command_enforces_timeout():
    started = time.monotonic()
    rc, _out, err = run_command(
        [sys.executable, "-c", "import time; time.sleep(8)"], timeout_s=0.2,
    )
    elapsed = time.monotonic() - started

    assert rc != 0
    assert "timed out after 0.2s" in err
    assert elapsed < 3.0
