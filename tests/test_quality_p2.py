"""P2 quality and architecture regression tests."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from kali_computer_use.security.scope_guard import ScopeGuard


def test_no_circular_import_between_scanner_and_intelligence() -> None:
    src = str(Path(__file__).resolve().parent.parent / "src")
    # Import scanner.pipeline directly first in a fresh interpreter
    out1 = subprocess.check_output(
        [sys.executable, "-c", f"import sys; sys.path.insert(0, {src!r}); import kali_computer_use.scanner.pipeline; print('ok')"],
        text=True,
    ).strip()
    assert out1 == "ok"

    # Import intelligence.team_engine directly first in a fresh interpreter
    out2 = subprocess.check_output(
        [sys.executable, "-c", f"import sys; sys.path.insert(0, {src!r}); import kali_computer_use.intelligence.team_engine; print('ok')"],
        text=True,
    ).strip()
    assert out2 == "ok"

    # Assert intelligence does not import scanner at runtime
    check_code = (
        f"import sys; sys.path.insert(0, {src!r}); "
        "import kali_computer_use.intelligence.team_engine; "
        "print('kali_computer_use.scanner.pipeline' in sys.modules)"
    )
    loaded = subprocess.check_output([sys.executable, "-c", check_code], text=True).strip()
    assert loaded == "False", "intelligence.team_engine must not runtime-import scanner.pipeline"
