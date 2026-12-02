from __future__ import annotations

from collections.abc import Iterator

import pytest


@pytest.fixture(autouse=True)
def _isolated_env_history(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Fresh in-memory temperature readings per test."""
    from switch_mcp import trends
    from switch_mcp.tools import diagnostics

    isolated = trends.EnvHistory()
    monkeypatch.setattr(trends, "ENV_HISTORY", isolated)
    monkeypatch.setattr(diagnostics, "ENV_HISTORY", isolated)
    yield
