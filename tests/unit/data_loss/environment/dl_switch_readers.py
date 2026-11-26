"""One probe per boolean reader, each returning the reader's decision.

Every probe sets its variable with monkeypatch, so nothing leaks to other tests.
"""

from __future__ import annotations

from typing import Dict

from automated_security_helper.interactions import run_ash_container
from automated_security_helper.utils import content_databases, log

BUILT_OFFLINE = "ASH_OFFLINE_AT_BUILD_TIME"
SHOW_LOCALS = "ASH_DEBUG_SHOW_LOCALS"


def _built_offline(monkeypatch, value):
    environ: Dict[str, str] = {} if value is None else {BUILT_OFFLINE: value}
    return content_databases.built_offline(environ)


def _show_locals(monkeypatch, value):
    if value is None:
        monkeypatch.delenv(SHOW_LOCALS, raising=False)
    else:
        monkeypatch.setenv(SHOW_LOCALS, value)
    return log._show_locals_requested()


#: reader id -> (variable, probe(monkeypatch, value) -> decision)
READERS: Dict[str, tuple] = {
    "built-offline": (BUILT_OFFLINE, _built_offline),
    "show-locals": (SHOW_LOCALS, _show_locals),
}


def gha_cache_disabled(monkeypatch, value) -> bool:
    """Whether ``_gha_layer_cache_args`` returns no flags with the switch at ``value``."""
    if value is None:
        monkeypatch.delenv("ASH_DISABLE_GHA_BUILD_CACHE", raising=False)
    else:
        monkeypatch.setenv("ASH_DISABLE_GHA_BUILD_CACHE", value)
    monkeypatch.setenv("ACTIONS_RUNTIME_TOKEN", "t" * 12)
    monkeypatch.setenv("ACTIONS_CACHE_URL", "https://cache.invalid/")
    monkeypatch.delenv("ACTIONS_RESULTS_URL", raising=False)
    monkeypatch.delenv("ASH_GHA_BUILD_CACHE_EXPORT", raising=False)
    monkeypatch.setattr(run_ash_container.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(
        run_ash_container, "_runner_supports_buildx", lambda runner: True
    )
    flags = run_ash_container._gha_layer_cache_args(
        "/usr/bin/docker", "non-root", False, False
    )
    return not flags
