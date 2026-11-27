"""Fixtures shared by the install-record data-loss modules.

A home of the test's own, three tool files that are hashed and never run, the
forced-binaries record written by ASH's own writer, and a scanner that keeps
the base dependency check. Nothing here starts a process.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import ClassVar, Literal

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.base.scanner_plugin import (
    ScannerPluginBase,
    ScannerPluginConfigBase,
)
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.core.constants import ASH_WORK_DIR_NAME
from automated_security_helper.core.enums import OfflineStrategy, ScannerToolType
from automated_security_helper.utils.install_providers import (
    ForcedBinary,
    forced_binaries_record_path,
    record_forced_binaries,
)


def use_own_home(monkeypatch, tmp_path: Path) -> Path:
    """A home of the test's own, so the record stays out of the real one."""
    home = tmp_path / "record-home"
    home.mkdir(exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    return home


def tool_files(tmp_path: Path, names: tuple[str, ...]) -> dict[str, Path]:
    """One executable file per name, outside any scanned tree; hashed, never run."""
    tools = tmp_path / "tools"
    tools.mkdir(exist_ok=True)
    made: dict[str, Path] = {}
    for name in names:
        path = tools / name
        path.write_text(f"#!/bin/sh\necho {name}\nexit 0\n", encoding="utf-8")
        path.chmod(0o755)
        made[name] = path
    return made


def forced(key: str, path: Path) -> ForcedBinary:
    return ForcedBinary(
        scanner_key=key,
        path=path,
        sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
    )


def write_record(tools: dict[str, Path]) -> tuple[Path, dict]:
    """Record every tool with ASH's own writer; return the record's path and document."""
    record_forced_binaries([forced(key, path) for key, path in tools.items()])
    path = forced_binaries_record_path()
    return path, json.loads(path.read_text(encoding="utf-8"))


class StubConfig(ScannerPluginConfigBase):
    name: Literal["stub"] = "stub"


def make_scanner(tmp_path: Path) -> ScannerPluginBase:
    """A concrete scanner that keeps the BASE dependency check (no override)."""
    source_dir = tmp_path / "source"
    source_dir.mkdir(exist_ok=True)
    output_dir = tmp_path / "output"
    output_dir.mkdir(exist_ok=True)
    work_dir = output_dir / ASH_WORK_DIR_NAME
    work_dir.mkdir(exist_ok=True)
    context = PluginContext(
        source_dir=source_dir,
        output_dir=output_dir,
        work_dir=work_dir,
        config=AshConfig(project_name="test"),
    )

    class BaseValidatedScanner(ScannerPluginBase):
        offline_strategy: ClassVar[OfflineStrategy] = OfflineStrategy.BUNDLED

        def model_post_init(self, context):
            self.command = "stub-tool"
            self.tool_type = ScannerToolType.SAST
            super().model_post_init(context)

        def _execute_scan(self, target, target_type, global_ignore_paths):
            raise NotImplementedError

    return BaseValidatedScanner(config=StubConfig(), context=context)
