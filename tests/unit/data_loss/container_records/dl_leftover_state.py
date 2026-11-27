"""State-directory, record and private-directory builders for the leftover tests."""

from __future__ import annotations

import os
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

from automated_security_helper.interactions import container_leftovers
from automated_security_helper.utils import subprocess_utils
from automated_security_helper.utils.subprocess_utils import create_completed_process
from tests.unit.data_loss.dl_kit.dl_mutations import json_text, write_text

HOST = "linux:dl-boot:dl-ns"
LIVE_START = "200"
GONE_START = "100"


def prepare_state(tmp_path: Path, monkeypatch, *, name: str = "state") -> Path:
    """A 0700 state directory named by the environment, a fixed host key, and a
    process start time of "200" for every pid."""
    state = tmp_path / name
    state.mkdir(mode=0o700, exist_ok=True)
    state.chmod(0o700)
    monkeypatch.setenv(container_leftovers.STATE_DIR_ENV, str(state))
    monkeypatch.setattr(container_leftovers, "host_key", lambda: HOST)
    monkeypatch.setattr(container_leftovers, "_process_start", lambda pid: LIVE_START)
    monkeypatch.setattr(container_leftovers, "_RECORDS_SAID", set(), raising=False)
    return state


def container_name(pid: int, suffix: str) -> str:
    return f"ash-scan-{pid}-{suffix}"


def container_record(suffix: str, start: Any = GONE_START) -> Dict[str, Any]:
    pid = os.getpid()
    return {
        "kind": "container",
        "host": HOST,
        "name": container_name(pid, suffix),
        "creator_pid": pid,
        "creator_start": start,
        "created": time.time(),
    }


def write_container_records(state: Path) -> Dict[str, Tuple[Path, Dict[str, Any]]]:
    """Records a, b and c, all of a gone creator, keyed by their letter."""
    written = {}
    for letter, suffix in (("a", "0000000a"), ("b", "0000000b"), ("c", "0000000c")):
        record = container_record(suffix)
        written[letter] = (
            write_text(state / f"{record['name']}.json", json_text(record)),
            record,
        )
    return written


def runtime_stub(tmp_path: Path) -> Path:
    stub = tmp_path / "docker"
    stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    stub.chmod(0o755)
    return stub


def record_run_command(
    monkeypatch, *, returncode: int = 0, stderr: str = ""
) -> List[List[str]]:
    calls: List[List[str]] = []

    def run_command(cmd, **kwargs):
        argv = [str(part) for part in cmd]
        calls.append(argv)
        return create_completed_process(
            args=argv, returncode=returncode, stdout="", stderr=stderr
        )

    monkeypatch.setattr(subprocess_utils, "run_command", run_command)
    return calls


def prepare_env_dir_parent(tmp_path: Path, monkeypatch) -> Path:
    for variable in ("TEMP", "TMP"):
        monkeypatch.delenv(variable, raising=False)
    parent = tmp_path / "tmpdir"
    parent.mkdir(exist_ok=True)
    monkeypatch.setenv("TMPDIR", str(parent))
    monkeypatch.setattr(tempfile, "tempdir", None)
    monkeypatch.setattr(container_leftovers, "_ENV_DIR_PARENTS", ())
    return parent


def private_directory(parent: Path, suffix: str) -> Path:
    directory = parent / f"ash-container-env-{suffix}"
    directory.mkdir(exist_ok=True)
    directory.chmod(0o700)
    (directory / "container.env").write_text("DL_NAME=value\n", encoding="utf-8")
    return directory


def env_dir_record(directory: Path, start: Any = LIVE_START) -> Dict[str, Any]:
    return {
        "kind": "env-dir",
        "host": HOST,
        "dir": os.path.normcase(os.path.abspath(str(directory))),
        "creator_pid": os.getpid(),
        "creator_start": start,
        "created": time.time(),
    }


def write_env_dir_records(
    state: Path, parent: Path
) -> Dict[str, Tuple[Path, Path, Dict[str, Any]]]:
    """Directories a, b, c with live creators; letter to (directory, record file, record)."""
    written = {}
    for letter in ("dla", "dlb", "dlc"):
        directory = private_directory(parent, letter)
        record = env_dir_record(directory)
        file = write_text(
            state
            / f"{container_leftovers._ENV_DIR_RECORD_PREFIX}{directory.name}.json",
            json_text(record),
        )
        written[letter[-1]] = (directory, file, record)
    return written
