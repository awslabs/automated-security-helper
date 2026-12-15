# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""An image scan's skip tokens stay within the budget, the operator's entries first.

``--skip-dirs`` and ``--skip-files`` tokens are bounded by ``skip_args_budget``: the
bytes an OS starts a program with are finite. On a filesystem scan the operator's own
entries are sized first and ASH's tokens take what they leave. An image scan holds the
same contract: its ``--skip-files`` globs (the ignore paths translated for an image,
``utils/image_ignore_paths``) and the operator's ``TRIVY_SKIP_DIRS`` and
``TRIVY_SKIP_FILES`` entries together take at most the budget, and a glob left off the
command line costs trivy only the work it would have saved, because every ignore path
filters the scan's report after the scan.

When the operator's list does not fit and ASH has no skip flag of its own, trivy reads
the whole list itself and the command line carries no skip token at all.
"""

from __future__ import annotations

import io
import tarfile
from pathlib import Path
from unittest.mock import patch

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.core.asset import ImageLocator
from automated_security_helper.models.core import IgnorePathWithReason
from automated_security_helper.plugin_modules.ash_builtin.scanners import (
    _trivy_scanner_base as trivy_base,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.trivy_scanner import (
    TrivyScanner,
    TrivyScannerConfig,
)

pytestmark = pytest.mark.unit

#: Four in-image directories, and the ``--skip-files`` token each becomes.
GLOB_PATHS = ("/opt/a/", "/opt/b/", "/opt/c/", "/opt/d/")
GLOB_TOKENS = [f"--skip-files={path}**" for path in GLOB_PATHS]

#: The operator's ``TRIVY_SKIP_DIRS`` entries, and the token each becomes.
OPERATOR_VALUE = "aaaa,bbbb"
OPERATOR_TOKENS = ["--skip-dirs=aaaa", "--skip-dirs=bbbb"]


@pytest.fixture(autouse=True)
def _clean_environment(monkeypatch):
    """No row here inherits a skip list or ASH's offline switch from the shell."""
    for name in (
        "ASH_OFFLINE",
        "TRIVY_CONFIG",
        "TRIVY_SKIP_DIRS",
        "TRIVY_SKIP_FILES",
    ):
        monkeypatch.delenv(name, raising=False)


def _context(tmp_path: Path) -> PluginContext:
    source = tmp_path / "src"
    source.mkdir(exist_ok=True)
    output = tmp_path / "out"
    output.mkdir(exist_ok=True)
    return PluginContext(
        source_dir=source,
        output_dir=output,
        work_dir=output / "converted",
        config=AshConfig(),
    )


def _scanner(tmp_path: Path, *, operator: str | None = None, ignored=GLOB_PATHS):
    """A trivy scanner holding ``ignored`` as its ignore paths, and the operator's
    ``TRIVY_SKIP_DIRS`` value when ``operator`` is given."""
    scanner = TrivyScanner(context=_context(tmp_path), config=TrivyScannerConfig())
    scanner._image_ignore_paths = [
        IgnorePathWithReason(path=path, reason="test") for path in ignored
    ]
    if operator is not None:
        scanner.extra_env = {"TRIVY_SKIP_DIRS": operator}
    return scanner


def _budget(monkeypatch, size: int) -> None:
    """Replace the skip budget by the name the scanner calls it by."""
    monkeypatch.setattr(trivy_base, "skip_args_budget", lambda environment: size)


def _size(tokens: list[str]) -> int:
    return sum(trivy_base._skip_token_size(token) for token in tokens)


def _skip_tokens(argv: list[str]) -> list[str]:
    return [a for a in argv if a.startswith(("--skip-dirs", "--skip-files"))]


def _logged(scanner):
    """A patch of the scanner's log that collects the messages."""
    messages: list[str] = []
    return messages, patch.object(
        scanner, "_plugin_log", side_effect=lambda m, **k: messages.append(str(m))
    )


def _image_argv(scanner, tmp_path: Path, name: str = "image.tar"):
    """The argv and environment of one image resolution, over a saved archive."""
    path = tmp_path / name
    with tarfile.open(path, "w") as archive:
        info = tarfile.TarInfo(name="manifest.json")
        info.size = 2
        archive.addfile(info, io.BytesIO(b"[]"))
    locator = ImageLocator(oci_archive=path)
    argv, _results, env = scanner._execute_image_scan(locator)
    return argv, env


def _left_off(messages: list[str]) -> list[str]:
    return [m for m in messages if "not given to trivy as --skip-files" in m]


def _deferred(messages: list[str]) -> list[str]:
    return [m for m in messages if "lists the operator set are too long" in m]


def _the_one(found: list[str], messages: list[str]) -> str:
    """The one message in ``found``; every message is shown when there is not one."""
    assert len(found) == 1, messages
    return found[0]


# --- globs that do not fit beside the operator's entries ----------------------------


def test_globs_that_do_not_fit_beside_the_operators_entries_are_left_off(
    tmp_path, monkeypatch
):
    budget = _size(OPERATOR_TOKENS) + _size(GLOB_TOKENS[:2])
    _budget(monkeypatch, budget)
    scanner = _scanner(tmp_path, operator=OPERATOR_VALUE)
    messages, logging_patch = _logged(scanner)

    with logging_patch:
        argv, _env = _image_argv(scanner, tmp_path)

    assert _skip_tokens(argv) == [*GLOB_TOKENS[:2], *OPERATOR_TOKENS]
    assert trivy_base._skip_tokens_size(argv) <= budget
    warning = _the_one(_left_off(messages), messages)
    assert warning.startswith("2 of the 4 "), warning
    assert "after the scan" in warning, warning
    assert not _deferred(messages), messages


def test_no_glob_is_added_when_the_operators_entries_leave_no_room_for_one(
    tmp_path, monkeypatch
):
    _budget(monkeypatch, _size(OPERATOR_TOKENS) + _size(GLOB_TOKENS[:1]) - 1)
    scanner = _scanner(tmp_path, operator=OPERATOR_VALUE)
    messages, logging_patch = _logged(scanner)

    with logging_patch:
        argv, env = _image_argv(scanner, tmp_path)

    # With no skip flag of ASH's on the command line trivy reads the operator's own
    # list, from the environment it is given, so no entry of it is lost.
    assert _skip_tokens(argv) == []
    assert env is not None
    assert env["TRIVY_SKIP_DIRS"] == OPERATOR_VALUE
    warning = _the_one(_left_off(messages), messages)
    assert warning.startswith("4 of the 4 "), warning


# --- an operator list that does not fit alone ---------------------------------------


def test_an_operator_list_that_does_not_fit_is_left_to_trivy_with_no_skip_token(
    tmp_path, monkeypatch
):
    long_entry = "x" * 40
    _budget(monkeypatch, _size(OPERATOR_TOKENS[:1]) + 5)
    scanner = _scanner(tmp_path, operator=f"aaaa,{long_entry}")
    messages, logging_patch = _logged(scanner)

    with logging_patch:
        argv, env = _image_argv(scanner, tmp_path)

    assert _skip_tokens(argv) == []
    assert env is not None
    assert env["TRIVY_SKIP_DIRS"] == f"aaaa,{long_entry}"
    warning = _the_one(_deferred(messages), messages)
    assert "trivy reads the whole lists itself" in warning, warning
    assert "the OS starts a program with" not in warning, warning
    assert not _left_off(messages), messages


def test_the_deferral_is_said_once_for_each_image(tmp_path, monkeypatch):
    _budget(monkeypatch, _size(OPERATOR_TOKENS[:1]) + 5)
    scanner = _scanner(tmp_path, operator=f"aaaa,{'x' * 40}")
    messages, logging_patch = _logged(scanner)

    with logging_patch:
        _image_argv(scanner, tmp_path, "first.tar")
        _image_argv(scanner, tmp_path, "first.tar")
        _image_argv(scanner, tmp_path, "second.tar")

    deferred = _deferred(messages)
    assert len(deferred) == 2, messages
    first, second = deferred
    assert first != second
    assert "first.tar" in first, first
    assert "second.tar" in second, second


def test_control_a_list_left_to_trivy_says_nothing_when_no_path_is_ignored(
    tmp_path, monkeypatch
):
    _budget(monkeypatch, _size(OPERATOR_TOKENS[:1]) + 5)
    scanner = _scanner(tmp_path, operator=f"aaaa,{'x' * 40}", ignored=())
    messages, logging_patch = _logged(scanner)

    with logging_patch:
        argv, _env = _image_argv(scanner, tmp_path)

    assert _skip_tokens(argv) == []
    assert not _deferred(messages), messages
    assert not _left_off(messages), messages


# --- what stays as it was -----------------------------------------------------------


def test_control_globs_that_fit_with_no_operator_list_are_all_given(tmp_path):
    scanner = _scanner(tmp_path)
    messages, logging_patch = _logged(scanner)

    with logging_patch:
        argv, _env = _image_argv(scanner, tmp_path)

    assert _skip_tokens(argv) == GLOB_TOKENS
    assert not _left_off(messages), messages
    assert not _deferred(messages), messages


def test_control_globs_and_an_operator_list_that_fit_together_are_all_given(
    tmp_path, monkeypatch
):
    budget = _size(GLOB_TOKENS) + _size(OPERATOR_TOKENS)
    _budget(monkeypatch, budget)
    scanner = _scanner(tmp_path, operator=OPERATOR_VALUE)
    messages, logging_patch = _logged(scanner)

    with logging_patch:
        argv, _env = _image_argv(scanner, tmp_path)

    assert _skip_tokens(argv) == [*GLOB_TOKENS, *OPERATOR_TOKENS]
    assert trivy_base._skip_tokens_size(argv) == budget
    assert not _left_off(messages), messages
    assert not _deferred(messages), messages
