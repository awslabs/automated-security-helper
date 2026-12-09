# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The offline misconfiguration resolution of an image scan runs under ``image``.

An offline scan of a saved archive or an OCI layout that has trivy's ``misconfig``
scanner among its scanners leaves out the Terraform checks, which download module
sources (``TrivyScannerBase._offline_misconfig_args``), as the filesystem scan does.
That resolution reads trivy's default misconfiguration-scanner list from
``trivy <subcommand> --help``, names that command in its warnings, and puts its flag
directly after the program and the subcommand. It therefore runs while the scanner's
subcommand is the one the argv carries: ``image`` for an image scan, and ``fs`` again
once the image resolution is over.
"""

from __future__ import annotations

import io
import tarfile
from pathlib import Path
from unittest.mock import patch

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.config.default_config import get_default_config
from automated_security_helper.core.asset import ImageLocator
from automated_security_helper.core.exceptions import ScannerError
from automated_security_helper.plugin_modules.ash_builtin.scanners import (
    _trivy_scanner_base as trivy_base,
)
from automated_security_helper.plugin_modules.ash_builtin.scanners.trivy_scanner import (
    TrivyScanner,
    TrivyScannerConfig,
    TrivyScannerConfigOptions,
)
from automated_security_helper.utils.config_trust import record_provenance

pytestmark = pytest.mark.unit

FULL_DEFAULTS = [
    "azure-arm",
    "cloudformation",
    "dockerfile",
    "helm",
    "kubernetes",
    "terraform",
    "terraformplan-json",
    "terraformplan-snapshot",
    "ansible",
]
WITHOUT_TERRAFORM = [name for name in FULL_DEFAULTS if name != "terraform"]
MISCONFIG_FLAG = f"--misconfig-scanners={','.join(WITHOUT_TERRAFORM)}"


@pytest.fixture(autouse=True)
def _clean_environment(monkeypatch):
    """No row here inherits ASH's offline switch or a trivy setting from the shell."""
    for name in (
        "ASH_OFFLINE",
        "TRIVY_CONFIG",
        "TRIVY_SCANNERS",
        "TRIVY_MISCONFIG_SCANNERS",
    ):
        monkeypatch.delenv(name, raising=False)


class _TrivyHelp:
    """Stands in for ``trivy_default_misconfig_scanners``.

    Answers one fixed list (or none, as when trivy's help could not be read) and
    records the subcommands each read was made with.
    """

    def __init__(self, answer):
        self.answer = answer
        self.subcommands: list[list[str]] = []

    def __call__(self, binary, subcommands):
        self.subcommands.append(list(subcommands))
        return None if self.answer is None else list(self.answer)


def _context(tmp_path: Path) -> PluginContext:
    context = PluginContext(
        source_dir=tmp_path / "src",
        output_dir=tmp_path / "out",
        work_dir=tmp_path / "out" / "converted",
        config=get_default_config(),
    )
    for directory in (context.source_dir, context.output_dir, context.work_dir):
        directory.mkdir(parents=True, exist_ok=True)
    (context.source_dir / "app.py").write_text("x = 1\n", encoding="utf-8")
    return context


def _scanner(tmp_path, *, scanners=("vuln", "misconfig"), offline=True):
    context = _context(tmp_path)
    # Built from no config file in the scanned tree, so the scanner set is the
    # operator's and is kept (TrivyScanner._honor_scanner_set).
    record_provenance(context.config, in_tree=[])
    options = TrivyScannerConfigOptions(scanners=list(scanners), offline=offline)
    return TrivyScanner(context=context, config=TrivyScannerConfig(options=options))


def _scanner_set_by_the_environment(tmp_path):
    """A scanner whose set comes from ``TRIVY_SCANNERS``: no ``--scanners`` token."""
    scanner = _scanner(tmp_path)
    scanner.args.extra_args[:] = [
        extra for extra in scanner.args.extra_args if extra.key != "--scanners"
    ]
    options = scanner.config.options
    scanner.config.options = options.model_copy(update={"scanners": []})
    scanner.extra_env = {"TRIVY_SCANNERS": "vuln,misconfig"}
    return scanner


def _logged(scanner):
    """A patch of the scanner's log that collects the messages."""
    messages: list[str] = []
    return messages, patch.object(
        scanner, "_plugin_log", side_effect=lambda m, **k: messages.append(str(m))
    )


def _payload(tmp_path: Path, shape: str) -> ImageLocator:
    """A saved archive, or an OCI layout directory, as the locator names it."""
    if shape == "archive":
        path = tmp_path / "image.tar"
        with tarfile.open(path, "w") as archive:
            info = tarfile.TarInfo(name="manifest.json")
            info.size = 2
            archive.addfile(info, io.BytesIO(b"[]"))
        return ImageLocator(oci_archive=path)
    layout = tmp_path / "layout"
    layout.mkdir()
    (layout / "oci-layout").write_text('{"imageLayoutVersion": "1.0.0"}')
    return ImageLocator(oci_layout=layout)


def _image_argv(scanner, tmp_path, shape="archive") -> list[str]:
    locator = _payload(tmp_path, shape)
    argv, _results, _env = scanner._execute_image_scan(locator)
    return argv


# --- the help is read under the image subcommand ------------------------------------


@pytest.mark.parametrize("shape", ["archive", "layout"])
def test_the_default_list_is_read_from_the_image_help(tmp_path, monkeypatch, shape):
    help_text = _TrivyHelp(FULL_DEFAULTS)
    monkeypatch.setattr(trivy_base, "trivy_default_misconfig_scanners", help_text)
    scanner = _scanner(tmp_path)

    _image_argv(scanner, tmp_path, shape)

    assert help_text.subcommands == [["image"]]


@pytest.mark.parametrize("shape", ["archive", "layout"])
def test_the_misconfig_flag_follows_the_image_subcommand_directly(
    tmp_path, monkeypatch, shape
):
    help_text = _TrivyHelp(FULL_DEFAULTS)
    monkeypatch.setattr(trivy_base, "trivy_default_misconfig_scanners", help_text)
    scanner = _scanner(tmp_path)

    argv = _image_argv(scanner, tmp_path, shape)

    assert argv[:2] == ["trivy", "image"]
    assert argv[2] == MISCONFIG_FLAG
    assert argv.count(MISCONFIG_FLAG) == 1


def test_an_unreadable_list_drops_misconfig_and_the_warning_names_the_image_command(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(
        trivy_base, "trivy_default_misconfig_scanners", _TrivyHelp(None)
    )
    scanner = _scanner(tmp_path)
    messages, logging_patch = _logged(scanner)

    with logging_patch:
        argv = _image_argv(scanner, tmp_path)

    (warning,) = [message for message in messages if "--help" in message]
    assert "image --help" in warning
    assert "fs --help" not in warning
    assert argv[argv.index("--scanners") + 1] == "vuln"
    assert not any(token.startswith("--misconfig-scanners") for token in argv)


def test_a_scanner_set_from_the_environment_gets_its_token_after_the_subcommand(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(
        trivy_base, "trivy_default_misconfig_scanners", _TrivyHelp(None)
    )
    scanner = _scanner_set_by_the_environment(tmp_path)

    argv = _image_argv(scanner, tmp_path)

    assert argv[:2] == ["trivy", "image"]
    assert argv[2:4] == ["--scanners", "vuln"]
    assert argv.count("--scanners") == 1
    assert not any(token.startswith("--misconfig-scanners") for token in argv)


def test_a_scanner_set_from_the_environment_gets_the_misconfig_flag_after_it(
    tmp_path, monkeypatch
):
    help_text = _TrivyHelp(FULL_DEFAULTS)
    monkeypatch.setattr(trivy_base, "trivy_default_misconfig_scanners", help_text)
    scanner = _scanner_set_by_the_environment(tmp_path)

    argv = _image_argv(scanner, tmp_path)

    assert help_text.subcommands == [["image"]]
    assert argv[:3] == ["trivy", "image", MISCONFIG_FLAG]
    assert "--scanners" not in argv


# --- what the image resolution leaves behind ----------------------------------------


def test_control_the_filesystem_resolution_still_reads_the_fs_help(
    tmp_path, monkeypatch
):
    help_text = _TrivyHelp(FULL_DEFAULTS)
    monkeypatch.setattr(trivy_base, "trivy_default_misconfig_scanners", help_text)
    scanner = _scanner(tmp_path)

    argv, _results, _env = scanner._execute_scan(
        Path(scanner.context.source_dir), "source", []
    )

    assert help_text.subcommands == [["fs"]]
    assert argv[:3] == ["trivy", "fs", MISCONFIG_FLAG]


def test_control_the_subcommand_is_fs_again_after_an_image_resolution(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(
        trivy_base, "trivy_default_misconfig_scanners", _TrivyHelp(FULL_DEFAULTS)
    )
    scanner = _scanner(tmp_path)

    _image_argv(scanner, tmp_path)

    assert scanner.subcommands == ["fs"]
    source = Path(scanner.context.source_dir)
    argv, _results, _env = scanner._execute_scan(source, "source", [])
    assert argv[:3] == ["trivy", "fs", MISCONFIG_FLAG]


def test_control_a_refused_offline_resolution_still_restores_the_subcommand(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(
        trivy_base, "trivy_default_misconfig_scanners", _TrivyHelp(None)
    )
    scanner = _scanner(tmp_path, scanners=("misconfig",))

    with pytest.raises(ScannerError):
        _image_argv(scanner, tmp_path)

    assert scanner.subcommands == ["fs"]


def test_control_an_online_image_scan_keeps_its_misconfiguration_checks(
    tmp_path, monkeypatch
):
    help_text = _TrivyHelp(FULL_DEFAULTS)
    monkeypatch.setattr(trivy_base, "trivy_default_misconfig_scanners", help_text)
    scanner = _scanner(tmp_path, offline=False)

    argv = _image_argv(scanner, tmp_path)

    assert help_text.subcommands == []
    assert not any(token.startswith("--misconfig-scanners") for token in argv)
    assert argv[argv.index("--scanners") + 1] == "vuln,misconfig"
