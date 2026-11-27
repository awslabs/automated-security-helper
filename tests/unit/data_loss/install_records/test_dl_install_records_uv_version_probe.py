"""A version read from an installed tool's metadata answers only when it is the probe's own answer.

Anything else answers None, and the caller runs the real probe. The environment
is built under tmp_path with a ``.dist-info`` of the test's own; nothing runs.
"""

from __future__ import annotations

import pytest

from automated_security_helper.utils.uv_tool_runner import (
    _installed_tool_metadata_version,
)
from tests.unit.data_loss.dl_kit.dl_mutations import UNDECODABLE_UTF8, write_bytes

pytestmark = pytest.mark.unit

_METADATA = "Metadata-Version: 2.1\nName: checkov\nVersion: 3.2.5\n"


def _dist_info(tool_dir, python="python3.12", version="3.2.5", metadata=_METADATA):
    site = tool_dir / "checkov" / "lib" / python / "site-packages"
    info = site / f"checkov-{version}.dist-info"
    info.mkdir(parents=True)
    if isinstance(metadata, bytes):
        write_bytes(info / "METADATA", metadata)
    else:
        (info / "METADATA").write_text(metadata, encoding="utf-8")
    return site


@pytest.fixture
def tool_dir(tmp_path, monkeypatch):
    directory = tmp_path / "uv-tools"
    directory.mkdir()
    monkeypatch.setenv("UV_TOOL_DIR", str(directory))
    return directory


def test_the_installed_version_answers_when_it_satisfies_the_spec(tool_dir):
    _dist_info(tool_dir)

    assert _installed_tool_metadata_version("checkov", "checkov>=3,<4") == "3.2.5"


@pytest.mark.parametrize(
    "build",
    [
        pytest.param(
            lambda tool_dir: _dist_info(
                tool_dir, metadata="Metadata-Version: 2.1\nName: checkov\n"
            ),
            id="missing-field",
        ),
        pytest.param(
            lambda tool_dir: _dist_info(
                tool_dir,
                metadata=b"Metadata-Version: 2.1\nName: check"
                + UNDECODABLE_UTF8
                + b"ov\nVersion: 3.2.5\n",
            ),
            id="undecodable-bytes",
        ),
        pytest.param(
            lambda tool_dir: (
                _dist_info(tool_dir),
                _dist_info(tool_dir, version="3.2.4"),
            ),
            id="repeated-key",
        ),
        pytest.param(
            lambda tool_dir: (
                _dist_info(tool_dir),
                _dist_info(tool_dir, python="python3.11"),
            ),
            id="two-site-packages",
        ),
    ],
)
def test_an_environment_that_does_not_give_one_answer_answers_none(tool_dir, build):
    build(tool_dir)

    assert _installed_tool_metadata_version("checkov", "checkov>=3,<4") is None


def test_a_version_outside_the_spec_answers_none(tool_dir):
    _dist_info(tool_dir)

    assert _installed_tool_metadata_version("checkov", "checkov>=4") is None


def test_a_spec_with_extras_answers_none(tool_dir):
    _dist_info(tool_dir)

    assert _installed_tool_metadata_version("checkov", "checkov[sarif]") is None


def test_a_tool_with_no_environment_answers_none(tool_dir):
    assert _installed_tool_metadata_version("checkov", "checkov>=3,<4") is None
