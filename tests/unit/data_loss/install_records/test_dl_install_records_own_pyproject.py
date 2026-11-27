"""ASH's own pyproject.toml: a read that fails is warned, a write that cannot be trusted changes nothing.

The checkout is a directory of the test's own under tmp_path.
"""

from __future__ import annotations

import logging
import tomllib

import pytest

from automated_security_helper.utils.version_management import (
    get_version_from_pyproject,
    update_version_in_pyproject,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    UNDECODABLE_UTF8,
    cut_inside,
    write_bytes,
    write_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import assert_bytes_unchanged

pytestmark = pytest.mark.unit

_LOGGER = "automated_security_helper.utils.version_management"

_PYPROJECT = (
    "[project]\n"
    'name = "automated-security-helper"\n'
    'version = "3.2.1"\n'
    "\n"
    "[tool.commitizen]\n"
    'version = "3.2.1"\n'
)


def _checkout(tmp_path, text=_PYPROJECT):
    root = tmp_path / "checkout"
    root.mkdir(exist_ok=True)
    write_text(root / "pyproject.toml", text)
    return root


def _read(root, caplog):
    with caplog.at_level(logging.WARNING, logger=_LOGGER):
        return get_version_from_pyproject(project_root=root)


def test_the_version_is_read_with_no_warning(tmp_path, caplog):
    assert _read(_checkout(tmp_path), caplog) == "3.2.1"
    assert caplog.records == []


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(cut_inside(_PYPROJECT, '"3.2.1"'), id="truncated"),
        pytest.param(
            _PYPROJECT.replace(
                'version = "3.2.1"\n\n', 'version = "3.2.1"\nversion = "3.2.2"\n\n', 1
            ),
            id="repeated-key",
        ),
    ],
)
def test_a_pyproject_that_cannot_be_parsed_reads_as_no_version_with_a_warning(
    tmp_path, caplog, text
):
    assert _read(_checkout(tmp_path, text), caplog) is None
    assert any(
        "Could not read the version from" in r.getMessage() for r in caplog.records
    )


def test_a_pyproject_of_undecodable_bytes_reads_as_no_version_with_a_warning(
    tmp_path, caplog
):
    root = tmp_path / "checkout"
    root.mkdir()
    write_bytes(
        root / "pyproject.toml",
        _PYPROJECT.encode("utf-8").replace(b"3.2.1", b"3." + UNDECODABLE_UTF8, 1),
    )

    assert _read(root, caplog) is None
    assert any(
        "Could not read the version from" in r.getMessage() for r in caplog.records
    )


def test_a_version_that_is_not_text_reads_as_no_version(tmp_path, caplog):
    root = _checkout(
        tmp_path, _PYPROJECT.replace('version = "3.2.1"', "version = 3", 1)
    )

    assert _read(root, caplog) is None


def test_another_projects_file_reads_as_no_version(tmp_path, caplog):
    root = _checkout(tmp_path, _PYPROJECT.replace("automated-security-helper", "other"))

    assert _read(root, caplog) is None


# ------------------------------------------------------------------- the writer


def test_the_writer_moves_both_tables_to_the_new_version(tmp_path):
    root = _checkout(tmp_path)

    assert update_version_in_pyproject("3.2.2", project_root=root) is True

    document = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    assert document["project"]["version"] == "3.2.2"
    assert document["tool"]["commitizen"]["version"] == "3.2.2"


@pytest.mark.parametrize(
    ("text", "version"),
    [
        pytest.param(_PYPROJECT, '3.2.2"', id="version-with-a-quote"),
        pytest.param(
            _PYPROJECT.replace("automated-security-helper", "other"),
            "3.2.2",
            id="wrong-type-other-project",
        ),
        pytest.param(
            _PYPROJECT.replace('version = "3.2.1"\n\n', "\n", 1),
            "3.2.2",
            id="missing-field-version",
        ),
    ],
)
def test_a_write_that_cannot_be_trusted_changes_nothing(tmp_path, text, version):
    root = _checkout(tmp_path, text)
    path = root / "pyproject.toml"
    before = path.read_bytes()

    assert update_version_in_pyproject(version, project_root=root) is False

    assert_bytes_unchanged(path, before)
