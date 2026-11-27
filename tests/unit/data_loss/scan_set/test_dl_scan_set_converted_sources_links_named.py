"""A converter's record or directory that is a link is named, not followed.

``converted_sources_of`` reads one ``converted-sources.json`` at the top of each
converter's directory under the work directory, for the ``--changed-files-only``
filter and for the map-back of generated findings. A link is not followed and an
entry that is not a regular file is not read. Each used to be left out with no
line, so a run that lost a converter's whole record said nothing about it. The
entry still contributes nothing; one warning now names it and what the filter does
without it, and never the record's text or the place the link points to. A
converter directory with no record at all stays quiet.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from automated_security_helper.utils.scan_output_dirs import (
    CONVERTED_SOURCES_FILE_NAME,
    converted_sources_of,
)
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    ash_warnings,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.unit.data_loss.scan_set.dl_scan_set_tree import write_in

pytestmark = pytest.mark.unit

needs_links = pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs privileges on Windows"
)

#: What the control converter's record holds: three entries, so a loss of the
#: entries before or after another shows.
CONTROL = {
    "control/a.py": "notebooks/a.ipynb",
    "control/b.py": "notebooks/b.ipynb",
    "control/c/": "lib/c.zip",
}

#: What every new line says the filter does without the entry.
FILTER_WORDS = "--changed-files-only"


def _work(tmp_path: Path) -> Path:
    """A work directory holding the control converter and a directory with no record."""
    work = tmp_path / "work"
    write_in(work / "control" / CONVERTED_SOURCES_FILE_NAME, json.dumps(CONTROL))
    (work / "no-record").mkdir()
    return work


def _read(work: Path) -> dict[str, str]:
    return converted_sources_of(SimpleNamespace(work_dir=work, output_dir=None))


def _plant_a_linked_record(tmp_path: Path, work: Path) -> None:
    """``work/linked-record/converted-sources.json`` is a link to a valid record."""
    target = write_in(
        tmp_path / f"{CANARY}-elsewhere" / "record.json",
        json.dumps({"linked-record/x.py": f"{CANARY}.ipynb"}),
    )
    (work / "linked-record").mkdir()
    (work / "linked-record" / CONVERTED_SOURCES_FILE_NAME).symlink_to(target)


def _plant_a_linked_converter_directory(tmp_path: Path, work: Path) -> None:
    """``work/linked-dir`` is a link to a directory that holds a valid record."""
    target = tmp_path / f"{CANARY}-converter"
    write_in(
        target / CONVERTED_SOURCES_FILE_NAME,
        json.dumps({"linked-dir/y.py": f"{CANARY}.ipynb"}),
    )
    (work / "linked-dir").symlink_to(target, target_is_directory=True)


def _plant_a_record_that_is_a_directory(work: Path) -> None:
    """``work/odd-record/converted-sources.json`` is a directory."""
    (work / "odd-record" / CONVERTED_SOURCES_FILE_NAME).mkdir(parents=True)


def test_control_a_regular_record_is_read_and_a_directory_with_no_record_is_quiet(
    tmp_path, capture
):
    work = _work(tmp_path)

    assert _read(work) == CONTROL
    assert_no_ash_warning(capture)


@needs_links
def test_a_record_that_is_a_link_is_not_read_and_is_named(tmp_path, capture):
    work = _work(tmp_path)
    _plant_a_linked_record(tmp_path, work)

    assert _read(work) == CONTROL
    assert_ash_warning_naming(
        capture,
        f"Skipped linked-record/{CONVERTED_SOURCES_FILE_NAME}:",
        "it is a link, which is not followed",
        FILTER_WORDS,
    )
    assert len(ash_warnings(capture)) == 1, ash_messages(capture)
    assert_not_echoed(ash_messages(capture))


@needs_links
def test_a_converter_directory_that_is_a_link_is_not_entered_and_is_named(
    tmp_path, capture
):
    work = _work(tmp_path)
    _plant_a_linked_converter_directory(tmp_path, work)

    assert _read(work) == CONTROL
    assert_ash_warning_naming(
        capture,
        "Skipped linked-dir/:",
        "it is a link to a directory, which is not followed",
        FILTER_WORDS,
    )
    assert len(ash_warnings(capture)) == 1, ash_messages(capture)
    assert_not_echoed(ash_messages(capture))


def test_a_record_that_is_not_a_regular_file_is_not_read_and_is_named(
    tmp_path, capture
):
    work = _work(tmp_path)
    _plant_a_record_that_is_a_directory(work)

    assert _read(work) == CONTROL
    assert_ash_warning_naming(
        capture,
        f"Skipped odd-record/{CONVERTED_SOURCES_FILE_NAME}:",
        "it is not a regular file",
        FILTER_WORDS,
    )
    assert len(ash_warnings(capture)) == 1, ash_messages(capture)
    assert_not_echoed(ash_messages(capture))


@needs_links
def test_each_entry_left_out_is_named_once_and_the_control_converter_survives(
    tmp_path, capture
):
    work = _work(tmp_path)
    _plant_a_linked_record(tmp_path, work)
    _plant_a_linked_converter_directory(tmp_path, work)
    _plant_a_record_that_is_a_directory(work)

    assert _read(work) == CONTROL
    messages = [record.getMessage() for record in ash_warnings(capture)]
    assert len(messages) == 3, messages
    for entry in (
        f"Skipped linked-record/{CONVERTED_SOURCES_FILE_NAME}:",
        "Skipped linked-dir/:",
        f"Skipped odd-record/{CONVERTED_SOURCES_FILE_NAME}:",
    ):
        assert [m for m in messages if entry in m], (entry, messages)
    assert_not_echoed(ash_messages(capture))
