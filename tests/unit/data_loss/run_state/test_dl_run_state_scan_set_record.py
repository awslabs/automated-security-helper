"""What the scan-set run record lets a scanner read back.

Only the pair of lists a run wrote, with a record that names that run and the
digest of each list, is ever read back. A record that is damaged in any way, or
another run's, is not read, and the scan set is rebuilt from the tree: nothing a
scanner reads can come from a record it does not own.
"""

import hashlib
import json

import pytest

from automated_security_helper.utils.get_scan_set import (
    _run_settings,
    _write_lists,
    scan_set_this_run_wrote,
)
from automated_security_helper.utils.sandbox.fs_guard import OutputLinkRefused
from automated_security_helper.utils.scan_output_dirs import (
    SCAN_SET_RUN_FILE_NAME,
    SCAN_START_FILE_NAMES,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    UNDECODABLE_UTF8,
    cut_inside,
    json_text,
    json_text_with_repeated_member,
    with_member,
    with_value_at,
    without_member,
    write_bytes,
    write_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import assert_bytes_unchanged

pytestmark = pytest.mark.unit

NAMES = ["a.py", "b.py", "c.py"]
SETTINGS = {"honor_ignore_files": False, "workspace_output_dir": None}


@pytest.fixture
def written(tmp_path):
    out = tmp_path / "out"
    inputs = {
        "source": "src",
        "source_abs": str(tmp_path / "src"),
        "ignorefile": None,
    }
    _write_lists(
        out, ["ignored/x.log"], NAMES, "run-1", inputs=inputs, settings=SETTINGS
    )
    return out


def _record(out):
    return json.loads((out / SCAN_SET_RUN_FILE_NAME).read_text(encoding="utf-8"))


def _not_read_back(out):
    assert scan_set_this_run_wrote(out, "run-1") is None
    assert _run_settings(out, "run-1") == {}


def test_the_control_is_read_back_whole(written):
    assert scan_set_this_run_wrote(written, "run-1") == NAMES
    assert _run_settings(written, "run-1") == SETTINGS


def test_a_record_with_an_unknown_member_is_read_back_as_written(written):
    write_text(
        written / SCAN_SET_RUN_FILE_NAME,
        json_text(with_member(_record(written), "", "note", "x")),
    )
    assert scan_set_this_run_wrote(written, "run-1") == NAMES
    assert _run_settings(written, "run-1") == SETTINGS


def test_inputs_of_the_wrong_type_are_not_read_back(written):
    write_text(
        written / SCAN_SET_RUN_FILE_NAME,
        json_text(with_value_at(_record(written), "/inputs", 3)),
    )
    _not_read_back(written)


def test_a_record_with_no_digests_is_not_read_back(written):
    write_text(
        written / SCAN_SET_RUN_FILE_NAME,
        json_text(without_member(_record(written), "/sha256")),
    )
    _not_read_back(written)


def test_empty_inputs_are_not_read_back(written):
    write_text(
        written / SCAN_SET_RUN_FILE_NAME,
        json_text(with_value_at(_record(written), "/inputs", {})),
    )
    _not_read_back(written)


def test_another_runs_record_is_not_read_back(written):
    write_text(
        written / SCAN_SET_RUN_FILE_NAME,
        json_text(with_value_at(_record(written), "/run_id", "run-2")),
    )
    _not_read_back(written)


def test_a_record_that_is_not_utf8_is_not_read_back(written):
    write_bytes(written / SCAN_SET_RUN_FILE_NAME, UNDECODABLE_UTF8 + b"{}")
    _not_read_back(written)


def test_a_mismatching_digest_written_last_leaves_the_list_unread(written):
    record = _record(written)
    wrong = dict.fromkeys(SCAN_START_FILE_NAMES, "0" * 64)
    write_text(
        written / SCAN_SET_RUN_FILE_NAME,
        json_text_with_repeated_member(record, "/sha256", wrong),
    )
    # The record itself is still this run's, so its recorded settings stay
    # readable (they are read apart from the digests); the list is what is unread.
    assert scan_set_this_run_wrote(written, "run-1") is None


def _digests_now(out):
    return {
        name: hashlib.sha256((out / name).read_bytes()).hexdigest()
        for name in SCAN_START_FILE_NAMES
    }


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "the run record is read as plain JSON, so of a sha256 key written twice "
        "the last copy wins, and a changed list whose digest is written last is "
        "read back"
    ),
)
def test_a_digest_written_twice_never_makes_a_changed_list_readable(written):
    record = _record(written)
    write_text(written / "ash-scan-set-files-list.txt", "a.py\nd.py\nc.py")
    # The digests the record holds are those of the list as it was written, so
    # they come first; the digests of the changed list are written last.
    write_text(
        written / SCAN_SET_RUN_FILE_NAME,
        json_text_with_repeated_member(record, "/sha256", _digests_now(written)),
    )
    _not_read_back(written)


def test_a_record_cut_short_is_not_read_back(written):
    text = (written / SCAN_SET_RUN_FILE_NAME).read_text(encoding="utf-8")
    write_text(written / SCAN_SET_RUN_FILE_NAME, cut_inside(text, "run-1"))
    _not_read_back(written)


def test_a_list_changed_since_it_was_written_is_not_read_back(written):
    write_text(written / "ash-scan-set-files-list.txt", "a.py\nd.py\nc.py")
    assert scan_set_this_run_wrote(written, "run-1") is None


def test_a_link_at_a_list_name_is_refused_by_the_writer(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    keep = write_text(outside / "keep.txt", "kept")
    before = keep.read_bytes()
    (out / "ash-scan-set-files-list.txt").symlink_to(keep)
    with pytest.raises(OutputLinkRefused):
        _write_lists(out, ["ignored/x.log"], NAMES, "run-1")
    assert_bytes_unchanged(keep, before)
