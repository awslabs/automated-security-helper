"""A run record that writes a key twice is damaged, and is never read as one of its copies.

A run's pair of lists is read back only when the run's record names the run and
holds the digest of each list. JSON keeps the last of two equal keys, so a record
that wrote ``sha256`` or ``run_id`` twice used to be read as whichever copy came
last: a list changed since it was written, with its own digests written last, was
read back as the run's. Such a record is damaged like any other. Nothing is read
back from it, and the run builds its scan set again from the tree.
"""

from __future__ import annotations

import hashlib
import json

import pytest

from automated_security_helper.utils.get_scan_set import (
    _run_settings,
    _write_lists,
    scan_set,
    scan_set_this_run_wrote,
)
from automated_security_helper.utils.scan_output_dirs import (
    SCAN_SET_RUN_FILE_NAME,
    SCAN_START_FILE_NAMES,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    json_text,
    json_text_with_repeated_member,
    with_value_at,
    write_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import assert_no_ash_warning
from tests.unit.data_loss.scan_set.dl_scan_set_tree import (
    build_tree,
    no_process,
    relative_names,
)

pytestmark = pytest.mark.unit

RUN = "run-1"
NAMES = ["a.py", "b.py", "c.py"]
CHANGED = ["a.py", "d.py", "c.py"]
SETTINGS = {"honor_ignore_files": False, "workspace_output_dir": None}
LIST_NAME = SCAN_START_FILE_NAMES[1]


@pytest.fixture
def written(tmp_path):
    out = tmp_path / "out"
    inputs = {"source": "src", "source_abs": str(tmp_path / "src"), "ignorefile": []}
    _write_lists(out, ["ignored/x.log"], NAMES, RUN, inputs=inputs, settings=SETTINGS)
    return out


def _record(out):
    return json.loads((out / SCAN_SET_RUN_FILE_NAME).read_text(encoding="utf-8"))


def _digests_now(out):
    return {
        name: hashlib.sha256((out / name).read_bytes()).hexdigest()
        for name in SCAN_START_FILE_NAMES
    }


def _not_read_back(out):
    assert scan_set_this_run_wrote(out, RUN) is None
    assert _run_settings(out, RUN) == {}


def _change_the_list(out):
    """Change the scan-set list, and return the digests the record held before."""
    stale = _record(out)["sha256"]
    write_text(out / LIST_NAME, "\n".join(CHANGED))
    return stale


def test_control_a_record_written_once_is_read_back_whole(written, capture):
    assert scan_set_this_run_wrote(written, RUN) == NAMES
    assert _run_settings(written, RUN) == SETTINGS
    assert_no_ash_warning(capture)


def test_control_a_changed_list_whose_digests_are_written_once_is_read_back(written):
    _change_the_list(written)
    record = with_value_at(_record(written), "/sha256", _digests_now(written))
    write_text(written / SCAN_SET_RUN_FILE_NAME, json_text(record))

    assert scan_set_this_run_wrote(written, RUN) == CHANGED


def test_a_digest_written_twice_never_makes_a_changed_list_readable(written):
    stale = _change_the_list(written)
    matching = _digests_now(written)
    text = json_text_with_repeated_member(
        with_value_at(_record(written), "/sha256", stale), "/sha256", matching
    )
    # A plain JSON reader takes the last copy: the digests of the list as it is now.
    assert json.loads(text)["sha256"] == matching
    write_text(written / SCAN_SET_RUN_FILE_NAME, text)

    _not_read_back(written)


def test_a_run_id_written_twice_is_not_read_back(written):
    text = json_text_with_repeated_member(
        with_value_at(_record(written), "/run_id", "run-2"), "/run_id", RUN
    )
    # A plain JSON reader takes the last copy: this run's own ID.
    assert json.loads(text)["run_id"] == RUN
    write_text(written / SCAN_SET_RUN_FILE_NAME, text)

    _not_read_back(written)


def test_a_scan_set_call_builds_the_list_again_when_the_record_writes_a_digest_twice(
    tmp_path, monkeypatch, capture
):
    tree = build_tree(
        tmp_path / "tree",
        {"a.py": "x = 1\n", "b.py": "y = 2\n", "c.py": "z = 3\n"},
    )
    out = tmp_path / "out"
    out.mkdir()
    no_process(monkeypatch, tmp_path)
    scan_set(source=str(tree), output=str(out), run_id=RUN)
    stale = _record(out)["sha256"]
    # A list that names a file the tree does not hold, with its digests written last.
    changed = (out / LIST_NAME).read_text(encoding="utf-8")
    write_text(out / LIST_NAME, changed + "\n" + str(tree / "ghost.py"))
    write_text(
        out / SCAN_SET_RUN_FILE_NAME,
        json_text_with_repeated_member(
            with_value_at(_record(out), "/sha256", stale),
            "/sha256",
            _digests_now(out),
        ),
    )

    rebuilt = scan_set(source=str(tree), output=str(out), run_id=RUN)

    assert relative_names(tree, rebuilt) == NAMES
    assert scan_set_this_run_wrote(out, RUN) == rebuilt
    assert_no_ash_warning(capture)
