"""Reading a scan-history directory in which one record is out of spec.

Every case starts from three valid records, makes the middle one wrong, and
asserts that the other two are read and that the bad one is named.
"""

import json
import os
import sys

import pytest
from hypothesis import given
from hypothesis import strategies as st
from typer.testing import CliRunner

from automated_security_helper.cli.main import app
from automated_security_helper.utils import scan_history
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    LONE_SURROGATE,
    UNDECODABLE_UTF8,
    cut_inside,
    dl_settings,
    example_dir,
    json_text,
    json_text_with_lone_surrogate_at,
    json_text_with_repeated_member,
    sibling_lists,
    with_member,
    with_value_at,
    without_member,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
    assert_siblings_survive,
    ash_messages,
    captured_messages,
)
from tests.unit.data_loss.scan_history.dl_history_records import (
    finding_row,
    history_dir,
    parse_overflows_on_deep_text,
    record_id,
    run_record,
    write_record,
)

pytestmark = pytest.mark.unit

_NO_DIGIT_LIMIT = not getattr(sys, "get_int_max_str_digits", lambda: 0)()
SECOND_NAME = record_id(2) + ".json"


def _three(tmp_path, middle=None, **kwargs):
    """Write r1, r2 (or *middle*) and r3; return (r1, r3, the middle's path)."""
    directory = history_dir(tmp_path)
    r1, r3 = run_record(1), run_record(3)
    write_record(directory, r1)
    path = write_record(
        directory,
        middle if middle is not None else run_record(2),
        name=SECOND_NAME,
        **kwargs,
    )
    write_record(directory, r3)
    return r1, r3, path


def _read(tmp_path):
    return scan_history.read_history_counted(tmp_path)


def test_the_unmutated_history_reads_every_record(tmp_path, capture):
    r1, r3, _ = _three(tmp_path)

    records, seen = _read(tmp_path)

    assert records == [r1, run_record(2), r3]
    assert seen == 3
    assert_no_ash_warning(capture)


def test_one_row_of_the_wrong_type_leaves_its_record_out_and_names_row_and_field(
    tmp_path, capture
):
    mutated = with_value_at(run_record(2), "/findings/1/line_start", "12")
    r1, r3, path = _three(tmp_path, mutated)

    records, seen = _read(tmp_path)

    assert scan_history.read_run_record(path) is None
    assert_siblings_survive(
        [r1, mutated, r3], records, bad_index=1, key=lambda r: r["report_id"]
    )
    assert seen == 3
    assert_ash_warning_naming(
        capture, SECOND_NAME, "/findings/1", "'line_start'", "all 3 of its findings"
    )


def test_a_row_value_is_never_echoed(tmp_path, capture):
    mutated = with_value_at(run_record(2), "/findings/1/severity", [CANARY])
    _three(tmp_path, mutated)

    _read(tmp_path)

    assert_ash_warning_naming(capture, "/findings/1", "'severity'")
    assert_not_echoed(ash_messages(capture))


def test_an_identity_base_nested_past_the_parser_leaves_its_record_out_and_names_it(
    tmp_path, capture, monkeypatch
):
    deep = parse_overflows_on_deep_text(monkeypatch)
    mutated = with_value_at(run_record(2), "/findings/1/identity_base", deep)
    r1, r3, path = _three(tmp_path, mutated)

    records, seen = _read(tmp_path)

    assert scan_history.read_run_record(path) is None
    assert_siblings_survive(
        [r1, mutated, r3], records, bad_index=1, key=lambda r: r["report_id"]
    )
    assert seen == 3
    assert_ash_warning_naming(
        capture,
        SECOND_NAME,
        "/findings/1",
        "identity_base nested deeper than the parser reads",
        "all 3 of its findings",
    )


@given(
    rows=sibling_lists(st.integers(0, 40)),
    data=st.data(),
)
@dl_settings(uses_tmp_path=True)
def test_the_named_row_tracks_the_position_of_the_bad_row(
    tmp_path, capture, rows, data
):
    capture.clear()
    bad = data.draw(st.integers(0, len(rows) - 1))
    field = data.draw(
        st.sampled_from(["line_start", "severity", "rule_id", "id", "file_path"])
    )
    record = run_record(2)
    record["findings"] = [finding_row(index) for index in rows]
    record["findings"][bad][field] = "12" if field == "line_start" else 5
    home = example_dir(tmp_path)
    r1, r3, _ = _three(home, record)

    records, seen = _read(home)

    assert records == [r1, r3]
    assert seen == 3
    # The pointer with the words that follow it in the reason, so a pointer to
    # another row that starts with the same digits cannot meet it.
    assert_ash_warning_naming(
        capture,
        SECOND_NAME,
        f"its finding at /findings/{bad} has a value of the wrong type in '{field}'",
        f"all {len(rows)} of its findings",
    )


@pytest.mark.parametrize(
    ("mutated", "needles"),
    [
        pytest.param(
            with_value_at(run_record(2), "/findings", {}),
            ("its findings value is not a list",),
            id="wrong-type-findings",
        ),
        pytest.param(
            without_member(run_record(2), "/coverage/incomplete"),
            ("its coverage has no 'incomplete'",),
            id="missing-field-coverage",
        ),
        pytest.param(
            with_value_at(run_record(2), "/report_id", ""),
            ("its report_id is not the name of the file it is in",),
            id="empty-field-report-id",
        ),
        pytest.param(
            with_value_at(run_record(2), "/record_version", 2),
            ("its record_version is not 1",),
            id="bad-enum-record-version",
        ),
    ],
)
def test_a_record_that_is_not_one_is_left_out_and_named(
    tmp_path, capture, mutated, needles
):
    r1, r3, path = _three(tmp_path, mutated)

    records, seen = _read(tmp_path)

    assert scan_history.read_run_record(path) is None
    assert records == [r1, r3]
    assert seen == 3
    assert_ash_warning_naming(capture, SECOND_NAME, *needles)


@pytest.mark.parametrize(
    "mutated",
    [
        pytest.param(
            without_member(run_record(2), "/findings/1/severity"),
            id="missing-field-in-a-row",
        ),
        pytest.param(
            with_value_at(run_record(2), "/findings/1/severity", "WEIRD"),
            id="bad-enum-severity",
        ),
        pytest.param(
            with_value_at(run_record(2), "/findings/1/line_start", 10**30),
            id="out-of-range-large-line",
        ),
        pytest.param(
            with_member(run_record(2), "", "extra", 1), id="unknown-field-record"
        ),
        pytest.param(
            with_member(run_record(2), "/findings/1", "extra", 1),
            id="unknown-field-row",
        ),
    ],
)
def test_an_admitted_shape_is_read_as_written_without_a_warning(
    tmp_path, capture, mutated
):
    r1, r3, _ = _three(tmp_path, mutated)

    records, seen = _read(tmp_path)

    assert records == [r1, mutated, r3]
    assert seen == 3
    assert_no_ash_warning(capture)


@pytest.mark.skipif(
    _NO_DIGIT_LIMIT, reason="no integer digit limit on this interpreter"
)
def test_an_integer_past_the_digit_limit_leaves_its_record_out_and_names_it(
    tmp_path, capture
):
    text = json_text(run_record(2)).replace(
        '"line_start": 4',
        '"line_start": ' + "9" * (sys.get_int_max_str_digits() + 1),
        1,
    )
    r1, r3, _ = _three(tmp_path, text=text)

    records, seen = _read(tmp_path)

    assert records == [r1, r3]
    assert seen == 3
    assert_ash_warning_naming(
        capture, SECOND_NAME, "it could not be parsed (ValueError)"
    )


@pytest.mark.skipif(os.name == "nt", reason="needs symlinks")
def test_a_link_is_named_and_left_out_and_a_misnamed_file_is_not_a_record(
    tmp_path, capture
):
    r1, r3, _ = _three(tmp_path)
    directory = history_dir(tmp_path)
    # What the link leads to is a valid record under the link's own name, so the
    # link check alone keeps it out.
    target = write_record(tmp_path / "outside", run_record(4))
    link = directory / (record_id(4) + ".json")
    link.symlink_to(target)
    (directory / "ASH-1.json").write_text("{}", encoding="utf-8")

    records, seen = _read(tmp_path)

    assert scan_history.read_run_record(target) == run_record(4)
    assert scan_history.read_run_record(link) is None
    assert records == [r1, run_record(2), r3]
    assert seen == 3
    warning = assert_ash_warning_naming(capture, link.name, "it is a link")
    assert str(target) not in warning.getMessage()
    assert not [text for text in captured_messages(capture) if "ASH-1.json" in text]


def test_a_record_past_the_size_cap_is_left_out_and_named(
    tmp_path, capture, monkeypatch
):
    directory = history_dir(tmp_path)
    r1, r3 = run_record(1, rows=1), run_record(3, rows=1)
    write_record(directory, r1)
    path = write_record(directory, run_record(2, rows=3), name=SECOND_NAME)
    write_record(directory, r3)
    monkeypatch.setattr(scan_history, "_MAX_RECORD_BYTES", path.stat().st_size - 1)

    records, seen = _read(tmp_path)

    assert records == [r1, r3]
    assert seen == 3
    assert_ash_warning_naming(
        capture,
        SECOND_NAME,
        f"it is larger than {scan_history._MAX_RECORD_BYTES} bytes",
    )


def test_a_lone_surrogate_in_a_row_is_kept_as_written(tmp_path, capture):
    text = json_text_with_lone_surrogate_at(run_record(2), "/findings/1/file_path")
    r1, r3, _ = _three(tmp_path, text=text)

    records, seen = _read(tmp_path)

    assert [r["report_id"] for r in records] == [
        r1["report_id"],
        record_id(2),
        r3["report_id"],
    ]
    assert records[1]["findings"][1]["file_path"] == "src/f1.py" + LONE_SURROGATE
    assert seen == 3
    assert_no_ash_warning(capture)


def test_undecodable_bytes_leave_the_record_out_and_name_it(tmp_path, capture):
    data = (
        json_text(run_record(2))
        .encode("ascii")
        .replace(b'"src/f1.py"', b'"src/f' + UNDECODABLE_UTF8 + b'1.py"')
    )
    r1, r3, _ = _three(tmp_path, data=data)

    records, seen = _read(tmp_path)

    assert records == [r1, r3]
    assert seen == 3
    assert_ash_warning_naming(capture, SECOND_NAME, "it is not UTF-8 (byte offset")


def test_a_truncated_record_is_left_out_and_named(tmp_path, capture):
    text = cut_inside(json_text(run_record(2)), '"B101"')
    r1, r3, _ = _three(tmp_path, text=text)

    records, seen = _read(tmp_path)

    assert records == [r1, r3]
    assert seen == 3
    assert_ash_warning_naming(capture, SECOND_NAME, "it is not valid JSON (line")


@pytest.mark.parametrize(
    ("pointer", "second", "needles"),
    [
        pytest.param(
            "/findings",
            [finding_row(9)],
            ("'findings' appears more than once", "at the top level"),
            id="repeated-key-findings",
        ),
        pytest.param(
            "/findings/1/severity",
            "HIGH",
            ("'severity' appears more than once", "in the object at /findings/1"),
            id="repeated-key-in-a-row",
        ),
    ],
)
def test_a_record_that_repeats_a_key_is_left_out_and_named(
    tmp_path, capture, pointer, second, needles
):
    text = json_text_with_repeated_member(run_record(2), pointer, second)
    r1, r3, path = _three(tmp_path, text=text)

    records, seen = _read(tmp_path)

    assert scan_history.read_run_record(path) is None
    assert records == [r1, r3]
    assert seen == 3
    assert_ash_warning_naming(capture, SECOND_NAME, *needles)


def test_the_trend_command_reports_the_record_it_could_not_read(tmp_path, capture):
    mutated = with_value_at(run_record(2), "/findings/1/line_start", "12")
    _three(tmp_path, mutated)

    response = CliRunner().invoke(
        app, ["results", "trend", "--history", str(tmp_path), "--format", "json"]
    )

    assert response.exit_code == 0, response.output
    payload = json.loads(response.stdout)
    assert payload["unreadable_records"] == 1
    assert_ash_warning_naming(capture, SECOND_NAME, "/findings/1", "'line_start'")
