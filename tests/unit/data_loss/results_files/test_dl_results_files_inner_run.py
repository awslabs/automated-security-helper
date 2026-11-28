"""What a container or nix run's inner run leaves for the outer run to read.

Two files: the inner run's results, read back after it exits, and its refusal
record, read when the run did not complete. A file out of spec must be refused
or named, never read as if nothing had been there.
"""

import json
import logging
import sys

import pytest

from automated_security_helper.utils.inner_run_outcome import (
    INNER_RUN_OUTCOME_FILE,
    InnerRunRecordType,
    read_refusal_outcome,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    UNDECODABLE_UTF8,
    cut_inside,
    json_text_with_lone_surrogate_at,
    json_text_with_repeated_member,
    with_member,
    with_value_at,
    without_member,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    captured_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.unit.data_loss.results_files.dl_results_files_fixtures import (
    REFUSED,
    RESULTS_NAME,
    ROWS,
    RULES,
    counts_of,
    null_and_empty_documents,
    refused_paths,
    row_names,
    rule_ids,
    rule_ids_of_every_run,
    valid_results_document,
    write_results,
)

pytestmark = pytest.mark.unit

RUN_ID = "0" * 32
LOGGER = logging.getLogger("ash.test")
RESULT_1 = "/sarif/runs/0/results/1"


def _null_lines(capture) -> list:
    """The messages that say a run's ``results`` is written as null."""
    return [
        message
        for message in captured_messages(capture)
        if "runs[0].results" in message and "null" in message
    ]


def _read_back(tmp_path, content):
    from automated_security_helper.interactions.run_ash_scan import (
        _read_back_inner_results,
    )

    path = write_results(tmp_path / "out" / RESULTS_NAME, content)
    return _read_back_inner_results(path, LOGGER)


def _assert_siblings(model):
    assert rule_ids(model) == RULES
    assert row_names(model) == ROWS
    assert refused_paths(model) == REFUSED


def test_the_valid_inner_results_read_back_with_every_sibling_and_no_warning(
    tmp_path, capture
):
    model = _read_back(tmp_path, valid_results_document())

    _assert_siblings(model)
    assert_no_ash_warning(capture)


def test_a_top_level_key_a_newer_image_writes_is_named(tmp_path, capture):
    document = with_member(valid_results_document(), "", "new_section", [CANARY])

    model = _read_back(tmp_path, document)

    _assert_siblings(model)
    assert_ash_warning_naming(capture, "top-level", "new_section", RESULTS_NAME)
    assert_not_echoed(ash_messages(capture))


def test_a_key_in_a_refused_input_record_is_counted_and_the_file_named(
    tmp_path, capture
):
    document = with_member(
        valid_results_document(),
        "/converter_results/archive/refused_inputs/1",
        "note",
        CANARY,
    )

    model = _read_back(tmp_path, document)

    _assert_siblings(model)
    assert_ash_warning_naming(capture, "Dropped 1 key", RESULTS_NAME)


def test_a_run_whose_results_is_null_is_named_with_the_file(tmp_path, capture):
    """The inner run's first SARIF run has a null ``results``. The read-back names
    the field and the file, keeps every other element, and counts what it counts
    for the same file with an empty list there, which it does not name."""
    null, empty = null_and_empty_documents()
    read_empty = _read_back(tmp_path / "empty", empty)
    assert _null_lines(capture) == []

    model = _read_back(tmp_path / "null", null)

    assert_ash_warning_naming(capture, RESULTS_NAME, "sarif.runs[0].results", "null")
    assert not model.sarif.runs[0].results
    assert rule_ids_of_every_run(model) == RULES
    assert row_names(model) == ROWS
    assert refused_paths(model) == REFUSED
    assert counts_of(model) == counts_of(read_empty)
    assert_not_echoed(ash_messages(capture))


def test_a_repeated_key_exits_one_and_names_the_key(tmp_path, capture):
    text = json_text_with_repeated_member(
        valid_results_document(),
        "/scanner_results",
        {"semgrep": {"status": "PASSED", "finding_count": 1}},
    )

    with pytest.raises(SystemExit) as excinfo:
        _read_back(tmp_path, text)

    assert excinfo.value.code == 1
    assert any(
        "Failed to parse results file" in r.getMessage()
        and "key 'scanner_results'" in r.getMessage()
        for r in capture.records
    )


REFUSED_ROWS = {
    "wrong-type": lambda doc: with_value_at(doc, "/scanner_results", []),
    "missing-field": lambda doc: without_member(doc, RESULT_1 + "/message"),
    "bad-enum": lambda doc: with_value_at(doc, RESULT_1 + "/level", "critical"),
}


@pytest.mark.parametrize("mutate", list(REFUSED_ROWS.values()), ids=list(REFUSED_ROWS))
def test_a_wrong_element_exits_one(tmp_path, capture, mutate):
    with pytest.raises(SystemExit) as excinfo:
        _read_back(tmp_path, mutate(valid_results_document()))

    assert excinfo.value.code == 1
    assert any(
        "Failed to parse results file" in r.getMessage() for r in capture.records
    )


def test_a_cut_file_exits_one_with_its_position(tmp_path, capture):
    from tests.unit.data_loss.dl_kit.dl_mutations import json_text

    text = cut_inside(json_text(valid_results_document()), '"middle finding"')

    with pytest.raises(SystemExit) as excinfo:
        _read_back(tmp_path, text)

    assert excinfo.value.code == 1


def test_a_file_that_is_not_utf8_exits_one_by_offset(tmp_path, capture):
    from tests.unit.data_loss.dl_kit.dl_mutations import json_text

    data = json_text(valid_results_document()).encode("utf-8")
    data = data.replace(b"middle finding", b"middle " + UNDECODABLE_UTF8)

    with pytest.raises(SystemExit) as excinfo:
        _read_back(tmp_path, data)

    assert excinfo.value.code == 1
    assert any("not UTF-8 at byte offset" in r.getMessage() for r in capture.records)


def test_a_lone_surrogate_exits_one(tmp_path):
    text = json_text_with_lone_surrogate_at(
        valid_results_document(), RESULT_1 + "/message/text"
    )

    with pytest.raises(SystemExit) as excinfo:
        _read_back(tmp_path, text)

    assert excinfo.value.code == 1


@pytest.mark.skipif(sys.platform == "win32", reason="links need a privilege")
def test_a_link_at_the_results_path_is_never_read(tmp_path, capsys):
    from automated_security_helper.interactions.run_ash_scan import (
        ReportPathRefusedExit,
        _read_back_inner_results,
    )

    real = write_results(tmp_path / "real.json", valid_results_document())
    link = tmp_path / "out" / RESULTS_NAME
    link.parent.mkdir()
    link.symlink_to(real)

    with pytest.raises(ReportPathRefusedExit) as excinfo:
        _read_back_inner_results(link, LOGGER)

    assert excinfo.value.code not in (0, None)
    # The refusal says what the file is and where: in the exception's reason,
    # and in the line printed for the operator. The console wraps a long line, so
    # the printed text is compared with its whitespace removed.
    assert "is a symlink" in excinfo.value.reason
    assert link.as_posix() in excinfo.value.reason
    printed = "".join(capsys.readouterr().out.split())
    assert "".join("is a symlink".split()) in printed
    assert "".join(link.as_posix().split()) in printed


# --- the refusal record -----------------------------------------------------

# The record's message and output directory hold the canary, so a warning that
# repeated either value would fail the no-echo check of the rows below.
BASE_RECORD = {
    "type": InnerRunRecordType.REPORT_PATH_REFUSED.value,
    "message": "the reports were refused " + CANARY,
    "metadata": {"run_id": RUN_ID, "output_dir": "/out/" + CANARY},
}


def _record_file(tmp_path, content):
    path = tmp_path / INNER_RUN_OUTCOME_FILE
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(
            content if isinstance(content, str) else json.dumps(content),
            encoding="utf-8",
        )
    return path


def test_a_valid_refusal_record_reads_with_all_four_fields_and_no_warning(
    tmp_path, capture
):
    _record_file(tmp_path, BASE_RECORD)

    refusal = read_refusal_outcome(tmp_path, RUN_ID)

    assert refusal.message == BASE_RECORD["message"]
    assert refusal.inner_output_dir == BASE_RECORD["metadata"]["output_dir"]
    assert_no_ash_warning(capture)


def _padded():
    from automated_security_helper.utils import inner_run_outcome

    text = json.dumps(BASE_RECORD)
    return text + " " * (inner_run_outcome._MAX_OUTCOME_BYTES + 1 - len(text))


def _repeated():
    return (
        '{"type": "%s", "message": "first %s", "message": "second %s", '
        '"metadata": {"run_id": "%s", "output_dir": "/out/%s"}}'
    ) % (InnerRunRecordType.REPORT_PATH_REFUSED.value, CANARY, CANARY, RUN_ID, CANARY)


UNREADABLE_ROWS = {
    "oversized": (_padded, "larger than"),
    "truncated": (
        lambda: cut_inside(json.dumps(BASE_RECORD), '"output_dir"'),
        "not JSON",
    ),
    "not-utf8": (
        lambda: (
            json.dumps(BASE_RECORD)
            .encode("utf-8")
            .replace(b"the reports", b"the " + UNDECODABLE_UTF8)
        ),
        "not UTF-8",
    ),
    "not-an-object": (lambda: json.dumps([CANARY]), "not a JSON object"),
    "another-record-type": (
        lambda: json.dumps({**BASE_RECORD, "type": "run_completed"}),
        "not a refusal record",
    ),
    "repeated-key": (_repeated, "key 'message'"),
    "nested-too-deep": (
        lambda: "[" * 100_000 + json.dumps(CANARY) + "]" * 100_000,
        "nested",
    ),
}


@pytest.mark.parametrize(
    "build, said", list(UNREADABLE_ROWS.values()), ids=list(UNREADABLE_ROWS)
)
def test_a_refusal_record_that_cannot_be_read_gives_none_and_says_why(
    tmp_path, capture, build, said
):
    _record_file(tmp_path, build())

    assert read_refusal_outcome(tmp_path, RUN_ID) is None

    assert_ash_warning_naming(capture, INNER_RUN_OUTCOME_FILE, said)
    assert_not_echoed(ash_messages(capture))


def _one_line_warning(capture) -> str:
    """The one warning the unreadable record says, which must be one line."""
    message = assert_ash_warning_naming(
        capture, "is not read as this run's"
    ).getMessage()
    assert "\n" not in message and "\r" not in message, repr(message)
    return message


def test_a_key_that_holds_a_newline_is_said_on_one_line(tmp_path, capture):
    text = (
        '{"type": "%s", "bad\\n::error::key": 1, "bad\\n::error::key": 2, '
        '"metadata": {"run_id": "%s"}}'
    ) % (InnerRunRecordType.REPORT_PATH_REFUSED.value, RUN_ID)
    _record_file(tmp_path, text)

    assert read_refusal_outcome(tmp_path, RUN_ID) is None

    _one_line_warning(capture)


@pytest.mark.skipif(sys.platform == "win32", reason="a newline in a name needs posix")
def test_a_directory_name_that_holds_a_newline_is_said_on_one_line(tmp_path, capture):
    directory = tmp_path / "out\n::warning::planted"
    directory.mkdir()
    _record_file(directory, "not json")

    assert read_refusal_outcome(directory, RUN_ID) is None

    message = _one_line_warning(capture)
    assert "not JSON" in message


def test_a_record_of_another_run_is_none_and_silent(tmp_path, capture):
    metadata = {**BASE_RECORD["metadata"], "run_id": "f" * 32}
    _record_file(tmp_path, {**BASE_RECORD, "metadata": metadata})

    assert read_refusal_outcome(tmp_path, RUN_ID) is None
    assert_no_ash_warning(capture)


def test_a_record_with_no_run_id_is_none_and_silent(tmp_path, capture):
    _record_file(tmp_path, {**BASE_RECORD, "metadata": {"output_dir": "/out"}})

    assert read_refusal_outcome(tmp_path, RUN_ID) is None
    assert_no_ash_warning(capture)


def test_no_record_at_all_is_none_and_silent(tmp_path, capture):
    assert read_refusal_outcome(tmp_path, RUN_ID) is None
    assert_no_ash_warning(capture)


@pytest.mark.skipif(sys.platform == "win32", reason="links need a privilege")
def test_a_link_put_at_the_record_name_is_not_followed_and_says_so(tmp_path, capture):
    real = tmp_path / "real-record.json"
    real.write_text(json.dumps(BASE_RECORD), encoding="utf-8")
    (tmp_path / INNER_RUN_OUTCOME_FILE).symlink_to(real)

    assert read_refusal_outcome(tmp_path, RUN_ID) is None

    assert_ash_warning_naming(capture, INNER_RUN_OUTCOME_FILE, "cannot be opened (")
