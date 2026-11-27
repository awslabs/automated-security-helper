"""get_scan_results answers a readable document and refuses every other one by name.

The aggregated results file is read as one document. Each way it can be out of
spec ends in an error that names the file or the field, never in a partial
answer, and a key written twice is refused rather than read as its last copy.
"""

import os
import sys

import pytest

from automated_security_helper.core.resource_management.error_handling import (
    ErrorCategory,
    MCPResourceError,
    safe_read_json_file,
)
from automated_security_helper.core.resource_management.scan_tracking import (
    get_scan_results,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    cut_inside,
    json_text,
    json_text_with_lone_surrogate_at,
    json_text_with_repeated_member,
    with_member,
    with_value_at,
    write_bytes,
    write_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_no_ash_warning,
    assert_not_echoed,
    assert_refusal,
)
from tests.unit.data_loss.mcp_progress.dl_mcp_progress import (
    AGGREGATED_FILE,
    padded_to,
    returns_within,
    symlink_where_allowed,
    with_undecodable_inside,
    write_aggregated_text,
)

pytestmark = pytest.mark.unit

RESULTS_DOCUMENT = {
    "scanner_results": {
        "bandit": {"status": "PASSED"},
        "semgrep": {"status": "FAILED"},
        "grype": {"status": "PASSED"},
    },
    "sarif": {"version": "2.1.0", "runs": []},
}


def read_results(tmp_path, text=None, document=None):
    out = tmp_path / "ash_output"
    path = write_aggregated_text(out, text if text is not None else json_text(document))
    return out, path


def test_the_control_answers_every_scanner(tmp_path, capture):
    out, _path = read_results(tmp_path, document=RESULTS_DOCUMENT)
    answer = get_scan_results(out)
    assert set(answer["raw_results"]["scanner_results"]) == {
        "bandit",
        "semgrep",
        "grype",
    }
    assert_no_ash_warning(capture)


def test_scanner_results_of_the_wrong_type_are_refused(tmp_path, capture):
    mutated = with_value_at(RESULTS_DOCUMENT, "/scanner_results", [CANARY])
    out, _path = read_results(tmp_path, document=mutated)
    with pytest.raises(MCPResourceError) as refusal:
        get_scan_results(out)
    assert_refusal(
        refusal,
        MCPResourceError,
        "Invalid result structure",
        "scanner_results must be a dictionary",
    )


def test_a_document_with_no_fields_is_refused(tmp_path, capture):
    out, _path = read_results(tmp_path, text="{}")
    with pytest.raises(MCPResourceError) as refusal:
        get_scan_results(out)
    assert_refusal(refusal, MCPResourceError, "Missing required fields")


def test_an_empty_file_is_refused_by_file_name(tmp_path, capture):
    """The completion check only asks that the file exists, so an empty one
    reaches the reader, which refuses it as text that is not JSON."""
    out, path = read_results(tmp_path, text="")
    with pytest.raises(MCPResourceError) as refusal:
        get_scan_results(out)
    assert_refusal(refusal, MCPResourceError, "Invalid JSON format in file", str(path))


def test_a_status_word_that_is_misspelled_is_refused_by_its_field(tmp_path, capture):
    """No status is named FAILD, so the model refuses the document and the text
    names the field, not the word: the word carries CANARY to show it is not
    repeated."""
    mutated = with_value_at(
        RESULTS_DOCUMENT, "/scanner_results/semgrep/status", "FAILD" + CANARY
    )
    out, _path = read_results(tmp_path, document=mutated)
    with pytest.raises(MCPResourceError) as refusal:
        get_scan_results(out)
    assert_refusal(
        refusal,
        MCPResourceError,
        "Unexpected error retrieving scan results",
        "Invalid value at 'scanner_results.semgrep.status'",
    )
    assert_not_echoed([str(refusal.value)])


def test_sarif_runs_that_are_not_a_list_are_refused(tmp_path, capture):
    mutated = with_value_at(RESULTS_DOCUMENT, "/sarif/runs", 5)
    out, _path = read_results(tmp_path, document=mutated)
    with pytest.raises(MCPResourceError) as refusal:
        get_scan_results(out)
    assert_refusal(refusal, MCPResourceError, "SARIF 'runs' must be a list")


@pytest.mark.skipif(sys.platform == "win32", reason="links need a privilege on Windows")
def test_a_link_at_the_results_name_is_refused(tmp_path, capture):
    out = tmp_path / "ash_output"
    out.mkdir()
    elsewhere = tmp_path / "elsewhere.json"
    write_text(elsewhere, json_text(RESULTS_DOCUMENT))
    symlink_where_allowed(out / AGGREGATED_FILE, elsewhere)
    with pytest.raises(MCPResourceError) as refusal:
        get_scan_results(out)
    assert "not a regular file" in str(refusal.value)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs named pipes")
def test_a_named_pipe_at_the_results_name_is_refused_without_blocking(
    tmp_path, capture
):
    out = tmp_path / "ash_output"
    out.mkdir()
    os.mkfifo(out / AGGREGATED_FILE)
    with pytest.raises(MCPResourceError) as refusal:
        returns_within(5, lambda: get_scan_results(out))
    assert "not a regular file" in str(refusal.value)


def test_a_large_document_is_read_because_the_file_has_no_bound(tmp_path, capture):
    text = padded_to(json_text(RESULTS_DOCUMENT), 17 << 20)
    out, _path = read_results(tmp_path, text=text)
    answer = get_scan_results(out)
    assert "semgrep" in answer["raw_results"]["scanner_results"]


def test_a_status_with_a_lone_surrogate_is_refused_by_its_field(tmp_path, capture):
    """The status is CANARY and a lone surrogate, which is no status; the refusal
    names the field and repeats none of the value."""
    carrying_canary = with_value_at(
        RESULTS_DOCUMENT, "/scanner_results/semgrep/status", CANARY
    )
    text = json_text_with_lone_surrogate_at(
        carrying_canary, "/scanner_results/semgrep/status"
    )
    out, _path = read_results(tmp_path, text=text)
    with pytest.raises(MCPResourceError) as refusal:
        get_scan_results(out)
    assert_refusal(
        refusal,
        MCPResourceError,
        "Unexpected error retrieving scan results",
        "Invalid value at 'scanner_results.semgrep.status'",
    )
    assert_not_echoed([str(refusal.value)])


def test_undecodable_bytes_are_refused_by_file_name(tmp_path, capture):
    out = tmp_path / "ash_output"
    out.mkdir()
    path = write_bytes(
        out / AGGREGATED_FILE,
        with_undecodable_inside(json_text(RESULTS_DOCUMENT), "semgrep"),
    )
    with pytest.raises(MCPResourceError) as refusal:
        get_scan_results(out)
    assert_refusal(refusal, MCPResourceError, "is not valid UTF-8", str(path))


def test_a_repeated_key_is_refused_by_key_name(tmp_path, capture):
    text = json_text_with_repeated_member(
        RESULTS_DOCUMENT, "/scanner_results/semgrep", {"status": "PASSED"}
    )
    out, path = read_results(tmp_path, text=text)
    with pytest.raises(MCPResourceError) as refusal:
        get_scan_results(out)
    assert_refusal(
        refusal,
        MCPResourceError,
        "key 'semgrep' appears more than once in the object at /scanner_results",
        str(path),
    )


def test_a_truncated_document_is_refused_by_file_name(tmp_path, capture):
    text = cut_inside(json_text(RESULTS_DOCUMENT), '"grype"')
    out, path = read_results(tmp_path, text=text)
    with pytest.raises(MCPResourceError) as refusal:
        get_scan_results(out)
    assert_refusal(refusal, MCPResourceError, "Invalid JSON format in file", str(path))


def test_an_unknown_top_level_field_is_absent_from_the_answer_and_not_named(
    tmp_path, capture
):
    """The model ignores a top-level field it does not define and says nothing.

    The silent drop sits in the model, which this test does not change; this case
    pins what the reader does today so a later report for it is a visible change.
    """
    mutated = with_member(RESULTS_DOCUMENT, "", "extra_field", 1)
    out, _path = read_results(tmp_path, document=mutated)
    answer = get_scan_results(out)
    assert set(answer["raw_results"]["scanner_results"]) == {
        "bandit",
        "semgrep",
        "grype",
    }
    assert "extra_field" not in answer["raw_results"]
    assert_no_ash_warning(capture)
    assert_not_echoed(ash_messages(capture))


def test_a_document_nested_past_the_decoder_is_refused_as_a_format_error(tmp_path):
    """A real document nested past the decoder, whichever parse function the
    reader uses: no data, and a named format error."""
    path = tmp_path / "deep.json"
    path.write_text("[" * 100_000, encoding="utf-8")
    data, error = safe_read_json_file(path)
    assert data is None
    assert error is not None
    assert error.context["error_category"] == ErrorCategory.INVALID_FORMAT.value
    assert str(path) in str(error)
    assert "nested too deeply" in str(error)


def test_a_document_that_is_not_an_object_is_refused(tmp_path, capture):
    out, _path = read_results(tmp_path, text=json_text(["x"]))
    with pytest.raises(MCPResourceError) as refusal:
        get_scan_results(out)
    assert_refusal(refusal, MCPResourceError, "Expected a JSON object in file")
