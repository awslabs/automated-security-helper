"""The workspace's read-backs of a project's results file: re-masking it and
discarding the history record of an abandoned run.

Pins that a results file the workspace cannot parse is still masked as text and
named, that such a file is rewritten only when masking changed it, and that a
results file that names nothing removes nothing.
"""

import hashlib
import json
import string

import pytest

from automated_security_helper.models.asharp_model import AshAggregatedResults
from automated_security_helper.workspace import execution
from automated_security_helper.workspace.execution import (
    _discard_run_record_of,
    _remask_results_file,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    UNDECODABLE_UTF8,
    write_bytes,
    write_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_bytes_unchanged,
    assert_no_ash_warning,
)
from tests.unit.data_loss.scan_history.dl_history_records import (
    history_dir,
    record_id,
    run_record,
    write_record,
)

pytestmark = pytest.mark.unit


def _derived(label, length):
    alphabet = string.ascii_lowercase + string.digits
    digest = hashlib.sha256(label.encode()).digest()
    return "".join(alphabet[byte % len(alphabet)] for byte in digest)[:length]


#: A value the maskers take (``secret_masking._propagates``: at least eight
#: characters, not letters alone, not repetitive), derived at import time so this
#: source holds no string a secret scanner would report. The label and length are
#: those tests/unit/utils/test_secret_masking_across_results.py masks.
VALUE = _derived("masking-unit-value", 14)


@pytest.fixture(autouse=True)
def _no_repository_above_the_history(no_checkout_above_tmp_path):
    """No git is started when a record is discarded."""


def _results_path(tmp_path):
    output = tmp_path / "projects" / "api"
    output.mkdir(parents=True)
    return output, output / execution.RESULTS_FILENAME


def test_a_results_file_the_model_reads_is_masked_through_the_model(tmp_path, capture):
    _, path = _results_path(tmp_path)
    write_text(path, AshAggregatedResults().model_dump_json(indent=2, by_alias=True))

    _remask_results_file(path, set(), [])

    AshAggregatedResults.model_validate_json(path.read_text(encoding="utf-8"))
    assert_no_ash_warning(capture)


def test_a_results_file_that_does_not_parse_is_named_and_masked_as_text(
    tmp_path, capture
):
    _, path = _results_path(tmp_path)
    text = '{"metadata": {"report_id": '
    write_text(path, text)

    _remask_results_file(path, set(), [])

    assert path.read_text(encoding="utf-8") == text
    assert_ash_warning_naming(capture, "Could not read", "to mask it again", path.name)


@pytest.mark.parametrize(
    "values",
    [
        pytest.param(set(), id="no-values"),
        pytest.param({VALUE}, id="a-value-the-file-does-not-hold"),
    ],
)
def test_undecodable_bytes_are_left_as_they_are_when_nothing_is_masked(
    tmp_path, capture, values
):
    _, path = _results_path(tmp_path)
    data = b'{"a": "x' + UNDECODABLE_UTF8 + b'y"}'
    write_bytes(path, data)

    _remask_results_file(path, values, [])

    assert_bytes_unchanged(path, data)
    assert_ash_warning_naming(capture, "Could not read", "to mask it again", path.name)


def _discard_fixture(tmp_path, file_id):
    output, path = _results_path(tmp_path)
    record = write_record(history_dir(output), run_record(1))
    if file_id is not None:
        write_text(path, json.dumps({"metadata": {"report_id": file_id}}))
    return record, output


def test_the_record_of_an_abandoned_run_goes_when_the_results_file_names_it(tmp_path):
    record, output = _discard_fixture(tmp_path, record_id(1))

    _discard_run_record_of(output, record_id(1))

    assert not record.exists()


def test_a_results_file_naming_another_run_removes_nothing(tmp_path):
    record, output = _discard_fixture(tmp_path, record_id(2))

    _discard_run_record_of(output, record_id(1))

    assert record.exists()


def test_a_results_file_that_is_not_json_removes_nothing_and_raises_nothing(tmp_path):
    record, output = _discard_fixture(tmp_path, None)
    write_text(output / execution.RESULTS_FILENAME, "not json")

    _discard_run_record_of(output, record_id(1))

    assert record.exists()


def test_a_missing_results_file_removes_nothing_and_raises_nothing(tmp_path):
    record, output = _discard_fixture(tmp_path, None)

    _discard_run_record_of(output, record_id(1))

    assert record.exists()
