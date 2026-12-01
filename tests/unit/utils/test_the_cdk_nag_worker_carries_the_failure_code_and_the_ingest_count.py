# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The cdk-nag worker's answer carries a failure's reason code and a template's count.

The wrapper's response crosses the worker's process boundary as one JSON answer per
template, and two parts of it were lost on the way:

* The reason code of a failure that is the validation report's own. The failure crosses
  as text, so the scanner could not give the template's row the code the report reader
  had chosen. ``failure_code`` now crosses beside it, as the code's string, and is read
  back as a code only when it names one the wrapper gives a failed report.
* The count of results a template's report held, when the report needed no repair. The
  record's summary is None for a record with no note, the answer sent that None, and the
  parent reads None as no record. So a scan that summed its templates' counts came up
  short by every clean template's, and a result left out of one template read "1 of the
  1 result" whatever the template held. A record that noted nothing is now sent as its
  count, which ``IngestRecord.from_summary`` reads back. ``IngestRecord.summary`` keeps
  its None, which the scanner's output record and its notifications read.

Each case sends a response through ``_answer_for_response``, a JSON round trip and
``_response_from``, as the parent takes what the child wrote. The controls pass at the
base too: a value that names no code, a failure with no code, a record with a note, and a
response with no record are read as they were.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from automated_security_helper.core.exceptions import ReasonCode
from automated_security_helper.schemas.scanner_output_ingest import IngestRecord
from automated_security_helper.utils import cdk_nag_worker
from automated_security_helper.utils.cdk_nag_wrapper import CdkNagWrapperResponse

pytestmark = pytest.mark.unit

#: The codes the validation report's reader gives a failure.
REPORT_CODES = [
    ReasonCode.RESULTS_NOT_WRITTEN,
    ReasonCode.RESULTS_EMPTY,
    ReasonCode.RESULTS_UNREADABLE,
    ReasonCode.RESULTS_NO_RUN,
]

#: A finding the SARIF model reads.
GOOD = {"ruleId": "AwsSolutions-S1", "message": {"text": "a finding"}}

#: A finding it refuses: ``info`` is not one of its levels.
BAD = {"ruleId": "AwsSolutions-S2", "message": {"text": "x"}, "level": "info"}


def _wire(response):
    """The answer the child writes for *response*, as the parent reads it from the file."""
    return json.loads(json.dumps(cdk_nag_worker._answer_for_response(response)))


def _across(response):
    """*response* after the child wrote it and the parent read it back."""
    return cdk_nag_worker._response_from(_wire(response))


def _counted(results_read: int) -> IngestRecord:
    """A record with a count and nothing noted: what reading a clean report leaves."""
    record = IngestRecord()
    record.results_read = results_read
    return record


def _noted(results_read: int) -> IngestRecord:
    """A record with a count and one repair noted."""
    record = _counted(results_read)
    record.note(
        "rewritten",
        "number_as_text",
        ("pluginReports", 0, "violations", 1, "ruleName"),
    )
    return record


@pytest.mark.parametrize("code", REPORT_CODES)
def test_a_failure_code_survives_the_worker(code):
    response = CdkNagWrapperResponse(
        results={}, failure="the report could not be read", failure_code=code
    )

    read_back = _across(response)

    assert read_back.failure == "the report could not be read"
    assert read_back.failure_code == code
    assert _wire(response)["failure_code"] == code


def test_a_stand_in_response_with_no_code_field_is_answered_with_none():
    """The answer is written for a stand-in that does not carry the field, too."""
    stand_in = SimpleNamespace(failure="x", ingest=None, outdir=None, results={})

    assert cdk_nag_worker._answer_for_response(stand_in)["failure_code"] is None


@pytest.mark.parametrize(
    "value",
    [
        pytest.param("not_a_code", id="a string that is no code"),
        pytest.param("RESULTS_EMPTY", id="the name of a code, not its value"),
        pytest.param(
            ReasonCode.TIMED_OUT, id="a code of this build the wrapper does not give"
        ),
        pytest.param("", id="an empty string"),
        pytest.param(7, id="a number"),
        pytest.param(True, id="a boolean"),
        pytest.param(["results_empty"], id="a list"),
        pytest.param({"code": "results_empty"}, id="an object"),
    ],
)
def test_control_a_value_that_names_no_code_reads_as_none(value):
    answer = {
        "status": "response",
        "failure": "x",
        "failure_code": value,
        "ingest": None,
        "outdir": None,
        "results": {},
    }

    read_back = cdk_nag_worker._response_from(answer)

    assert read_back.failure == "x"
    assert getattr(read_back, "failure_code", None) is None


def test_control_an_answer_with_no_failure_code_reads_as_none():
    """A child of another build sends no such key."""
    answer = {
        "status": "response",
        "failure": "x",
        "ingest": None,
        "outdir": None,
        "results": {},
    }

    read_back = cdk_nag_worker._response_from(answer)

    assert read_back.failure == "x"
    assert getattr(read_back, "failure_code", None) is None


def test_control_a_failure_with_no_code_reads_as_it_did():
    response = CdkNagWrapperResponse(results={}, failure="a pack reported failure")

    read_back = _across(response)

    assert read_back.failure == "a pack reported failure"
    assert getattr(read_back, "failure_code", None) is None


def test_a_record_that_noted_nothing_crosses_with_its_count():
    response = CdkNagWrapperResponse(results={}, failure=None, ingest=_counted(3))

    read_back = _across(response)

    assert read_back.ingest is not None
    assert read_back.ingest.results_read == 3
    assert read_back.ingest.summary() is None


def test_the_answer_for_a_record_that_noted_nothing_is_its_count_alone():
    response = CdkNagWrapperResponse(results={}, failure=None, ingest=_counted(3))

    assert _wire(response)["ingest"] == {"results_read": 3}


def test_a_record_that_held_no_result_is_still_a_record():
    """A template whose report listed nothing made a record too: null is for no record."""
    response = CdkNagWrapperResponse(results={}, failure=None, ingest=_counted(0))

    read_back = _across(response)

    assert _wire(response)["ingest"] == {"results_read": 0}
    assert read_back.ingest is not None
    assert read_back.ingest.results_read == 0


def test_a_result_left_out_of_a_clean_template_is_counted_against_what_it_held():
    """The parent leaves out the one finding its model refuses, and says out of how many.

    Without the count the record the parent starts holds no results read, and the
    sentence takes the left-out count for the total.
    """
    wire = _wire(CdkNagWrapperResponse(results={}, failure=None, ingest=_counted(40)))
    wire["results"] = {"AwsSolutions": [GOOD, BAD, GOOD]}

    read_back = cdk_nag_worker._response_from(wire)

    assert read_back.ingest is not None
    assert read_back.ingest.left_out == 1
    sentence = read_back.ingest.sentence()
    assert sentence is not None and "left out 1 of the 40 results" in sentence, sentence


def test_the_summary_of_a_record_that_noted_nothing_is_still_none():
    """The count is sent from the worker's side; ``summary`` keeps the None it had."""
    record = _counted(3)

    _wire(CdkNagWrapperResponse(results={}, failure=None, ingest=record))

    assert record.summary() is None
    assert record.is_empty


def test_control_a_record_with_a_note_still_crosses_as_it_did():
    record = _noted(3)
    response = CdkNagWrapperResponse(results={}, failure=None, ingest=record)

    read_back = _across(response)

    assert _wire(response)["ingest"] == record.summary()
    assert read_back.ingest is not None
    assert read_back.ingest.summary() == record.summary()
    assert read_back.ingest.results_read == 3


def test_control_a_response_with_no_record_has_none():
    response = CdkNagWrapperResponse(results={}, failure=None)

    assert _wire(response)["ingest"] is None
    assert _across(response).ingest is None
