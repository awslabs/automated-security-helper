# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A validation report that is the problem gives cdk-nag's failure the code the page names.

cdk-nag evaluates a template through CDK's policy validation framework and reads the one
report it writes, ``validation-report.json``, in ``_violations_from_validation_report``.
Of the ways that file can be the problem, the reader said so in a sentence only, so the
scanner filed the template as one no rule was evaluated against and the row said just
that. The failure is now a ``str`` equal to the same sentence that also carries ``code``,
the reason code the results page names for the way the file is the problem:

* nothing at the path: ``results_not_written``;
* a file that holds nothing (no bytes, only white space, or only a byte-order mark) and a
  document that is JSON ``null``: ``results_empty``;
* text that is not JSON, bytes that are not UTF-8, a document nested deeper than the
  decoder reads, a JSON value that is not an object, and a list of plugin reports that is
  not a list: ``results_unreadable``;
* a report that lists no plugin, with no pack's own run showing that it evaluated the
  template: ``results_no_run``.

Four cases keep no code, and are named so the page can say so. A link that points nowhere
is something to look at, not a report the run never wrote. A directory at the path cannot
be read, which says nothing about what it holds; the scanner template gives a link, a FIFO
or a directory at its results path no reason either. A pack that reported failure, and a
requested pack with no entry, are a report that was read: the template's reason stays that
no rule was evaluated against it.

Each case writes the bytes the report holds and reads them through the real reader. The
sentence is asserted as well as the code, so a code never stands in for the text the log
and the row's errors carry, and the mapping of findings stays empty. Only the code a
failure carries is new here: the sentences and the status of a scan are as they were.
"""

from __future__ import annotations

import copy
import json
import pickle
import sys
from pathlib import Path

import pytest

from automated_security_helper.core.exceptions import ReasonCode
from automated_security_helper.utils import cdk_nag_wrapper
from automated_security_helper.utils.cdk_nag_wrapper import (
    _violations_from_validation_report,
)

pytestmark = pytest.mark.unit

#: The file CDK writes its report to, in the directory a test hands the reader.
REPORT_NAME = "validation-report.json"

CONSTRUCT = "ASHCDKNagScanner/--tmp--t--yaml/MyDataBucket"

#: What a file holds when it holds nothing a reader can use.
EMPTY = {
    "no bytes": b"",
    "white space": b"  \n\t \n",
    "a byte-order mark": b"\xef\xbb\xbf",
    "a byte-order mark and white space": b"\xef\xbb\xbf \n",
}

#: Documents that decode to JSON null, which is what a file with nothing to say reads as.
NULL = {
    "null": b"null",
    "null with white space around it": b"  null\n",
}

#: Reports that are not JSON ASH can read, in the ways a failed synth leaves one.
NOT_READABLE = {
    "cut off mid-document": b'{"version": "54.0.0", "pluginReports": [{"pluginName": ',
    "plain text": b"cdk synth: could not write the report\n",
    "an XML document": b'<?xml version="1.0"?><report/>',
    "bytes that are not UTF-8": b'{"version": "\x80"}',
    "nested deeper than the decoder reads": b"[" * 100_000 + b"]" * 100_000,
}

#: Valid JSON that is not an object.
NOT_AN_OBJECT = {
    "an array": b"[]",
    "a number": b"42",
    "a string": b'"AwsSolutions"',
    "false": b"false",
}

#: Reports whose list of plugin reports is something else.
PLUGIN_REPORTS_NOT_A_LIST = {
    "a string": {"pluginReports": "AwsSolutions"},
    "an object": {"pluginReports": {"AwsSolutions": []}},
    "a number": {"pluginReports": 7},
}

#: Reports that list no plugin at all.
NO_PLUGIN = {
    "an empty list": {"version": "54.0.0", "pluginReports": []},
    "no list": {"version": "54.0.0"},
    "a null list": {"version": "54.0.0", "pluginReports": None},
}


def _violation():
    return {
        "ruleName": "AwsSolutions-S1",
        "description": "The S3 Bucket has server access logs disabled.",
        "severity": "error",
        "violatingConstructs": [{"constructPath": CONSTRUCT}],
    }


def _plugin(name="AwsSolutions", conclusion="failure", violations=None):
    return {
        "pluginName": name,
        "conclusion": conclusion,
        "violations": [_violation()] if violations is None else violations,
    }


def _document(*plugin_reports) -> bytes:
    return json.dumps(
        {"version": "54.0.0", "pluginReports": list(plugin_reports)}
    ).encode("utf-8")


def _read(tmp_path: Path, content: bytes | None, **kwargs):
    """The reader's answer for a report file holding *content* (None: no file at all)."""
    path = tmp_path / REPORT_NAME
    if content is not None:
        path.write_bytes(content)
    return _violations_from_validation_report(path, **kwargs)


def _code_of(failure):
    """The code a failure carries, and None for one that carries none."""
    return getattr(failure, "code", None)


def test_a_report_that_was_never_written_gives_results_not_written(tmp_path):
    per_pack, failure = _read(tmp_path, None)

    assert per_pack == {}
    assert failure == (
        f"cdk-nag produced no validation report at {tmp_path / REPORT_NAME}. No rules "
        "were evaluated, so this template was NOT scanned."
    )
    assert _code_of(failure) == ReasonCode.RESULTS_NOT_WRITTEN


@pytest.mark.parametrize("kind", sorted(EMPTY))
def test_a_report_that_holds_nothing_gives_results_empty(kind, tmp_path):
    per_pack, failure = _read(tmp_path, EMPTY[kind])

    assert per_pack == {}
    assert failure is not None and failure.startswith(
        "Could not parse cdk-nag validation report"
    ), failure
    assert _code_of(failure) == ReasonCode.RESULTS_EMPTY


@pytest.mark.parametrize("kind", sorted(NULL))
def test_a_report_that_is_json_null_gives_results_empty(kind, tmp_path):
    per_pack, failure = _read(tmp_path, NULL[kind])

    assert per_pack == {}
    assert failure is not None and "is not a JSON object (got NoneType)" in failure, (
        failure
    )
    assert _code_of(failure) == ReasonCode.RESULTS_EMPTY


@pytest.mark.parametrize("kind", sorted(NOT_READABLE))
def test_a_report_that_is_not_readable_gives_results_unreadable(kind, tmp_path):
    per_pack, failure = _read(tmp_path, NOT_READABLE[kind])

    assert per_pack == {}
    assert failure is not None and failure.startswith(
        "Could not parse cdk-nag validation report"
    ), failure
    assert _code_of(failure) == ReasonCode.RESULTS_UNREADABLE


@pytest.mark.parametrize("kind", sorted(NOT_AN_OBJECT))
def test_a_report_that_is_not_an_object_gives_results_unreadable(kind, tmp_path):
    per_pack, failure = _read(tmp_path, NOT_AN_OBJECT[kind])

    assert per_pack == {}
    assert failure is not None and "is not a JSON object" in failure, failure
    assert _code_of(failure) == ReasonCode.RESULTS_UNREADABLE


@pytest.mark.parametrize("kind", sorted(PLUGIN_REPORTS_NOT_A_LIST))
def test_a_list_of_plugin_reports_that_is_not_a_list_gives_results_unreadable(
    kind, tmp_path
):
    document = json.dumps(PLUGIN_REPORTS_NOT_A_LIST[kind]).encode("utf-8")

    per_pack, failure = _read(tmp_path, document)

    assert per_pack == {}
    assert failure is not None and "not a list" in failure, failure
    assert _code_of(failure) == ReasonCode.RESULTS_UNREADABLE


@pytest.mark.parametrize("kind", sorted(NO_PLUGIN))
def test_a_report_that_lists_no_plugin_gives_results_no_run(kind, tmp_path):
    per_pack, failure = _read(tmp_path, json.dumps(NO_PLUGIN[kind]).encode("utf-8"))

    assert per_pack == {}
    assert failure is not None and "contains no plugin reports" in failure, failure
    assert _code_of(failure) == ReasonCode.RESULTS_NO_RUN


def test_a_failure_survives_a_copy_and_a_pickle_with_its_code(tmp_path):
    _, failure = _read(tmp_path, b"")

    for rebuilt in (copy.copy(failure), copy.deepcopy(failure)):
        assert rebuilt == failure
        assert _code_of(rebuilt) == ReasonCode.RESULTS_EMPTY
    unpickled = pickle.loads(pickle.dumps(failure))  # nosec B301
    assert (unpickled, _code_of(unpickled)) == (failure, ReasonCode.RESULTS_EMPTY)


def test_control_a_report_that_was_read_has_no_failure(tmp_path):
    per_pack, failure = _read(
        tmp_path, _document(_plugin()), expected_plugins=["AwsSolutions"]
    )

    assert failure is None
    assert sorted(per_pack) == ["AwsSolutions"]
    assert len(per_pack["AwsSolutions"]) == 1


def test_control_a_pack_that_reported_failure_keeps_no_code(tmp_path):
    per_pack, failure = _read(
        tmp_path,
        _document(_plugin(conclusion="failure", violations=[])),
        expected_plugins=["AwsSolutions"],
    )

    assert per_pack == {}
    assert failure is not None and "reported failure without evaluating a rule" in (
        failure
    ), failure
    assert _code_of(failure) is None


def test_control_a_requested_pack_with_no_entry_keeps_no_code(tmp_path):
    per_pack, failure = _read(
        tmp_path,
        _document(_plugin()),
        expected_plugins=["AwsSolutions", "HIPAA.Security"],
    )

    assert sorted(per_pack) == ["AwsSolutions"]
    assert (
        failure is not None and "no entry in the report: HIPAA.Security" in failure
    ), failure
    assert _code_of(failure) is None


@pytest.mark.skipif(sys.platform == "win32", reason="a link needs a privilege there")
def test_control_a_link_that_points_nowhere_is_not_a_report_never_written(tmp_path):
    """Something is at the name, so it is not the absence ``results_not_written`` names."""
    (tmp_path / REPORT_NAME).symlink_to(tmp_path / "nowhere")

    per_pack, failure = _violations_from_validation_report(tmp_path / REPORT_NAME)

    assert per_pack == {}
    assert failure is not None and "produced no validation report" in failure, failure
    assert _code_of(failure) is None


def test_control_a_directory_at_the_path_keeps_no_code(tmp_path):
    """The read fails, and a failed read says nothing about what the file holds."""
    (tmp_path / REPORT_NAME).mkdir()

    per_pack, failure = _violations_from_validation_report(tmp_path / REPORT_NAME)

    assert per_pack == {}
    assert failure is not None and failure.startswith(
        "Could not parse cdk-nag validation report"
    ), failure
    assert _code_of(failure) is None


def test_the_wrapper_spells_its_codes_as_the_reason_codes_they_name():
    """``utils`` may not import ``core``, where ``ReasonCode`` is, so the strings are the
    wrapper's own and are held equal to the codes here."""
    assert cdk_nag_wrapper.REPORT_NOT_WRITTEN == ReasonCode.RESULTS_NOT_WRITTEN
    assert cdk_nag_wrapper.REPORT_EMPTY == ReasonCode.RESULTS_EMPTY
    assert cdk_nag_wrapper.REPORT_UNREADABLE == ReasonCode.RESULTS_UNREADABLE
    assert cdk_nag_wrapper.REPORT_NO_RUN == ReasonCode.RESULTS_NO_RUN
    assert cdk_nag_wrapper.REPORT_FAILURE_CODES == {
        ReasonCode.RESULTS_NOT_WRITTEN,
        ReasonCode.RESULTS_EMPTY,
        ReasonCode.RESULTS_UNREADABLE,
        ReasonCode.RESULTS_NO_RUN,
    }
