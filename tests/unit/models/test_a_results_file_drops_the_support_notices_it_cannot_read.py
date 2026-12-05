# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A results file that holds a support notice another ASH version wrote still loads.

Why this exists
---------------
``metadata.support_notices`` is a declared field of the results, so each notice is
checked every time a results file is read: its fact names against the closed list of
the support register, its level, behavior and moment against their closed words, its
path kinds, and its text against the guard for a path on the machine that wrote it. A
later ASH that adds a fact to the register, or a word to a notice, writes a notice this
version cannot check, and a later one that retires a word does the same to the files
of this one. Read strictly, one such notice failed the whole file: ``ash report``,
``--existing-results``, the MCP readers and ``ash merge`` (as a shard that could not
be read) lost every finding in it because of one advisory record. The model promises
tolerance for a key it does not know, and for nothing else.

So a notice is strict where code builds it and tolerant where a results file is read.
A read that passes the validation context of ``warning_of_dropped_keys``, as ``ash
report``, ``ash merge``, ``--use-existing``, ``ash inspect`` and the MCP tools do (the
test named test_results_file_reads_pass_the_tolerant_context lists every read and how it
reads), drops what this version cannot read and counts it in that warning: a fact whose
name the register does not declare goes alone, and a notice with anything else this
version cannot accept goes whole. The warning gives counts and never an id, a fact name
or a value, which come from the file.

The tests are in four groups. A file that holds each kind of notice this version cannot
read, beside one it can, loads and keeps the one it can (the must-flag side). A file
whose notices all read, and a notice built in code or validated with no reading
context, are as they were (the must-not-flag side, so a reader that dropped everything
would fail). The warning counts, and says nothing of what it dropped. And a file that
has nothing left records no notice, as a run on a supported configuration does.
"""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from automated_security_helper.models.asharp_model import (
    AshAggregatedResults,
    ReportMetadata,
    SupportNotice,
    warning_of_dropped_keys,
)
from tests.unit.models._support_notice_helpers import (
    cpu_notice,
    polyfill_notice,
    results_file_with_notices,
    sandbox_notice,
)

pytestmark = pytest.mark.unit

#: A fact a later ASH could add to the register, which this version does not declare,
#: and a word a later ASH could add for the moment a notice is raised.
UNKNOWN_FACT = "kernel_lockdown"
UNKNOWN_TOKEN = "integrity-mode"
UNKNOWN_MOMENT = "after-the-scan"

A_PATH_IN_A_SENTENCE = "Python runs at /home/alice/.venv/bin/python."


def _record(**changes: Any) -> dict[str, Any]:
    """The processor notice as a results file holds it, with ``changes`` applied."""
    return {**cpu_notice().model_dump(mode="json"), **changes}


def _record_with_a_path(**changes: Any) -> dict[str, Any]:
    """The processor notice with ``changes`` applied to its first upgrade path."""
    record = _record()
    record["paths"] = [{**record["paths"][0], **changes}, *record["paths"][1:]]
    return record


def _record_without(key: str) -> dict[str, Any]:
    return {name: value for name, value in _record().items() if name != key}


#: Each way a notice can be one this version cannot accept, as a results file holds it.
UNREADABLE = {
    "a moment this version does not know": _record(raised=UNKNOWN_MOMENT),
    "a level this version does not know": _record(level="deprecated"),
    "a behavior this version does not know": _record(behavior="retries"),
    "a path kind this version does not know": _record_with_a_path(kind="satellite"),
    "a path group that does not fit its kind": _record_with_a_path(group="elsewhere"),
    "a notice with a key left out": _record_without("scope"),
    "a text that holds a local path": _record(message=A_PATH_IN_A_SENTENCE),
    "a fact token that holds a local path": _record(facts={"arch": "~/.venv"}),
    "a record that is no notice": 7,
}


def _dropped(capture) -> list[str]:
    """What ASH said of a read that dropped something, one string each."""
    return [
        record.getMessage()
        for record in capture.records
        if "Dropped" in record.getMessage()
    ]


@pytest.mark.parametrize("unreadable", UNREADABLE.values(), ids=list(UNREADABLE))
def test_a_notice_this_version_cannot_read_is_dropped_and_the_file_still_loads(
    tmp_path, capture, unreadable
):
    path = results_file_with_notices(
        tmp_path, unreadable, sandbox_notice().model_dump(mode="json")
    )

    loaded = AshAggregatedResults.load_model(path)

    assert loaded is not None
    assert loaded.metadata.support_notices == [sandbox_notice()]
    dropped = _dropped(capture)
    assert len(dropped) == 1, dropped
    assert "Dropped 1 support notice that this version" in dropped[0], dropped[0]
    assert str(path) in dropped[0], dropped[0]


@pytest.mark.parametrize("unreadable", UNREADABLE.values(), ids=list(UNREADABLE))
def test_a_json_read_drops_a_notice_as_a_read_of_a_parsed_file_does(
    tmp_path, capture, unreadable
):
    """``ash merge`` and ``ash report`` hand the text to ``model_validate_json``."""
    path = results_file_with_notices(
        tmp_path, unreadable, sandbox_notice().model_dump(mode="json")
    )

    with warning_of_dropped_keys(path) as context:
        loaded = AshAggregatedResults.model_validate_json(
            path.read_text(encoding="utf-8"), context=context
        )

    assert loaded.metadata.support_notices == [sandbox_notice()]
    assert len(_dropped(capture)) == 1


def test_a_fact_the_register_does_not_declare_is_dropped_and_its_notice_stays(
    tmp_path, capture
):
    record = _record(facts={**cpu_notice().facts, UNKNOWN_FACT: UNKNOWN_TOKEN})
    path = results_file_with_notices(
        tmp_path, record, sandbox_notice().model_dump(mode="json")
    )

    loaded = AshAggregatedResults.load_model(path)

    assert loaded is not None
    # The notice keeps every fact this version can name, and the fact it cannot is not
    # carried on into anything written from what was read.
    assert loaded.metadata.support_notices == [cpu_notice(), sandbox_notice()]
    assert UNKNOWN_FACT not in loaded.model_dump_json()
    dropped = _dropped(capture)
    assert len(dropped) == 1, dropped
    assert "Dropped 1 fact of a support notice that" in dropped[0], dropped[0]


def test_a_json_read_drops_a_fact_as_a_read_of_a_parsed_file_does(tmp_path, capture):
    record = _record(facts={**cpu_notice().facts, UNKNOWN_FACT: UNKNOWN_TOKEN})
    path = results_file_with_notices(tmp_path, record)

    with warning_of_dropped_keys(path) as context:
        loaded = AshAggregatedResults.model_validate_json(
            path.read_text(encoding="utf-8"), context=context
        )

    assert loaded.metadata.support_notices == [cpu_notice()]
    assert "Dropped 1 fact" in _dropped(capture)[0]


def test_the_warning_counts_what_it_dropped_and_a_dropped_notices_facts_once(
    tmp_path, capture
):
    two_unknown_facts = {
        **cpu_notice().facts,
        UNKNOWN_FACT: UNKNOWN_TOKEN,
        "another_future_fact": UNKNOWN_TOKEN,
    }
    path = results_file_with_notices(
        tmp_path,
        _record(raised=UNKNOWN_MOMENT),
        _record(level="deprecated", facts=two_unknown_facts),
        _record(facts={**cpu_notice().facts, UNKNOWN_FACT: UNKNOWN_TOKEN}),
        sandbox_notice().model_dump(mode="json"),
    )

    loaded = AshAggregatedResults.load_model(path)

    assert loaded is not None
    assert loaded.metadata.support_notices == [cpu_notice(), sandbox_notice()]
    dropped = _dropped(capture)
    assert len(dropped) == 1, dropped
    # Two notices went whole, and the two unknown facts of the second went with it, so
    # the one fact counted is the third notice's.
    expected = (
        "Dropped 2 support notices that this version of ASH cannot read and 1 fact "
        "of a support notice that this version of ASH does not declare"
    )
    assert expected in dropped[0], dropped[0]


def test_the_warning_names_nothing_it_dropped(tmp_path, capture):
    path = results_file_with_notices(
        tmp_path,
        _record(id="host.future.row", raised=UNKNOWN_MOMENT),
        _record(facts={**cpu_notice().facts, UNKNOWN_FACT: UNKNOWN_TOKEN}),
    )

    AshAggregatedResults.load_model(path)

    dropped = _dropped(capture)
    assert len(dropped) == 1, dropped
    for text in ("host.future.row", UNKNOWN_MOMENT, UNKNOWN_FACT, UNKNOWN_TOKEN):
        assert text not in dropped[0], dropped[0]


def test_a_read_that_passes_the_context_drops_what_it_cannot_read(capture):
    records = [
        _record(raised=UNKNOWN_MOMENT),
        polyfill_notice().model_dump(mode="json"),
    ]

    with warning_of_dropped_keys("results.json") as context:
        metadata = ReportMetadata.model_validate(
            {"support_notices": records}, context=context
        )

    assert metadata.support_notices == [polyfill_notice()]
    dropped = _dropped(capture)
    assert len(dropped) == 1, dropped
    assert "results.json" in dropped[0], dropped[0]


def test_a_file_whose_every_notice_is_dropped_records_none(tmp_path):
    path = results_file_with_notices(tmp_path, _record(raised=UNKNOWN_MOMENT))

    loaded = AshAggregatedResults.load_model(path)

    assert loaded is not None
    assert loaded.metadata.support_notices is None
    # As a run on a supported configuration writes: no key, and not a null either.
    assert "support_notices" not in loaded.model_dump(mode="json")["metadata"]


def test_control_a_file_whose_notices_all_read_loads_whole_and_says_nothing(
    tmp_path, capture
):
    notices = [cpu_notice(), sandbox_notice(), polyfill_notice()]
    path = results_file_with_notices(
        tmp_path, *[notice.model_dump(mode="json") for notice in notices]
    )

    loaded = AshAggregatedResults.load_model(path)

    assert loaded is not None
    assert loaded.metadata.support_notices == notices
    assert _dropped(capture) == []


def test_control_a_file_with_an_empty_list_of_notices_loads_and_says_nothing(
    tmp_path, capture
):
    path = results_file_with_notices(tmp_path)

    loaded = AshAggregatedResults.load_model(path)

    assert loaded is not None
    assert not loaded.metadata.support_notices
    assert _dropped(capture) == []


def test_control_a_support_notices_value_that_is_no_list_is_still_refused(tmp_path):
    """The shape of the field is the contract; only a notice in the list is dropped."""
    path = results_file_with_notices(tmp_path)
    text = path.read_text(encoding="utf-8")
    assert '"support_notices": []' in text
    path.write_text(
        text.replace('"support_notices": []', '"support_notices": "unsupported"'),
        encoding="utf-8",
    )

    with pytest.raises(ValidationError):
        AshAggregatedResults.load_model(path)


@pytest.mark.parametrize("unreadable", UNREADABLE.values(), ids=list(UNREADABLE))
def test_control_a_notice_validated_with_no_reading_context_is_still_refused(
    unreadable,
):
    with pytest.raises(ValidationError):
        SupportNotice.model_validate(unreadable)
    with pytest.raises(ValidationError):
        ReportMetadata.model_validate({"support_notices": [unreadable]})
    # A context that does not ask to count what is dropped does not drop it either.
    with pytest.raises(ValidationError):
        ReportMetadata.model_validate(
            {"support_notices": [unreadable]}, context={"unrelated": 1}
        )


def test_control_a_notice_built_in_code_with_an_unknown_fact_still_raises():
    with pytest.raises(ValidationError) as refused:
        cpu_notice(facts={**cpu_notice().facts, UNKNOWN_FACT: UNKNOWN_TOKEN})

    # The refusal names the field and quotes nothing it was given.
    assert "facts" in str(refused.value)
    assert UNKNOWN_FACT not in str(refused.value)
    assert UNKNOWN_TOKEN not in str(refused.value)


def test_control_a_notice_built_in_code_with_an_unknown_moment_still_raises():
    with pytest.raises(ValidationError) as refused:
        cpu_notice(raised=UNKNOWN_MOMENT)

    assert "raised" in str(refused.value)
