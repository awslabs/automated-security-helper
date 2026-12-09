# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A support notice is sent off the host in one shape, however it was made.

Why this exists
---------------
The CloudWatch Logs and S3 reporters send ``metadata_only()``, and ``to_simple_dict()``
carries the same block. Both dump the fields of the metadata that were set, nested
models included. A notice that code built with its defaults left out (no ``polyfill``,
no ``found``, no ``facts``, no ``paths``) lost those keys in the send, while the same
notice read back from a results file, whose every key was set, kept them as null and
empty. So what a reader of the send got depended on how the run's notice was built, and
a reporter's snapshot locked in whatever shape its fixture happened to build.
``validation_summary`` had the same defect and has a special case; the notices are
dumped whole now, the shape a results file gives them.

The tests send the same notices twice, once built in code and once read back from the
file the run saved, and hold the two to one dump. The control is a run that recorded
none, which sends no key, as it did before.
"""

from __future__ import annotations

import pytest

from automated_security_helper.models.asharp_model import (
    AshAggregatedResults,
    SupportNotice,
)
from tests.unit.models._support_notice_helpers import (
    DOCS_PAGE,
    cpu_notice,
    polyfill_notice,
)

pytestmark = pytest.mark.unit

NOTICE_KEYS = list(SupportNotice.model_fields)
SENDS = ["metadata_only", "to_simple_dict"]

#: The register's row for a processor below even polars' compatibility runtime. The
#: notice built with only what it needs has an id of its own: a run records one notice
#: for each id, so it must not carry the id of the processor notice built beside it.
BARE_ID = "host.cpu.below-polars-compat"


def _bare_notice() -> SupportNotice:
    """A notice built with only the fields it needs: the others are left unset."""
    return SupportNotice(
        id=BARE_ID,
        scope="ash",
        dimension="cpu",
        level="degraded",
        behavior="continues",
        message="One sentence.",
        raised="start",
        docs=f"{DOCS_PAGE}#host-cpu-below-polars-compat",
    )


def _metadata_sent(results: AshAggregatedResults, how: str) -> dict:
    """The metadata block a send carries: the reporters' ``metadata_only()``, or the
    ``metadata`` of ``to_simple_dict()``."""
    if how == "metadata_only":
        return results.metadata_only()
    return results.to_simple_dict()["metadata"]


def _a_run_that_recorded_notices(tmp_path):
    """What the run sends as the code built it, and the same run as a later reader loads
    it from the saved file.

    The sends are read before the run is saved: ``save_model`` works on the model in
    place, so a send read after it would be the run as the save left it.
    """
    results = AshAggregatedResults()
    notices = [_bare_notice(), cpu_notice(), polyfill_notice()]
    assert len({notice.id for notice in notices}) == len(notices)
    results.metadata.support_notices = notices
    built = {how: _metadata_sent(results, how)["support_notices"] for how in SENDS}
    results.save_model(tmp_path)
    loaded = AshAggregatedResults.load_model(tmp_path / "ash_aggregated_results.json")
    assert loaded is not None
    return built, loaded


@pytest.mark.parametrize("how", SENDS)
def test_a_notice_built_in_code_is_sent_as_the_notice_read_back_from_a_file(
    tmp_path, how
):
    built, loaded = _a_run_that_recorded_notices(tmp_path)

    read_back = _metadata_sent(loaded, how)["support_notices"]

    assert built[how] == read_back


@pytest.mark.parametrize("how", SENDS)
def test_every_notice_is_sent_with_every_key_of_a_notice(tmp_path, how):
    built, _ = _a_run_that_recorded_notices(tmp_path)

    assert [list(notice) for notice in built[how]] == [NOTICE_KEYS] * 3


def test_the_fields_a_notice_was_built_without_are_sent_empty(tmp_path):
    built, _ = _a_run_that_recorded_notices(tmp_path)

    bare = built["metadata_only"][0]

    sent = {key: bare.get(key, "<missing>") for key in NOTICE_KEYS}
    assert sent["polyfill"] is None, sent
    assert sent["found"] is None, sent
    assert sent["facts"] == {}, sent
    assert sent["paths"] == [], sent


@pytest.mark.parametrize("how", SENDS)
def test_control_a_run_that_recorded_no_notice_sends_no_key(how):
    results = AshAggregatedResults()
    assert results.metadata.support_notices is None

    assert "support_notices" not in _metadata_sent(results, how)


@pytest.mark.parametrize("how", SENDS)
def test_control_a_run_that_recorded_an_empty_list_sends_no_key(how):
    results = AshAggregatedResults()
    results.metadata.support_notices = []

    assert "support_notices" not in _metadata_sent(results, how)
