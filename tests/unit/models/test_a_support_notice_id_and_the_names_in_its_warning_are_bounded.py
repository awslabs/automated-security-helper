# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The id of a support notice, and the path ids its combined warning names, are bounded.

Why this exists
---------------
A notice combined from several runs is said in one warning that names its id and the
ids of the upgrade paths the runs were not all offered (``paths.<id>``). In ``ash
merge`` those come from the shards' results files, which can come from any producer, so
a shard with an id of a million characters, or with thousands of path ids the others
lack, made one log line of that size. ``ash merge`` already cuts a value it names from a
results file at 120 characters and lists at most five of them, for the same reason: a
list of a hundred thousand elements made a log line of half a million characters.

An id is a token the support register spells in a few words, so a notice and an upgrade
path refuse an id of more than 120 characters where code builds them, and a results
file read with the context of ``warning_of_dropped_keys`` drops and counts a notice that
holds one, as it drops any notice this version cannot read. The combined warning names
at most five of the path ids the runs were not all offered, and counts the rest.

The tests are the id at the limit and one character over it, for a notice and for an
upgrade path; a results file whose notice holds one that is over, in the notice and in
one of its paths; and the warning for more path ids than it names, for exactly as many
as it names (the boundary), and for one more.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from automated_security_helper.models.asharp_model import (
    AshAggregatedResults,
    combined_support_notices,
)
from tests.unit.models._support_notice_helpers import (
    CPU_ID,
    DOCS_PAGE,
    cpu_notice,
    results_file_with_notices,
    said_about,
    sandbox_notice,
    upgrade_path,
)
from tests.utils.support_notice_plants import DOCS_URL_PAGE

pytestmark = pytest.mark.unit

#: The longest id a notice or an upgrade path has, in characters.
ID_LIMIT = 120

#: How many upgrade-path ids the combined warning names before it counts the rest.
PATHS_NAMED = 5

#: The other text fields of an upgrade path, fixed, so the id is the only field that
#: holds the value under test: the helper copies an id into these two otherwise.
OTHER_FIELDS = {
    "docs": f"{DOCS_PAGE}#probe",
    "docs_url": f"{DOCS_URL_PAGE}#probe",
}

LABELS = ["shard 1", "shard 2"]


def _dropped(capture) -> list[str]:
    """What ASH said of a read that dropped something, one string each."""
    return [
        record.getMessage()
        for record in capture.records
        if "Dropped" in record.getMessage()
    ]


def _two_runs_the_first_offered_these_paths(count: int):
    """The runs of one notice, the first offered ``count`` upgrade paths and the second
    none, so the combined record leaves out every one of them."""
    paths = [
        upgrade_path(f"path-{number:03d}", "other-host", "Run it elsewhere.")
        for number in range(count)
    ]
    return [[cpu_notice(paths=paths)], [cpu_notice(paths=[])]]


def test_control_a_notice_id_at_the_limit_is_accepted():
    assert cpu_notice(id="a" * ID_LIMIT).id == "a" * ID_LIMIT


def test_control_an_upgrade_path_id_at_the_limit_is_accepted():
    path = upgrade_path("a" * ID_LIMIT, "same-os", "One sentence.", **OTHER_FIELDS)

    assert path.id == "a" * ID_LIMIT


def test_a_notice_id_over_the_limit_is_refused_and_not_quoted():
    value = "a" * (ID_LIMIT + 1)

    with pytest.raises(ValidationError) as refused:
        cpu_notice(id=value)

    assert [entry["loc"] for entry in refused.value.errors()] == [("id",)]
    assert f"{ID_LIMIT} characters" in str(refused.value)
    assert value not in str(refused.value)


def test_an_upgrade_path_id_over_the_limit_is_refused_and_not_quoted():
    value = "a" * (ID_LIMIT + 1)

    with pytest.raises(ValidationError) as refused:
        upgrade_path(value, "same-os", "One sentence.", **OTHER_FIELDS)

    assert [entry["loc"] for entry in refused.value.errors()] == [("id",)]
    assert f"{ID_LIMIT} characters" in str(refused.value)
    assert value not in str(refused.value)


def test_a_results_file_notice_with_a_long_id_is_dropped(tmp_path, capture):
    record = {**cpu_notice().model_dump(mode="json"), "id": "a" * (ID_LIMIT + 1)}
    path = results_file_with_notices(
        tmp_path, record, sandbox_notice().model_dump(mode="json")
    )

    loaded = AshAggregatedResults.load_model(path)

    assert loaded is not None
    # RED at the base: the notice was kept, id and all.
    assert loaded.metadata.support_notices == [sandbox_notice()]
    dropped = _dropped(capture)
    assert len(dropped) == 1, dropped
    assert "Dropped 1 support notice" in dropped[0], dropped[0]
    assert "aaaa" not in dropped[0], dropped[0]


def test_a_results_file_notice_whose_path_has_a_long_id_is_dropped(tmp_path, capture):
    record = cpu_notice().model_dump(mode="json")
    record["paths"][0]["id"] = "a" * (ID_LIMIT + 1)
    path = results_file_with_notices(
        tmp_path, record, sandbox_notice().model_dump(mode="json")
    )

    loaded = AshAggregatedResults.load_model(path)

    assert loaded is not None
    assert loaded.metadata.support_notices == [sandbox_notice()]
    dropped = _dropped(capture)
    assert len(dropped) == 1, dropped
    assert "Dropped 1 support notice" in dropped[0], dropped[0]


def test_a_combined_warning_names_a_few_paths_and_counts_the_rest(capture):
    runs = _two_runs_the_first_offered_these_paths(40)

    combined_support_notices(runs, labels=LABELS)

    expected = (
        f"Support notice '{CPU_ID}' was recorded by shard 1 and shard 2, and they did "
        "not read it alike. The combined record leaves out paths.path-000, "
        "paths.path-001, paths.path-002, paths.path-003, paths.path-004, and 35 more "
        "paths, so it holds only what every one of them recorded."
    )
    assert said_about(capture, CPU_ID) == [expected]


def test_a_combined_warning_counts_the_paths_beside_what_else_it_names(capture):
    paths = [
        upgrade_path(f"path-{number:03d}", "other-host", "Run it elsewhere.")
        for number in range(PATHS_NAMED + 3)
    ]
    near = cpu_notice(found="avx2 is missing.", paths=paths)
    far = cpu_notice(found="avx is missing.", paths=[])

    combined_support_notices([[near], [far]], labels=LABELS)

    said = said_about(capture, CPU_ID)
    assert len(said) == 1, said
    assert "leaves out found, paths.path-000," in said[0], said[0]
    assert said[0].count("paths.") == PATHS_NAMED, said[0]
    assert "and 3 more paths," in said[0], said[0]


def test_control_a_combined_warning_names_every_path_when_there_are_few(capture):
    runs = _two_runs_the_first_offered_these_paths(PATHS_NAMED)

    combined_support_notices(runs, labels=LABELS)

    said = said_about(capture, CPU_ID)
    assert len(said) == 1, said
    assert said[0].count("paths.") == PATHS_NAMED, said[0]
    assert "more path" not in said[0], said[0]


def test_a_combined_warning_counts_one_path_over_what_it_names(capture):
    runs = _two_runs_the_first_offered_these_paths(PATHS_NAMED + 1)

    combined_support_notices(runs, labels=LABELS)

    said = said_about(capture, CPU_ID)
    assert len(said) == 1, said
    assert said[0].count("paths.") == PATHS_NAMED, said[0]
    assert "and 1 more path, so it holds only what every one" in said[0], said[0]
