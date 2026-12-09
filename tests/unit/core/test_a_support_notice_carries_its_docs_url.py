# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A support notice carries the address of its documentation beside the register's key.

Why this exists
---------------
A notice's ``docs`` is the support register's reference to a section of its
documentation: a page and an anchor, relative to the documentation content root
(``how-to/supported-configurations.md#host-cpu-below-polars-runtime``). The model, the
register-binding test and the reports all read it as that key, so it is part of what a
results file means, and it is no link for a reader of the YAML or JSON results (a CI
dashboard, an MCP client, a person with the file), who cannot follow a repository path.

So the run that builds a notice writes ``docs_url`` beside ``docs``, on the notice and
on each of its upgrade paths: the address of the same section on the documentation
site, built by the function that builds the ``Details:`` line of the CLI text.
``docs`` is left as it was. The reports keep building their link from ``docs``, which
tests/unit/reporters/test_a_stored_docs_url_is_never_followed_by_a_report.py holds.

The tests raise every row the register can record through a sink of its own and read
what the sink records, then read the results file the engine's writer produces. The
address is spelled out here from the register's page, and not taken from the function
that builds it, so a notice is held to the page the register names.
"""

from __future__ import annotations

import json

import pytest

from automated_security_helper.base.support_register import REGISTER, Notify
from automated_security_helper.core.constants import ASH_DOCS_URL
from automated_security_helper.core.support_notices import (
    SupportNoticeSink,
    render_cli,
)
from automated_security_helper.models.asharp_model import AshAggregatedResults
from tests.utils.planted_child_host import Recorder, planted_evaluation

pytestmark = pytest.mark.unit

CPU = "host.cpu.below-polars-runtime"


def _address_of(docs: str) -> str:
    """The address of the section a register reference names, on the docs site.

    ``how-to/supported-configurations.md#host-cpu`` is the section ``host-cpu`` of the
    page the site serves at ``<site>/how-to/supported-configurations/``.
    It is not taken from ``core.support_notices.docs_url``, so a notice is held to the
    page the register names and not to the function that builds the address.
    """
    page, _, anchor = docs.partition("#")
    site_page = page.removesuffix(".md")
    return f"{ASH_DOCS_URL}/{site_page}/#{anchor}"


def _key_after(record: dict, key: str) -> str:
    """The key that follows ``key`` in ``record``, as it was written."""
    keys = list(record)
    return keys[keys.index(key) + 1]


def _rows_the_results_record():
    """The rows a run can raise whose notice goes into the results."""
    raised = [row for row in REGISTER.rows if row.notify is not Notify.MATRIX]
    return [row for row in raised if row.results]


def _recorded(row):
    """The notice a sink records for ``row`` raised with the paths it declares."""
    evaluation = planted_evaluation(
        row, paths=[REGISTER.path(path_id) for path_id in row.paths]
    )
    sink = SupportNoticeSink(emitter=Recorder())
    sink.raise_notices([evaluation], raised=row.notify.value)
    (record,) = sink.records()
    return record


def test_every_notice_the_register_raises_carries_the_address_of_its_section():
    rows = _rows_the_results_record()
    assert len(rows) > 10

    for row in rows:
        record = _recorded(row)

        assert record.docs == row.docs, row.id
        assert record.docs_url == _address_of(row.docs), row.id
        # The CLI prints the same address for the row. The evaluation has no paths,
        # so the text holds no command, which this check does not read.
        printed = render_cli(planted_evaluation(row)).splitlines()
        assert f"  Details: {record.docs_url}" in printed, row.id


def test_every_upgrade_path_a_notice_offers_carries_the_address_of_its_section():
    checked = 0

    for row in _rows_the_results_record():
        record = _recorded(row)

        assert [path.id for path in record.paths] == list(row.paths), row.id
        for path in record.paths:
            assert path.docs_url == _address_of(path.docs), (row.id, path.id)
            checked += 1

    assert checked > 5


def test_the_saved_results_hold_the_address_next_to_docs(tmp_path):
    record = _recorded(REGISTER.row(CPU))
    results = AshAggregatedResults()
    results.metadata.support_notices = [record]

    results.save_model(tmp_path)

    saved = json.loads(
        (tmp_path / "ash_aggregated_results.json").read_text(encoding="utf-8")
    )
    (notice,) = saved["metadata"]["support_notices"]
    assert notice["docs_url"] == _address_of(notice["docs"])
    assert _key_after(notice, "docs") == "docs_url"
    assert notice["paths"]
    for path in notice["paths"]:
        assert path["docs_url"] == _address_of(path["docs"])
        assert _key_after(path, "docs") == "docs_url"
