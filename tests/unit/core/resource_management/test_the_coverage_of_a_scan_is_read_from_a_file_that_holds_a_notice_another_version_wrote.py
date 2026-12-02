# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The coverage of a scan is read from a results file that holds a notice another ASH
version wrote.

Why these tests exist
---------------------
The MCP scan registry and the progress view of a finished scan assess whether the scan
covered what it set out to, and for that they build the results model from the parsed
file (``load_aggregated_results_model``, ``_results_model_of``). They built it by calling
the model with the file's mapping, ``AshAggregatedResults(**raw)``, which validates with
no context. A search for the validation calls (``from_json``, ``model_validate``,
``model_validate_json``) does not find that spelling, so the read stayed strict when the
others were made tolerant: one support notice that this version of ASH cannot read made
the file "not loadable as results": the registry closed a scan whose file parses as
FAILED ("its coverage cannot be assessed"), and the progress view answered
``coverage_complete: None``.

The model is now built through ``model_validate`` with the context of
``warning_of_dropped_keys``, as ``get_scan_results`` builds it, so a notice this version
cannot read is dropped and counted and the coverage of the scan is assessed.

Each test states the assertion that fails at the base. The controls hold both before and
after: a file whose notices all read says nothing of a drop, and a ``support_notices``
value that is no list is still not a loadable file.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from automated_security_helper.core.resource_management.scan_tracking import (
    get_scan_progress_info,
    load_aggregated_results_model,
)
from tests.unit.models._support_notice_helpers import cpu_notice, sandbox_notice

pytestmark = pytest.mark.unit

#: A moment a later ASH could add for when a notice is raised.
UNKNOWN_MOMENT = "after-the-scan"

DROPPED = "Dropped 1 support notice that this version of ASH cannot read"


def _unreadable() -> dict[str, Any]:
    """The processor notice, raised at a moment this version does not know."""
    return {**cpu_notice().model_dump(mode="json"), "raised": UNKNOWN_MOMENT}


def _readable() -> dict[str, Any]:
    return sandbox_notice().model_dump(mode="json")


def _output_dir(tmp_path: Path, name: str, notices: Any) -> Path:
    """An output directory whose results file holds two scanners and ``notices``."""
    output = tmp_path / name
    output.mkdir()
    document = {
        "scanner_results": {
            "bandit": {"status": "PASSED"},
            "semgrep": {"status": "FAILED"},
        },
        "metadata": {"support_notices": notices},
    }
    (output / "ash_aggregated_results.json").write_text(
        json.dumps(document), encoding="utf-8"
    )
    return output


def _dropped(capture) -> list[str]:
    """What ASH said of a read that dropped a support notice, one string each."""
    return [
        record.getMessage()
        for record in capture.records
        if "support notice" in record.getMessage()
    ]


def test_the_results_model_is_built_from_a_file_that_holds_a_notice_it_cannot_read(
    tmp_path, capture
):
    output = _output_dir(tmp_path, "out", [_unreadable(), _readable()])

    model = load_aggregated_results_model(output)

    # Red at the base: None, which the registry reads as results it cannot assess.
    assert model is not None
    assert model.metadata.support_notices == [sandbox_notice()]
    dropped = _dropped(capture)
    assert len(dropped) == 1, dropped
    assert DROPPED in dropped[0], dropped[0]
    assert str(output / "ash_aggregated_results.json") in dropped[0], dropped[0]


def test_the_progress_of_a_finished_scan_assesses_the_coverage_of_such_a_file(
    tmp_path, capture
):
    clean = _output_dir(tmp_path, "clean", [_readable()])
    held = _output_dir(tmp_path, "held", [_unreadable(), _readable()])
    expected = get_scan_progress_info(clean)["coverage_complete"]
    assert expected is not None, "the coverage of the control file was not assessed"

    info = get_scan_progress_info(held)

    assert info["status"] == "completed", info
    # Red at the base: None, because the model of the file could not be built.
    assert info["coverage_complete"] == expected, info
    assert len(_dropped(capture)) == 1, _dropped(capture)


def test_control_a_file_whose_notices_all_read_is_built_and_says_nothing(
    tmp_path, capture
):
    notices = [cpu_notice().model_dump(mode="json"), _readable()]
    output = _output_dir(tmp_path, "out", notices)

    model = load_aggregated_results_model(output)

    assert model is not None
    assert model.metadata.support_notices == [cpu_notice(), sandbox_notice()]
    assert _dropped(capture) == []


def test_control_a_support_notices_value_that_is_no_list_is_still_not_loadable(
    tmp_path,
):
    """The shape of the field is the contract; only a notice in the list is dropped."""
    output = _output_dir(tmp_path, "out", "unsupported")

    assert load_aggregated_results_model(output) is None
