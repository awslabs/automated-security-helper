# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A results file the tool never wrote is refused as the template refuses it.

``_refuse_a_results_file_the_tool_never_wrote`` is what an overriding scanner calls
when its tool ended without writing the file. It raises ``results_not_written`` when
nothing is at the results path. The template gives the same reason for the same event
(``_scan_failure_reason``), under the same test: nothing at the path, where a link
left there is something to look at.
"""

from __future__ import annotations

import pytest

from automated_security_helper.core.exceptions import (
    FailureReason,
    ReasonCode,
    ScannerError,
    reason_of,
)
from tests.unit.base.scanner_support import build_scanner

pytestmark = pytest.mark.unit


def _path_of(shape: str, tmp_path):
    """A results path that holds nothing, a file, or a link that leads nowhere."""
    path = tmp_path / "results.sarif"
    if shape == "file":
        path.write_text("{}", encoding="utf-8")
    elif shape == "dangling-link":
        try:
            path.symlink_to(tmp_path / "nowhere")
        except (OSError, NotImplementedError) as error:
            pytest.skip(f"the platform cannot make a link: {error}")
    return path


@pytest.mark.parametrize("shape", ["absent", "file", "dangling-link"])
def test_the_helper_refuses_where_the_template_says_the_file_is_absent(
    plugin_context, tmp_path, shape
):
    scanner = build_scanner(plugin_context)
    path = _path_of(shape, tmp_path)
    template_says_absent = scanner._scan_failure_reason(
        FileNotFoundError(2, "No such file"), path, True
    ) == FailureReason(ReasonCode.RESULTS_NOT_WRITTEN)

    try:
        scanner._refuse_a_results_file_the_tool_never_wrote(path)
    except ScannerError as refusal:
        refused = refusal
    else:
        refused = None

    assert (refused is not None) is template_says_absent
    assert template_says_absent is (shape == "absent")


def test_the_refusal_of_an_absent_file_carries_the_reason_and_names_the_scanner(
    plugin_context, tmp_path
):
    scanner = build_scanner(plugin_context)

    with pytest.raises(ScannerError) as raised:
        scanner._refuse_a_results_file_the_tool_never_wrote(tmp_path / "absent.sarif")

    assert reason_of(raised.value) == FailureReason(ReasonCode.RESULTS_NOT_WRITTEN)
    assert str(raised.value) == (
        "stub's tool ended without writing its results file, so there is nothing "
        "to grade"
    )
    assert "absent.sarif" not in str(raised.value)
