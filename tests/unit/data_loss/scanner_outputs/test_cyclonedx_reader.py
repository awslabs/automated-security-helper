# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""An SBOM with one part CycloneDX 1.6 does not define keeps every component.

syft is asked for CycloneDX 1.6 and the report model refuses any key outside it, so one
component with a key a newer syft writes, an external reference of a type added after
1.6, or a number where the model wants text refused the whole SBOM and every component
with it. Each of those parts is now repaired where the scanner reads the SBOM, counted
on the scanner's record with the place it was at (field names and list positions, never
a value). A component whose type or name cannot be read still refuses the SBOM, with
words that say so and no value.

The directory scan and the image scan read the SBOM in two places, so every case runs
through both. Assertion 1 is that every other component is read. Assertion 2 is that
the part is reported: the record names its place and the kind of change, or the refusal
says that the SBOM is not CycloneDX ASH can read.
"""

from __future__ import annotations

from typing import Callable

import pytest

from tests.unit.data_loss.scanner_outputs.catalog import LEAVES_A_RESULT_OUT
from tests.unit.data_loss.scanner_outputs.cyclonedx import SBOM_FORMATS
from tests.unit.data_loss.scanner_outputs.documents import (
    DocCase,
    DocFormat,
    check_doc_costs_only_itself,
    check_doc_left_out,
    check_doc_refused_and_named,
    doc_grid,
    run_doc_case,
)

pytestmark = pytest.mark.unit


def _label(fmt: DocFormat) -> str:
    return fmt.label


@pytest.mark.parametrize("fmt", SBOM_FORMATS, ids=_label)
def test_the_start_document_reads_clean(fmt: DocFormat, work: Callable) -> None:
    """The control of every case: the unmutated SBOM keeps its four components and is
    reported as nothing."""
    outcome = fmt.read(fmt.start(), work)

    assert not outcome.refused, outcome.describe()
    assert len(outcome.findings) == 4 == len(set(outcome.findings))
    assert outcome.record is None, outcome.record


@pytest.mark.parametrize(("fmt", "case"), doc_grid(SBOM_FORMATS, {"repaired", "kept"}))
def test_one_bad_part_costs_only_itself(
    fmt: DocFormat, case: DocCase, work: Callable
) -> None:
    check_doc_costs_only_itself(run_doc_case(fmt, case, work))


@pytest.mark.parametrize(("fmt", "case"), doc_grid(SBOM_FORMATS, {"refused"}))
def test_an_sbom_part_ash_reads_through_is_refused_and_says_so(
    fmt: DocFormat, case: DocCase, work: Callable
) -> None:
    check_doc_refused_and_named(run_doc_case(fmt, case, work))


@pytest.mark.parametrize(("fmt", "case"), doc_grid(SBOM_FORMATS, {"left_out"}))
def test_one_unreadable_component_costs_only_itself(
    fmt: DocFormat, case: DocCase, work: Callable
) -> None:
    assert case.id in LEAVES_A_RESULT_OUT
    check_doc_left_out(run_doc_case(fmt, case, work))
