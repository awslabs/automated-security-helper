# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The flatten takes each share of a scanner's suppressed findings once.

A scanner can hold suppressed findings in two places: SARIF results the unified
metrics name for it, and the suppressed count a dict result recorded on its
per-target report. ``to_flat_vulnerabilities`` reads a row's count from the metrics
as the sum of the two. The SARIF share comes from one walk for every name
(``sarif_counts_by_scanner``) and the dict share from ``dict_result_counts``, which
finds the reports by the spelling it is given. ``extract_sarif_counts_for_scanner``
answers the same sum for one name.

A row whose flattened count already equals the metrics' count hides a dict share
that was dropped behind ``max``, and the second loop sets a row from the metrics
alone. These cases make both shares nonzero and put the metrics' count above the
flattened one, and they file the reports under spellings that differ from the name
asked for, so a share left out, counted twice or read under the wrong spelling
changes the row. They pin behavior the flatten has today.
"""

from __future__ import annotations

import pytest

from automated_security_helper.core.scanner_statistics_calculator import (
    ScannerStatisticsCalculator,
)
from automated_security_helper.models.asharp_model import (
    AshAggregatedResults,
    ScannerTargetStatusInfo,
)
from automated_security_helper.schemas.sarif_schema_model import PropertyBag, Result
from tests.unit.models._suppressed_count_helpers import (
    build_model,
    dict_report,
    suppressed_result,
)

pytestmark = pytest.mark.unit

#: The spellings a scanner's name is asked for and filed under.
SPELLINGS = ["bandit", "Bandit", "BANDIT"]


def _tagged(scanner: str, rule: str) -> Result:
    """A suppressed result the metrics name by its tag alone.

    The flatten names it for the run's tool: a tag stands in for the scanner name
    only when the run's tool is the aggregate name, which these runs' tool is not.
    """
    result = suppressed_result(scanner, rule)
    result.properties = PropertyBag(tags=[scanner])
    return result


def _with_both_shares(row: str) -> AshAggregatedResults:
    """A bandit row whose suppressed findings sit in the SARIF and in a dict result.

    Two suppressed SARIF results (one named by ``scanner_name``, one by its tag
    alone) and a dict report of three, filed under *row*. The metrics give the row
    2 + 3 = 5. The flatten names only the first SARIF result for the scanner, so
    its own count is 1 + 3 = 4 and the metrics' count is the one that decides.
    """
    model = build_model(
        reports={row: dict_report(3, row)},
        sarif_results=[
            suppressed_result("Bandit", "RULE-A"),
            _tagged("bandit", "RULE-B"),
        ],
    )
    model.scanner_results[row] = ScannerTargetStatusInfo()
    return model


def _sarif_share(model: AshAggregatedResults, name: str) -> int:
    """The SARIF share of *name*'s suppressed count, read as the flatten reads it."""
    batch = ScannerStatisticsCalculator.sarif_counts_by_scanner(model)
    return batch.for_name(name.lower()).suppressed


def _dict_share(model: AshAggregatedResults, name: str) -> int:
    """The dict result's share, found by the spelling *name* is given."""
    return ScannerStatisticsCalculator.dict_result_counts(model, name).suppressed


def _per_name_suppressed(model: AshAggregatedResults, name: str) -> int:
    """The suppressed count the per-name reader answers for *name*."""
    reader = ScannerStatisticsCalculator.extract_sarif_counts_for_scanner
    return reader(model, name)[0]


@pytest.mark.parametrize("name", SPELLINGS)
def test_the_batch_share_and_the_dict_share_add_up_to_the_per_name_read(name):
    model = _with_both_shares("Bandit")

    sarif_share = _sarif_share(model, name)
    dict_share = _dict_share(model, name)

    assert (sarif_share, dict_share) == (2, 3)
    assert sarif_share + dict_share == _per_name_suppressed(model, name) == 5


@pytest.mark.parametrize("row", SPELLINGS)
def test_a_row_with_both_shares_is_set_to_their_sum(row):
    model = _with_both_shares(row)

    flat = model.to_flat_vulnerabilities()

    # The premise: the flatten names the tagged result for the run's tool, so its
    # own count for the scanner is lower than the metrics'.
    assert {vuln.scanner.lower() for vuln in flat} == {"bandit", "shape-tool"}
    counted = model.scanner_results[row]
    assert counted.suppressed_finding_count == 5
    assert counted.severity_counts.suppressed == 5
    assert counted.suppressed_finding_count == _per_name_suppressed(model, row)


def test_the_first_loop_reads_the_dict_share_under_the_lowercase_key():
    # The reports sit under two spellings of one name and the row under the first.
    # The first loop is keyed by the lowercase name, so it finds the exact key
    # "bandit" and counts the five findings filed under it; the row's own spelling
    # would have found the other key and counted none.
    model = build_model(
        reports={
            "Bandit": dict_report(0, "Bandit"),
            "bandit": dict_report(5, "bandit"),
        },
        sarif_results=[suppressed_result("bandit", "RULE-A")],
    )
    model.scanner_results["Bandit"] = ScannerTargetStatusInfo()

    flat = model.to_flat_vulnerabilities()

    assert {vuln.scanner.lower() for vuln in flat} == {"bandit"}
    row = model.scanner_results["Bandit"]
    assert row.suppressed_finding_count == 6
    assert row.severity_counts.suppressed == 6
    assert row.suppressed_finding_count == _per_name_suppressed(model, "bandit")
    assert _per_name_suppressed(model, "Bandit") == 1


def test_the_second_loop_reads_the_dict_share_under_the_rows_own_spelling():
    # Two rows fold to one name and neither is in the flattened counts (both
    # suppressed results are the run tool's for the flatten), so the second loop
    # sets each from the metrics alone. Each row finds its own key among the
    # reports: "Bandit" holds none, "bandit" holds five.
    model = build_model(
        reports={
            "Bandit": dict_report(0, "Bandit"),
            "bandit": dict_report(5, "bandit"),
        },
        sarif_results=[
            _tagged("bandit", "RULE-A"),
            _tagged("bandit", "RULE-B"),
        ],
    )
    for name in ("Bandit", "bandit"):
        model.scanner_results[name] = ScannerTargetStatusInfo(
            suppressed_finding_count=4,
        )

    flat = model.to_flat_vulnerabilities()

    assert {vuln.scanner for vuln in flat} == {"shape-tool"}
    for name, expected in (("Bandit", 2), ("bandit", 7)):
        row = model.scanner_results[name]
        assert row.suppressed_finding_count == expected
        assert row.severity_counts.suppressed == expected
        assert expected == _per_name_suppressed(model, name)
