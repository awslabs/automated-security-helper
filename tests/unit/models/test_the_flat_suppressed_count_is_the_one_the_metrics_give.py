"""The suppressed count a scanner row gets from the flatten is the metrics' count.

``to_flat_vulnerabilities`` sets a scanner row's suppressed count to the larger of
the flattened count and the count the metrics give the scanner: its suppressed
SARIF results plus the suppressed findings its dict result recorded. The flatten
worked that count out itself, a second copy of what ``extract_scanner_statistics``
computes. It now asks ``ScannerStatisticsCalculator.suppressed_count``, which makes
the same ``_with_dict_counts`` call the statistics make.

The cells say the row and the statistics agree when the SARIF results and the dict
report spell the scanner in another case than the row's key (each half of the count
alone, and both together), when the metrics count more than the flatten names for the
scanner, and for a row the flatten has no result for at all. They say the flatten
asks the public method about a row and uses its answer, that asking twice with one
SARIF walk gives one count, and that the method reads the dict part of the count
through the public ``dict_result_counts``.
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
from automated_security_helper.schemas.sarif_schema_model import PropertyBag
from tests.unit.models._suppressed_count_helpers import (
    SCANNER,
    build_model,
    dict_report,
    row_total,
    suppressed_result,
)

pytestmark = pytest.mark.unit

#: The spelling the SARIF results and the dict reports give the scanner. Its lower-case
#: form is also a scanner tag name, so the metrics name a result that carries only the
#: tag for the scanner.
SPELLED = "Bandit"
LOWER = SPELLED.lower()

#: A count no result gives, for the cells that replace ``suppressed_count``.
STAND_IN_ANSWER = 41


def _model(sarif_findings: int, dict_findings: int, row: str) -> AshAggregatedResults:
    """A model with *sarif_findings* suppressed results and a dict report of
    *dict_findings* suppressed findings, both naming ``Bandit``, and a row registered
    under *row* that no metrics pass has filled."""
    results = [suppressed_result(SPELLED, f"R{n}") for n in range(sarif_findings)]
    reports = None
    if dict_findings:
        reports = {SPELLED: dict_report(dict_findings, scanner=SPELLED)}
    model = build_model(reports=reports, sarif_results=results or None)
    model.scanner_results[row] = ScannerTargetStatusInfo()
    return model


def _stale_row_model() -> tuple[AshAggregatedResults, ScannerTargetStatusInfo]:
    """One suppressed result that names its scanner only by tag, and a ``Bandit``
    row that still holds a count from an earlier pass.

    The flatten names the result for the run's tool, so it has no result for the
    row; the metrics name it for ``Bandit``."""
    tagged = suppressed_result(SPELLED, "R1")
    tagged.properties = PropertyBag(tags=[SPELLED])
    model = build_model(sarif_results=[tagged])
    row = ScannerTargetStatusInfo()
    row.suppressed_finding_count = 5
    row.severity_counts.suppressed = 5
    model.scanner_results[SPELLED] = row
    return model, row


def _reported_suppressed(model: AshAggregatedResults, name: str) -> int:
    """The suppressed count ``extract_scanner_statistics`` reports for the scanner
    *name* names in any case. Exactly one entry must answer to it."""
    stats = ScannerStatisticsCalculator.extract_scanner_statistics(model)
    found = [row for key, row in stats.items() if key.lower() == name.lower()]
    assert len(found) == 1, sorted(stats)
    return found[0]["suppressed"]


def _stand_in_for_suppressed_count(monkeypatch) -> list:
    """Replace ``suppressed_count`` by a function that answers ``STAND_IN_ANSWER``.
    The returned list collects the ``(model, name)`` pairs it is asked about."""
    asked = []

    def stand_in(asharp_model, scanner_name, sarif_counts):
        asked.append((asharp_model, scanner_name))
        return STAND_IN_ANSWER

    monkeypatch.setattr(
        ScannerStatisticsCalculator, "suppressed_count", staticmethod(stand_in)
    )
    return asked


@pytest.mark.parametrize("row", [LOWER, SPELLED])
@pytest.mark.parametrize(
    ("sarif_findings", "dict_findings"),
    [(2, 3), (0, 3), (2, 0)],
    ids=["sarif-and-dict", "dict-only", "sarif-only"],
)
def test_the_row_reads_the_count_the_statistics_report(
    sarif_findings, dict_findings, row
):
    model = _model(sarif_findings, dict_findings, row)

    model.to_flat_vulnerabilities()

    expected = sarif_findings + dict_findings
    assert model.scanner_results[row].suppressed_finding_count == expected
    assert model.scanner_results[row].severity_counts.suppressed == expected
    assert _reported_suppressed(model, row) == expected
    assert model.metadata.summary_stats.suppressed == row_total(model)


@pytest.mark.parametrize("row", [LOWER, SPELLED])
def test_a_row_the_metrics_count_higher_reads_the_count_the_statistics_report(row):
    """One result names its scanner, the other only by the scanner's tag: the flatten
    counts the tagged one for the run's tool, the metrics count it for the scanner."""
    named = suppressed_result(SPELLED, "R1")
    tagged = suppressed_result(SPELLED, "R2")
    tagged.properties = PropertyBag(tags=[SPELLED])
    model = build_model(sarif_results=[named, tagged])
    model.scanner_results[row] = ScannerTargetStatusInfo()

    flat = model.to_flat_vulnerabilities()

    assert {vuln.scanner.lower() for vuln in flat} == {LOWER, SCANNER}
    assert model.scanner_results[row].suppressed_finding_count == 2
    assert model.scanner_results[row].severity_counts.suppressed == 2
    assert _reported_suppressed(model, row) == 2


def test_a_row_the_flatten_has_no_result_for_is_set_to_the_statistics_count():
    model, row = _stale_row_model()

    flat = model.to_flat_vulnerabilities()

    assert {vuln.scanner.lower() for vuln in flat} == {SCANNER}
    assert row.suppressed_finding_count == 1
    assert row.severity_counts.suppressed == 1
    assert _reported_suppressed(model, SPELLED) == 1


def test_the_flatten_takes_a_rows_count_from_the_public_method(monkeypatch):
    model = _model(2, 3, LOWER)
    asked = _stand_in_for_suppressed_count(monkeypatch)

    model.to_flat_vulnerabilities()

    assert any(held is model and name.lower() == LOWER for held, name in asked)
    assert model.scanner_results[LOWER].suppressed_finding_count == STAND_IN_ANSWER
    assert model.scanner_results[LOWER].severity_counts.suppressed == STAND_IN_ANSWER


def test_the_flatten_takes_a_stale_rows_count_from_the_public_method(monkeypatch):
    model, row = _stale_row_model()
    asked = _stand_in_for_suppressed_count(monkeypatch)

    model.to_flat_vulnerabilities()

    assert any(held is model and name.lower() == LOWER for held, name in asked)
    assert row.suppressed_finding_count == STAND_IN_ANSWER
    assert row.severity_counts.suppressed == STAND_IN_ANSWER


def test_the_public_method_gives_the_statistics_count_for_any_spelling():
    model = _model(2, 3, LOWER)
    walk = ScannerStatisticsCalculator.sarif_counts_by_scanner(model)

    first = ScannerStatisticsCalculator.suppressed_count(model, SPELLED, walk)
    again = ScannerStatisticsCalculator.suppressed_count(model, SPELLED, walk)
    lowered = ScannerStatisticsCalculator.suppressed_count(model, LOWER, walk)

    assert first == again == lowered == 5
    assert first == _reported_suppressed(model, SPELLED)
    assert walk.for_name(SPELLED).suppressed == 2, "the walk is not changed by a call"


def test_the_public_method_reads_dict_counts_through_the_public_helper(monkeypatch):
    model = _model(2, 3, LOWER)
    walk = ScannerStatisticsCalculator.sarif_counts_by_scanner(model)
    seen = []
    real = ScannerStatisticsCalculator.dict_result_counts

    def spy(asharp_model, scanner_name):
        seen.append((asharp_model, scanner_name))
        return real(asharp_model, scanner_name)

    monkeypatch.setattr(
        ScannerStatisticsCalculator, "dict_result_counts", staticmethod(spy)
    )

    ScannerStatisticsCalculator.suppressed_count(model, SPELLED, walk)

    assert [(held is model, name) for held, name in seen] == [(True, SPELLED)]
