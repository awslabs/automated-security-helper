"""Duplicate clusters of one CVE reported by several scanners.

Pins how the fold keeps every row when one row is out of spec: nothing is
dropped, and a row that cannot be placed in a cluster stays in the view.
"""

import pytest
from pydantic import ValidationError

from automated_security_helper.models.flat_vulnerability import FlatVulnerability
from automated_security_helper.utils.finding_clusters import (
    clusters_by_project,
    fold_positions,
)

pytestmark = pytest.mark.unit


def _row(fid, scanner, severity="HIGH", **over):
    fields = {
        "cve_id": "CVE-2024-0001",
        "package_name": "left-pad",
        "package_version": "1.0.0",
        "package_path": "node_modules/left-pad",
        "rule_id": "CVE-2024-0001",
    }
    fields.update(over)
    return FlatVulnerability(
        id=fid,
        title="t",
        description="d",
        severity=severity,
        scanner=scanner,
        scanner_type="SCA",
        **fields,
    )


def _rows(**override_row_one):
    return [
        _row("a", "grype"),
        _row("b", "trivy", **override_row_one),
        _row("c", "osv-scanner"),
        _row("d", "grype", cve_id="CVE-2024-0002", rule_id="CVE-2024-0002"),
    ]


def _fold(rows):
    return fold_positions(rows, clusters_by_project(rows), list(range(len(rows))))


def _every_position_is_accounted_for(pairs, count):
    seen = [position for position, _ in pairs]
    for _, under in pairs:
        seen.extend(under)
    assert sorted(seen) == list(range(count))


def test_three_copies_of_one_cve_fold_under_one_and_the_other_cve_stays_alone():
    pairs = _fold(_rows())

    kept = dict(pairs)
    assert len(kept) == 2
    assert kept[3] == ()
    (representative,) = [p for p in kept if p != 3]
    assert sorted((representative, *kept[representative])) == [0, 1, 2]
    _every_position_is_accounted_for(pairs, 4)


def test_a_suppressed_copy_is_not_folded_under_a_live_row():
    pairs = _fold(_rows(is_suppressed=True))

    kept = dict(pairs)
    assert 1 in kept
    assert kept[1] == ()
    assert 1 not in [under for _, group in pairs for under in group]
    # The two live copies fold together under one of them, and nothing else folds:
    # the suppressed copy is not the representative of the live ones either.
    groups = [sorted((position, *group)) for position, group in pairs if group]
    assert groups == [[0, 2]]
    _every_position_is_accounted_for(pairs, 4)


def test_a_copy_with_no_package_joins_no_cluster_and_stays_in_the_view():
    pairs = _fold(_rows(package_name=None, cwe_id=None))

    kept = dict(pairs)
    assert kept[1] == ()
    _every_position_is_accounted_for(pairs, 4)


def test_the_row_model_refuses_a_severity_outside_the_ladder():
    with pytest.raises(ValidationError):
        _row("b", "trivy", severity="WEIRD")
