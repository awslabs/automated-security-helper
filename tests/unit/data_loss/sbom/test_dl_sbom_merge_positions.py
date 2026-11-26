"""A component matched across the bom-ref and purl namespaces survives at any position.

The second SBOM lists three to six packages the first does not hold and one more,
flask 2.3.3 with no bom-ref, placed at a drawn position. The first SBOM holds a
flask under a stale bom-ref that is the other flask's purl. Nothing may be
dropped, wherever the extra component sits.
"""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from automated_security_helper.utils.sbom_merge import merge_cyclonedx_reports
from tests.unit.data_loss.dl_kit.dl_mutations import (
    dl_settings,
    sibling_lists,
    with_value_at,
)
from tests.unit.data_loss.dl_kit.dl_oracle import assert_siblings_survive
from tests.unit.data_loss.sbom.dl_sbom import (
    HELD,
    INCOMING,
    component_dumps,
    component_key,
    lib,
    report,
)

pytestmark = pytest.mark.unit

_OTHERS = [
    ("certifi", "2024.2.2"),
    ("charset-normalizer", "3.3.2"),
    ("idna", "3.6"),
    ("jinja2", "3.1.4"),
    ("markupsafe", "2.1.5"),
    ("six", "1.16.0"),
    ("attrs", "23.2.0"),
    ("packaging", "24.0"),
]


@given(
    others=sibling_lists(st.sampled_from(_OTHERS), min_size=3, max_size=6),
    data=st.data(),
)
@dl_settings(uses_tmp_path=False)
def test_a_component_matched_across_namespaces_survives_at_any_position(others, data):
    held = with_value_at(HELD, "/components/1/bom-ref", "pkg:pypi/flask@2.3.3")
    components = [lib(name, version) for name, version in others]
    at = data.draw(st.integers(0, len(components)))
    components.insert(at, lib("flask", "2.3.3", ref=None))
    incoming = with_value_at(INCOMING, "/components", components)
    incoming = with_value_at(incoming, "/dependencies", [])

    merged = merge_cyclonedx_reports(report(held), report(incoming))

    assert merged is not None
    expected = component_dumps(report(held)) + component_dumps(report(incoming))
    assert_siblings_survive(
        expected,
        component_dumps(merged),
        bad_index=None,
        key=component_key,
    )
