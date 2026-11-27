"""The CycloneDX reporter writes every component of an SBOM, a very long description included.

No case here reads, writes or decides a license value.
"""

from __future__ import annotations

import json

import pytest

from automated_security_helper.plugin_modules.ash_builtin.reporters.cyclonedx_reporter import (
    serialize_bom,
)
from tests.unit.data_loss.dl_kit.dl_mutations import oversized_text, with_member
from tests.unit.data_loss.dl_kit.dl_oracle import assert_no_ash_warning
from tests.unit.data_loss.sbom.dl_sbom import INCOMING, report

pytestmark = pytest.mark.unit


def test_a_one_megabyte_description_is_written_whole_beside_its_siblings(capture):
    text = oversized_text(2**20)
    document = with_member(INCOMING, "/components/1", "description", text)

    written = json.loads(serialize_bom(report(document)))

    # The names as a list, not as a dict's keys, so a component written twice shows.
    assert sorted(c["name"] for c in written["components"]) == [
        "idna",
        "jinja2",
        "markupsafe",
    ]
    by_name = {c["name"]: c for c in written["components"]}
    assert by_name["jinja2"]["description"] == text
    assert_no_ash_warning(capture)
