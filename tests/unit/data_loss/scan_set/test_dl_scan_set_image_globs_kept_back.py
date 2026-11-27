"""Ignore paths the image tools would read differently are kept back from them.

The tools' glob library reads braces as alternatives and ``[^`` as a negated class,
and ASH's own matcher does not; a surrogate's escape text means nothing to the
tools. Such an entry is not handed to a tool (it could skip files ASH would scan);
it is left to the report filter, which applies every ignore path.
"""

from __future__ import annotations

import pytest

from automated_security_helper.models.core import IgnorePathWithReason
from automated_security_helper.utils.image_ignore_paths import image_exclude_globs
from tests.unit.data_loss.dl_kit.dl_mutations import json_escape_of

pytestmark = pytest.mark.unit

SIBLINGS = ["/usr/share/doc", "/srv/*/creds.txt", "/opt/x/"]
SIBLING_GLOBS = ["/usr/share/doc", "/usr/share/doc/**", "/srv/*/creds.txt", "/opt/x/**"]


def _entries(*paths: str) -> list:
    return [IgnorePathWithReason(path=path, reason="test") for path in paths]


def test_control_the_three_plain_entries_are_translated():
    result = image_exclude_globs(_entries(*SIBLINGS))

    assert result.globs == SIBLING_GLOBS
    assert result.left_to_the_filter == []


@pytest.mark.parametrize(
    "bad",
    [
        pytest.param("/opt/{a,b}", id="braces"),
        pytest.param("/opt/[^x]/data", id="caret-class"),
        pytest.param("/opt/caf" + json_escape_of(chr(0xDCE9)), id="escape-text"),
    ],
)
def test_an_entry_the_tools_would_read_differently_is_left_to_the_filter(bad):
    entries = _entries(SIBLINGS[0], bad, *SIBLINGS[1:])

    result = image_exclude_globs(entries)

    assert result.left_to_the_filter == [bad]
    assert result.globs == SIBLING_GLOBS
