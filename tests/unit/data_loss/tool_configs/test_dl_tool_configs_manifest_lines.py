"""A manifest line break the scanners do not count must not shift later lines."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from automated_security_helper.plugin_modules.ash_guarddog_plugins.guarddog_scanner import (
    manifest_line_for,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    dl_settings,
    oversized_text,
    sibling_lists,
)
from tests.unit.data_loss.tool_configs.dl_toolcfg import line_of

pytestmark = [pytest.mark.unit]

MANIFEST = "flask==2.0\n# pinned\nrequests==2.31\ndjango==4.2\n"


def _lines(text: str) -> dict:
    return {
        name: manifest_line_for(text, name) for name in ("flask", "requests", "django")
    }


def test_control_lines_as_written():
    assert _lines(MANIFEST) == {
        "flask": line_of(MANIFEST, "flask"),
        "requests": line_of(MANIFEST, "requests"),
        "django": line_of(MANIFEST, "django"),
    }
    assert _lines(MANIFEST) == {"flask": 1, "requests": 3, "django": 4}


def test_crlf_endings_keep_the_files_lines():
    text = MANIFEST.replace("\n", "\r\n")
    assert _lines(text) == {"flask": 1, "requests": 3, "django": 4}


def test_empty_manifest_names_no_line():
    assert _lines("") == {"flask": None, "requests": None, "django": None}


def test_oversized_comment_line_keeps_later_lines():
    text = (
        "flask==2.0\n# "
        + oversized_text(1024 * 1024)
        + "\nrequests==2.31\ndjango==4.2\n"
    )
    assert _lines(text) == {"flask": 1, "requests": 3, "django": 4}


def test_replacement_character_keeps_lines():
    text = "flask==2.0" + chr(0xFFFD) + "\n# pinned\nrequests==2.31\ndjango==4.2\n"
    assert _lines(text) == {"flask": 1, "requests": 3, "django": 4}


def test_first_line_naming_a_repeated_dependency_wins():
    assert manifest_line_for(MANIFEST + "requests==2.0\n", "requests") == 3


def test_no_final_newline_keeps_last_line():
    assert manifest_line_for(MANIFEST.rstrip("\n"), "django") == 4


_BREAKS = [
    pytest.param(chr(0x0B), id="vertical-tab"),
    pytest.param(chr(0x0C), id="form-feed"),
    pytest.param(chr(0x1C), id="file-separator"),
    pytest.param(chr(0x1D), id="group-separator"),
    pytest.param(chr(0x1E), id="record-separator"),
    pytest.param(chr(0x85), id="next-line"),
    pytest.param(chr(0x2028), id="line-separator-char"),
    pytest.param(chr(0x2029), id="paragraph-separator"),
    pytest.param("\r", id="lone-carriage-return"),
]


@pytest.mark.parametrize("character", _BREAKS)
def test_line_break_like_character_does_not_shift_later_lines(character):
    text = "flask==2.0" + character + "x\n# pinned\nrequests==2.31\ndjango==4.2\n"
    assert _lines(text) == {"flask": 1, "requests": 3, "django": 4}


@dl_settings(uses_tmp_path=False)
@given(
    names=sibling_lists(
        st.sampled_from(["flask", "requests", "django", "numpy", "boto3", "pyyaml"]),
        min_size=3,
        max_size=6,
    ),
    bad=st.integers(min_value=0, max_value=5),
    character=st.sampled_from(
        [chr(c) for c in (0x0B, 0x0C, 0x1C, 0x1D, 0x1E, 0x85, 0x2028, 0x2029)]
    ),
)
def test_every_dependency_keeps_the_files_own_line(names, bad, character):
    rows = [f"{name}==1.0" for name in names]
    rows[bad % len(rows)] += character + "x"
    text = "\n".join(rows) + "\n"
    for index, name in enumerate(names, start=1):
        assert manifest_line_for(text, name) == index
