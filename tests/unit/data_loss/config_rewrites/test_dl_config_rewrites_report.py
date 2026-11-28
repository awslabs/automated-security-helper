"""The report a whole-file config rewrite makes of what it removed."""

from pathlib import Path

import pytest

from automated_security_helper.config import config_writer
from tests.unit.data_loss.config_rewrites.dl_config_rewrites import COMMENTED_CONFIG
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
    ash_messages,
    captured_messages,
)

pytestmark = pytest.mark.unit

YAML = Path(".ash.yaml")
JSON = Path(".ash.json")
BARE = "project_name: demo\n"
# COMMENTED_CONFIG as a rewrite writes it: no comment, no build section.
REWRITTEN = (
    "project_name: demo\nglobal_settings:\n  severity_threshold: MEDIUM\n"
    "  suppressions: []\n"
)


# The functions are looked up when a case runs, not imported, so a tree without
# them collects this module and fails each case instead of failing the import.
def _removed(old: str, new: str = BARE, **kwargs) -> "config_writer.RewriteRemovals":
    return config_writer.rewrite_removals(YAML, old, new, **kwargs)


def test_the_commented_config_reports_comments_and_the_build_section():
    removed = _removed(COMMENTED_CONFIG, REWRITTEN)
    assert removed.comment_lines == (1, 4, 6)
    assert removed.sections == (("build", 16),)
    assert removed.describe() == (
        "3 comment lines (lines 1, 4 and 6) and the 'build' section (line 16)"
    )


def test_a_text_with_no_comment_and_no_section_to_lose_is_falsy():
    removed = _removed(BARE)
    assert not removed
    assert removed.describe() == ""


@pytest.mark.parametrize(
    ("old", "lines"),
    [
        pytest.param("# note\nproject_name: demo\n", (1,), id="full-line"),
        pytest.param("project_name: demo  # note\n", (1,), id="trailing"),
        pytest.param('project_name: "see #12"\n', (), id="hash-in-quotes"),
        pytest.param("project_name: a#b\n", (), id="hash-without-space"),
        pytest.param(
            "project_name: demo\nglobal_settings:\n  suppressions:\n"
            "    - rule_id: B101\n      path: a\n      reason: |\n"
            "        # inside a block scalar\n        text\n",
            (),
            id="inside-block-scalar",
        ),
        # A comment on a block scalar's header line is a comment; the lines
        # below the header, a '#' line among them, are the scalar's own text.
        pytest.param(
            "project_name: demo\nnote: |  # header\n  text\n",
            (2,),
            id="block-scalar-header-literal",
        ),
        pytest.param(
            "project_name: demo\nnote: >  # header\n  text\n",
            (2,),
            id="block-scalar-header-folded",
        ),
        pytest.param(
            "project_name: demo\nnote: >+ # header\n  text\n",
            (2,),
            id="block-scalar-header-chomping-indicator",
        ),
        pytest.param(
            "project_name: demo\nnote: |2-  # header\n  text\n",
            (2,),
            id="block-scalar-header-indentation-and-chomping-indicators",
        ),
        pytest.param(
            "project_name: demo\nnote: |  # header\n  # inside\n  text\n",
            (2,),
            id="block-scalar-header-with-a-hash-line-inside",
        ),
        pytest.param(
            "project_name: demo\r\nnote: |  # header\r\n  # inside\r\n  text\r\n",
            (2,),
            id="block-scalar-header-crlf",
        ),
        pytest.param(
            "project_name: demo\nnote: |  # header\nother: 1  # tail\n",
            (2, 3),
            id="block-scalar-header-with-no-content",
        ),
        pytest.param(
            "project_name: demo\nnote: |  # header",
            (2,),
            id="block-scalar-header-at-the-end-of-the-file",
        ),
        pytest.param(
            "project_name: demo\nnote: |\n  # inside\n  text\n# after\n",
            (5,),
            id="comment-after-a-block-scalar",
        ),
        pytest.param("# one\r\nproject_name: demo\r\n# two\r\n", (1, 3), id="crlf"),
        pytest.param(
            chr(0xFEFF) + "# first\nproject_name: demo\n", (1,), id="byte-order-mark"
        ),
        pytest.param("a: {b: 'x #y'}  # tail\n", (1,), id="flow-mapping-quoted-hash"),
    ],
)
def test_which_lines_count_as_comments(old, lines):
    new = BARE if "project_name" in old else "a: 1\n"
    assert _removed(old, new, sections=False).comment_lines == lines


def test_a_comment_the_new_text_keeps_is_not_reported():
    old = "# keep me\nproject_name: demo  # lose me\n"
    assert _removed(old, "# keep me\nproject_name: demo\n").comment_lines == (2,)


def test_two_equal_comments_with_one_kept_count_once():
    old = "# same\nproject_name: demo\n# same\n"
    assert _removed(old, "# same\nproject_name: demo\n").comment_lines == (3,)


def test_more_than_five_comment_lines_are_cut_with_a_count():
    old = "".join(f"# c{n}\n" for n in range(7)) + BARE
    assert _removed(old).describe() == (
        "7 comment lines (lines 1, 2, 3, 4, 5 and 2 more)"
    )


def test_one_comment_line_reads_in_the_singular():
    assert _removed("# one\nproject_name: demo\n").describe() == (
        "1 comment line (line 1)"
    )


def test_a_section_kept_under_its_alias_or_its_field_name_is_not_reported():
    old = "project_name: demo\nmcp-resource-management:\n  max_concurrent_scans: 7\n"
    new = "project_name: demo\nmcp_resource_management:\n  max_concurrent_scans: 7\n"
    assert not _removed(old, new)


def test_a_json_text_reports_a_section_without_a_line_and_no_comments():
    old = '{"project_name": "demo", "build": {"build_mode": "ONLINE"}}'
    removed = config_writer.rewrite_removals(JSON, old, '{"project_name": "demo"}')
    assert removed.comment_lines == ()
    assert removed.describe() == "the 'build' section"


def test_an_old_text_that_does_not_parse_falls_back_to_hash_lines():
    old = "# note\nproject_name: [unclosed\n"
    assert _removed(old, BARE, sections=False).comment_lines == (1,)


def test_sections_false_leaves_the_section_check_out():
    assert _removed(COMMENTED_CONFIG, sections=False).sections == ()


def test_the_comment_value_is_never_in_the_description():
    describe = _removed(COMMENTED_CONFIG, REWRITTEN).describe()
    assert_not_echoed([describe])
    assert CANARY in COMMENTED_CONFIG


def test_the_warning_is_logged_once_and_names_the_file(capture):
    config_writer.warn_of_rewrite_removals(YAML, COMMENTED_CONFIG, REWRITTEN)
    assert_ash_warning_naming(
        capture, ".ash.yaml", "3 comment lines", "'build' section (line 16)"
    )
    assert_not_echoed(ash_messages(capture))
    assert len([m for m in captured_messages(capture) if "rewritten" in m]) == 1


def test_nothing_is_logged_when_nothing_was_removed(capture):
    config_writer.warn_of_rewrite_removals(YAML, BARE, BARE)
    assert_no_ash_warning(capture)


def test_a_plugin_section_key_the_new_text_drops_is_named():
    old = "reporters:\n  sarif:\n    enabled: true\n    extension: dlext\n"
    new = "reporters:\n  sarif:\n    enabled: true\n"
    removed = _removed(old, new)
    assert removed.settings == ("reporters.sarif.extension",)
    assert removed.describe() == "the 'reporters.sarif.extension' setting"
    assert "dlext" not in removed.describe()


def test_a_plugin_section_that_keeps_every_key_reports_no_setting():
    text = "scanners:\n  bandit:\n    enabled: true\n"
    assert _removed(text, text).settings == ()


def test_a_comment_on_a_block_scalar_header_is_reported():
    old = "project_name: demo\nnote: |  # header comment\n  text\n"
    assert _removed(old, BARE, sections=False).comment_lines == (2,)
