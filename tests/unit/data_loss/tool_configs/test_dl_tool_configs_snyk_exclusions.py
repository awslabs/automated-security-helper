"""snyk exclusion policy files: one bad element decides only its own file."""

import pytest

from automated_security_helper.plugin_modules.ash_snyk_plugins import snyk_code_scanner
from automated_security_helper.plugin_modules.ash_snyk_plugins.snyk_code_scanner import (
    tree_exclusion_files,
)
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY, UNDECODABLE_UTF8
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)

pytestmark = [pytest.mark.unit]


def _tree(tmp_path, middle: bytes):
    source = tmp_path / "source"
    (source / "sub").mkdir(parents=True)
    (source / ".snyk").write_text("version: v1.25.0\nignore: {}\n", encoding="utf-8")
    (source / "sub" / ".snyk").write_bytes(middle)
    (source / ".dcignore").write_text("# only a comment\n", encoding="utf-8")
    return source


_CLEAN = b"exclude:\n  iac-drift:\n    - aws_s3_bucket\n"


def test_control_no_file_excludes(tmp_path, capture):
    assert tree_exclusion_files(_tree(tmp_path, _CLEAN)) == []
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(b"exclude: [legacy.js]\n", id="list-section"),
        pytest.param(b"exclude: {}\n", id="empty-section"),
        pytest.param(b"exclude: {global: []}\n", id="empty-global"),
        pytest.param(b"exclude: {iac-drift: [x]}\n", id="other-section"),
    ],
)
def test_a_policy_that_excludes_nothing_is_not_listed(tmp_path, body):
    assert tree_exclusion_files(_tree(tmp_path, body)) == []


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(b"exclude: {code: [legacy.js]}\nnote: 2001-13-45\n", id="date"),
        pytest.param(b"exclude: {global: [app.js\n", id="truncated"),
        pytest.param(b"exclude: " + b"[" * 3000, id="deep-nesting"),
        pytest.param(
            b"# " + UNDECODABLE_UTF8 + b"\nexclude: {code: [legacy.js]}\n",
            id="undecodable-bytes",
        ),
    ],
)
def test_a_policy_that_excludes_or_cannot_be_read_is_listed(tmp_path, body):
    source = _tree(tmp_path, body)
    assert tree_exclusion_files(source) == [source / "sub" / ".snyk"]


def test_a_file_over_the_size_cap_is_listed(tmp_path):
    body = b"#" * (snyk_code_scanner._MAX_EXCLUSION_FILE_BYTES + 1)
    source = _tree(tmp_path, body)
    assert tree_exclusion_files(source) == [source / "sub" / ".snyk"]


@pytest.mark.parametrize(
    ("body", "key"),
    [
        pytest.param(
            f"exclude:\n  code:\n    - {CANARY}\nexclude: {{}}\n",
            "'exclude'",
            id="last-writing-empty",
        ),
        pytest.param(
            f"ignore:\n  one: {CANARY}\n  one: {CANARY}\n",
            "'one'",
            id="key-outside-exclude",
        ),
    ],
)
def test_a_repeated_key_is_named_and_the_file_counts_as_excluding(
    tmp_path, capture, body, key
):
    source = _tree(tmp_path, body.encode("utf-8"))
    assert tree_exclusion_files(source) == [source / "sub" / ".snyk"]
    assert_ash_warning_naming(
        capture, "sub/.snyk", key, "more than once", "counts as excluding"
    )
    assert_not_echoed(ash_messages(capture))


def test_a_repeated_exclude_key_whose_last_writing_excludes_is_listed_and_named(
    tmp_path, capture
):
    body = f"exclude: {{}}\nexclude:\n  code:\n    - {CANARY}\n"
    source = _tree(tmp_path, body.encode("utf-8"))
    assert tree_exclusion_files(source) == [source / "sub" / ".snyk"]
    assert_ash_warning_naming(capture, "sub/.snyk", "'exclude'", "more than once")
    assert_not_echoed(ash_messages(capture))
