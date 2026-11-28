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
            f"exclude:\n  code:\n    - {CANARY}\n  code: []\n",
            "'code'",
            id="code-last-writing-empty",
        ),
        pytest.param(
            f"exclude:\n  global:\n    - {CANARY}\n  global: []\n",
            "'global'",
            id="global-last-writing-empty",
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


@pytest.mark.parametrize(
    ("body", "key"),
    [
        pytest.param(
            f"ignore:\n  one: {CANARY}\n  one: {CANARY}\n",
            "'one'",
            id="key-outside-exclude",
        ),
        pytest.param(
            f"version: v1.25.0\nversion: {CANARY}\n",
            "'version'",
            id="top-level-key-other-than-exclude",
        ),
        pytest.param(
            f"exclude:\n  iac-drift:\n    - {CANARY}\n  iac-drift:\n    - {CANARY}\n",
            "'iac-drift'",
            id="other-section-of-exclude",
        ),
        pytest.param(
            f"ignore:\n  code: {CANARY}\n  code: {CANARY}\n",
            "'code'",
            id="code-outside-exclude",
        ),
    ],
)
def test_a_repeat_outside_the_excluding_keys_is_named_and_does_not_list_the_file(
    tmp_path, capture, body, key
):
    source = _tree(tmp_path, body.encode("utf-8"))
    assert tree_exclusion_files(source) == []
    assert_ash_warning_naming(
        capture,
        "sub/.snyk",
        key,
        "more than once",
        "judges the file by its exclude sections",
    )
    assert_not_echoed(ash_messages(capture))


def test_an_uncounted_repeat_leaves_the_exclude_sections_to_decide(tmp_path, capture):
    """A file that repeats a key outside the excluding keys and also lists a file
    in ``exclude.code`` is still listed: only the repeat is no reason to list it."""
    body = (
        f"ignore:\n  one: {CANARY}\n  one: {CANARY}\n"
        f"exclude:\n  code:\n    - {CANARY}\n"
    )
    source = _tree(tmp_path, body.encode("utf-8"))
    assert tree_exclusion_files(source) == [source / "sub" / ".snyk"]
    assert_ash_warning_naming(
        capture, "sub/.snyk", "'one'", "judges the file by its exclude sections"
    )
    assert_not_echoed(ash_messages(capture))


#: ``ignore`` repeats a key and is written first, so it holds the first repeat a
#: walk of the document meets; ``exclude`` repeats ``code``, whose last writing is
#: empty, and that repeat is the one that counts.
_COUNTED_AFTER_UNCOUNTED = (
    f"ignore:\n  one: {CANARY}\n  one: {CANARY}\n"
    f"exclude:\n  code:\n    - {CANARY}\n  code: []\n"
)


def test_a_counted_repeat_written_after_an_uncounted_one_lists_the_file(
    tmp_path, capture
):
    source = _tree(tmp_path, _COUNTED_AFTER_UNCOUNTED.encode("utf-8"))
    assert tree_exclusion_files(source) == [source / "sub" / ".snyk"]
    assert_ash_warning_naming(capture, "sub/.snyk", "counts as excluding")
    assert_not_echoed(ash_messages(capture))


#: The bound the warnings keep on the key, and on the whole message.
_MESSAGE_BOUND = 2000


def test_a_key_of_half_a_megabyte_is_named_by_its_start_and_cut(tmp_path, capture):
    key = "k" * 400_000 + CANARY
    # Written as explicit keys: YAML does not allow an implicit key past 1024
    # characters, and the file must still parse.
    body = f"ignore:\n  ? {key}\n  : 1\n  ? {key}\n  : 2\n"
    source = _tree(tmp_path, body.encode("utf-8"))
    assert tree_exclusion_files(source) == []
    record = assert_ash_warning_naming(capture, "sub/.snyk", "k" * 40, "cut")
    assert len(record.getMessage()) < _MESSAGE_BOUND, len(record.getMessage())
    assert_not_echoed(ash_messages(capture))


def test_a_line_list_longer_than_the_bound_is_cut(tmp_path, capture):
    body = "exclude: {}\n" * 2000
    source = _tree(tmp_path, body.encode("utf-8"))
    assert tree_exclusion_files(source) == [source / "sub" / ".snyk"]
    record = assert_ash_warning_naming(capture, "sub/.snyk", "'exclude'", "cut")
    assert len(record.getMessage()) < _MESSAGE_BOUND, len(record.getMessage())


def test_the_warning_names_the_repeat_that_counts_not_the_one_met_first(
    tmp_path, capture
):
    source = _tree(tmp_path, _COUNTED_AFTER_UNCOUNTED.encode("utf-8"))
    assert tree_exclusion_files(source) == [source / "sub" / ".snyk"]
    assert_ash_warning_naming(
        capture, "sub/.snyk", "'code'", "/exclude", "counts as excluding"
    )
    assert_not_echoed(ash_messages(capture))


#: Each body writes ``exclude``, or the ``code`` key of its ``exclude``, twice, and a
#: YAML merge key (``<<``) brings in at least one of the writings. The writing that
#: ``yaml.safe_load`` keeps is empty, so the file reads as excluding nothing, while
#: another writing holds an entry. A file left unlisted would narrow its own scan.
@pytest.mark.parametrize(
    ("body", "key", "lines"),
    [
        pytest.param(
            f"<<:\n  exclude:\n    code:\n      - {CANARY}\n"
            "<<:\n  exclude:\n    code: []\n",
            "'exclude'",
            "lines 2 and 6",
            id="root-two-merge-keys",
        ),
        pytest.param(
            f"exclude:\n  <<:\n    code:\n      - {CANARY}\n  <<:\n    code: []\n",
            "'code'",
            "lines 3 and 6",
            id="exclude-two-merge-keys",
        ),
        pytest.param(
            f"exclude:\n  <<:\n    code:\n      - {CANARY}\n  code: []\n",
            "'code'",
            "lines 3 and 5",
            id="exclude-merged-and-written",
        ),
        pytest.param(
            f"<<:\n  exclude:\n    code:\n      - {CANARY}\nexclude: {{}}\n",
            "'exclude'",
            "lines 2 and 5",
            id="root-merged-and-written",
        ),
        pytest.param(
            f"exclude:\n  <<:\n    - code: []\n    - code:\n        - {CANARY}\n",
            "'code'",
            "lines 3 and 4",
            id="exclude-merge-list",
        ),
        pytest.param(
            f"<<:\n  exclude:\n    code:\n      - {CANARY}\n    code: []\n",
            "'code'",
            "lines 3 and 5",
            id="root-merge-value-repeats-code",
        ),
    ],
)
def test_a_repeat_made_by_merge_keys_is_named_and_the_file_counts_as_excluding(
    tmp_path, capture, body, key, lines
):
    source = _tree(tmp_path, body.encode("utf-8"))
    assert tree_exclusion_files(source) == [source / "sub" / ".snyk"]
    assert_ash_warning_naming(
        capture,
        "sub/.snyk",
        key,
        "more than once",
        "counts as excluding",
        "'<<'",
        lines,
    )
    assert_not_echoed(ash_messages(capture))


#: Merge keys that make no second writing of an excluding key. The file is judged
#: by what ``yaml.safe_load`` reads, as it is without them, and a merge key outside
#: the root mapping, the ``exclude`` mapping and the mappings they merge is not
#: followed: it is named when it repeats a key, and the file stays unlisted.
@pytest.mark.parametrize(
    ("body", "listed", "needles"),
    [
        pytest.param(
            f"ignore:\n  <<:\n    one: {CANARY}\n  <<:\n    one: {CANARY}\n"
            "exclude: {}\n",
            False,
            ("'<<'", "more than once", "judges the file by its exclude sections"),
            id="merge-keys-under-another-key",
        ),
        pytest.param(
            f"exclude:\n  <<:\n    iac-drift:\n      - {CANARY}\n",
            False,
            (),
            id="a-merge-that-brings-another-section",
        ),
        pytest.param(
            f"exclude:\n  <<:\n    code:\n      - {CANARY}\n",
            True,
            (),
            id="one-merge-that-brings-code",
        ),
        pytest.param(
            "base: &base\n  code: []\nexclude:\n  <<: [*base, *base]\n",
            False,
            (),
            id="one-mapping-merged-twice-by-alias",
        ),
    ],
)
def test_a_merge_key_that_brings_in_no_repeat_is_judged_as_before(
    tmp_path, capture, body, listed, needles
):
    source = _tree(tmp_path, body.encode("utf-8"))
    expected = [source / "sub" / ".snyk"] if listed else []
    assert tree_exclusion_files(source) == expected
    if needles:
        assert_ash_warning_naming(capture, "sub/.snyk", *needles)
    else:
        assert_no_ash_warning(capture)
    assert_not_echoed(ash_messages(capture))
