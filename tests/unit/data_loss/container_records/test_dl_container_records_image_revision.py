"""Out-of-spec install records and the image build revision.

Three outcomes keep a fallback from passing for survival: the record's own
revision, the revision the package build recorded, and the release tag.
"""

from __future__ import annotations

import logging

import pytest

from automated_security_helper.interactions import container_leftovers
from automated_security_helper.interactions import run_ash_container as rac
from tests.unit.data_loss.container_records.dl_installed_ash import (
    BUILT,
    RECORDED,
    RELEASE_TAG,
    InstalledAsh,
    make_source_tree,
    valid_record,
)
from tests.unit.data_loss.container_records.dl_repeated_key_rows import (
    HUGE_KEY_LENGTH,
    KEY_ROW_IDS,
    KEY_ROWS,
    cut_key,
    cut_pointer,
    huge_key,
    text_repeating_a_key,
    text_repeating_a_key_under_a_huge_key,
)
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    UNDECODABLE_UTF8,
    cut_inside,
    json_text,
    json_text_with_lone_surrogate_at,
    json_text_with_repeated_member,
    with_member,
    with_value_at,
    without_member,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)

pytestmark = pytest.mark.unit


@pytest.fixture
def ash(monkeypatch, tmp_path) -> InstalledAsh:
    return InstalledAsh(monkeypatch, tmp_path)


def test_a_valid_record_builds_its_requested_revision(ash, capture):
    ash.write_record(json_text(valid_record()))

    revision = rac.get_ash_revision()

    assert revision == RECORDED
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    "text",
    [
        json_text([valid_record()]),
        json_text("a string"),
        json_text(7),
        json_text("v" + CANARY),
    ],
    ids=["list", "string", "number", "string-with-canary"],
)
def test_a_record_of_the_wrong_shape_is_named(ash, capture, text):
    ash.write_record(text)

    revision = rac.get_ash_revision()

    assert revision == RELEASE_TAG
    assert_ash_warning_naming(capture, "direct_url.json", "with a url")
    assert_not_echoed(ash_messages(capture))


def test_a_record_without_a_url_is_named(ash, capture):
    ash.write_record(json_text(without_member(valid_record(), "/url")))

    revision = rac.get_ash_revision()

    assert revision == RELEASE_TAG
    assert_ash_warning_naming(capture, "direct_url.json", "with a url")


def test_a_wrong_shape_record_of_a_prerelease_builds_nothing_but_says_why(
    monkeypatch, tmp_path, capture
):
    ash = InstalledAsh(monkeypatch, tmp_path, version="3.8.0rc1")
    ash.write_record(json_text([1]))

    revision = rac.get_ash_revision()

    assert revision is None
    assert_ash_warning_naming(capture, "direct_url.json", "with a url")


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: without_member(
            without_member(d, "/vcs_info/requested_revision"), "/vcs_info/commit_id"
        ),
        lambda d: with_value_at(
            with_value_at(d, "/vcs_info/requested_revision", ""),
            "/vcs_info/commit_id",
            "",
        ),
        lambda d: with_value_at(d, "/vcs_info", {}),
    ],
    ids=["both-missing", "both-empty", "vcs-info-empty"],
)
def test_a_git_source_with_no_revision_is_named(ash, capture, mutate):
    ash.write_record(json_text(mutate(valid_record())))

    revision = rac.get_ash_revision()

    assert revision == BUILT
    assert_ash_warning_naming(capture, "direct_url.json", "commit_id")


def test_a_repeated_requested_revision_is_refused_and_named(ash, capture):
    ash.write_record(
        json_text_with_repeated_member(
            valid_record(), "/vcs_info/requested_revision", "v3.5.0"
        )
    )

    revision = rac.get_ash_revision()

    assert revision == BUILT
    assert_ash_warning_naming(capture, "direct_url.json", "requested_revision")


@pytest.mark.parametrize("row", KEY_ROWS, ids=KEY_ROW_IDS)
def test_a_repeated_key_is_named_on_one_line(row, ash, capture):
    ash.write_record(text_repeating_a_key(valid_record(), row.key))

    revision = rac.get_ash_revision()
    texts = ash_messages(capture)

    assert revision == BUILT
    assert_ash_warning_naming(
        capture,
        "Failed to read direct_url.json: "
        f"key '{row.shown}' appears more than once at the top level, "
        "falling back to latest revision",
    )
    assert not [t for t in texts if any(raw in t for raw in row.raw)]
    assert_not_echoed(texts)


def test_a_key_of_a_megabyte_is_cut_and_counted(ash, capture):
    ash.write_record(text_repeating_a_key(valid_record(), huge_key()))
    cut = cut_key(container_leftovers._REPEATED_KEY_SHOWN_CHARACTERS)

    revision = rac.get_ash_revision()
    said = assert_ash_warning_naming(
        capture,
        "Failed to read direct_url.json: "
        f"key '{cut}' appears more than once at the top level, "
        "falling back to latest revision",
    )
    message = said.getMessage()

    assert revision == BUILT
    assert len(message) < 1000
    assert_not_echoed(ash_messages(capture))


def test_a_pointer_of_a_megabyte_is_cut_and_counted(ash, capture):
    # The repeated key is short; the key above it is a megabyte, and the pointer to
    # the repeat joins it, so a cut of the key alone leaves the message that long.
    ash.write_record(text_repeating_a_key_under_a_huge_key(valid_record()))
    cut = cut_pointer(container_leftovers._REPEATED_KEY_SHOWN_CHARACTERS)

    revision = rac.get_ash_revision()
    said = assert_ash_warning_naming(
        capture,
        "Failed to read direct_url.json: "
        f"key 'x' appears more than once in the object at {cut}, "
        "falling back to latest revision",
    )
    message = said.getMessage()

    assert revision == BUILT
    assert len(message) < 1000
    assert_not_echoed(ash_messages(capture))


# ---------------------------------------------------------------------------
# the line that names the revision the image build resolved
# ---------------------------------------------------------------------------

RESOLVED_LINE = "Resolved source revision for ASH to use during container image build: "


def _the_revision_line(ash, capture, requested):
    """What get_ash_revision returns for a record asking for *requested*, and the
    one INFO line it logs to name the revision.

    The ``capture`` fixture holds the ash logger at WARNING, so no INFO record is
    made until the level is set. Exactly one such record is asserted before the
    caller reads it: a row cannot pass on a line that was never logged.
    """
    capture.set_level(logging.INFO, logger="ash")
    ash.write_record(
        json_text(
            with_value_at(valid_record(), "/vcs_info/requested_revision", requested)
        )
    )

    revision = rac.get_ash_revision()
    lines = [
        record
        for record in capture.records
        if record.name == "ash"
        and record.levelno == logging.INFO
        and record.getMessage().startswith("Resolved source revision")
    ]

    assert len(lines) == 1
    return revision, lines[0].getMessage()


def test_a_revision_with_a_newline_and_a_command_form_is_named_on_one_line(
    ash, capture
):
    requested = "v1" + chr(10) + "##vso[task.setvariable variable=x]y"

    revision, message = _the_revision_line(ash, capture, requested)
    kept = revision == requested
    broken_lines = [line for line in message.splitlines() if line.startswith("##vso[")]

    assert kept
    assert chr(10) not in message
    assert broken_lines == []
    assert "##vso[" not in message


def test_a_revision_of_a_megabyte_is_cut_and_counted_in_the_line_that_names_it(
    ash, capture
):
    requested = "r" * HUGE_KEY_LENGTH
    limit = container_leftovers._REPEATED_KEY_SHOWN_CHARACTERS
    cut = f"{requested[:limit]}... ({len(requested)} characters)"

    revision, message = _the_revision_line(ash, capture, requested)
    # Each result is a number or a verdict before it is asserted: a failure report
    # that quoted a megabyte would not be read.
    kept = revision == requested
    size = len(message)
    names_it_cut = message == RESOLVED_LINE + cut

    assert kept
    assert size < 1000
    assert names_it_cut


def test_a_valid_revision_is_named_as_written(ash, capture):
    revision, message = _the_revision_line(ash, capture, "v3.5.0")

    assert revision == "v3.5.0"
    assert message == RESOLVED_LINE + "v3.5.0"


def test_a_record_nested_too_deep_falls_back_with_a_warning(ash, capture):
    ash.write_record("[" * 100000)

    revision = rac.get_ash_revision()

    assert revision == BUILT
    assert_ash_warning_naming(capture, "Failed to read direct_url.json")


# Rows the current code already handles.


@pytest.mark.parametrize(
    ("mutate", "needles"),
    [
        (lambda d: with_value_at(d, "/url", 5), ("Failed to read direct_url.json",)),
        (
            lambda d: with_value_at(d, "/vcs_info/requested_revision", 7),
            ("Failed to read direct_url.json",),
        ),
        (lambda d: with_value_at(d, "/vcs_info", ["git"]), ("lacks vcs_info",)),
    ],
    ids=["url-number", "revision-number", "vcs-info-list"],
)
def test_a_wrong_typed_field_falls_back_to_the_recorded_revision(
    ash, capture, mutate, needles
):
    ash.write_record(json_text(mutate(valid_record())))

    revision = rac.get_ash_revision()

    assert revision == BUILT
    assert_ash_warning_naming(capture, *needles)


@pytest.mark.parametrize("kind", ["undecodable", "truncated"])
def test_an_unreadable_record_falls_back_to_the_recorded_revision(ash, capture, kind):
    if kind == "undecodable":
        ash.write_record_bytes(UNDECODABLE_UTF8 + json_text(valid_record()).encode())
    else:
        ash.write_record(cut_inside(json_text(valid_record()), '"requested_revision"'))

    revision = rac.get_ash_revision()

    assert revision == BUILT
    assert_ash_warning_naming(capture, "Failed to read direct_url.json")


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: with_member(d, "", "note", "x"),
        lambda d: with_member(d, "/vcs_info", "branch", "main"),
    ],
    ids=["top-level", "vcs-info"],
)
def test_an_unknown_field_is_ignored(ash, capture, mutate):
    ash.write_record(json_text(mutate(valid_record())))

    revision = rac.get_ash_revision()

    assert revision == RECORDED
    assert_no_ash_warning(capture)


def test_a_lone_surrogate_revision_is_returned_and_then_refused_by_the_gate(ash):
    ash.write_record(
        json_text_with_lone_surrogate_at(valid_record(), "/vcs_info/requested_revision")
    )

    revision = rac.get_ash_revision()

    assert revision is not None
    # The verdict is bound first, so no failure text can hold the revision.
    accepted = rac._validate_ash_revision(revision)
    assert accepted is False


def test_another_hosts_share_is_not_a_local_source(ash, monkeypatch):
    monkeypatch.setattr(rac, "_on_windows", lambda: False, raising=False)
    ash.write_record(json_text({"url": "file://otherhost/share/ash", "dir_info": {}}))

    revision = rac.get_ash_revision()

    assert revision == BUILT


def test_a_tree_of_another_project_is_not_a_local_source(ash, tmp_path):
    other = make_source_tree(tmp_path, "reused", project="other-project")
    ash.write_record(json_text({"url": other.as_uri(), "dir_info": {}}))

    revision = rac.get_ash_revision()

    assert revision == BUILT


# ---------------------------------------------------------------------------
# the LOCAL build reads the same record
# ---------------------------------------------------------------------------


def test_a_recorded_tree_is_the_local_dockerfile(ash, tmp_path):
    tree = make_source_tree(tmp_path)
    ash.write_record(json_text({"url": tree.as_uri(), "dir_info": {}}))

    found = rac._find_dockerfile("LOCAL")

    assert found == tree / "Dockerfile"


@pytest.mark.parametrize(
    "kind", ["undecodable", "truncated", "too-deep", "repeated-url"]
)
def test_an_unreadable_record_is_named_when_the_local_build_has_no_tree(
    ash, tmp_path, capture, kind
):
    tree = make_source_tree(tmp_path)
    document = {"url": tree.as_uri(), "dir_info": {}}
    if kind == "undecodable":
        ash.write_record_bytes(UNDECODABLE_UTF8 + json_text(document).encode())
        needles = ("direct_url.json",)
    elif kind == "truncated":
        ash.write_record(cut_inside(json_text(document), '"dir_info"'))
        needles = ("direct_url.json",)
    elif kind == "too-deep":
        ash.write_record("[" * 100000)
        needles = ("direct_url.json", "nests too deeply")
    else:
        ash.write_record(
            json_text_with_repeated_member(
                document, "/url", "https://example.invalid/ash.git"
            )
        )
        needles = ("direct_url.json", "key 'url'")

    with pytest.raises(FileNotFoundError):
        rac._find_dockerfile("LOCAL")

    assert_ash_warning_naming(capture, *needles)
    assert_not_echoed(ash_messages(capture))


@pytest.mark.parametrize("kind", ["null", "list", "string"])
def test_a_record_that_is_not_an_object_is_named_when_the_local_build_has_no_tree(
    ash, tmp_path, capture, kind
):
    tree = make_source_tree(tmp_path)
    document = {"url": tree.as_uri(), "dir_info": {}}
    # The list holds a record that would name the tree, one level too deep to be
    # read as it. The string holds the canary, which no message may repeat.
    records = {"null": None, "list": [document], "string": "v" + CANARY}
    ash.write_record(json_text(records[kind]))

    with pytest.raises(FileNotFoundError):
        rac._find_dockerfile("LOCAL")
    texts = ash_messages(capture)

    assert_ash_warning_naming(
        capture,
        "direct_url.json at ",
        "could not be read as an install record (it is not a JSON object)",
        "so no ASH source tree it names is used",
    )
    assert_not_echoed(texts)


@pytest.mark.parametrize("row", KEY_ROWS, ids=KEY_ROW_IDS)
def test_a_repeated_key_is_named_on_one_line_when_the_local_build_has_no_tree(
    row, ash, tmp_path, capture
):
    tree = make_source_tree(tmp_path)
    document = {"url": tree.as_uri(), "dir_info": {}}
    ash.write_record(text_repeating_a_key(document, row.key))

    with pytest.raises(FileNotFoundError):
        rac._find_dockerfile("LOCAL")
    texts = ash_messages(capture)

    assert_ash_warning_naming(
        capture,
        "direct_url.json at ",
        "could not be read as an install record "
        f"(key '{row.shown}' appears more than once at the top level)",
    )
    assert not [t for t in texts if any(raw in t for raw in row.raw)]
    assert_not_echoed(texts)


def test_a_key_of_a_megabyte_is_cut_and_counted_when_the_local_build_has_no_tree(
    ash, tmp_path, capture
):
    tree = make_source_tree(tmp_path)
    document = {"url": tree.as_uri(), "dir_info": {}}
    ash.write_record(text_repeating_a_key(document, huge_key()))
    cut = cut_key(container_leftovers._REPEATED_KEY_SHOWN_CHARACTERS)

    with pytest.raises(FileNotFoundError):
        rac._find_dockerfile("LOCAL")
    said = assert_ash_warning_naming(
        capture,
        "direct_url.json at ",
        "could not be read as an install record "
        f"(key '{cut}' appears more than once at the top level)",
    )
    message = said.getMessage()

    assert len(message) < 1000
    assert_not_echoed(ash_messages(capture))


def test_a_pointer_of_a_megabyte_is_cut_and_counted_when_the_local_build_has_no_tree(
    ash, tmp_path, capture
):
    tree = make_source_tree(tmp_path)
    document = {"url": tree.as_uri(), "dir_info": {}}
    ash.write_record(text_repeating_a_key_under_a_huge_key(document))
    cut = cut_pointer(container_leftovers._REPEATED_KEY_SHOWN_CHARACTERS)

    with pytest.raises(FileNotFoundError):
        rac._find_dockerfile("LOCAL")
    said = assert_ash_warning_naming(
        capture,
        "direct_url.json at ",
        "could not be read as an install record "
        f"(key 'x' appears more than once in the object at {cut})",
    )
    message = said.getMessage()

    assert len(message) < 1000
    assert_not_echoed(ash_messages(capture))


def test_a_reused_directory_is_refused_by_name(ash, tmp_path):
    other = make_source_tree(tmp_path, "reused", project="other-project")
    ash.write_record(json_text({"url": other.as_uri(), "dir_info": {}}))

    with pytest.raises(FileNotFoundError) as excinfo:
        rac._find_dockerfile("LOCAL")

    message = str(excinfo.value)
    assert "other-project" in message
    assert "--ash-revision-to-install" in message
