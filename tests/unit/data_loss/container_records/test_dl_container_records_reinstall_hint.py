"""Out-of-spec install records and the reinstall hint ASH prints.

The hint is built from the record's source. A record that cannot name a source
gives the release form, and that fallback is reported, not silent.
"""

from __future__ import annotations

import importlib.metadata
import shlex
from pathlib import Path

import pytest

from automated_security_helper.interactions import container_leftovers
from automated_security_helper.utils import ash_install
from automated_security_helper.utils.repeated_keys import RepeatedKey, RepeatedKeyError
from tests.unit.data_loss.container_records.dl_ascii_failure import ascii_failure
from tests.unit.data_loss.container_records.dl_repeated_key_rows import (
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
    write_bytes,
    write_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    captured_messages,
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
)

pytestmark = pytest.mark.unit

COMMIT = "c" * 40
GIT_URL = "https://github.com/awslabs/automated-security-helper.git"
HINT = shlex.quote(f"git+{GIT_URL}@{COMMIT}")
RELEASE = shlex.quote(f"git+{ash_install.ASH_REPO_URL}.git@v3.7.0")


def _record():
    return {
        "url": GIT_URL,
        "vcs_info": {"vcs": "git", "requested_revision": "v3.6.2", "commit_id": COMMIT},
    }


@pytest.fixture
def dist_info(tmp_path, monkeypatch) -> Path:
    directory = tmp_path / "automated_security_helper-3.7.0.dist-info"
    directory.mkdir()
    write_text(
        directory / "METADATA",
        "Name: automated-security-helper\nVersion: 3.7.0\n",
    )
    monkeypatch.setattr(ash_install, "_UNUSABLE_SAID", set(), raising=False)
    monkeypatch.setattr(
        ash_install,
        "_distributions_declaring_this_module",
        lambda root: ["automated-security-helper"],
    )
    monkeypatch.setattr(
        ash_install,
        "_same_named",
        lambda name: [importlib.metadata.PathDistribution(directory)],
    )
    monkeypatch.setattr(ash_install, "get_ash_version", lambda: "3.7.0")
    return directory


def _install(dist_info: Path, text: str) -> None:
    write_text(dist_info / "direct_url.json", text)


def _install_commit(dist_info: Path, commit: str) -> None:
    document = with_value_at(_record(), "/vcs_info/commit_id", commit)
    _install(dist_info, json_text(document))


# Rows the base reports nowhere: the release form with no line.


@pytest.mark.parametrize(
    ("document", "needles"),
    [
        ([_record()], ("JSON object",)),
        (with_value_at(_record(), "/vcs_info/commit_id", 5), ("commit_id",)),
        (with_value_at(_record(), "/url", 5), ("has no url",)),
        (without_member(_record(), "/vcs_info/commit_id"), ("commit_id",)),
        (without_member(_record(), "/url"), ("has no url",)),
        ({"url": GIT_URL}, ("vcs_info",)),
        (with_value_at(_record(), "/url", ""), ("has no url",)),
        (with_value_at(_record(), "/vcs_info/vcs", ""), ("no vcs",)),
        (
            with_value_at(_record(), "/url", "https://example.invalid:99999/ash.git"),
            ("a url that does not parse",),
        ),
        (
            with_value_at(_record(), "/url", "file:///nonexistent-dl-clone"),
            ("clone",),
        ),
        (
            {"url": "https://example.invalid/ash", "dir_info": {}},
            ("local file URL",),
        ),
        (
            {"url": "file:///nonexistent-dl-dir", "dir_info": {}},
            ("directory",),
        ),
        (
            {
                "url": "file:///nonexistent-dl/ash-3.7.0-py3-none-any.whl",
                "archive_info": {},
            },
            ("archive",),
        ),
    ],
    ids=[
        "list",
        "commit-number",
        "url-number",
        "commit-missing",
        "url-missing",
        "vcs-info-missing",
        "url-empty",
        "vcs-empty",
        "port-out-of-range",
        "gone-clone",
        "dir-info-remote-url",
        "gone-directory",
        "gone-wheel",
    ],
)
def test_an_unusable_record_gives_the_release_form_and_is_named(
    dist_info, capture, document, needles
):
    _install(dist_info, json_text(document))

    hint = ash_install.ash_install_arguments()

    assert hint == RELEASE
    assert_ash_warning_naming(capture, "direct_url.json", *needles)


def test_a_bad_value_is_not_echoed(dist_info, capture):
    _install(
        dist_info,
        json_text(
            with_value_at(_record(), "/url", "https://example.invalid:99999/" + CANARY)
        ),
    )

    hint = ash_install.ash_install_arguments()

    assert hint == RELEASE
    assert_ash_warning_naming(capture, "direct_url.json", "a url that does not parse")
    assert_not_echoed(ash_messages(capture))


def test_undecodable_bytes_are_named(dist_info, capture):
    write_bytes(
        dist_info / "direct_url.json",
        UNDECODABLE_UTF8 + json_text(_record()).encode(),
    )

    hint = ash_install.ash_install_arguments()
    record = ash_install._direct_url()

    assert hint == RELEASE
    assert record is None
    assert_ash_warning_naming(capture, "direct_url.json", "UTF-8")


def test_a_repeated_commit_is_refused_and_named(dist_info, capture):
    _install(
        dist_info,
        json_text_with_repeated_member(_record(), "/vcs_info/commit_id", "e" * 40),
    )

    hint = ash_install.ash_install_arguments()
    record = ash_install._direct_url()

    assert hint == RELEASE
    assert record is None
    assert_ash_warning_naming(capture, "direct_url.json", "commit_id", "more than once")


@pytest.mark.parametrize("row", KEY_ROWS, ids=KEY_ROW_IDS)
def test_a_repeated_key_is_named_on_one_line(row, dist_info, capture):
    _install(dist_info, text_repeating_a_key(_record(), row.key))

    hint = ash_install.ash_install_arguments()
    texts = ash_messages(capture)

    assert hint == RELEASE
    assert_ash_warning_naming(
        capture,
        "direct_url.json",
        f"writes a key twice (key '{row.shown}' appears more than once at the top level)",
    )
    assert not [t for t in texts if any(raw in t for raw in row.raw)]
    assert_not_echoed(texts)


@pytest.mark.parametrize(
    ("pointer", "where"),
    [("", "at the top level"), ("/vcs_info", "in the object at /vcs_info")],
    ids=["top-level", "nested"],
)
def test_a_key_of_a_megabyte_is_cut_and_counted(dist_info, capture, pointer, where):
    _install(dist_info, text_repeating_a_key(_record(), huge_key(), pointer))
    cut = cut_key(ash_install._REPEATED_KEY_SHOWN_CHARACTERS)

    hint = ash_install.ash_install_arguments()
    said = assert_ash_warning_naming(
        capture,
        "direct_url.json",
        f"writes a key twice (key '{cut}' appears more than once {where})",
    )
    message = said.getMessage()

    assert hint == RELEASE
    assert len(message) < 1000
    assert_not_echoed(ash_messages(capture))


def test_a_pointer_of_a_megabyte_is_cut_and_counted(dist_info, capture):
    # The repeated key is short; the key above it is a megabyte, and the pointer to
    # the repeat joins it, so a cut of the key alone leaves the message that long.
    _install(dist_info, text_repeating_a_key_under_a_huge_key(_record()))
    cut = cut_pointer(ash_install._REPEATED_KEY_SHOWN_CHARACTERS)

    hint = ash_install.ash_install_arguments()
    said = assert_ash_warning_naming(
        capture,
        "direct_url.json",
        f"writes a key twice (key 'x' appears more than once in the object at {cut})",
    )
    message = said.getMessage()
    # The reason is also what the process remembers it said, for as long as it runs.
    remembered = [len(reason) for reason in ash_install._UNUSABLE_SAID]

    assert hint == RELEASE
    assert len(message) < 1000
    assert remembered
    assert max(remembered) < 1000
    assert_not_echoed(ash_messages(capture))


def test_the_container_sweep_and_the_install_hint_cut_at_one_bound():
    sweep = container_leftovers._REPEATED_KEY_SHOWN_CHARACTERS
    hint = ash_install._REPEATED_KEY_SHOWN_CHARACTERS

    assert sweep == hint


def test_the_container_sweep_and_the_install_hint_cut_a_key_and_a_pointer_alike():
    error = RepeatedKeyError(RepeatedKey(huge_key(), "/" + huge_key()))

    from_the_sweep = container_leftovers.repeated_key_text(error)
    from_the_hint = ash_install._repeated_key_text(error)
    alike = from_the_sweep == from_the_hint

    assert alike


def test_a_truncated_record_is_named(dist_info, capture):
    _install(dist_info, cut_inside(json_text(_record()), '"commit_id"'))

    hint = ash_install.ash_install_arguments()

    assert hint == RELEASE
    assert_ash_warning_naming(capture, "direct_url.json", "JSON")


@pytest.mark.parametrize(
    ("text", "needle"),
    [
        ("", "an empty file"),
        ("null\n", "not a JSON object"),
        ("[" * 100000, "nests too deeply"),
    ],
    ids=["empty-file", "null", "too-deep"],
)
def test_an_empty_null_or_too_deep_record_is_named(dist_info, capture, text, needle):
    _install(dist_info, text)

    hint = ash_install.ash_install_arguments()

    assert hint == RELEASE
    assert_ash_warning_naming(capture, "direct_url.json", needle)


def test_a_reason_is_said_once_per_process(dist_info, capture):
    _install(dist_info, json_text([_record()]))

    ash_install.ash_install_arguments()
    ash_install.ash_install_arguments()
    said = [m for m in captured_messages(capture) if "JSON object" in m]

    assert len(said) == 1


@pytest.mark.parametrize(
    "commit",
    [
        "c" * 39,
        "c" * 41,
        "c" * 63,
        "c" * 65,
        "g" * 40,
        "v3.6.2",
        " " + "c" * 40,
        "c" * 40 + "\n",
        chr(0x663) * 40,
    ],
    ids=[
        "one-short-of-sha1",
        "one-past-sha1",
        "one-short-of-sha256",
        "one-past-sha256",
        "not-hex",
        "a-tag-name",
        "leading-space",
        "trailing-newline",
        "non-ascii-digits",
    ],
)
def test_a_commit_that_is_not_a_full_hash_is_refused_and_named(
    dist_info, capture, commit
):
    _install_commit(dist_info, commit)

    hint = ash_install.ash_install_arguments()

    assert hint == RELEASE
    assert_ash_warning_naming(capture, "direct_url.json", "commit_id", "commit hash")


def test_an_oversized_commit_is_refused_and_not_echoed(dist_info, capture):
    _install_commit(dist_info, CANARY + "c" * (1 << 20))

    hint = ash_install.ash_install_arguments()

    assert hint == RELEASE
    assert_ash_warning_naming(capture, "direct_url.json", "commit_id", "commit hash")
    assert_not_echoed(ash_messages(capture))


def test_a_lone_surrogate_commit_is_refused_and_named(dist_info, capture):
    _install(
        dist_info, json_text_with_lone_surrogate_at(_record(), "/vcs_info/commit_id")
    )

    hint = ash_install.ash_install_arguments()

    # A tree that keeps the commit builds a hint that holds the lone surrogate, so
    # the hint is compared as an ASCII render and the check is run through
    # ascii_failure: neither failure can put the raw character into the report.
    assert ascii(hint) == ascii(RELEASE)
    ascii_failure(
        assert_ash_warning_naming,
        capture,
        "direct_url.json",
        "commit_id",
        "commit hash",
    )


# PIN rows: nothing is lost at the base.


def test_a_valid_record_names_its_commit(dist_info, capture):
    _install(dist_info, json_text(_record()))

    hint = ash_install.ash_install_arguments()

    assert hint == HINT
    assert_no_ash_warning(capture)


def test_no_record_gives_the_release_form_without_a_warning(dist_info, capture):
    hint = ash_install.ash_install_arguments()

    assert hint == RELEASE
    assert_no_ash_warning(capture)


def test_an_unknown_vcs_is_written_as_recorded(dist_info, capture):
    _install(dist_info, json_text(with_value_at(_record(), "/vcs_info/vcs", "hg")))

    hint = ash_install.ash_install_arguments()

    assert hint == shlex.quote(f"hg+{GIT_URL}@{COMMIT}")
    assert_no_ash_warning(capture)


@pytest.mark.parametrize(
    "commit",
    ["c" * 64, "ABCDEF0123" * 4, "aB3d" * 16],
    ids=["sha256", "upper-case-sha1", "mixed-case-sha256"],
)
def test_a_full_commit_hash_in_either_case_is_written_as_recorded(
    dist_info, capture, commit
):
    _install_commit(dist_info, commit)

    hint = ash_install.ash_install_arguments()

    assert hint == shlex.quote(f"git+{GIT_URL}@{commit}")
    assert_no_ash_warning(capture)


def test_an_unknown_field_is_ignored(dist_info, capture):
    _install(dist_info, json_text(with_member(_record(), "", "note", "x")))

    hint = ash_install.ash_install_arguments()

    assert hint == HINT
    assert_no_ash_warning(capture)
