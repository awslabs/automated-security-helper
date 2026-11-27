"""One bad byte in the forced-binaries record hides no other recorded force.

The record is written by ASH's own writer under a home of the test's own, then
made out of spec at one entry (or as a whole). The read side, the write side
and the scanners' dependency check are driven in-process; the tool files are
hashed and never run.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from automated_security_helper.base import scanner_plugin as scanner_plugin_module
from automated_security_helper.utils import install_providers as ip
from automated_security_helper.utils.install_providers import (
    ForcedBinary,
    forced_binaries_record_path,
    read_forced_binaries,
    record_forced_binaries,
    recorded_forced_binary,
    validate_forced_binary,
)
from automated_security_helper.utils.subprocess_utils import ALLOW_IN_TREE_TOOLS_ENV
from tests.unit.data_loss.dl_kit.dl_mutations import (
    CANARY,
    UNDECODABLE_UTF8,
    cut_inside,
    get_at,
    json_text,
    json_text_with_lone_surrogate_at,
    json_text_with_repeated_member,
    oversized_text,
    with_member,
    with_value_at,
    without_member,
    write_bytes,
    write_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_messages,
    assert_ash_warning_naming,
    assert_bytes_unchanged,
    assert_no_ash_warning,
    assert_not_echoed,
)
from tests.unit.data_loss.install_records.dl_install_records import (
    forced,
    make_scanner,
    tool_files,
    use_own_home,
    write_record,
)

pytestmark = pytest.mark.unit

_NAMES = ("checkov", "semgrep", "trivy")
_ON_POSIX = pytest.mark.skipif(
    sys.platform == "win32", reason="the path encoding differs there"
)


@pytest.fixture
def scene(tmp_path, monkeypatch):
    """Three recorded tools plus a fourth tool file and a spare one."""
    use_own_home(monkeypatch, tmp_path)
    tools = tool_files(tmp_path, (*_NAMES, "grype", "other"))
    path, document = write_record({key: tools[key] for key in _NAMES})
    return tools, path, document


def _where_present(name: str):
    """A name install_providers gains when the record says why it is unusable.

    None where the module does not have it, so a case that holds with or without
    the name can still run its other checks.
    """
    return getattr(ip, name, None)


def _required(name: str):
    """The same name, for a case that measures it: the case fails here, naming it."""
    found = getattr(ip, name, None)
    assert found is not None, f"install_providers has no {name}"
    return found


def _siblings_on_record(tools, bad: str | None) -> None:
    for key in _NAMES:
        if key == bad:
            continue
        found = recorded_forced_binary(key)
        assert isinstance(found, ForcedBinary), (key, found)
        assert found.path == tools[key]
        assert found.sha256 == forced(key, tools[key]).sha256


def test_the_record_as_written_reads_back_whole_with_no_warning(scene, capture):
    tools, path, _ = scene

    problem_of = _where_present("forced_binaries_record_problem")
    if problem_of is not None:
        assert problem_of() is None
    assert set(read_forced_binaries()) == set(_NAMES)
    _siblings_on_record(tools, None)
    assert_no_ash_warning(capture)


# ------------------------------------------------------------- a record that cannot be read

_DOCUMENT_PROBLEMS = [
    pytest.param(
        lambda document, tools: json_text([document]).encode("utf-8"),
        "cannot be read: it does not hold a JSON object",
        id="wrong-type-document",
    ),
    pytest.param(
        lambda document, tools: json_text(
            with_value_at(document, "/binaries", [])
        ).encode("utf-8"),
        "its binaries member is not an object",
        id="wrong-type-binaries",
    ),
    pytest.param(
        lambda document, tools: (
            json_text(
                with_value_at(document, "/binaries/semgrep/recorded_by", "dl-marker")
            )
            .encode("utf-8")
            .replace(b"dl-marker", b"dl-" + UNDECODABLE_UTF8 + b"marker")
        ),
        "it is not UTF-8 text",
        id="undecodable-bytes",
    ),
    pytest.param(
        lambda document, tools: json_text_with_repeated_member(
            document,
            "/binaries/semgrep",
            with_value_at(
                get_at(document, "/binaries/semgrep"), "/path", str(tools["other"])
            ),
        ).encode("utf-8"),
        "it writes a key more than once "
        "(key 'semgrep' appears more than once in the object at /binaries)",
        id="repeated-key",
    ),
    pytest.param(
        lambda document, tools: cut_inside(json_text(document), '"trivy"').encode(
            "utf-8"
        ),
        "it is not a complete JSON document (line",
        id="truncated",
    ),
]


@pytest.mark.parametrize(("damage", "needle"), _DOCUMENT_PROBLEMS)
def test_a_record_that_cannot_be_read_says_why(scene, damage, needle):
    problem_of = _required("forced_binaries_record_problem")
    on_record = _required("forced_binary_on_record")
    tools, path, document = scene
    write_bytes(path, damage(document, tools))

    problem = problem_of()

    assert problem is not None and needle in problem
    assert str(path) in problem
    # The reader's contract is kept: no force is used, and nothing raises.
    assert read_forced_binaries() == {}
    assert on_record("checkov") == problem


@pytest.mark.parametrize(("damage", "needle"), _DOCUMENT_PROBLEMS)
def test_a_run_over_a_record_that_cannot_be_read_keeps_its_bytes(
    scene, capture, damage, needle
):
    tools, path, document = scene
    # A value the record carries that no message may repeat: in an entry, and
    # at the top level, which every damage below keeps one way or the other.
    document = with_value_at(
        document, "/binaries/checkov/recorded_by", "set by " + CANARY
    )
    document = with_member(document, "", "note", "kept by hand " + CANARY)
    write_bytes(path, damage(document, tools))
    before = path.read_bytes()
    assert CANARY.encode() in before

    record_forced_binaries([forced("grype", tools["grype"])])

    kept = sorted(path.parent.glob(path.name + ".unreadable-*"))
    assert len(kept) == 1, kept
    assert_bytes_unchanged(kept[0], before)
    assert set(json.loads(path.read_text(encoding="utf-8"))["binaries"]) == {"grype"}
    assert_ash_warning_naming(
        capture, "Setting the forced-binaries record aside", needle, kept[0].name
    )
    assert_not_echoed(ash_messages(capture))


# --------------------------------------------------------- one entry that cannot be used


def _semgrep_member(document: dict, member: str) -> str:
    return get_at(document, f"/binaries/semgrep/{member}")


def _semgrep_with(document: dict, member: str, value: object) -> dict:
    """The document with one member of the middle entry replaced."""
    return with_value_at(document, f"/binaries/semgrep/{member}", value)


_ENTRY_PROBLEMS = [
    pytest.param(
        lambda document, tools: with_value_at(
            document, "/binaries/semgrep/sha256", 123
        ),
        "has no sha256",
        id="wrong-type-entry",
    ),
    pytest.param(
        lambda document, tools: without_member(document, "/binaries/semgrep/path"),
        "has no path",
        id="missing-field",
    ),
    pytest.param(
        lambda document, tools: with_value_at(document, "/binaries/semgrep/path", ""),
        "has no path",
        id="empty-field",
    ),
    pytest.param(
        lambda document, tools: _semgrep_with(document, "sha256", ""),
        "has no sha256",
        id="empty-field-sha256",
    ),
    pytest.param(
        lambda document, tools: _semgrep_with(
            document, "sha256", _semgrep_member(document, "sha256")[:63]
        ),
        "has no sha256",
        id="out-of-range-sha256-short",
    ),
    pytest.param(
        lambda document, tools: _semgrep_with(
            document, "sha256", _semgrep_member(document, "sha256")[:-1] + "g"
        ),
        "has no sha256",
        id="bad-enum-sha256-not-hex",
    ),
    pytest.param(
        lambda document, tools: _semgrep_with(
            document, "path", _semgrep_member(document, "path") + chr(0)
        ),
        "names a path this system cannot open",
        id="bad-path-nul",
    ),
]


@pytest.mark.parametrize(("damage", "needle"), _ENTRY_PROBLEMS)
def test_an_entry_that_cannot_be_used_is_named_and_its_siblings_are_kept(
    scene, damage, needle
):
    on_record = _required("forced_binary_on_record")
    tools, path, document = scene
    write_text(path, json_text(damage(document, tools)))

    reason = on_record("semgrep")

    assert isinstance(reason, str), reason
    assert reason.startswith(f"its entry in {path}"), reason
    assert needle in reason, reason
    _siblings_on_record(tools, "semgrep")


def test_a_digest_written_in_capitals_is_still_the_recorded_one(scene):
    tools, path, document = scene
    digest = _semgrep_member(document, "sha256")
    assert digest != digest.upper()
    write_text(path, json_text(_semgrep_with(document, "sha256", digest.upper())))

    found = recorded_forced_binary("semgrep")

    assert isinstance(found, ForcedBinary), found
    assert found.path == tools["semgrep"]
    assert found.sha256 == digest
    _siblings_on_record(tools, "semgrep")


def test_a_path_holding_a_nul_is_no_usable_file_and_raises_nothing(scene):
    tools, _, _ = scene
    recorded = forced("semgrep", tools["semgrep"])
    holding_a_nul = ForcedBinary(
        scanner_key="semgrep",
        path=Path(str(tools["semgrep"]) + chr(0)),
        sha256=recorded.sha256,
    )

    # The same file and digest without the NUL is the control.
    assert ip.forced_binary_still_usable(recorded) is True
    assert ip.forced_binary_still_usable(holding_a_nul) is False


@_ON_POSIX
def test_a_path_with_a_lone_surrogate_is_named_and_raises_nothing(scene):
    on_record = _required("forced_binary_on_record")
    tools, path, document = scene
    write_text(
        path, json_text_with_lone_surrogate_at(document, "/binaries/semgrep/path")
    )

    reason = on_record("semgrep")

    assert isinstance(reason, str)
    assert "names a path this system cannot open" in reason
    _siblings_on_record(tools, "semgrep")


def test_a_file_that_was_deleted_after_it_was_recorded_is_the_changed_file(scene):
    on_record = _required("forced_binary_on_record")
    changed = _required("FORCED_FILE_CHANGED")
    tools, _, _ = scene
    tools["semgrep"].unlink()

    assert on_record("semgrep") == changed
    _siblings_on_record(tools, "semgrep")


def test_a_one_megabyte_note_in_an_entry_keeps_every_force(scene, capture):
    tools, path, document = scene
    write_text(
        path,
        json_text(
            with_value_at(
                document, "/binaries/semgrep/recorded_by", oversized_text(2**20)
            )
        ),
    )

    _siblings_on_record(tools, None)
    assert_no_ash_warning(capture)


# ------------------------------------------------------------------- the write side


def test_a_run_adds_its_force_and_keeps_the_others_as_recorded(scene, capture):
    tools, path, document = scene

    record_forced_binaries([forced("grype", tools["grype"])])

    after = json.loads(path.read_text(encoding="utf-8"))["binaries"]
    assert set(after) == {*_NAMES, "grype"}
    for key in _NAMES:
        assert after[key] == document["binaries"][key]
    assert not list(path.parent.glob(path.name + ".unreadable-*"))
    assert_no_ash_warning(capture)


def test_a_key_of_the_record_the_writer_does_not_know_survives_a_rewrite(
    scene, capture
):
    tools, path, document = scene
    note = "kept by hand " + CANARY
    write_text(path, json_text(with_member(document, "", "note", note)))

    record_forced_binaries([forced("grype", tools["grype"])])

    after = json.loads(path.read_text(encoding="utf-8"))
    assert after["note"] == note
    for key in _NAMES:
        assert after["binaries"][key] == document["binaries"][key]
    assert "grype" in after["binaries"]
    assert_no_ash_warning(capture)


# ------------------------------------------------------ the scanners' dependency check


@pytest.fixture
def off_path(monkeypatch):
    """The scanner's command is nowhere on PATH, so only the record can satisfy it."""
    monkeypatch.setattr(
        scanner_plugin_module, "find_executable", lambda *_a, **_k: None
    )


@pytest.fixture
def stub_scene(tmp_path, monkeypatch, off_path):
    use_own_home(monkeypatch, tmp_path)
    tools = tool_files(tmp_path, ("checkov", "stub", "trivy"))
    path, document = write_record(tools)
    return make_scanner(tmp_path), tools, path, document


def test_the_scanner_is_satisfied_by_its_recorded_force_with_no_warning(
    stub_scene, capture
):
    scanner, *_ = stub_scene

    assert scanner.validate_plugin_dependencies() is True
    assert_no_ash_warning(capture)


def test_a_record_that_cannot_be_read_is_named_by_the_dependency_check(
    stub_scene, capture
):
    scanner, tools, path, document = stub_scene
    write_text(path, json_text([document]))

    assert scanner.validate_plugin_dependencies() is False
    assert_ash_warning_naming(
        capture, "stub: no recorded --binary-path force is used", "cannot be read"
    )


def test_an_entry_that_cannot_be_used_is_named_by_the_dependency_check(
    stub_scene, capture
):
    scanner, tools, path, document = stub_scene
    write_text(path, json_text(with_value_at(document, "/binaries/stub/sha256", 123)))

    assert scanner.validate_plugin_dependencies() is False
    assert_ash_warning_naming(
        capture, "stub: no recorded --binary-path force is used", "has no sha256"
    )


def test_a_recorded_file_that_is_gone_is_named_by_the_dependency_check(
    stub_scene, capture
):
    scanner, tools, path, document = stub_scene
    tools["stub"].unlink()

    assert scanner.validate_plugin_dependencies() is False
    assert_ash_warning_naming(
        capture, "stub:", "is no longer the one --binary-path validated"
    )


@_ON_POSIX
def test_a_recorded_path_with_a_lone_surrogate_is_named_by_the_dependency_check(
    stub_scene, capture
):
    scanner, tools, path, document = stub_scene
    write_text(path, json_text_with_lone_surrogate_at(document, "/binaries/stub/path"))

    assert scanner.validate_plugin_dependencies() is False
    assert_ash_warning_naming(capture, "stub:", "names a path this system cannot open")


def test_a_recorded_path_with_a_nul_is_named_and_the_check_takes_its_own_route(
    stub_scene, capture, monkeypatch
):
    scanner, tools, path, document = stub_scene
    looked_up: list[str] = []

    def own_route(name, *_args, **_kwargs):
        looked_up.append(name)
        return None

    monkeypatch.setattr(scanner_plugin_module, "find_executable", own_route)
    nul_path = str(tools["stub"]) + chr(0)
    write_text(
        path,
        json_text(with_value_at(document, "/binaries/stub/path", nul_path)),
    )

    assert scanner.validate_plugin_dependencies() is False
    assert looked_up == ["stub-tool"]
    assert_ash_warning_naming(
        capture,
        "stub: no recorded --binary-path force is used",
        "names a path this system cannot open",
    )


# --------------------------------------------------- refusals of hostile input, pinned


def test_a_forced_path_inside_the_scanned_tree_is_refused(
    tmp_path, monkeypatch, capture
):
    monkeypatch.delenv(ALLOW_IN_TREE_TOOLS_ENV, raising=False)
    tree = tmp_path / "tree"
    tree.mkdir()
    inside = tool_files(tree, ("checkov",))["checkov"]

    refusal = validate_forced_binary("checkov", str(inside), source_dir=tree)

    assert isinstance(refusal, str)
    assert "is inside the scanned source tree" in refusal


@_ON_POSIX
def test_a_forced_symlink_is_refused(tmp_path, monkeypatch):
    monkeypatch.delenv(ALLOW_IN_TREE_TOOLS_ENV, raising=False)
    real = tool_files(tmp_path, ("checkov",))["checkov"]
    link = tmp_path / "link"
    link.symlink_to(real)

    refusal = validate_forced_binary("checkov", str(link), source_dir=None)

    assert isinstance(refusal, str)
    assert "the path is a symlink; name the file itself" in refusal


@_ON_POSIX
def test_a_forced_file_that_is_not_executable_is_refused(tmp_path):
    path = tool_files(tmp_path, ("checkov",))["checkov"]
    path.chmod(0o644)

    refusal = validate_forced_binary("checkov", str(path), source_dir=None)

    assert isinstance(refusal, str)
    assert "the file is not executable" in refusal


def test_a_forced_file_whose_content_changed_is_no_longer_the_validated_one(scene):
    tools, path, document = scene
    tools["checkov"].write_text("#!/bin/sh\necho replaced\n", encoding="utf-8")
    tools["checkov"].chmod(0o755)

    assert recorded_forced_binary("checkov") is None
    on_record = _where_present("forced_binary_on_record")
    if on_record is not None:
        assert on_record("checkov") == _required("FORCED_FILE_CHANGED")
    _siblings_on_record(tools, "checkov")
    assert forced_binaries_record_path() == path
