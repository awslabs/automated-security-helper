"""git's output as ASH reads it: one undecodable name never costs its siblings.

Pins. git is never started; its answers are fed in as bytes through a stand-in for
the process call. On POSIX a name that is not UTF-8 is kept as the surrogate the
filesystem decode gives it; under the Windows codec the read raises, loudly, and the
listing lookups answer None for the whole listing (the safe side).
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from automated_security_helper.utils import get_scan_set as gss
from automated_security_helper.utils.git_command import decode_git_output
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_refusal,
)
from tests.unit.data_loss.scan_set.dl_scan_set_tree import (
    GitStandIn,
    nul_joined,
    use_codec,
    use_git,
)

pytestmark = pytest.mark.unit

ODD = b"caf" + bytes([0xE9]) + b".py"
SIBLINGS = [b"README.md", b"app.py", b"lib/util.py"]
WITH_ODD = nul_joined(b"app.py", ODD, b"lib/util.py")


def _paths(*names: str) -> list:
    return [Path(name) for name in names]


def test_control_siblings_alone_come_back_in_git_order(tmp_path, monkeypatch, capture):
    use_codec(monkeypatch, "surrogateescape")
    use_git(monkeypatch, GitStandIn(nul_joined(*SIBLINGS)))

    changed = gss.get_changed_files("main", cwd=tmp_path)
    staged = gss.get_staged_files(cwd=tmp_path)

    expected = _paths("README.md", "app.py", "lib/util.py")
    assert changed == expected
    assert staged == expected
    assert_no_ash_warning(capture)


def test_pin_git_not_installed_answers_none_and_says_so(tmp_path, monkeypatch, capture):
    use_codec(monkeypatch, "surrogateescape")
    monkeypatch.setattr(gss, "_git_executable", lambda: None)

    assert gss.get_changed_files("main", cwd=tmp_path) is None
    assert_ash_warning_naming(capture, "reporting every finding")


def test_pin_nothing_changed_is_an_empty_list(tmp_path, monkeypatch, capture):
    use_codec(monkeypatch, "surrogateescape")
    use_git(monkeypatch, GitStandIn(b""))

    assert gss.get_changed_files("main", cwd=tmp_path) == []
    assert_no_ash_warning(capture)


def test_pin_a_failed_diff_answers_none_and_says_so(tmp_path, monkeypatch, capture):
    use_codec(monkeypatch, "surrogateescape")
    use_git(monkeypatch, GitStandIn(b"", returncode=128))

    assert gss.get_changed_files("main", cwd=tmp_path) is None
    assert_ash_warning_naming(
        capture, "git diff against main failed (rc=128)", "reporting every finding"
    )


def test_pin_a_base_ref_git_would_read_as_an_option_is_refused_before_git_runs(
    tmp_path, monkeypatch
):
    use_codec(monkeypatch, "surrogateescape")
    stand_in = use_git(monkeypatch, GitStandIn(nul_joined(*SIBLINGS)))

    with pytest.raises(gss.InvalidBaseRefError) as excinfo:
        gss.get_changed_files("--output=x", cwd=tmp_path)

    assert_refusal(
        excinfo, gss.InvalidBaseRefError, "Refusing --base-ref", "starts with '-'"
    )
    assert stand_in.calls == []


def test_pin_a_name_that_is_not_utf8_is_kept_and_its_siblings_survive_on_posix(
    tmp_path, monkeypatch, capture
):
    use_codec(monkeypatch, "surrogateescape")
    stand_in = use_git(monkeypatch, GitStandIn(WITH_ODD))

    changed = gss.get_changed_files("main", cwd=tmp_path)
    staged = gss.get_staged_files(cwd=tmp_path)

    expected = _paths("app.py", "caf" + chr(0xDCE9) + ".py", "lib/util.py")
    assert changed == expected
    assert staged == expected
    assert_no_ash_warning(capture)
    diffs = [argv for argv in stand_in.calls if "diff" in argv]
    assert diffs
    for argv in diffs:
        assert "core.fsmonitor=false" in argv, argv
        assert "core.hooksPath=/dev/null" in argv, argv
        assert argv.index("core.fsmonitor=false") < argv.index("diff"), argv
        assert argv.index("core.hooksPath=/dev/null") < argv.index("diff"), argv


def test_pin_a_name_that_is_not_utf8_raises_loudly_under_the_windows_codec(
    tmp_path, monkeypatch
):
    use_codec(monkeypatch, "surrogatepass")
    use_git(monkeypatch, GitStandIn(WITH_ODD))

    with pytest.raises(UnicodeDecodeError):
        gss.get_changed_files("main", cwd=tmp_path)
    with pytest.raises(UnicodeDecodeError):
        gss.get_staged_files(cwd=tmp_path)


def test_pin_a_listing_with_a_name_that_is_not_utf8_answers_none_under_the_windows_codec(
    tmp_path, monkeypatch
):
    use_codec(monkeypatch, "surrogatepass")
    use_git(
        monkeypatch,
        GitStandIn(nul_joined(b"src/a.py", b"src/" + ODD, b"src/b.py")),
    )

    assert gss.git_index_paths_below(tmp_path, "src") is None


def test_pin_the_shared_decoder_keeps_the_bad_byte_as_a_surrogate_everywhere():
    text = decode_git_output(WITH_ODD)

    assert text == "app.py\0caf" + chr(0xDCE9) + ".py\0lib/util.py\0"


def test_pin_output_cut_inside_the_last_name_is_kept_as_written(
    tmp_path, monkeypatch, capture
):
    use_codec(monkeypatch, "surrogateescape")
    use_git(monkeypatch, GitStandIn(b"app.py" + bytes([0]) + b"lib/ut"))

    assert gss.get_changed_files("main", cwd=tmp_path) == _paths("app.py", "lib/ut")
    assert_no_ash_warning(capture)


def test_pin_an_attribute_after_a_worktree_path_is_skipped_by_design(
    tmp_path, monkeypatch
):
    repo = Path(os.path.abspath(os.sep + "repo"))
    stdout = (
        b"worktree "
        + os.fsencode(str(repo / "proj"))
        + bytes([0])
        + b"HEAD "
        + b"0" * 40
        + bytes([0, 0])
    )
    use_codec(monkeypatch, "surrogateescape")
    use_git(monkeypatch, GitStandIn(stdout))

    assert gss.git_worktree_paths(tmp_path) == {repo / "proj"}
