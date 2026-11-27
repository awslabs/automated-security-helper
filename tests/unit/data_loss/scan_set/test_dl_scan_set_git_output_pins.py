"""git's output as ASH reads it: one undecodable name never costs its siblings.

Pins. git is never started; its answers are fed in as bytes through a stand-in for
the process call. On POSIX a name that is not UTF-8 is kept as the surrogate the
filesystem decode gives it; under the Windows codec the read raises, loudly, and the
listing lookups answer None for the whole listing (the safe side). Output that ends
inside a name is not read as a list: both diff readers answer it as a failed diff,
None and one warning that names nothing of the cut name.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from automated_security_helper.utils import get_scan_set as gss
from automated_security_helper.utils.git_command import decode_git_output
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_no_ash_warning,
    assert_not_echoed,
    assert_refusal,
    ash_messages,
    ash_warnings,
)
from tests.unit.data_loss.scan_set.dl_scan_set_tree import (
    GitStandIn,
    nul_joined,
    use_codec,
    use_git,
)

pytestmark = pytest.mark.unit

ODD = b"caf" + bytes([0xE9]) + b".py"
# In an order no sort of these names gives (not byte order, not case-folded order,
# not either reversed), so a reader that sorts what git printed shows.
SIBLINGS = [b"lib/util.py", b"README.md", b"app.py"]
WITH_ODD = nul_joined(b"app.py", ODD, b"lib/util.py")


def _paths(*names: str) -> list:
    return [Path(name) for name in names]


def test_control_siblings_alone_come_back_in_git_order(tmp_path, monkeypatch, capture):
    use_codec(monkeypatch, "surrogateescape")
    use_git(monkeypatch, GitStandIn(nul_joined(*SIBLINGS)))

    changed = gss.get_changed_files("main", cwd=tmp_path)
    staged = gss.get_staged_files(cwd=tmp_path)

    expected = _paths("lib/util.py", "README.md", "app.py")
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
    stand_in = use_git(
        monkeypatch,
        GitStandIn(nul_joined(b"src/a.py", b"src/" + ODD, b"src/b.py")),
    )

    assert gss.git_index_paths_below(tmp_path, "src") is None
    # The listing was asked for and answered, so the None is the decode's.
    assert [argv for argv in stand_in.calls if "ls-files" in argv], stand_in.calls


def test_control_the_same_listing_without_the_odd_name_is_answered_under_the_windows_codec(
    tmp_path, monkeypatch
):
    use_codec(monkeypatch, "surrogatepass")
    stand_in = use_git(monkeypatch, GitStandIn(nul_joined(b"src/a.py", b"src/b.py")))

    assert gss.git_index_paths_below(tmp_path, "src") == ["src/a.py", "src/b.py"]
    assert [argv for argv in stand_in.calls if "ls-files" in argv], stand_in.calls


def test_pin_the_shared_decoder_keeps_the_bad_byte_as_a_surrogate_everywhere():
    text = decode_git_output(WITH_ODD)

    assert text == "app.py\0caf" + chr(0xDCE9) + ".py\0lib/util.py\0"


@pytest.mark.parametrize(
    "reader, arguments, needle",
    [
        (
            gss.get_changed_files,
            ("main",),
            "changed-file list that ends inside a name",
        ),
        (gss.get_staged_files, (), "staged-file list that ends inside a name"),
    ],
    ids=["changed-files", "staged-files"],
)
def test_output_cut_inside_the_last_name_is_answered_none_with_one_warning(
    tmp_path, monkeypatch, capture, reader, arguments, needle
):
    use_codec(monkeypatch, "surrogateescape")
    cut = b"app.py" + bytes([0]) + b"lib/ut" + CANARY.encode("ascii")
    use_git(monkeypatch, GitStandIn(cut))

    assert reader(*arguments, cwd=tmp_path) is None

    warnings = ash_warnings(capture)
    assert len(warnings) == 1, ash_messages(capture)
    assert needle in warnings[0].getMessage()
    # Neither the cut name nor any part of it is in the line.
    assert_not_echoed(ash_messages(capture))
    assert_not_echoed(ash_messages(capture), value="lib/ut")


def test_pin_an_attribute_after_a_worktree_path_is_not_a_worktree(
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
