"""A git delivery onto a volume that folds case. git writes one file of each
colliding group and, for a clone, exits 0 with a warning; for the checkout of a ref
it prints nothing. The delivery succeeds either way, and the paths the tree lacks
are named: in a warning, to the caller that asks for them, and in the answer of the
tool.

git is replaced by a stand-in that answers with data; nothing is cloned.
"""

import locale
import os
import sys
import time
from unittest.mock import patch

import pytest

from automated_security_helper.cli.mcp import sessions
from automated_security_helper.cli.mcp import source_delivery as sd
from automated_security_helper.cli.mcp_tools import mcp_set_source_git
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_warnings,
    assert_ash_warning_naming,
    assert_mapping_survives,
    assert_no_ash_warning,
)
from tests.unit.data_loss.mcp_deliveries.dl_express_delivery_doubles import (
    NUL,
    fake_git,
    git_collision_stderr,
    read_tree,
)

pytestmark = pytest.mark.unit

SESSION = "dl-git-session"
URL = "https://example.com/team/demo.git"

# What the volume wrote: one of the two spellings of docs/notes.md.
DELIVERED = {
    "README.md": b"# demo\n",
    "src/app.py": b"print(1)\n",
    "docs/notes.md": b"second\n",
}

# The repository holds both spellings; the volume could write only one of them.
COLLIDING = ["docs/Notes.md", "docs/notes.md"]

# What git lists for the checkout of a ref of that repository: every path it holds.
LISTED = ["README.md", "src/app.py", *COLLIDING]

# Twenty-five groups of two spellings, fifty paths: more than a warning or an answer
# names. The volume wrote the lowercase spelling of each group.
MANY_PAIRS = [(f"docs/Name{n:02d}.md", f"docs/name{n:02d}.md") for n in range(25)]
MANY_LISTED = [name for pair in MANY_PAIRS for name in pair]
MANY_WRITTEN = {lower: b"x\n" for _, lower in MANY_PAIRS}

# A listing that fails: how the stand-in makes it fail, and the text of git's that
# the warning is to carry.
LISTING_FAILURES = [
    pytest.param(
        {"listing_returncode": 128, "listing_stderr": "fatal: bad index file\n"},
        "bad index file",
        id="git exits non-zero",
    ),
    pytest.param(
        {"listing_raises": OSError("git is gone")},
        "git is gone",
        id="git cannot be run",
    ),
    pytest.param(
        {"listing_raises": sd.GitTimeoutError("git command did not finish in time")},
        "did not finish",
        id="git runs too long",
    ),
]


@pytest.fixture(autouse=True)
def resolved_git(monkeypatch):
    monkeypatch.setattr(sd, "_git_executable", lambda: "/opt/git/bin/git")


@pytest.fixture(autouse=True)
def session_cleared(tmp_path):
    """The session's record is cleared even when an assertion fails."""
    yield
    sd.clear_source(SESSION, workspace_root=tmp_path / "ws")


@pytest.fixture
def tool_workspace(tmp_path, monkeypatch):
    """The workspace root and the allowed host the tool reads from the environment."""
    workspace = tmp_path / "ws"
    workspace.mkdir(exist_ok=True)
    os.chmod(workspace, 0o700)
    monkeypatch.setenv("ASH_MCP_WORKSPACE_ROOT", str(workspace))
    monkeypatch.setenv(sd.ASH_MCP_GIT_ALLOWED_HOSTS_ENV, "example.com")
    sessions.reset_default_registry_for_tests()
    yield workspace
    sessions.reset_default_registry_for_tests()


@pytest.fixture
def case_sensitive_volume(tmp_path):
    """The case runs only where the volume writes two spellings of a name apart."""
    probe = tmp_path / "fold-probe"
    probe.write_bytes(b"")
    try:
        folds = (tmp_path / "FOLD-PROBE").exists()
    finally:
        probe.unlink()
    if folds:
        pytest.skip("this volume folds case, so it cannot write the two names apart")


def deliver(tmp_path, runner, *, ref=None, collided=None):
    workspace = tmp_path / "ws"
    workspace.mkdir(exist_ok=True)
    # A workspace root other accounts can list is reported by ASH; the mode is
    # set here so the cases do not depend on the umask of the process running them.
    os.chmod(workspace, 0o700)
    # Handed over only by a case that asks for the paths, so every other case makes
    # the call it always made.
    more = {} if collided is None else {"collided_paths": collided}
    with patch.object(sd, "_run_git", side_effect=runner):
        target = sd.set_source_git(
            url=URL, ref=ref, workspace_root=workspace, session_id=SESSION, **more
        )
    return target, workspace


def deliver_through_the_tool(runner, *, ref=None):
    with patch.object(sd, "_run_git", side_effect=runner):
        return mcp_set_source_git(url=URL, ref=ref, session_id=SESSION)


def subcommands(runner) -> list:
    known = ("clone", "rev-parse", "fetch", "checkout", "ls-files")
    return [
        next((word for word in argv if word in known), "unknown: " + " ".join(argv))
        for argv in runner.calls.argvs
    ]


def test_a_clean_clone_is_delivered_whole_without_a_warning(tmp_path, capture):
    runner = fake_git(DELIVERED)
    target, workspace = deliver(tmp_path, runner)
    assert_mapping_survives(DELIVERED, read_tree(target), bad_key=None)
    assert_no_ash_warning(capture)


def test_the_paths_git_reports_as_collided_reach_the_caller(tmp_path, capture):
    stderr = git_collision_stderr(COLLIDING)
    runner = fake_git(DELIVERED, clone_stderr=stderr)
    collided = []
    target, workspace = deliver(tmp_path, runner, collided=collided)
    tree = read_tree(target)
    assert tree["README.md"] == DELIVERED["README.md"]
    assert tree["src/app.py"] == DELIVERED["src/app.py"]
    # Plain names: the quotes git puts around them are not part of a path.
    assert collided == COLLIDING
    record = assert_ash_warning_naming(
        capture, "'docs/Notes.md'", "'docs/notes.md'", "differ only in case"
    )
    # git's header text is not a path
    assert "(e.g." not in record.getMessage()
    # No git command was added to report it: the same sequence as a clean clone.
    assert subcommands(runner) == ["clone", "rev-parse"]


def test_a_delivery_that_fails_after_the_clone_leaves_the_callers_list_empty(
    tmp_path, monkeypatch
):
    def refused(*args, **kwargs):
        raise sd.SessionWorkspaceError("the clone could not be moved into place")

    monkeypatch.setattr(sd, "_swap_into_place", refused)
    runner = fake_git(DELIVERED, clone_stderr=git_collision_stderr(COLLIDING))
    collided = []
    with pytest.raises(sd.SessionWorkspaceError):
        deliver(tmp_path, runner, collided=collided)
    assert collided == []


def test_the_answer_of_the_tool_names_the_paths_git_reports(tool_workspace):
    runner = fake_git(DELIVERED, clone_stderr=git_collision_stderr(COLLIDING))
    answer = deliver_through_the_tool(runner)
    assert answer == {
        "success": True,
        "source_dir": str(sd.get_session_source_dir(SESSION)),
        "collided_paths": COLLIDING,
        "collided_paths_total": 2,
    }


@pytest.mark.parametrize("ref", [None, "main"])
def test_a_delivery_that_lost_nothing_answers_as_before(tool_workspace, ref):
    answer = deliver_through_the_tool(fake_git(DELIVERED), ref=ref)
    assert answer == {
        "success": True,
        "source_dir": str(sd.get_session_source_dir(SESSION)),
    }


def test_a_ref_checkout_that_merged_paths_names_them_and_the_delivery_succeeds(
    tmp_path, capture
):
    runner = fake_git(DELIVERED, listed=LISTED)
    collided = []
    target, workspace = deliver(tmp_path, runner, ref="main", collided=collided)
    # Delivered as the volume wrote it: nothing is refused, nothing is rewritten.
    assert_mapping_survives(DELIVERED, read_tree(target), bad_key=None)
    assert collided == COLLIDING
    record = assert_ash_warning_naming(
        capture, "'docs/Notes.md'", "'docs/notes.md'", "differ only in case"
    )
    # Only the merged group is named: the paths the tree holds whole are not.
    assert "README.md" not in record.getMessage()
    assert len(ash_warnings(capture)) == 1
    assert subcommands(runner) == ["clone", "fetch", "checkout", "ls-files"]


def test_the_answer_of_a_ref_delivery_names_what_its_checkout_merged(tool_workspace):
    runner = fake_git(DELIVERED, listed=LISTED)
    answer = deliver_through_the_tool(runner, ref="main")
    assert answer == {
        "success": True,
        "source_dir": str(sd.get_session_source_dir(SESSION)),
        "collided_paths": COLLIDING,
        "collided_paths_total": 2,
    }


@pytest.mark.parametrize("ref", [None, "main"])
def test_the_answer_names_the_first_twenty_lost_paths_and_counts_them_all(
    tool_workspace, ref
):
    # Without a ref the fifty names come in git's report of the clone; with one,
    # in the listing that follows the checkout.
    if ref is None:
        runner = fake_git(MANY_WRITTEN, clone_stderr=git_collision_stderr(MANY_LISTED))
    else:
        runner = fake_git(MANY_WRITTEN, listed=MANY_LISTED)
    answer = deliver_through_the_tool(runner, ref=ref)
    assert answer["success"] is True
    assert answer["collided_paths"] == MANY_LISTED[:20]
    assert answer["collided_paths_total"] == 50


def test_the_answer_writes_a_control_character_in_a_lost_path_as_its_escape(
    tool_workspace,
):
    # Neither group has a member in the tree, so both read as merged.
    listed = [
        "README.md",
        "docs/a\x1b.md",
        "docs/A\x1b.md",
        "docs/b\nc.md",
        "docs/B\nc.md",
    ]
    runner = fake_git({"README.md": b"# demo\n"}, listed=listed)
    answer = deliver_through_the_tool(runner, ref="main")
    assert answer["success"] is True
    # Each control character is its escape: a backslash, an x and two hex digits.
    assert answer["collided_paths"] == [
        "docs/a\\x1b.md",
        "docs/A\\x1b.md",
        "docs/b\\x0ac.md",
        "docs/B\\x0ac.md",
    ]
    for name in answer["collided_paths"]:
        assert "\x1b" not in name
        assert "\n" not in name
    assert answer["collided_paths_total"] == 4


def test_a_ref_checkout_that_lost_nothing_is_delivered_whole_without_a_warning(
    tmp_path, capture
):
    runner = fake_git(DELIVERED, listed=list(DELIVERED))
    collided = []
    target, workspace = deliver(tmp_path, runner, ref="main", collided=collided)
    assert_mapping_survives(DELIVERED, read_tree(target), bad_key=None)
    assert collided == []
    assert_no_ash_warning(capture)
    assert subcommands(runner) == ["clone", "fetch", "checkout", "ls-files"]


@pytest.mark.parametrize("failure, git_text", LISTING_FAILURES)
def test_a_listing_that_fails_does_not_fail_the_delivery(
    tmp_path, capture, failure, git_text
):
    runner = fake_git(DELIVERED, listed=LISTED, **failure)
    collided = []
    target, workspace = deliver(tmp_path, runner, ref="main", collided=collided)
    # Delivered as before: nothing is refused, and nothing can be named.
    assert_mapping_survives(DELIVERED, read_tree(target), bad_key=None)
    assert collided == []
    # One warning says what is not known, with git's own text.
    assert_ash_warning_naming(capture, "git ls-files", git_text, "not named")
    assert len(ash_warnings(capture)) == 1
    assert subcommands(runner) == ["clone", "fetch", "checkout", "ls-files"]


def test_a_listing_that_runs_too_long_is_reported_as_a_timeout(tmp_path, capture):
    timeout = sd.GitTimeoutError(
        "git ls-files did not finish within 600 seconds and was stopped"
    )
    runner = fake_git(DELIVERED, listed=LISTED, listing_raises=timeout)
    collided = []
    deliver(tmp_path, runner, ref="main", collided=collided)
    # The delivery goes on, and the one warning says it was a time limit, not that
    # git could not be run.
    assert collided == []
    record = assert_ash_warning_naming(
        capture, "git ls-files", "did not finish", "not named"
    )
    assert "could not be run" not in record.getMessage()
    assert len(ash_warnings(capture)) == 1


def test_two_spellings_the_volume_writes_apart_are_not_named(
    tmp_path, capture, case_sensitive_volume
):
    apart = {**DELIVERED, "docs/Notes.md": b"first\n"}
    runner = fake_git(apart)
    collided = []
    target, workspace = deliver(tmp_path, runner, ref="main", collided=collided)
    assert_mapping_survives(apart, read_tree(target), bad_key=None)
    assert collided == []
    assert_no_ash_warning(capture)


def test_a_warning_about_many_merged_paths_names_twenty_and_counts_the_rest(
    tmp_path, capture
):
    runner = fake_git(MANY_WRITTEN, listed=MANY_LISTED)
    collided = []
    deliver(tmp_path, runner, ref="main", collided=collided)
    # The caller is told every path; the warning names the first twenty.
    assert collided == MANY_LISTED
    record = assert_ash_warning_naming(
        capture, "'docs/Name00.md'", "'docs/name09.md'", "and 30 more"
    )
    assert "'docs/Name10.md'" not in record.getMessage()


def test_a_clone_report_of_many_paths_names_twenty_in_the_warning_and_counts_the_rest(
    tmp_path, capture
):
    runner = fake_git(MANY_WRITTEN, clone_stderr=git_collision_stderr(MANY_LISTED))
    collided = []
    deliver(tmp_path, runner, collided=collided)
    # The caller is told every path; the warning names the first twenty.
    assert collided == MANY_LISTED
    record = assert_ash_warning_naming(
        capture, "'docs/Name00.md'", "'docs/name09.md'", "and 30 more"
    )
    assert "'docs/Name10.md'" not in record.getMessage()
    assert len(ash_warnings(capture)) == 1


def test_two_names_that_are_one_file_are_merged(tmp_path, case_sensitive_volume):
    (tmp_path / "docs").mkdir()
    first = tmp_path / "docs" / "notes.md"
    first.write_bytes(b"x\n")
    try:
        os.link(first, tmp_path / "docs" / "Notes.md")
    except (OSError, NotImplementedError):
        pytest.skip("this volume cannot give a file a second name")
    assert sd._merged_paths(tmp_path, NUL.join(COLLIDING) + NUL) == COLLIDING


def test_names_that_differ_only_in_normalization_are_one_group(tmp_path):
    composed = "caf" + chr(0xE9) + ".txt"
    decomposed = "cafe" + chr(0x301) + ".txt"
    (tmp_path / composed).write_bytes(b"x\n")
    listing = composed + NUL + decomposed + NUL
    assert sd._merged_paths(tmp_path, listing) == [composed, decomposed]


def test_a_path_that_is_alone_in_its_group_is_never_merged(tmp_path):
    # Neither file is in the tree, but no other path could have collided with
    # either, so nothing was merged.
    assert sd._merged_paths(tmp_path, "a.txt" + NUL + "b.txt" + NUL) == []


def test_a_lookup_does_not_follow_a_link_or_leave_the_tree(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_bytes(b"x\n")
    tree = tmp_path / "tree"
    tree.mkdir()
    try:
        os.symlink(outside, tree / "link", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("this volume cannot make a symbolic link")
    assert sd._lstat_inside(tree, "link/secret.txt") is None
    assert sd._lstat_inside(tree, "../outside/secret.txt") is None
    # The link itself is a path of the tree, and the lookup reports it as one.
    assert sd._lstat_inside(tree, "link") is not None


def test_the_quotes_git_puts_around_a_path_are_not_part_of_it():
    paths = ["it's.md", "It's.md"]
    assert sd._report_collided_paths(git_collision_stderr(paths)) == paths


def test_on_windows_git_output_is_read_as_utf8_whatever_the_code_page(monkeypatch):
    monkeypatch.setattr(
        locale, "getpreferredencoding", lambda do_setlocale=True: "cp1252"
    )
    name = "docs/" + chr(0xDC) + "ber.md"
    message = sd._git_message_text((name + "\r\n").encode("utf-8"), windows=True)
    assert message == name + "\n"
    listing = sd._git_paths_text((name + NUL).encode("utf-8"), windows=True)
    assert listing == name + NUL
    # The control: off Windows the locale's encoding still reads a message.
    raw = (chr(0xDC) + "ber").encode("utf-8")
    assert sd._git_message_text(raw, windows=False) == raw.decode("cp1252")


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="os.fsencode does not round-trip a surrogate escape on Windows",
)
def test_a_listing_keeps_every_byte_git_wrote_on_posix():
    raw = b"docs/n\xffte\r.md\0"
    text = sd._git_paths_text(raw, windows=False)
    assert "\r" in text
    assert os.fsencode(text) == raw


class _ClosedPipes:
    """A process whose pipes are closed: waiting for it answers nothing."""

    def communicate(self, timeout=None):
        return b"", b""


@pytest.mark.parametrize(
    "name, args",
    [
        ("ls-files", ["-C", "tree", "ls-files", "-z"]),
        (
            "rev-parse",
            ["-C", "tree", "rev-parse", "--verify", "--quiet", "HEAD^{commit}"],
        ),
    ],
    ids=["ls-files", "rev-parse"],
)
def test_a_command_that_times_out_is_named_in_its_message(monkeypatch, name, args):
    stopped = []
    monkeypatch.setattr(sd, "_stop_process_group", stopped.append)
    process = _ClosedPipes()
    with pytest.raises(sd.GitTimeoutError) as raised:
        sd._await_git(["git", *args], process, time.monotonic() - 1, None)
    assert str(raised.value).startswith(f"git {name} did not finish")
    assert stopped == [process]
