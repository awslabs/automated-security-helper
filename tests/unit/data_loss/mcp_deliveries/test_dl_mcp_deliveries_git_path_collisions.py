"""A git delivery onto a volume that folds case: git writes one file of each
colliding group and exits 0 with a warning. The delivery succeeds, and the
warning names the paths the tree lacks.

git is replaced by a stand-in that answers with data; nothing is cloned.
"""

import os
from unittest.mock import patch

import pytest

from automated_security_helper.cli.mcp import source_delivery as sd
from tests.unit.data_loss.dl_kit.dl_oracle import (
    assert_ash_warning_naming,
    assert_mapping_survives,
    assert_no_ash_warning,
)
from tests.unit.data_loss.mcp_deliveries.dl_express_delivery_doubles import (
    fake_git,
    git_collision_stderr,
    read_tree,
)

pytestmark = pytest.mark.unit

SESSION = "dl-git-session"
URL = "https://example.com/team/demo.git"

DELIVERED = {
    "README.md": b"# demo\n",
    "src/app.py": b"print(1)\n",
    "docs/notes.md": b"second\n",
}


@pytest.fixture(autouse=True)
def resolved_git(monkeypatch):
    monkeypatch.setattr(sd, "_git_executable", lambda: "/opt/git/bin/git")


@pytest.fixture(autouse=True)
def session_cleared(tmp_path):
    """The session's record is cleared even when an assertion fails."""
    yield
    sd.clear_source(SESSION, workspace_root=tmp_path / "ws")


def deliver(tmp_path, runner, *, ref=None):
    workspace = tmp_path / "ws"
    workspace.mkdir(exist_ok=True)
    # A workspace root other accounts can list is reported by ASH; the mode is
    # set here so the cases do not depend on the umask of the process running them.
    os.chmod(workspace, 0o700)
    with patch.object(sd, "_run_git", side_effect=runner):
        target = sd.set_source_git(
            url=URL, ref=ref, workspace_root=workspace, session_id=SESSION
        )
    return target, workspace


def subcommands(runner) -> list:
    known = ("clone", "rev-parse", "fetch", "checkout")
    return [next(word for word in argv if word in known) for argv in runner.calls.argvs]


def test_a_clean_clone_is_delivered_whole_without_a_warning(tmp_path, capture):
    runner = fake_git(DELIVERED)
    target, workspace = deliver(tmp_path, runner)
    assert_mapping_survives(DELIVERED, read_tree(target), bad_key=None)
    assert_no_ash_warning(capture)


def test_a_collision_git_reports_is_named_and_the_delivery_succeeds(tmp_path, capture):
    stderr = git_collision_stderr(["docs/Notes.md", "docs/notes.md"])
    runner = fake_git(DELIVERED, clone_stderr=stderr)
    target, workspace = deliver(tmp_path, runner)
    tree = read_tree(target)
    assert tree["README.md"] == DELIVERED["README.md"]
    assert tree["src/app.py"] == DELIVERED["src/app.py"]
    record = assert_ash_warning_naming(
        capture, "'docs/Notes.md'", "'docs/notes.md'", "differ only in case"
    )
    # git's header text is not a path
    assert "(e.g." not in record.getMessage()
    # No git command was added to report it: the same sequence as a clean clone.
    assert subcommands(runner) == ["clone", "rev-parse"]


def test_a_collision_in_a_delivery_with_a_ref_is_not_reported_by_git(tmp_path, capture):
    # git prints no collision report for the checkout of a ref, so the delivery
    # succeeds and nothing is named: the gap is recorded, not closed.
    runner = fake_git(DELIVERED)
    target, workspace = deliver(tmp_path, runner, ref="main")
    assert read_tree(target)["README.md"] == DELIVERED["README.md"]
    assert subcommands(runner) == ["clone", "fetch", "checkout"]
    assert_no_ash_warning(capture)
