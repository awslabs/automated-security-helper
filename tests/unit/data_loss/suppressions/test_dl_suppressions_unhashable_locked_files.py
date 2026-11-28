"""A locked file that is still there but cannot be hashed keeps its lock entry.

A file over the hash size cap, or one the user may not read, gets no hash, so the
lock cannot confirm the suppressions bound to it. The file is not gone: `ash suppress
verify` must not call it gone, `ash suppress refresh --drop-missing` must leave its
entry, and a scan's notice must not tell the operator to drop the entry or to remove
its suppressions from the config. Two cases run verify and then the drop it advises,
in process, on a file that still exists; a third runs a suppression pass over it.
Two controls show that a file that really is gone is still dropped and that an
unchanged file keeps its entry.
"""

import builtins
import errno
import hashlib
import io
import json
import os

import pytest
from typer.testing import CliRunner

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.cli.main import app
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.models.core import AshSuppression
from automated_security_helper.utils import ash_lock
from automated_security_helper.utils.ash_lock import LOCK_RELATIVE_PATH
from automated_security_helper.utils.sarif_utils import apply_suppressions_to_sarif
from tests.unit.data_loss.dl_kit.dl_mutations import json_text, write_text
from tests.unit.data_loss.dl_kit.dl_oracle import ash_warnings, assert_bytes_unchanged
from tests.unit.data_loss.suppressions.dl_suppressions_fixtures import (
    forget_warnings_already_said,
    sarif_report,
)

pytestmark = pytest.mark.unit

SOURCES = {
    "src/a.py": "class Handler:\n    def run(self):\n        return 1\n",
    "src/b.py": "class Handler:\n    def check(self):\n        return 2\n",
    "src/c.py": "class Worker:\n    def start(self):\n        return 3\n",
}
SCOPES = {
    "src/a.py": ("B602", "Handler.run"),
    "src/b.py": ("B101", "Handler.check"),
    "src/c.py": ("B603", "Worker.start"),
}
CONFIG = "project_name: demo\nglobal_settings:\n  suppressions:\n" + "".join(
    f"    - rule_id: {rule}\n      path: {path}\n      symbol: {symbol}\n"
    "      reason: reviewed\n"
    for path, (rule, symbol) in SCOPES.items()
)

# The locked file each case makes unhashable, and the two it leaves alone.
KEY = "src/b.py"
OTHERS = ("src/a.py", "src/c.py")
# What a notice or a line of advice says when it tells the operator to drop the
# entry or to remove the suppressions.
REMOVAL_WORDS = ("--drop-missing", "remove its suppressions")


@pytest.fixture
def tree(tmp_path, monkeypatch):
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.setenv("NO_COLOR", "1")
    # Each test is told afresh: nothing the process has said already is kept.
    forget_warnings_already_said()
    (tmp_path / "src").mkdir()
    for path, text in SOURCES.items():
        write_text(tmp_path / path, text)
    write_text(tmp_path / ".ash.yaml", CONFIG)
    return tmp_path


def _document(root):
    files = {}
    for index, (path, (rule, symbol)) in enumerate(SCOPES.items()):
        files[path] = {
            "created": f"2026-11-2{index}T10:00:00Z",
            "scopes": [{"rule_id": rule, "symbol": symbol}],
            # The lock's documented form: the SHA-256 of the file's bytes.
            "sha256": hashlib.sha256((root / path).read_bytes()).hexdigest(),
        }
    return {"files": files, "version": 1}


def _run(*args, root):
    return CliRunner().invoke(app, ["suppress", *args, "--source-dir", str(root)])


def _output(result):
    return result.stdout + result.stderr


def _ended_by_its_own_exit(result):
    """True unless an error escaped the command.

    CliRunner reports an exception that escaped as exit code 1, the code a refusal
    gives, so a traceback passes a check of the exit code alone. A refusal raises
    typer.Exit, which the runner records as a SystemExit.
    """
    return result.exception is None or isinstance(result.exception, SystemExit)


def _locked(root):
    """Lock the tree as it is: write the lock, and return its path and the entries
    as the file records them."""
    path = write_text(root / LOCK_RELATIVE_PATH, json_text(_document(root)))
    return path, json.loads(path.read_text(encoding="utf-8"))["files"]


def _advised_path(root):
    """The advice as it stands, followed: verify, then the drop it names. Both
    commands always run, whatever verify printed, so a case measures both halves.
    Returns the two results and the lock's entries read back."""
    verified = _run("verify", root=root)
    dropped = _run("refresh", "--drop-missing", KEY, root=root)
    lock = json.loads((root / LOCK_RELATIVE_PATH).read_text(encoding="utf-8"))
    return verified, dropped, lock["files"]


def _drop_advice(output):
    """The lines of verify's output that tell the operator to drop the entry of KEY:
    a line about the file that names the option which removes an entry."""
    lines = output.splitlines()
    return [line for line in lines if KEY in line and "--drop-missing" in line]


def _assert_kept(root, why, recorded, config_before, verified, dropped, after):
    """A locked file that is still there keeps its entry through verify and
    refresh --drop-missing, and verify does not tell the operator to drop it.

    Nothing else is asserted: not an exit code, a status word, a digest, or the
    words a fix may print, so any fix that keeps the entry and gives no advice to
    drop it passes. The config is the other half of an entry, and no command here
    writes it.
    """
    assert _ended_by_its_own_exit(verified), repr(verified.exception)
    assert _ended_by_its_own_exit(dropped), repr(dropped.exception)
    # A verify that said nothing of the file would pass "no drop advice" for the
    # wrong reason, and so would a setup that left the file hashable.
    assert any(KEY in line for line in _output(verified).splitlines()), (
        f"verify says nothing of {KEY} ({why}), whose suppressions the lock cannot "
        "confirm"
    )
    wrong = []
    advice = _drop_advice(_output(verified))
    if advice:
        wrong.append(f"verify advises dropping its entry: {advice[0]}")
    if KEY not in after:
        wrong.append("refresh --drop-missing removed its entry")
    elif after[KEY]["scopes"] != recorded[KEY]["scopes"]:
        wrong.append(
            f"refresh --drop-missing changed its scopes to {after[KEY]['scopes']}"
        )
    for other in OTHERS:
        if after.get(other) != recorded[other]:
            wrong.append(f"refresh --drop-missing changed the entry of {other}")
    assert wrong == [], f"{KEY} still exists ({why}); " + "; ".join(wrong)
    assert_bytes_unchanged(root / ".ash.yaml", config_before)


def _refuse_reading(monkeypatch, unreadable):
    """Make every read of the file fail as it does for a file the user may not read.

    Mode 0 alone is not enough: a user who is root reads a file with no permission
    bits. So the calls that open the file or ask whether it is readable refuse this
    one path and pass every other path to the real call. The file is still there,
    and stat still says it is a regular file.
    """
    target = os.path.realpath(unreadable)
    real_open = io.open
    real_os_open = os.open
    real_access = os.access

    def names_the_file(candidate):
        try:
            name = os.fspath(candidate)
            return isinstance(name, str) and os.path.realpath(name) == target
        except (TypeError, ValueError):
            return False

    def refusal(candidate):
        return PermissionError(
            errno.EACCES, os.strerror(errno.EACCES), os.fspath(candidate)
        )

    def open_(file, *args, **kwargs):
        if names_the_file(file):
            raise refusal(file)
        return real_open(file, *args, **kwargs)

    def os_open(path, *args, **kwargs):
        if names_the_file(path):
            raise refusal(path)
        return real_os_open(path, *args, **kwargs)

    def access(path, mode, *args, **kwargs):
        if names_the_file(path) and mode & os.R_OK:
            return False
        return real_access(path, mode, *args, **kwargs)

    # CPython's pathlib opens through io.open and code that calls open() meets the
    # builtin, so one wrapper goes on both.
    monkeypatch.setattr(io, "open", open_)
    monkeypatch.setattr(builtins, "open", open_)
    monkeypatch.setattr(os, "open", os_open)
    monkeypatch.setattr(os, "access", access)


def _scan_context(root):
    """The context of one scan whose config holds a symbol suppression, so that
    each pass of it reads the lock. Its id is new: it is a scan of its own."""
    (root / "out").mkdir(exist_ok=True)
    suppression = AshSuppression(
        rule_id="B101", path="src/b.py", symbol="Handler.check", reason="reviewed"
    )
    config = AshConfig(
        project_name="dl", global_settings={"suppressions": [suppression]}
    )
    return PluginContext(source_dir=root, output_dir=root / "out", config=config)


def _pass(context):
    apply_suppressions_to_sarif(
        sarif_report([("B101", "src/b.py")]), context, exclude_output_dir=False
    )


def test_a_locked_file_over_the_hash_size_cap_keeps_its_entry(tree):
    """The file is there, one byte over the cap; its entry is not a dead one."""
    _, recorded = _locked(tree)
    # A sparse file: truncate leaves a hole, so no 64 MiB is written.
    os.truncate(tree / KEY, ash_lock.MAX_LOCKED_FILE_BYTES + 1)
    config_before = (tree / ".ash.yaml").read_bytes()
    outcome = _advised_path(tree)
    _assert_kept(
        tree, "one byte over the hash size cap", recorded, config_before, *outcome
    )


def test_a_locked_file_that_cannot_be_read_keeps_its_entry(tree, monkeypatch):
    """The file is there but every read of it is refused; its entry is not a dead
    one. The lock is written first, because the digest needs the bytes."""
    _, recorded = _locked(tree)
    config_before = (tree / ".ash.yaml").read_bytes()
    path = tree / KEY
    _refuse_reading(monkeypatch, path)
    os.chmod(path, 0)
    try:
        # The setup is proved before the commands run, and not by the fix: every
        # way of reading the file fails, and the mode bits say it is unreadable.
        with pytest.raises(PermissionError):
            path.read_bytes()
        with pytest.raises(PermissionError), open(path, "rb"):
            pass
        with pytest.raises(PermissionError):
            os.close(os.open(path, os.O_RDONLY))
        assert not os.access(path, os.R_OK)
        outcome = _advised_path(tree)
    finally:
        os.chmod(path, 0o644)
    _assert_kept(tree, "it cannot be read", recorded, config_before, *outcome)


def test_a_scan_notice_for_a_locked_file_over_the_hash_size_cap_advises_no_removal(
    tree, capture
):
    """A scan binds the file's suppressions to a lock it cannot confirm and says so;
    the notice must not tell the operator to drop the entry or remove the
    suppressions of a file that is still there."""
    _locked(tree)
    os.truncate(tree / KEY, ash_lock.MAX_LOCKED_FILE_BYTES + 1)
    _pass(_scan_context(tree))
    messages = [record.getMessage() for record in ash_warnings(capture)]
    advice = [
        message
        for message in messages
        if KEY in message and any(words in message for words in REMOVAL_WORDS)
    ]
    assert advice == [], (
        f"a scan advises removing {KEY}, which still exists (one byte over the hash "
        f"size cap): {advice[0]}"
    )


def test_control_a_locked_file_that_is_gone_is_still_dropped(tree):
    _, recorded = _locked(tree)
    (tree / KEY).unlink()
    verified, _, after = _advised_path(tree)
    assert f"missing: {KEY}" in _output(verified)
    assert _drop_advice(_output(verified)), (
        f"verify no longer advises dropping the entry of {KEY}, which is gone"
    )
    assert KEY not in after, (
        f"refresh --drop-missing kept the entry of {KEY}, which is gone"
    )
    for other in OTHERS:
        assert after[other] == recorded[other], f"the entry of {other} changed"


def test_control_an_unchanged_locked_file_keeps_its_entry(tree):
    lock_path, recorded = _locked(tree)
    before = lock_path.read_bytes()
    verified, _, after = _advised_path(tree)
    assert _drop_advice(_output(verified)) == [], (
        f"verify advises dropping the entry of {KEY}, which has not changed"
    )
    assert after.get(KEY, {}).get("scopes") == recorded[KEY]["scopes"]
    assert_bytes_unchanged(lock_path, before)
