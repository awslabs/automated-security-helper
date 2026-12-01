"""A damaged or hand-edited .ash.lock is refused or reported, never read as empty."""

import json
import os

import pytest
import yaml
from typer.testing import CliRunner

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.cli.main import app
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.models.core import AshSuppression
from automated_security_helper.utils import ash_lock
from automated_security_helper.utils.ash_lock import (
    LOCK_RELATIVE_PATH,
    AshLock,
    AshLockError,
    LockScope,
    file_sha256,
    scope_is_recorded,
)
from automated_security_helper.utils.sarif_utils import apply_suppressions_to_sarif
from tests.unit.data_loss.dl_kit.dl_mutations import (
    LONE_SURROGATE,
    UNDECODABLE_UTF8,
    cut_inside,
    json_escape_of,
    json_text,
    json_text_with_repeated_member,
    with_member,
    with_value_at,
    without_member,
    write_bytes,
    write_text,
)
from tests.unit.data_loss.dl_kit.dl_oracle import (
    ash_warnings,
    assert_ash_warning_naming,
    assert_bytes_unchanged,
    assert_no_ash_warning,
    assert_refusal,
)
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
            "sha256": file_sha256(root, path),
        }
    return {"files": files, "version": 1}


def _write_lock(root, text):
    return write_text(root / LOCK_RELATIVE_PATH, text)


def _expected(document):
    return {
        key: (
            raw["sha256"],
            raw["created"],
            [(s["rule_id"], s["symbol"]) for s in raw["scopes"]],
        )
        for key, raw in document["files"].items()
    }


def _loaded(lock):
    return {
        key: (e.sha256, e.created, [(s.rule_id, s.symbol) for s in e.scopes])
        for key, e in lock.entries.items()
    }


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


def test_control_reads_every_entry_and_writes_the_same_bytes(tree, capture):
    document = _document(tree)
    text = json.dumps(document, indent=2, sort_keys=True) + "\n"
    _write_lock(tree, text)
    lock = AshLock.load(tree)
    assert _loaded(lock) == _expected(document)
    assert all(lock.status(key) == "ok" for key in SCOPES)
    before = (tree / LOCK_RELATIVE_PATH).read_bytes()
    lock.save()
    assert_bytes_unchanged(tree / LOCK_RELATIVE_PATH, before)
    assert lock.to_text().encode("utf-8") == before
    assert_no_ash_warning(capture)
    # Control: a save does write. The same lock laid out another way comes back in
    # the bytes above, so a save that wrote nothing would fail here.
    other_layout = json.dumps(document, indent=4, sort_keys=True) + "\n"
    assert other_layout.encode("utf-8") != before
    _write_lock(tree, other_layout)
    AshLock.load(tree).save()
    assert (tree / LOCK_RELATIVE_PATH).read_bytes() == before


def test_a_repeated_file_key_is_refused_not_merged(tree):
    document = _document(tree)
    other = dict(document["files"]["src/b.py"])
    other["created"] = "2026-12-01T00:00:00Z"
    text = json_text_with_repeated_member(document, "/files/src~1b.py", other)
    _write_lock(tree, text)
    with pytest.raises(AshLockError) as excinfo:
        AshLock.load(tree)
    assert_refusal(excinfo, AshLockError, ".ash.lock", "src/b.py", "more than once")


def test_a_repeated_key_inside_a_scope_is_refused(tree):
    document = _document(tree)
    text = json_text_with_repeated_member(
        document, "/files/src~1b.py/scopes/0/rule_id", "B105"
    )
    _write_lock(tree, text)
    with pytest.raises(AshLockError) as excinfo:
        AshLock.load(tree)
    assert_refusal(excinfo, AshLockError, ".ash.lock", "rule_id", "more than once")


def test_the_commands_leave_a_lock_with_a_repeated_key_untouched(tree):
    document = _document(tree)
    other = dict(document["files"]["src/b.py"])
    other["created"] = "2026-12-01T00:00:00Z"
    text = json_text_with_repeated_member(document, "/files/src~1b.py", other)
    lock_path = _write_lock(tree, text)
    lock_before = lock_path.read_bytes()
    config_before = (tree / ".ash.yaml").read_bytes()
    added = _run(
        "add",
        "B105",
        "--symbol",
        "Handler.check",
        "--file",
        "src/b.py",
        "--reason",
        "constant",
        root=tree,
    )
    assert added.exit_code == 1
    assert "more than once" in _output(added)
    refreshed = _run("refresh", "src/b.py", root=tree)
    assert refreshed.exit_code == 1
    assert "more than once" in _output(refreshed)
    verified = _run("verify", root=tree)
    assert verified.exit_code == 1
    assert _ended_by_its_own_exit(verified), repr(verified.exception)
    assert "more than once" in _output(verified)
    assert_bytes_unchanged(lock_path, lock_before)
    assert_bytes_unchanged(tree / ".ash.yaml", config_before)


@pytest.mark.parametrize(
    "change",
    [
        ("sha256", 12345),
        ("created", None),
    ],
    ids=["wrong-type", "missing-field"],
)
def test_a_malformed_entry_is_refused_by_file(tree, change):
    name, value = change
    document = _document(tree)
    if value is None:
        document = without_member(document, f"/files/src~1b.py/{name}")
    else:
        document = with_value_at(document, f"/files/src~1b.py/{name}", value)
    _write_lock(tree, json_text(document))
    with pytest.raises(AshLockError) as excinfo:
        AshLock.load(tree)
    assert_refusal(excinfo, AshLockError, ".ash.lock", "src/b.py")


def test_a_wrong_version_is_refused(tree):
    document = with_value_at(_document(tree), "/version", 2)
    _write_lock(tree, json_text(document))
    with pytest.raises(AshLockError) as excinfo:
        AshLock.load(tree)
    assert_refusal(excinfo, AshLockError, "version 1 lock file")


def test_a_short_digest_is_refused_and_a_non_hex_one_reads_stale(tree):
    short = with_value_at(_document(tree), "/files/src~1b.py/sha256", "a" * 63)
    _write_lock(tree, json_text(short))
    with pytest.raises(AshLockError) as excinfo:
        AshLock.load(tree)
    assert_refusal(excinfo, AshLockError, "src/b.py")
    nonhex = with_value_at(_document(tree), "/files/src~1b.py/sha256", "z" * 64)
    _write_lock(tree, json_text(nonhex))
    lock = AshLock.load(tree)
    assert lock.status("src/b.py") == "stale"
    assert lock.status("src/a.py") == "ok"
    assert lock.status("src/c.py") == "ok"


@pytest.mark.parametrize(
    "bad_key", ["../b.py", "/abs/b.py"], ids=["dotdot", "absolute"]
)
def test_a_key_outside_the_tree_is_refused_and_located(tree, bad_key):
    document = _document(tree)
    files = {}
    for key, raw in document["files"].items():
        files[bad_key if key == "src/b.py" else key] = raw
    document["files"] = files
    _write_lock(tree, json_text(document))
    with pytest.raises(AshLockError) as excinfo:
        AshLock.load(tree)
    assert_refusal(
        excinfo,
        AshLockError,
        "malformed entry for a file",
        "key 2 of 3 under files",
    )


def test_an_entry_that_is_not_an_object_is_located(tree):
    document = with_value_at(_document(tree), "/files/src~1b.py", "text")
    _write_lock(tree, json_text(document))
    with pytest.raises(AshLockError) as excinfo:
        AshLock.load(tree)
    assert_refusal(excinfo, AshLockError, "key 2 of 3 under files")


def test_an_oversized_locked_file_reads_missing(tree):
    document = _document(tree)
    _write_lock(tree, json_text(document))
    os.truncate(tree / "src/b.py", ash_lock.MAX_LOCKED_FILE_BYTES + 1)
    lock = AshLock.load(tree)
    assert lock.status("src/b.py") == "missing"
    assert lock.status("src/a.py") == "ok"
    assert lock.status("src/c.py") == "ok"
    with pytest.raises(AshLockError) as excinfo:
        lock.bind("src/b.py", LockScope("B105", "Handler.check"))
    assert_refusal(excinfo, AshLockError, "is not a readable file inside the scan root")


def test_a_lone_surrogate_in_a_key_reads_missing_and_keeps_the_others(tree):
    text = json_text(_document(tree)).replace(
        '"src/b.py"', '"src/b' + json_escape_of(LONE_SURROGATE) + '.py"'
    )
    _write_lock(tree, text)
    lock = AshLock.load(tree)
    assert lock.status("src/a.py") == "ok"
    assert lock.status("src/c.py") == "ok"
    odd = [key for key in lock.entries if key not in SCOPES]
    assert len(odd) == 1
    assert lock.status(odd[0]) == "missing"


def test_undecodable_bytes_and_a_truncated_lock_are_not_valid_json(tree):
    text = json_text(_document(tree))
    data = text.encode("utf-8").replace(
        b'"Handler.check"', b'"Handler.' + UNDECODABLE_UTF8 + b'"'
    )
    write_bytes(tree / LOCK_RELATIVE_PATH, data)
    with pytest.raises(AshLockError) as excinfo:
        AshLock.load(tree)
    assert_refusal(excinfo, AshLockError, "is not valid JSON")
    _write_lock(tree, cut_inside(text, '"Handler.check"'))
    with pytest.raises(AshLockError) as excinfo:
        AshLock.load(tree)
    assert_refusal(excinfo, AshLockError, "is not valid JSON")


def test_a_scope_with_no_rule_id_is_reported_and_read_as_any_rule(tree, capture):
    document = without_member(_document(tree), "/files/src~1b.py/scopes/0/rule_id")
    _write_lock(tree, json_text(document))
    lock = AshLock.load(tree)
    entry = lock.entries["src/b.py"]
    assert _loaded(lock)["src/a.py"] == _expected(_document(tree))["src/a.py"]
    assert scope_is_recorded(entry, None, "Handler.check") is True
    assert scope_is_recorded(entry, "B101", "Handler.check") is False
    assert_ash_warning_naming(
        capture, ".ash.lock", "src/b.py", "Handler.check", "no rule_id"
    )


def test_a_scope_with_an_empty_rule_id_is_reported_too(tree, capture):
    document = with_value_at(_document(tree), "/files/src~1b.py/scopes/0/rule_id", "")
    _write_lock(tree, json_text(document))
    AshLock.load(tree)
    assert_ash_warning_naming(capture, ".ash.lock", "src/b.py", "no rule_id")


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


def _ruleless_notices(capture):
    return [r for r in ash_warnings(capture) if "with no rule_id" in r.getMessage()]


def test_a_scope_with_no_rule_id_is_reported_again_to_the_next_scan(tree, capture):
    """An MCP server runs scan after scan in one process. What had been said was
    remembered for the life of the process, so the second scan was never told
    that its lock approves every rule in a symbol; it is remembered for the scan."""
    document = without_member(_document(tree), "/files/src~1b.py/scopes/0/rule_id")
    _write_lock(tree, json_text(document))
    _pass(_scan_context(tree))
    _pass(_scan_context(tree))
    assert len(_ruleless_notices(capture)) == 2


def test_the_passes_of_one_scan_report_a_scope_with_no_rule_id_once(tree, capture):
    """Each scanner's pass and the merged pass of one scan share its context, so
    its receipts: the scope is still reported once."""
    document = without_member(_document(tree), "/files/src~1b.py/scopes/0/rule_id")
    _write_lock(tree, json_text(document))
    context = _scan_context(tree)
    for _ in range(3):
        _pass(context)
    assert len(_ruleless_notices(capture)) == 1


def test_the_lock_a_scan_loads_at_its_start_is_reported_once_for_that_scan(
    tree, capture
):
    """The orchestrator loads the lock before the first pass of a scan, outside any
    scan scope. That load and the passes after it are one scan's report, and the
    next scan's load, which finds nothing said for it, reports again."""
    document = without_member(_document(tree), "/files/src~1b.py/scopes/0/rule_id")
    _write_lock(tree, json_text(document))
    for _ in range(2):
        AshLock.load(tree)
        context = _scan_context(tree)
        _pass(context)
        _pass(context)
    assert len(_ruleless_notices(capture)) == 2


RULELESS = "ruleless-scope"


def _ruleless_lock(root):
    """Write ``root``'s lock with the scope of src/b.py recorded with no rule_id."""
    document = without_member(_document(root), "/files/src~1b.py/scopes/0/rule_id")
    _write_lock(root, json_text(document))


def _another_root(tree):
    """A second scan root, with its own sources and the same lock problem."""
    other = tree / "other"
    (other / "src").mkdir(parents=True)
    for path, text in SOURCES.items():
        write_text(other / path, text)
    _ruleless_lock(other)
    return other


def _ruleless_key(root):
    """The key a scan's receipts hold for the scope of src/b.py in ``root``'s lock."""
    return (str(root.resolve()), "src/b.py", "Handler.check")


def _legacy_lock(root):
    """Write ``root``'s lock at the legacy place only, as a version before 3.9 did."""
    (root / ".ash").mkdir(exist_ok=True)
    write_text(root / ash_lock.LEGACY_LOCK_RELATIVE_PATH, json_text(_document(root)))


def _notices_saying(capture, words):
    return [r for r in ash_warnings(capture) if words in r.getMessage()]


def test_a_warning_made_for_one_root_is_not_taken_over_by_a_scan_of_another(
    tree, capture
):
    """B1. A warning made outside any scan, for root A, waits for the scan of root A.
    The next scan to begin a pass took over every one of them, so a scan of root B
    held A's receipt, and the scan of A, finding nothing waiting, was told a second
    time. A is told once in all, and B's receipts hold nothing of A's."""
    other = _another_root(tree)
    _ruleless_lock(tree)
    AshLock.load(tree)
    assert len(_ruleless_notices(capture)) == 1
    elsewhere = _scan_context(other)
    _pass(elsewhere)
    assert len(_ruleless_notices(capture)) == 2
    with ash_lock.scan_scope(elsewhere.scan_id):
        was_held = not ash_lock.scan_receipts().first_time(
            RULELESS, _ruleless_key(tree)
        )
    assert not was_held, "the other root's scan took over the first root's receipt"
    _pass(_scan_context(tree))
    assert len(_ruleless_notices(capture)) == 2


def test_a_warning_made_for_a_root_is_adopted_by_its_scan_and_said_once(tree, capture):
    """B1 control. The warning made for root A before its scan began is that
    scan's own: its passes find it said, and say nothing more."""
    _ruleless_lock(tree)
    AshLock.load(tree)
    context = _scan_context(tree)
    _pass(context)
    _pass(context)
    assert len(_ruleless_notices(capture)) == 1


def test_a_scan_that_comes_back_after_eviction_takes_no_other_roots_warning(
    tree, capture
):
    """B1. A scan the receipts had forgotten (the oldest of more than
    MAX_SCANS_REMEMBERED) is new again when it returns. It took over everything
    waiting, another root's warning included, and the scan that owned that warning
    was told again. It is told again itself, and takes over nothing that is not
    its own."""
    other = _another_root(tree)
    _ruleless_lock(tree)
    returning = _scan_context(tree)
    with ash_lock.scan_scope(returning.scan_id):
        pass
    for number in range(ash_lock.MAX_SCANS_REMEMBERED):
        with ash_lock.scan_scope(f"later-scan-{number}"):
            pass
    AshLock.load(other)
    assert len(_ruleless_notices(capture)) == 1
    _pass(returning)
    assert len(_ruleless_notices(capture)) == 2
    with ash_lock.scan_scope(returning.scan_id):
        took = not ash_lock.scan_receipts().first_time(RULELESS, _ruleless_key(other))
    assert not took, "the returning scan took over the other root's receipt"
    _pass(_scan_context(other))
    assert len(_ruleless_notices(capture)) == 2


def test_a_broken_lock_is_reported_again_to_the_next_scan(tree, capture):
    """B2. An MCP server runs scan after scan in one process. The broken-lock
    notice was kept for the life of the process, so the second scan of a tree with
    a broken lock got its symbol-suppressed findings back with no word of why."""
    _write_lock(tree, "{ not json")
    _pass(_scan_context(tree))
    _pass(_scan_context(tree))
    assert len(_notices_saying(capture, "Symbol suppressions do not apply")) == 2


def test_the_passes_of_one_scan_report_a_broken_lock_once(tree, capture):
    """B2 control. Each scanner's pass and the merged pass of one scan share its
    receipts: the broken lock is reported once for that scan."""
    _write_lock(tree, "{ not json")
    context = _scan_context(tree)
    for _ in range(3):
        _pass(context)
    assert len(_notices_saying(capture, "Symbol suppressions do not apply")) == 1


def test_a_legacy_lock_is_reported_again_to_the_next_scan(tree, capture):
    """B2. The legacy-path notice was kept for the life of the process, so only
    the first scan in a server was told to move the lock."""
    _legacy_lock(tree)
    _pass(_scan_context(tree))
    _pass(_scan_context(tree))
    assert len(_notices_saying(capture, "is deprecated since v3.9")) == 2


def test_the_passes_of_one_scan_report_a_legacy_lock_once(tree, capture):
    """B2 control. The passes of one scan load the lock again and again; the
    legacy-path notice is still said once for the scan."""
    _legacy_lock(tree)
    context = _scan_context(tree)
    for _ in range(3):
        _pass(context)
    assert len(_notices_saying(capture, "is deprecated since v3.9")) == 1


def test_a_lock_with_no_scopes_is_valid_and_quiet(tree, capture):
    document = with_value_at(_document(tree), "/files/src~1b.py/scopes", [])
    _write_lock(tree, json_text(document))
    lock = AshLock.load(tree)
    assert lock.entries["src/b.py"].scopes == []
    assert_no_ash_warning(capture)


UNKNOWN = {
    "top-level": lambda d: with_member(d, "", "note", "reviewed"),
    "entry": lambda d: with_member(d, "/files/src~1b.py", "reviewer", "someone"),
    "scope": lambda d: with_value_at(
        without_member(d, "/files/src~1b.py/scopes/0/rule_id"),
        "/files/src~1b.py/scopes/0",
        {"ruleId": "B101", "symbol": "Handler.check"},
    ),
}


@pytest.mark.parametrize("where", sorted(UNKNOWN))
def test_unknown_keys_are_read_but_the_commands_refuse_to_drop_them(tree, where):
    document = UNKNOWN[where](_document(tree))
    lock_path = _write_lock(tree, json_text(document))
    lock = AshLock.load(tree)
    assert set(lock.entries) == set(SCOPES)
    lock_before = lock_path.read_bytes()
    config_before = (tree / ".ash.yaml").read_bytes()
    added = _run(
        "add",
        "B105",
        "--symbol",
        "Handler.check",
        "--file",
        "src/b.py",
        "--reason",
        "constant",
        root=tree,
    )
    assert added.exit_code == 1
    assert "holds keys" in _output(added)
    assert_bytes_unchanged(lock_path, lock_before)
    assert_bytes_unchanged(tree / ".ash.yaml", config_before)
    write_text(tree / "src/b.py", SOURCES["src/b.py"] + "# reviewed\n")
    refreshed = _run("refresh", "src/b.py", root=tree)
    assert refreshed.exit_code == 1
    assert "holds keys" in _output(refreshed)
    assert_bytes_unchanged(lock_path, lock_before)


def test_the_unknown_key_refusal_names_the_place_not_the_value(tree):
    document = with_member(_document(tree), "/files/src~1b.py", "reviewer", "dlcanary")
    _write_lock(tree, json_text(document))
    lock = AshLock.load(tree)
    with pytest.raises(AshLockError) as excinfo:
        lock.refuse_rewrite()
    assert_refusal(
        excinfo, AshLockError, "holds keys", "'reviewer' in the entry for 'src/b.py'"
    )


def test_a_lock_this_version_wrote_still_adds_and_refreshes(tree):
    original = _document(tree)
    lock_path = _write_lock(tree, json_text(original))
    added = _run(
        "add",
        "B105",
        "--symbol",
        "Handler.check",
        "--file",
        "src/b.py",
        "--reason",
        "constant",
        root=tree,
    )
    assert added.exit_code == 0, _output(added)
    stored = json.loads(lock_path.read_text(encoding="utf-8"))
    assert {"rule_id": "B105", "symbol": "Handler.check"} in stored["files"][
        "src/b.py"
    ]["scopes"]
    # The lock the add wrote is then refreshed: the file changes, and the refresh
    # records its new bytes beside every scope the entry already held.
    write_text(tree / "src/b.py", SOURCES["src/b.py"] + "# reviewed\n")
    edited = file_sha256(tree, "src/b.py")
    assert edited != original["files"]["src/b.py"]["sha256"]
    refreshed = _run("refresh", "src/b.py", root=tree)
    assert _ended_by_its_own_exit(refreshed), repr(refreshed.exception)
    assert refreshed.exit_code == 0, _output(refreshed)
    assert "refreshed: src/b.py" in _output(refreshed)
    after = json.loads(lock_path.read_text(encoding="utf-8"))
    # Everything below is read against the lock as it was written before the add,
    # never against the lock the add left: a change the add made to what it was
    # not asked to touch would otherwise read as the starting point.
    # No entry is dropped.
    assert set(after["files"]) == set(original["files"])
    # The new digest is stored, and the entry keeps the time it was first locked.
    entry = after["files"]["src/b.py"]
    assert entry["sha256"] == edited
    assert entry["created"] == original["files"]["src/b.py"]["created"]
    # No scope is lost: the one the entry began with and the one the add wrote.
    assert entry["scopes"] == [
        {"rule_id": "B101", "symbol": "Handler.check"},
        {"rule_id": "B105", "symbol": "Handler.check"},
    ]
    # The other entries are not touched.
    for other in ("src/a.py", "src/c.py"):
        assert after["files"][other] == original["files"][other]
    # The config the add wrote still holds the three entries it began with, and
    # the one the add appended.
    written = yaml.safe_load((tree / ".ash.yaml").read_text(encoding="utf-8"))
    began_with = yaml.safe_load(CONFIG)["global_settings"]["suppressions"]
    assert written["global_settings"]["suppressions"] == [
        *began_with,
        {
            "rule_id": "B105",
            "path": "src/b.py",
            "symbol": "Handler.check",
            "reason": "constant",
        },
    ]


def test_a_changed_locked_file_is_not_re_locked_by_add(tree):
    lock_path = _write_lock(tree, json_text(_document(tree)))
    write_text(tree / "src/b.py", SOURCES["src/b.py"] + "# edited\n")
    lock_before = lock_path.read_bytes()
    config_before = (tree / ".ash.yaml").read_bytes()
    added = _run(
        "add",
        "B105",
        "--symbol",
        "Handler.check",
        "--file",
        "src/b.py",
        "--reason",
        "constant",
        root=tree,
    )
    assert added.exit_code == 1
    assert "changed since it was locked" in _output(added)
    assert_bytes_unchanged(lock_path, lock_before)
    assert_bytes_unchanged(tree / ".ash.yaml", config_before)


def test_refresh_without_names_or_all_is_refused(tree):
    lock_path = _write_lock(tree, json_text(_document(tree)))
    before = lock_path.read_bytes()
    result = _run("refresh", root=tree)
    assert result.exit_code == 1
    assert _ended_by_its_own_exit(result), repr(result.exception)
    assert "name the locked files to re-hash" in _output(result)
    assert_bytes_unchanged(lock_path, before)
