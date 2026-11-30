"""The deprecated ``--scanners`` spelling prints one registry line per invocation.

``--scanners``, and ASH_SCANNERS, the variable that fills it, are deprecated and are
removed in ASH v4.0. The line a run prints for them is a row of the deprecated-spelling
registry in cli/list_parameters.py, printed through the scan's one emitter,
``warn_deprecated``, so it reads ``Deprecated: <line>`` on stderr as every other
deprecated scan spelling does. It names the spelling the value came from: the flag's
line for ``--scanners`` and for a ``--cli-json-input`` document's ``scanners`` key, the
variable's line for ASH_SCANNERS.

What is pinned:

* the flag, the variable, a repeated flag, the flag beside the variable and a
  document's key each print exactly one line, the one for their source, on stderr and
  never on stdout, and no ``DeprecationWarning:`` text is printed;
* each invocation prints its own line, so nothing is remembered across the runs of
  one process;
* the line prints inside the container too: the container hand-off never forwards
  ``--scanners``, so an inner run that reads it was given it by hand;
* ``--help``, shell completion and ``--generate-cli-skeleton`` print no line, each
  beside a plain run of the same spelling that prints it;
* the registry holds both lines, and no row outlives the release that removes it.

The scan entry point is replaced by a recorder in every row, so nothing is scanned.
"""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from automated_security_helper.cli.main import app

pytestmark = pytest.mark.unit

#: The flag's line, after the emitter's ``Deprecated: `` prefix.
FLAG_LINE = (
    "`--scanners` is deprecated and will be removed in ASH v4.0. Use "
    "`--only-scanners` to state the whole selection, or `--add-scanners` to add to "
    "the mode's default set; until then `--scanners` keeps its meaning."
)
#: The variable's line, after the same prefix.
VARIABLE_LINE = (
    "`ASH_SCANNERS` is deprecated and will be removed in ASH v4.0. Use "
    "`ASH_ONLY_SCANNERS` to state the whole selection, or `ASH_ADD_SCANNERS` to add "
    "to the mode's default set; until then `ASH_SCANNERS` keeps its meaning."
)

#: The two sources of the deprecated value: the arguments and the environment.
SOURCES = {
    "flag": (["--scanners", "bandit"], {}),
    "variable": ([], {"ASH_SCANNERS": "bandit"}),
}

#: The completion line for each source, and the word the cursor is on.
COMPLETION_WORDS = {
    "flag": ("ash scan fs src --scanners bandit --sh", 6),
    "variable": ("ash scan fs src --sh", 4),
}


@pytest.fixture(autouse=True)
def _clean_cli_env(monkeypatch, tmp_path):
    """No variable of the host may name a scanner, a config or a directory here."""
    for name in (
        "ASH_SCANNERS",
        "ASH_ONLY_SCANNERS",
        "ASH_ADD_SCANNERS",
        "ASH_EXCLUDE_SCANNERS",
        "ASH_EXCLUDED_SCANNERS",
        "ASH_CONFIG",
        "ASH_SOURCE_DIR",
        "ASH_OUTPUT_DIR",
        "ASH_WORKSPACE",
        "ASH_WORKSPACE_CONFIG",
        "ASH_MODE",
        "ASH_IN_CONTAINER",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("COLUMNS", "400")
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "src").mkdir()


@pytest.fixture
def engine_calls(monkeypatch):
    """Replace the scan entry point with a recorder, so reaching it is visible."""
    calls: list = []

    def _record(*args, **kwargs):
        calls.append(kwargs)

    monkeypatch.setattr(
        "automated_security_helper.cli.scan.run_ash_scan", _record, raising=True
    )
    return calls


def _invoke(args: list[str], **kwargs):
    return CliRunner().invoke(app, args, prog_name="ash", **kwargs)


def _scan(extra: list[str], **kwargs):
    return _invoke(["scan", "fs", "src", "--output-dir", "out", *extra], **kwargs)


def _deprecated_lines(text: str) -> list[str]:
    return [
        " ".join(line.split())
        for line in text.splitlines()
        if line.startswith("Deprecated:")
    ]


def _any_deprecation_line(text: str) -> list[str]:
    """Lines of either spelling: the emitter's and the older inline warning's."""
    return [
        line
        for line in text.splitlines()
        if line.startswith("Deprecated:") or "DeprecationWarning" in line
    ]


def _use_source(source: str, monkeypatch) -> list[str]:
    extra, environment = SOURCES[source]
    for name, value in environment.items():
        monkeypatch.setenv(name, value)
    return list(extra)


def _assert_plain_run_prints_one_line(extra: list[str]) -> None:
    """The positive control of a silent row: the same spelling, run plainly."""
    plain = _scan(extra)
    assert plain.exit_code == 0, plain.output
    assert len(_deprecated_lines(plain.stderr)) == 1, plain.stderr


def test_the_flag_prints_its_line_once(engine_calls):
    """``--scanners`` prints the flag's line once, on stderr, and the scan still runs.

    No ``DeprecationWarning:`` text is printed; the one line is the registry's.
    """
    result = _scan(["--scanners", "bandit"])

    assert result.exit_code == 0, result.output
    assert len(engine_calls) == 1, "the scan still runs"
    assert _deprecated_lines(result.stderr) == [f"Deprecated: {FLAG_LINE}"], (
        result.stderr
    )
    assert _deprecated_lines(result.stdout) == [], "stdout is never handed the line"
    assert "DeprecationWarning" not in result.output, result.output


def test_the_variable_prints_its_own_line_once(engine_calls, monkeypatch):
    """ASH_SCANNERS alone prints the variable's line, which names only the variable."""
    monkeypatch.setenv("ASH_SCANNERS", "bandit")

    result = _scan([])

    assert result.exit_code == 0, result.output
    assert len(engine_calls) == 1, "the scan still runs"
    assert _deprecated_lines(result.stderr) == [f"Deprecated: {VARIABLE_LINE}"], (
        result.stderr
    )
    assert _deprecated_lines(result.stdout) == [], "stdout is never handed the line"
    assert "DeprecationWarning" not in result.output, result.output


def test_a_repeated_flag_prints_one_line(engine_calls):
    """Each ``--scanners`` occurrence is one value of one option: one line in all."""
    result = _scan(["--scanners", "bandit", "--scanners", "grype"])

    assert result.exit_code == 0, result.output
    assert _deprecated_lines(result.stderr) == [f"Deprecated: {FLAG_LINE}"], (
        result.stderr
    )
    assert _deprecated_lines(result.stdout) == [], "stdout is never handed the line"


def test_the_flag_beside_the_variable_prints_the_flags_line(engine_calls, monkeypatch):
    """The command line wins over ASH_SCANNERS: the flag's line is the one printed."""
    monkeypatch.setenv("ASH_SCANNERS", "grype")

    result = _scan(["--scanners", "bandit"])

    assert result.exit_code == 0, result.output
    assert _deprecated_lines(result.stderr) == [f"Deprecated: {FLAG_LINE}"], (
        result.stderr
    )
    assert _deprecated_lines(result.stdout) == [], "stdout is never handed the line"


def test_a_json_documents_scanners_key_prints_the_flags_line(engine_calls, tmp_path):
    """A ``--cli-json-input`` document's ``scanners`` key prints the flag's line."""
    document = tmp_path / "scan.json"
    document.write_text(
        json.dumps({"path": "src", "scanners": ["bandit"]}), encoding="utf-8"
    )

    result = _invoke(
        ["scan", "fs", "--cli-json-input", str(document), "--output-dir", "out"]
    )

    assert result.exit_code == 0, result.output
    assert len(engine_calls) == 1, "the scan still runs"
    assert _deprecated_lines(result.stderr) == [f"Deprecated: {FLAG_LINE}"], (
        result.stderr
    )
    assert _deprecated_lines(result.stdout) == [], "stdout is never handed the line"


def test_each_invocation_prints_its_own_line(engine_calls):
    """Two runs in one process print one line each: nothing is kept between runs.

    The MCP server and a test session run many scans in one process, so a line
    remembered across invocations would be missing from every run after the first.
    """
    first = _scan(["--scanners", "bandit"])
    second = _scan(["--scanners", "bandit"])

    assert first.exit_code == 0, first.output
    assert second.exit_code == 0, second.output
    assert len(engine_calls) == 2
    assert _deprecated_lines(first.stderr) == [f"Deprecated: {FLAG_LINE}"]
    assert _deprecated_lines(second.stderr) == [f"Deprecated: {FLAG_LINE}"]


def test_the_line_prints_inside_the_container(engine_calls, monkeypatch):
    """ASH_IN_CONTAINER does not silence the line.

    The container hand-off forwards ``--only-scanners`` and ``--add-scanners``, never
    ``--scanners``, so an inner run that reads the deprecated spelling was given it by
    hand and is told.
    """
    monkeypatch.setenv("ASH_IN_CONTAINER", "YES")

    result = _scan(["--scanners", "bandit"])

    assert result.exit_code == 0, result.output
    assert _deprecated_lines(result.stderr) == [f"Deprecated: {FLAG_LINE}"], (
        result.stderr
    )


@pytest.mark.parametrize("source", sorted(SOURCES))
def test_help_prints_no_deprecated_line(source, engine_calls, monkeypatch):
    """``--help`` is eager: it prints the help and runs no command, so no line prints.

    A plain run of the same spelling afterwards prints the line, so the silence is
    the command's.
    """
    extra = _use_source(source, monkeypatch)

    result = _invoke(["scan", "fs", "src", *extra, "--help"])

    assert result.exit_code == 0, result.output
    assert "Usage:" in result.stdout, result.stdout
    assert _any_deprecation_line(result.output) == [], result.output
    assert engine_calls == [], "--help ran no scan"
    _assert_plain_run_prints_one_line(extra)


@pytest.mark.parametrize("source", sorted(SOURCES))
def test_completion_prints_no_deprecated_line(source, engine_calls, monkeypatch):
    """Shell completion parses without running a command, so no line prints.

    The request is click's completion protocol in this process: ``_ASH_COMPLETE``
    selects the bash format, ``COMP_WORDS`` and ``COMP_CWORD`` carry the line and the
    word under the cursor, as tests/unit/cli/test_shell_completion.py sends them to a
    child. A plain run of the same spelling afterwards prints the line, so the silence
    is the command's.
    """
    extra = _use_source(source, monkeypatch)
    words, cword = COMPLETION_WORDS[source]

    result = _invoke(
        [],
        env={
            "_ASH_COMPLETE": "complete_bash",
            "COMP_WORDS": words,
            "COMP_CWORD": str(cword),
        },
    )

    assert result.exit_code == 0, result.output
    assert {"--shard-index", "--shard-count"} <= set(result.stdout.split()), (
        result.stdout
    )
    assert _any_deprecation_line(result.output) == [], result.output
    assert engine_calls == [], "completion ran no scan"
    _assert_plain_run_prints_one_line(extra)


@pytest.mark.parametrize("source", sorted(SOURCES))
def test_the_skeleton_prints_no_deprecated_line(source, engine_calls, monkeypatch):
    """``--generate-cli-skeleton`` prints its template and exits before the line.

    The fs template leaves the deprecated ``scanners`` key out, so filling it in never
    names the spelling. A plain run of the same spelling afterwards prints the line, so
    the silence is the command's.
    """
    extra = _use_source(source, monkeypatch)

    result = _invoke(["scan", "fs", *extra, "--generate-cli-skeleton"])

    assert result.exit_code == 0, result.output
    skeleton = json.loads(result.stdout)
    assert "path" in skeleton, skeleton
    assert "scanners" not in skeleton, skeleton
    assert _any_deprecation_line(result.output) == [], result.output
    assert engine_calls == [], "the skeleton ran no scan"
    _assert_plain_run_prints_one_line(extra)


def test_the_registry_holds_both_lines():
    """The two printed lines are rows of the registry, each removed in 4.0."""
    from automated_security_helper.cli.list_parameters import (
        DEPRECATED_OPTION_SPELLINGS,
        REMOVED_IN,
    )

    rows = {row.old: row for row in DEPRECATED_OPTION_SPELLINGS}
    assert len(rows) == len(DEPRECATED_OPTION_SPELLINGS), "one row per old spelling"
    assert {old: rows[old].line for old in ("--scanners", "ASH_SCANNERS")} == {
        "--scanners": FLAG_LINE,
        "ASH_SCANNERS": VARIABLE_LINE,
    }
    for row in rows.values():
        assert row.removed_in == REMOVED_IN, row
        assert row.new.strip() and row.means.strip(), row


def test_no_deprecated_spelling_outlives_its_removal_version():
    """Fails at the version bump that reaches a row's release, forcing the removal.

    A 4.0 pre-release already counts as 4.0, so the row is gone before the release
    it names.
    """
    from packaging.version import InvalidVersion, Version

    from automated_security_helper import __version__
    from automated_security_helper.cli.list_parameters import (
        DEPRECATED_OPTION_SPELLINGS,
        REMOVED_IN,
    )

    def reached(version: str, release: str) -> bool:
        return Version(Version(version).base_version) >= Version(release)

    assert REMOVED_IN == "4.0"
    assert reached("4.0.0", REMOVED_IN)
    assert reached("4.0.0rc1", REMOVED_IN)
    assert not reached("3.9.0", REMOVED_IN)
    try:
        Version(__version__)
    except InvalidVersion:
        pytest.fail(
            f"ASH reports the version {__version__!r}, which cannot be compared"
        )
    left = [
        row.old
        for row in DEPRECATED_OPTION_SPELLINGS
        if reached(__version__, row.removed_in)
    ]
    assert left == [], (
        f"ASH {__version__} reached the release that removes {left}: remove the "
        "spellings, their rows in cli/list_parameters.py and the line they print, "
        "along with this test's rows for them"
    )
