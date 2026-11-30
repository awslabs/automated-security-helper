"""The command line's scanner-list refusals, word for word, wherever each list came from.

Why this file exists
--------------------
``--scanners``, ``--only-scanners`` and ``--add-scanners`` are each also read from
an environment variable: ``ASH_SCANNERS``, ``ASH_ONLY_SCANNERS`` and
``ASH_ADD_SCANNERS``. A scan whose lists cannot mean one thing (``--only-scanners``
beside either of the other two, or the deprecated ``--scanners`` beside
``--add-scanners``), or whose list was given and names no scanner, is refused
before it starts. The refusal names where each list came from: the flag when it
was typed, and the variable followed by "(set in the environment)" when it was
exported, so a pipeline that exports one variable and types another flag is never
told about a flag its command line does not carry. The advice that follows names
the flags, whatever the source.

Each test compares the whole refusal line and the usage-error exit code. The
refusals share their phrases, so a phrase alone passes for a refusal that names
the wrong list. The scan command writes a refusal with ``typer.echo``, which does
not wrap, so the refusal is one line of the output.

The command's ``run_ash_scan`` is replaced by a recorder, so a command line that is
not refused reaches the recorder and no scan. Every selection variable is cleared
first, and each test sets only the ones it names.
"""

from __future__ import annotations

from typing import Any, Dict, List, Sequence, Tuple

import pytest

from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR

pytestmark = pytest.mark.unit

#: Each scanner list's flag and variable, by the word a case names it with.
SPELLINGS: Dict[str, Tuple[str, str]] = {
    "only": ("--only-scanners", "ASH_ONLY_SCANNERS"),
    "add": ("--add-scanners", "ASH_ADD_SCANNERS"),
    "legacy": ("--scanners", "ASH_SCANNERS"),
}

#: What a case gives: the list, where it comes from ("flag" or "variable"), and
#: its value.
Given = Sequence[Tuple[str, str, str]]


@pytest.fixture
def command_line(monkeypatch, tmp_path) -> List[Dict[str, Any]]:
    """The command line with run_ash_scan recorded; returns the recorded calls."""
    from tests.utils.stub_scanner_registry import (
        clean_command_line,
        forwarded_to_the_engine,
    )

    clean_command_line(monkeypatch, tmp_path)
    (tmp_path / "src").mkdir(exist_ok=True)
    return forwarded_to_the_engine(monkeypatch)


def _scan_fs(monkeypatch, given: Given):
    """``ash scan fs src`` with each list of *given* on the command line or in its
    variable."""
    from tests.utils.stub_scanner_registry import invoke_scan

    args: List[str] = []
    for kind, source, value in given:
        flag, variable = SPELLINGS[kind]
        if source == "variable":
            monkeypatch.setenv(variable, value)
        else:
            args += [flag, value]
    return invoke_scan("fs", "src", "--output-dir", "out", "--no-progress", *args)


def _lines_with(output: str, phrase: str) -> List[str]:
    """The lines of *output* that hold *phrase*, as plain words.

    Color codes and runs of spaces are taken out, as the selection tests read
    console text; a line stays a line.
    """
    from tests.utils.stub_scanner_registry import words

    return [words(line) for line in output.splitlines() if phrase in line]


class TestOnlyBesideAnAdditionNamesEachListsSource:
    @pytest.mark.parametrize(
        "given, refusal",
        [
            (
                [("only", "flag", "stub-alpha"), ("add", "variable", "stub-beta")],
                (
                    "--only-scanners cannot be combined with ASH_ADD_SCANNERS (set "
                    "in the environment): --only-scanners already states the whole "
                    "scanner selection. Put every name in --only-scanners, or drop "
                    "it and keep --add-scanners."
                ),
            ),
            (
                [("only", "variable", "stub-alpha"), ("add", "flag", "stub-beta")],
                (
                    "ASH_ONLY_SCANNERS (set in the environment) cannot be combined "
                    "with --add-scanners: --only-scanners already states the whole "
                    "scanner selection. Put every name in --only-scanners, or drop "
                    "it and keep --add-scanners."
                ),
            ),
            (
                [("only", "variable", "stub-alpha"), ("add", "variable", "stub-beta")],
                (
                    "ASH_ONLY_SCANNERS (set in the environment) cannot be combined "
                    "with ASH_ADD_SCANNERS (set in the environment): "
                    "--only-scanners already states the whole scanner selection. "
                    "Put every name in --only-scanners, or drop it and keep "
                    "--add-scanners."
                ),
            ),
        ],
        ids=["only-flag-add-variable", "only-variable-add-flag", "both-variables"],
    )
    def test_refused_in_whole_words(self, command_line, monkeypatch, given, refusal):
        """``--only-scanners`` beside ``--add-scanners`` is refused with the
        usage-error code before run_ash_scan is called, whichever of the two came
        from its variable, in the whole refusal that names each list's source.

        A command line that read neither variable would hand the exported list to
        run_ash_scan beside the typed one, and the scan would start. One that
        named the flag for an exported list would tell a pipeline about a flag it
        never typed.
        """
        result = _scan_fs(monkeypatch, given)

        assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
        assert _lines_with(result.output, "cannot be combined with") == [refusal]
        assert command_line == []


class TestOnlyBesideTheDeprecatedListNamesEachListsSource:
    @pytest.mark.parametrize(
        "given, refusal",
        [
            (
                [("only", "variable", "stub-alpha"), ("legacy", "flag", "stub-beta")],
                (
                    "ASH_ONLY_SCANNERS (set in the environment) cannot be combined "
                    "with --scanners, which is deprecated: --only-scanners already "
                    "states the whole scanner selection. Put every name in "
                    "--only-scanners, or use --add-scanners to add to the mode's "
                    "default set."
                ),
            ),
            (
                [
                    ("only", "variable", "stub-alpha"),
                    ("legacy", "variable", "stub-beta"),
                ],
                (
                    "ASH_ONLY_SCANNERS (set in the environment) cannot be combined "
                    "with ASH_SCANNERS (set in the environment), which is "
                    "deprecated: --only-scanners already states the whole scanner "
                    "selection. Put every name in --only-scanners, or use "
                    "--add-scanners to add to the mode's default set."
                ),
            ),
        ],
        ids=["only-variable-legacy-flag", "both-variables"],
    )
    def test_refused_in_whole_words(self, command_line, monkeypatch, given, refusal):
        """``ASH_ONLY_SCANNERS`` beside the deprecated ``--scanners`` or
        ``ASH_SCANNERS`` is refused with the usage-error code before run_ash_scan
        is called, in the whole refusal that names the variable as the only
        list's source.

        A command line that did not read ``ASH_ONLY_SCANNERS`` would run the
        deprecated list as the whole selection, as if no only list had been
        given, and the scan would start.
        """
        result = _scan_fs(monkeypatch, given)

        assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
        assert _lines_with(result.output, "cannot be combined with") == [refusal]
        assert command_line == []


class TestTheDeprecatedListBesideAnAdditionNamesEachListsSource:
    @pytest.mark.parametrize(
        "given, refusal",
        [
            (
                [("legacy", "flag", "stub-alpha"), ("add", "flag", "stub-beta")],
                (
                    "--scanners cannot be combined with --add-scanners: --scanners "
                    "is deprecated and states the whole selection outside --mode "
                    "precommit, where --add-scanners adds to the mode's default "
                    "set. Use --only-scanners for the whole selection, or move "
                    "every name to --add-scanners."
                ),
            ),
            (
                [("legacy", "variable", "stub-alpha"), ("add", "flag", "stub-beta")],
                (
                    "ASH_SCANNERS (set in the environment) cannot be combined with "
                    "--add-scanners: ASH_SCANNERS is deprecated and states the "
                    "whole selection outside --mode precommit, where "
                    "--add-scanners adds to the mode's default set. Use "
                    "--only-scanners for the whole selection, or move every name "
                    "to --add-scanners."
                ),
            ),
            (
                [("legacy", "flag", "stub-alpha"), ("add", "variable", "stub-beta")],
                (
                    "--scanners cannot be combined with ASH_ADD_SCANNERS (set in "
                    "the environment): --scanners is deprecated and states the "
                    "whole selection outside --mode precommit, where "
                    "--add-scanners adds to the mode's default set. Use "
                    "--only-scanners for the whole selection, or move every name "
                    "to --add-scanners."
                ),
            ),
            (
                [
                    ("legacy", "variable", "stub-alpha"),
                    ("add", "variable", "stub-beta"),
                ],
                (
                    "ASH_SCANNERS (set in the environment) cannot be combined with "
                    "ASH_ADD_SCANNERS (set in the environment): ASH_SCANNERS is "
                    "deprecated and states the whole selection outside --mode "
                    "precommit, where --add-scanners adds to the mode's default "
                    "set. Use --only-scanners for the whole selection, or move "
                    "every name to --add-scanners."
                ),
            ),
        ],
        ids=[
            "both-flags",
            "legacy-variable-add-flag",
            "legacy-flag-add-variable",
            "both-variables",
        ],
    )
    def test_refused_in_whole_words(self, command_line, monkeypatch, given, refusal):
        """The deprecated ``--scanners`` beside ``--add-scanners`` is refused with
        the usage-error code before run_ash_scan is called, wherever each came
        from, in the whole refusal: each list named by its source, the deprecated
        one named again by its flag or its variable, and the advice in flags.

        Outside ``--mode precommit`` the deprecated list is the whole selection,
        so an addition beside it cannot say which of the two meanings it wanted.
        A command line that took both would hand both lists to run_ash_scan, and
        the scan would start.
        """
        result = _scan_fs(monkeypatch, given)

        assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
        assert _lines_with(result.output, "cannot be combined with") == [refusal]
        assert command_line == []


class TestAnExportedListThatNamesNoScannerIsRefusedInTheVariablesName:
    @pytest.mark.parametrize(
        "kind, refusal",
        [
            (
                "add",
                (
                    "ASH_ADD_SCANNERS (set in the environment) needs at least one "
                    "value; omit it to use the configured list."
                ),
            ),
            (
                "legacy",
                (
                    "ASH_SCANNERS (set in the environment) needs at least one "
                    "value; omit it to use the configured list."
                ),
            ),
        ],
        ids=["ASH_ADD_SCANNERS", "ASH_SCANNERS"],
    )
    def test_refused_in_whole_words(self, command_line, monkeypatch, kind, refusal):
        """``ASH_ADD_SCANNERS`` or ``ASH_SCANNERS`` exported as a value that names
        no scanner (a lone comma) is refused with the usage-error code before
        run_ash_scan is called, in the whole refusal that names the variable and
        where it was set.

        An exported list that names nothing is a typo or an empty pipeline
        variable: read as not given it would hide the mistake, and handed on it
        would reach the scan as an empty name. The refusal names the variable,
        since the command line carries no flag.
        """
        result = _scan_fs(monkeypatch, [(kind, "variable", ",")])

        assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
        assert _lines_with(result.output, "needs at least one value") == [refusal]
        assert command_line == []
