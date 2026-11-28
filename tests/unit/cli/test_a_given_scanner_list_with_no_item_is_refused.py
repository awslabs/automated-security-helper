"""A scanner list that was given with no item is refused, from a document or a variable too.

Why this file exists
--------------------
``--only-scanners ","`` names no scanner, and the command line refuses it rather than
run every scanner (tests/unit/cli/test_empty_only_list_refused.py). Two other ways to
give such a list reached the command as "not given" instead: typer hands the command
None for a list option whose value holds no item, so

- a ``--cli-json-input`` document's ``"only_scanners": []`` (click's default_map), and
- a variable that holds only blanks, ``ASH_ONLY_SCANNERS=" "``, which click splits on
  whitespace to no item,

ran the configured selection, every scanner when no config narrows it. Whether a list
was given is now read from where click took its value: the command line, the option's
variable or the document. The same holds for the add and legacy lists, ``add_scanners``
and ``scanners`` in a document, ``ASH_ADD_SCANNERS`` and ``ASH_SCANNERS`` in the
environment.

An empty variable stays unset, as click reads it and as the design's environment rule
says, so ``ASH_ONLY_SCANNERS=""`` is not refused: the controls below pin it for each of
the three variables. A document's ``null`` is not given either, a command-line list
replaces the document's, and an empty exclusion list excludes nothing and is not refused.

The command line's ``run_ash_scan`` is replaced by a recorder, so no test here starts a
scan; a list that is not refused reaches the recorder once.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

import pytest

from automated_security_helper.core.constants import ASH_EXIT_USAGE_ERROR

pytestmark = pytest.mark.unit

#: What every refusal of a list with no item says after the spelling.
NEEDS_A_VALUE = "needs at least one value; omit it to use the configured list."

#: Each scanner list the refusal covers: its key in a document and the flag the
#: refusal of a document's list names, since a document's value is the flag's.
DOCUMENT_LISTS = {
    "only_scanners": "--only-scanners",
    "add_scanners": "--add-scanners",
    "scanners": "--scanners",
}

#: The variable of each scanner list the refusal covers.
VARIABLES = ("ASH_ONLY_SCANNERS", "ASH_ADD_SCANNERS", "ASH_SCANNERS")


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


def _scan_fs(*args: str):
    from tests.utils.stub_scanner_registry import invoke_scan

    return invoke_scan("fs", "--output-dir", "out", "--no-progress", *args)


def _with_document(tmp_path, values: Dict[str, Any], *args: str):
    """``ash scan fs`` reading *values*, and the path ``src``, from a document."""
    document = tmp_path / "scan.json"
    document.write_text(json.dumps({"path": "src", **values}), encoding="utf-8")
    return _scan_fs("--cli-json-input", str(document), *args)


def _refused(result, command_line: List[Dict[str, Any]], spelling: str) -> None:
    from tests.utils.stub_scanner_registry import words

    assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
    assert f"{spelling} {NEEDS_A_VALUE}" in words(result.output)
    assert command_line == []


class TestADocumentsEmptyListIsGiven:
    @pytest.mark.parametrize("key", list(DOCUMENT_LISTS))
    def test_an_empty_list_in_the_document_is_refused(
        self, tmp_path, command_line, key
    ):
        """The document's ``[]`` is refused in the flag's spelling before
        run_ash_scan is called."""
        result = _with_document(tmp_path, {key: []})

        _refused(result, command_line, DOCUMENT_LISTS[key])

    def test_the_documents_empty_list_is_refused_beside_the_variable(
        self, tmp_path, command_line, monkeypatch
    ):
        """A document key sets the variable aside, so the document's ``[]`` is what
        the command reads, and it is refused although the variable names a
        scanner."""
        monkeypatch.setenv("ASH_ONLY_SCANNERS", "stub-beta")

        result = _with_document(tmp_path, {"only_scanners": []})

        _refused(result, command_line, "--only-scanners")

    def test_control_a_null_in_the_document_is_not_given(self, tmp_path, command_line):
        """Control: a ``null`` is no value, so nothing is refused and the run is
        handed no list."""
        result = _with_document(tmp_path, {"only_scanners": None})

        assert result.exit_code == 0, result.output
        assert len(command_line) == 1
        assert command_line[0]["only_scanners"] is None

    def test_control_the_command_line_replaces_the_documents_empty_list(
        self, tmp_path, command_line
    ):
        """Control: a list on the command line replaces the document's, so the
        document's ``[]`` is never read."""
        result = _with_document(
            tmp_path, {"only_scanners": []}, "--only-scanners", "stub-beta"
        )

        assert result.exit_code == 0, result.output
        assert len(command_line) == 1
        assert command_line[0]["only_scanners"] == ["stub-beta"]

    def test_control_an_empty_exclusion_in_the_document_is_not_refused(
        self, tmp_path, command_line
    ):
        """Control: an exclusion list with no item excludes nothing; it is not one
        of the lists the refusal covers."""
        result = _with_document(tmp_path, {"exclude_scanners": []})

        assert result.exit_code == 0, result.output
        assert len(command_line) == 1


class TestABlankVariableIsGiven:
    @pytest.mark.parametrize("variable", VARIABLES)
    def test_a_blank_variable_is_refused(self, command_line, monkeypatch, variable):
        """A variable that holds only blanks is set, and its list holds no item, so
        it is refused in the variable's own name before run_ash_scan is called."""
        monkeypatch.setenv(variable, " ")

        result = _scan_fs("src")

        _refused(result, command_line, f"{variable} (set in the environment)")

    @pytest.mark.parametrize("variable", VARIABLES)
    def test_control_an_empty_variable_is_unset(
        self, command_line, monkeypatch, variable
    ):
        """Control: an empty variable is unset, as click reads it, so it gives no
        list and is not refused."""
        monkeypatch.setenv(variable, "")

        result = _scan_fs("src")

        assert result.exit_code == 0, result.output
        assert len(command_line) == 1
        assert command_line[0]["only_scanners"] is None
