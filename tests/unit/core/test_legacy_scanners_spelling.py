"""The deprecated ``--scanners`` keeps its meaning, and cannot be mixed with an addition.

Why this file exists
--------------------
``--scanners X`` (and ``ASH_SCANNERS``, and ``run_ash_scan(scanners=[...])``) is
deprecated, and until it is removed it keeps the meaning it has always had: outside
``--mode precommit`` it is the whole selection, and in precommit mode it adds to the
mode's five scanners. ``--add-scanners`` now means "every scanner I would get, plus
these", so a command line that names both cannot say which of the two it meant;
it is refused, in the words of the spelling the caller used (the flag, the
environment variable, or the API parameter).

The controls pin the legacy meaning at the engine. The refusals check that the two
lists are never folded into one allowlist. The pure tests fold the legacy layer with
``ListEdit`` layers.
"""

from __future__ import annotations

import pytest

from automated_security_helper.core.constants import (
    ASH_EXIT_USAGE_ERROR,
    PRECOMMIT_MODE_SCANNERS,
)
from automated_security_helper.core.enums import RunMode
from automated_security_helper.core.exceptions import ScannerSelectionError

pytestmark = pytest.mark.unit

#: The stub universe (tests/utils/stub_scanner_registry.py's UNIVERSE).
UNIVERSE = ("stub-alpha", "stub-beta", "stub-gamma")

#: Names no stub declares.
UNREGISTERED = "stub-delta"
OTHER_UNREGISTERED = "stub-epsilon"

#: The scanners beside the precommit five in the precommit universe.
PRECOMMIT_EXTRAS = ("stub-extra-one", "stub-extra-two")

#: The keyword arguments the command line hands run_ash_scan for the selection.
SELECTION_KEYS = ("scanners", "only_scanners", "add_scanners", "exclude_scanners")


def _edit(**edit):
    from automated_security_helper.core.scanner_selection import ListEdit

    return ListEdit(**edit)


def _layers(**layers):
    from automated_security_helper.core.scanner_selection import SelectionLayers

    return SelectionLayers(**layers)


def _keys(names):
    return [str(name).strip().lower() for name in names]


def _scan_fs(*args):
    from tests.utils.stub_scanner_registry import invoke_scan

    return invoke_scan("fs", "src", "--output-dir", "out", "--no-progress", *args)


@pytest.fixture
def probe(monkeypatch, tmp_path):
    from tests.utils.stub_scanner_registry import SelectionProbe

    with SelectionProbe(monkeypatch, tmp_path, UNIVERSE) as installed:
        yield installed


@pytest.fixture
def precommit_probe(monkeypatch, tmp_path):
    from tests.utils.stub_scanner_registry import SelectionProbe

    names = (*PRECOMMIT_MODE_SCANNERS, *PRECOMMIT_EXTRAS)
    with SelectionProbe(monkeypatch, tmp_path, names) as installed:
        yield installed


@pytest.fixture
def command_line(monkeypatch, tmp_path):
    """The command line with run_ash_scan recorded; returns the recorded calls."""
    from tests.utils.stub_scanner_registry import (
        clean_command_line,
        forwarded_to_the_engine,
    )

    clean_command_line(monkeypatch, tmp_path)
    (tmp_path / "src").mkdir(exist_ok=True)
    return forwarded_to_the_engine(monkeypatch)


# --------------------------------------------------------------------------- #
# Controls: the legacy meaning, at the engine
# --------------------------------------------------------------------------- #


class TestTheLegacyMeaningIsKept:
    def test_control_local_scanners_is_the_whole_selection(self, probe):
        """Control: outside precommit mode ``--scanners X`` is X alone."""
        assert probe.local(scanners=["stub-beta"]) == {"stub-beta"}

    def test_control_precommit_scanners_adds_to_the_five(self, precommit_probe):
        """Control: in precommit mode ``--scanners X`` adds X to the mode's five
        scanners."""
        selected = precommit_probe.local(
            mode=RunMode.precommit, scanners=["stub-extra-one"]
        )

        assert selected == {*PRECOMMIT_MODE_SCANNERS, "stub-extra-one"}

    def test_control_the_api_parameter_selects_as_the_flag_does(self, probe):
        """Control: ``run_ash_scan(scanners=[X])`` is X alone."""
        assert probe.api(scanners=["stub-beta"]) == {"stub-beta"}

    def test_control_the_variable_selects_as_the_flag_does(
        self, probe, command_line, monkeypatch
    ):
        """Control: ``ASH_SCANNERS=X`` hands run_ash_scan what ``--scanners X``
        hands it, and that selects X alone."""
        flag = _scan_fs("--scanners", "stub-beta")
        monkeypatch.setenv("ASH_SCANNERS", "stub-beta")
        variable = _scan_fs()

        assert flag.exit_code == 0, flag.output
        assert variable.exit_code == 0, variable.output
        assert len(command_line) == 2
        by_flag, by_variable = (
            {name: call.get(name) for name in SELECTION_KEYS} for call in command_line
        )
        assert by_flag == by_variable
        assert probe.api(**by_flag) == {"stub-beta"}


# --------------------------------------------------------------------------- #
# Refusals: the legacy list beside an addition
# --------------------------------------------------------------------------- #


class TestTheLegacyListBesideAnAdditionIsRefused:
    def test_the_flag_beside_add_scanners_is_refused(self, command_line):
        """Both flags are refused before run_ash_scan is called."""
        from tests.utils.stub_scanner_registry import words

        result = _scan_fs("--scanners", "stub-alpha", "--add-scanners", "stub-beta")

        assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
        assert "--scanners cannot be combined with --add-scanners" in words(
            result.output
        )
        assert "--only-scanners" in words(result.output)
        assert command_line == []

    def test_the_variable_beside_add_scanners_is_refused_naming_the_variable(
        self, command_line, monkeypatch
    ):
        """The refusal names where the legacy list came from: no --scanners was
        typed."""
        from tests.utils.stub_scanner_registry import words

        monkeypatch.setenv("ASH_SCANNERS", "stub-alpha")
        result = _scan_fs("--add-scanners", "stub-beta")

        assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
        assert "ASH_SCANNERS (set in the environment)" in words(result.output)
        assert "cannot be combined with --add-scanners" in words(result.output)
        assert command_line == []

    def test_both_variables_are_refused_naming_the_add_variable(
        self, command_line, monkeypatch
    ):
        """Both variables are refused, naming the add variable."""
        from tests.utils.stub_scanner_registry import words

        monkeypatch.setenv("ASH_SCANNERS", "stub-alpha")
        monkeypatch.setenv("ASH_ADD_SCANNERS", "stub-beta")
        result = _scan_fs()

        assert result.exit_code == ASH_EXIT_USAGE_ERROR, result.output
        assert "ASH_SCANNERS (set in the environment)" in words(result.output)
        assert "ASH_ADD_SCANNERS (set in the environment)" in words(result.output)
        assert command_line == []

    def test_the_api_parameters_are_refused_before_any_scan(self, probe):
        """Refused before any scan; the two lists are never folded into one."""
        from tests.utils.stub_scanner_registry import refusal_text, words

        refusal = probe.api_refusal(scanners=["stub-alpha"], add_scanners=["stub-beta"])

        assert refusal.code == ASH_EXIT_USAGE_ERROR, refusal_text(refusal)
        assert "scanners cannot be combined with add_scanners" in words(
            refusal_text(refusal)
        )
        assert "only_scanners" in refusal_text(refusal)


# --------------------------------------------------------------------------- #
# The legacy layer in the fold
# --------------------------------------------------------------------------- #


class TestTheLegacyLayerInTheFold:
    def test_alone_it_is_the_whole_selection(self):
        """Alone, the legacy list is the whole selection."""
        folded = _layers(legacy=("stub-beta",)).fold(UNIVERSE)

        assert _keys(folded.names) == ["stub-beta"]
        assert folded.origin == "cli"

    def test_beside_a_mode_default_it_adds(self):
        """Beside a mode default it adds."""
        universe = (*PRECOMMIT_MODE_SCANNERS, *PRECOMMIT_EXTRAS)
        folded = _layers(
            mode_default=PRECOMMIT_MODE_SCANNERS, legacy=("stub-extra-one",)
        ).fold(universe)

        assert set(_keys(folded.names)) == {*PRECOMMIT_MODE_SCANNERS, "stub-extra-one"}

    def test_beside_an_operator_only_list_it_adds(self):
        """Beside an operator only list it adds."""
        folded = _layers(legacy=("stub-beta",)).fold(
            UNIVERSE, operator=_edit(only=("stub-alpha",))
        )

        assert set(_keys(folded.names)) == {"stub-alpha", "stub-beta"}
        assert folded.origin == "cli+operator"

    def test_beside_an_operator_add_it_adds_to_every_scanner_and_the_add(self):
        """An operator add names a member, so the legacy list is an addition:
        every scanner, the add list and the legacy names."""
        folded = _layers(legacy=(OTHER_UNREGISTERED,)).fold(
            UNIVERSE, operator=_edit(add=(UNREGISTERED,))
        )

        assert set(_keys(folded.names)) == {
            *UNIVERSE,
            UNREGISTERED,
            OTHER_UNREGISTERED,
        }

    def test_beside_an_operator_exclusion_alone_it_is_the_whole_selection(self):
        """An exclusion names no member, so nothing below the legacy list names
        scanners."""
        folded = _layers(legacy=("stub-beta",)).fold(
            UNIVERSE, operator=_edit(exclude=("stub-gamma",))
        )

        assert _keys(folded.names) == ["stub-beta"]

    def test_beside_a_precommit_edit_it_adds_to_the_edited_set(self):
        """Beside a precommit edit it adds to the edited set."""
        universe = (*PRECOMMIT_MODE_SCANNERS, *PRECOMMIT_EXTRAS)
        folded = _layers(
            mode_default=PRECOMMIT_MODE_SCANNERS,
            precommit=_edit(only=("bandit",)),
            legacy=("stub-extra-one",),
        ).fold(universe)

        assert set(_keys(folded.names)) == {"bandit", "stub-extra-one"}

    @pytest.mark.parametrize(
        "cli, legacy",
        [
            ({"add": ("stub-beta",)}, ("stub-alpha",)),
            ({"only": ("stub-beta",)}, ("stub-alpha",)),
            ({"only": ("stub-beta",), "add": ("stub-alpha",)}, ()),
        ],
        ids=["legacy-with-add", "legacy-with-only", "only-with-add"],
    )
    def test_lists_that_contradict_each_other_are_refused(self, cli, legacy):
        """The fold refuses what the command line refuses, for a caller that
        builds the layers itself."""
        layers = _layers(cli=_edit(**cli), legacy=legacy)

        with pytest.raises(ScannerSelectionError):
            layers.fold(UNIVERSE)
