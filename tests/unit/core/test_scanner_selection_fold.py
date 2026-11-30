"""The scanner selection fold: what each layer does to an explicit universe.

Why this file exists
--------------------
``--add-scanners X`` says "the scanners I would get, plus X". The fold used to
read an additive list with nothing below it as the whole selection, so
``ash scan --add-scanners grype`` ran grype alone, and an operator's
``default_scanners.add`` did nothing at all in local mode, because it only
extended a mode default. The fold now starts from the universe the engine holds:
an addition adds to it, an exclusion takes from it, ``only`` replaces it.

``engine_allowlist`` turns the fold into what the engine is handed. It is no
allowlist (no narrowing: the run of no selection flags) in two cases: when only
the registered scanners stand, as in a run whose command line only excludes, and
when the fold started from them, kept every one the command line does not
exclude, left at least one, and added no other name. Every other fold is handed
over as the explicit list it was before the command line's exclusions, which
travel beside it: a list a layer stated stays a list even when it names every
scanner, an exclusion that takes out every scanner is still refused by the
engine as a selection that cancels itself, a name nothing registers beside a
name that resolves reaches the scan phase, which reports it as it always has,
and an addition that names nothing registered is refused before the run, as it
was when it was the whole selection.

Two kinds of test sit here. The pure ones fold ``ListEdit`` layers over a stub
universe, or convert a fold with ``engine_allowlist``; the engine-level ones run
``_run_local_mode`` over stub scanner classes with the scan itself replaced, and
read what the engine was handed and what it would start.
tests/utils/stub_scanner_registry.py says how the stubs reach the engine and how
the set is read.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from automated_security_helper.core.constants import (
    ASH_EXIT_USAGE_ERROR,
    PRECOMMIT_MODE_SCANNERS,
)
from automated_security_helper.core.enums import RunMode

pytestmark = pytest.mark.unit

#: The stub universe (tests/utils/stub_scanner_registry.py's UNIVERSE).
UNIVERSE = ("stub-alpha", "stub-beta", "stub-gamma")

#: A name no stub declares.
UNREGISTERED = "stub-delta"

#: The scanners beside the precommit five in the precommit universe.
PRECOMMIT_EXTRAS = ("stub-extra-one", "stub-extra-two")


def _edit(**edit):
    from automated_security_helper.core.scanner_selection import ListEdit

    return ListEdit(**edit)


def _layers(**layers):
    from automated_security_helper.core.scanner_selection import SelectionLayers

    return SelectionLayers(**layers)


def _engine_allowlist():
    from automated_security_helper.core.scanner_selection import engine_allowlist

    return engine_allowlist


def _keys(names):
    return [str(name).strip().lower() for name in names]


#: Folds in which one layer states a list that names every stub.
STATED_FULL_LISTS = {
    "only-scanners": lambda: _layers(cli=_edit(only=UNIVERSE)).fold(UNIVERSE),
    "operator-only": lambda: _layers().fold(UNIVERSE, operator=_edit(only=UNIVERSE)),
    "mode-default": lambda: _layers(mode_default=UNIVERSE).fold(UNIVERSE),
    "legacy-alone": lambda: _layers(legacy=UNIVERSE).fold(UNIVERSE),
}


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
def nameless_probe(monkeypatch, tmp_path):
    """The stub universe plus one scanner class that declares no name."""
    from tests.utils.stub_scanner_registry import SelectionProbe

    with SelectionProbe(monkeypatch, tmp_path, UNIVERSE, nameless=True) as installed:
        yield installed


# --------------------------------------------------------------------------- #
# ListEdit: one layer's only, add and exclude
# --------------------------------------------------------------------------- #


class TestListEdit:
    def test_only_replaces_then_add_appends_then_exclude_removes(self):
        """``only`` replaces, ``add`` appends, ``exclude`` removes."""
        edit = _edit(
            only=("stub-beta", "stub-alpha"),
            add=("stub-gamma", "STUB-ALPHA"),
            exclude=("stub-beta",),
        )

        assert _keys(edit.apply(["stub-delta"])) == ["stub-alpha", "stub-gamma"]

    def test_names_compare_stripped_and_case_folded_and_empty_names_drop(self):
        """Names compare stripped and case-folded; empty names drop."""
        edit = _edit(add=(" Stub-Beta ", "stub-beta", "", "   "))

        assert _keys(edit.apply(["stub-alpha"])) == ["stub-alpha", "stub-beta"]

    def test_a_config_section_reads_an_empty_only_as_no_narrowing(self):
        """``only: []`` in a config means "no narrowing", never "select nothing"."""
        from automated_security_helper.core.scanner_selection import ListEdit

        edit = ListEdit.from_section(
            SimpleNamespace(only=[], add=["stub-beta"], exclude=[])
        )

        assert edit.only is None
        assert tuple(edit.add) == ("stub-beta",)
        assert ListEdit.from_section(None) == ListEdit()
        assert tuple(ListEdit.from_section({"only": ["stub-alpha"]}).only) == (
            "stub-alpha",
        )

    def test_only_an_inclusion_names_a_member(self):
        """An exclusion alone is an edit, but it names no scanner to include."""
        assert _edit().is_empty is True
        assert _edit(exclude=("stub-beta",)).is_empty is False
        assert _edit(exclude=("stub-beta",)).names_any is False
        assert _edit(add=("stub-beta",)).names_any is True
        assert _edit(only=("stub-beta",)).names_any is True


# --------------------------------------------------------------------------- #
# The fold over an explicit universe
# --------------------------------------------------------------------------- #


class TestTheFold:
    def test_nothing_selected_is_the_universe(self):
        """With nothing selected, the fold is the universe."""
        folded = _layers().fold(UNIVERSE)

        assert set(_keys(folded.names)) == set(UNIVERSE)
        assert folded.origin is None

    @pytest.mark.parametrize("name", ["stub-beta", UNREGISTERED])
    def test_a_command_line_add_is_the_universe_plus_the_name(self, name):
        """An add is the universe plus the name."""
        folded = _layers(cli=_edit(add=(name,))).fold(UNIVERSE)

        assert set(_keys(folded.names)) == {*UNIVERSE, name}
        assert len(folded.names) == len(set(_keys(folded.names)))
        assert folded.origin == "cli"

    def test_an_operator_add_is_the_universe_plus_the_name(self):
        """An operator add extends the universe in local mode."""
        folded = _layers().fold(UNIVERSE, operator=_edit(add=(UNREGISTERED,)))

        assert set(_keys(folded.names)) == {*UNIVERSE, UNREGISTERED}
        assert folded.origin == "operator"

    def test_an_add_and_an_exclude_of_one_name_leave_it_out(self):
        """The command line's exclusion comes after every inclusion; what stood
        before it is kept beside the result, for the engine's allowlist."""
        folded = _layers(cli=_edit(add=("stub-beta",), exclude=("stub-beta",))).fold(
            UNIVERSE
        )

        assert set(_keys(folded.names)) == {"stub-alpha", "stub-gamma"}
        assert set(_keys(folded.before_cli_exclude)) == set(UNIVERSE)

    def test_only_replaces_everything_and_keeps_the_workspace_required_names_out(
        self,
    ):
        """A workspace's required scanners follow a bounded selection, but
        ``only`` is the whole list."""
        operator = _edit(only=("stub-alpha",))
        bounded = _layers(workspace_required=("stub-gamma",)).fold(
            UNIVERSE, operator=operator
        )
        replaced = _layers(
            workspace_required=("stub-gamma",), cli=_edit(only=("stub-beta",))
        ).fold(UNIVERSE, operator=operator)

        assert set(_keys(bounded.names)) == {"stub-alpha", "stub-gamma"}
        assert _keys(replaced.names) == ["stub-beta"]
        assert replaced.origin == "cli"

    def test_precommit_add_extends_the_precommit_five(self):
        """``precommit.default_scanners`` edits the mode's default set."""
        universe = (*PRECOMMIT_MODE_SCANNERS, *PRECOMMIT_EXTRAS)
        folded = _layers(
            mode_default=PRECOMMIT_MODE_SCANNERS,
            precommit=_edit(add=("stub-extra-one",)),
        ).fold(universe)

        assert set(_keys(folded.names)) == {*PRECOMMIT_MODE_SCANNERS, "stub-extra-one"}
        assert folded.origin == "precommit"

    def test_a_command_line_add_brings_back_an_operator_exclude(self):
        """The command line is the layer above the operator's, so its addition
        wins."""
        operator = _edit(exclude=("stub-beta",))
        without = _layers().fold(UNIVERSE, operator=operator)
        restored = _layers(cli=_edit(add=("stub-beta",))).fold(
            UNIVERSE, operator=operator
        )

        assert set(_keys(without.names)) == {"stub-alpha", "stub-gamma"}
        assert set(_keys(restored.names)) == set(UNIVERSE)
        assert restored.origin == "cli+operator"

    def test_the_additions_are_kept_apart_when_no_layer_states_a_list(self):
        """What the engine judges on its own: the command line's additions less
        its exclusions, over the registered scanners alone."""
        folded = _layers(
            cli=_edit(add=("stub-beta", UNREGISTERED), exclude=("stub-beta",))
        ).fold(UNIVERSE)

        assert _keys(folded.requested_additions) == [UNREGISTERED]

    def test_a_stated_list_keeps_no_additions_apart(self):
        """Beside a stated list the additions are judged with it, in the whole
        explicit allowlist."""
        folded = _layers(
            mode_default=("stub-alpha",), cli=_edit(add=(UNREGISTERED,))
        ).fold(UNIVERSE)

        assert folded.requested_additions == ()


# --------------------------------------------------------------------------- #
# engine_allowlist: what the engine is handed for a fold
# --------------------------------------------------------------------------- #


class TestTheEngineAllowlist:
    def test_a_stated_list_its_exclusions_cancel_stays_explicit(self):
        """``--only-scanners`` and ``--exclude-scanners`` both name every
        registered scanner. Read as no narrowing, the engine would be handed no
        allowlist beside three exclusions, start nothing and report the run clean;
        the list stays explicit, so the engine refuses it as a selection its
        exclusions cancel."""
        engine_allowlist = _engine_allowlist()
        folded = _layers(cli=_edit(only=UNIVERSE, exclude=UNIVERSE)).fold(UNIVERSE)

        allowlist, extras = engine_allowlist(folded, UNIVERSE, UNIVERSE)

        assert folded.names == []
        assert _keys(folded.before_cli_exclude) == list(UNIVERSE)
        assert (allowlist, extras) == (list(folded.before_cli_exclude), [])

    def test_an_edit_whose_exclusions_take_out_every_scanner_stays_explicit(self):
        """Nothing stated a list here: the fold started from the registered
        scanners and kept them all. It stays explicit only because the command
        line's exclusions leave no registered scanner, so the engine refuses it as
        well."""
        engine_allowlist = _engine_allowlist()
        folded = _layers(cli=_edit(add=("stub-alpha",), exclude=UNIVERSE)).fold(
            UNIVERSE
        )

        allowlist, extras = engine_allowlist(folded, UNIVERSE, UNIVERSE)

        assert folded.stated is False
        assert _keys(allowlist) == list(UNIVERSE)
        assert (allowlist, extras) == (list(folded.before_cli_exclude), [])

    def test_exclusions_alone_of_every_scanner_hand_no_allowlist(self):
        """Only the registered scanners stand, so the engine is handed no
        allowlist and the exclusions narrow the run in the scan phase: the run of
        exclusions alone."""
        engine_allowlist = _engine_allowlist()
        folded = _layers(cli=_edit(exclude=UNIVERSE)).fold(UNIVERSE)

        assert folded.origin is None
        assert engine_allowlist(folded, UNIVERSE, UNIVERSE) == ([], [])

    @pytest.mark.parametrize("case", list(STATED_FULL_LISTS))
    def test_a_stated_list_naming_every_scanner_stays_explicit(self, case):
        """A list a layer stated (``--only-scanners``, the operator's
        ``default_scanners.only``, the mode's default set, or the deprecated
        ``--scanners`` alone) keeps its meaning when it names every registered
        scanner: it is the allowlist."""
        engine_allowlist = _engine_allowlist()
        folded = STATED_FULL_LISTS[case]()

        allowlist, extras = engine_allowlist(folded, UNIVERSE, ())

        assert folded.stated is True
        assert _keys(allowlist) == list(UNIVERSE)
        assert (allowlist, extras) == (list(folded.before_cli_exclude), [])

    def test_an_edit_that_keeps_every_scanner_hands_no_allowlist(self):
        """The contrast to the stated lists: adding a registered scanner keeps the
        registered scanners and states nothing, so the run is the one with no
        selection flags."""
        engine_allowlist = _engine_allowlist()
        folded = _layers(cli=_edit(add=("stub-beta",))).fold(UNIVERSE)

        assert folded.stated is False
        assert set(_keys(folded.before_cli_exclude)) == set(UNIVERSE)
        assert engine_allowlist(folded, UNIVERSE, ()) == ([], [])

    def test_a_name_no_scanner_goes_by_is_reported_beside_the_explicit_list(self):
        """The added name keeps the list explicit, so the scan phase records it as
        requested and not run; the answer's second list names it, for a caller
        that reports it."""
        engine_allowlist = _engine_allowlist()
        folded = _layers(cli=_edit(add=(UNREGISTERED,))).fold(UNIVERSE)

        allowlist, extras = engine_allowlist(folded, UNIVERSE, ())

        assert _keys(allowlist) == [*UNIVERSE, UNREGISTERED]
        assert (allowlist, extras) == (list(folded.before_cli_exclude), [UNREGISTERED])

    def test_with_nothing_registered_the_fold_stands_as_given(self):
        """With no registered scanner there is nothing to judge against: the
        answer is the fold as it stood before the command line's exclusions, and
        no name is reported as matching nothing."""
        engine_allowlist = _engine_allowlist()
        folded = _layers(cli=_edit(add=("stub-beta",), exclude=("stub-beta",))).fold(())

        assert folded.names == []
        assert engine_allowlist(folded, (), ("stub-beta",)) == (["stub-beta"], [])


# --------------------------------------------------------------------------- #
# What the engine is handed and starts (_run_local_mode over stub scanners)
# --------------------------------------------------------------------------- #


class TestTheEngineIsHandedTheFoldedSelection:
    def test_an_add_alone_starts_every_scanner_and_narrows_nothing(self, probe):
        """An add alone starts every scanner and hands no allowlist."""
        assert probe.local(add_scanners=["stub-beta"]) == set(UNIVERSE)
        assert probe.allowlist() == []

    def test_an_unregistered_add_is_handed_over_by_name(self, probe):
        """Beside a name that resolves, an addition nothing registers is handed
        over by name: the engine is handed every scanner plus stub-delta, so the
        scan phase reports the name that matched nothing."""
        assert probe.local(add_scanners=["stub-beta", UNREGISTERED]) == set(UNIVERSE)
        assert set(probe.allowlist()) == {*UNIVERSE, UNREGISTERED}

    def test_an_unregistered_add_is_refused_before_the_run(self, probe):
        """An addition that names no registered scanner is refused before the
        run, as it was when it was the whole selection: judged beside the
        registered scanners the fold adds it to, it would run all of them."""
        from tests.utils.stub_scanner_registry import refusal_text, words

        refusal = probe.local_refusal(add_scanners=[UNREGISTERED])

        assert refusal.code == ASH_EXIT_USAGE_ERROR, refusal_text(refusal)
        assert f"None of the requested scanners exist: {UNREGISTERED}." in words(
            refusal_text(refusal)
        )

    def test_an_operator_add_reaches_the_engine(self, probe):
        """An operator add reaches the engine beside every scanner."""
        config = probe.config("default_scanners:\n  add: [stub-delta]\n")

        assert probe.local(config=config) == set(UNIVERSE)
        assert set(probe.allowlist()) == {*UNIVERSE, UNREGISTERED}

    def test_an_add_and_an_exclude_of_one_name_start_the_rest(self, probe):
        """The exclusion travels beside a fold that narrows nothing."""
        selected = probe.local(add_scanners=["stub-beta"], exclude=["stub-beta"])

        assert selected == {"stub-alpha", "stub-gamma"}
        assert probe.allowlist() == []
        assert probe.excluded() == ["stub-beta"]

    def test_an_operator_exclude_is_brought_back_by_a_command_line_add(self, probe):
        """A command-line add brings back an operator exclusion."""
        config = probe.config("default_scanners:\n  exclude: [stub-beta]\n")

        assert probe.local(config=config, add_scanners=["stub-beta"]) == set(UNIVERSE)

    def test_an_operator_section_that_excludes_its_whole_list_is_refused(self, probe):
        """An edit below the command line that empties the selection is refused in
        the config's words."""
        from tests.utils.stub_scanner_registry import refusal_text, words

        config = probe.config(
            "default_scanners:\n  only: [stub-beta]\n  exclude: [stub-beta]\n"
        )

        refusal = probe.local_refusal(config=config)

        assert refusal.code == ASH_EXIT_USAGE_ERROR, refusal_text(refusal)
        assert (
            "default_scanners in the ASH config selects no scanner: its exclude "
            "takes out every name its only and add give"
        ) in words(refusal_text(refusal))

    def test_an_operator_list_of_empty_names_is_refused(self, probe):
        """A given list that splits to nothing is refused where it enters the
        fold."""
        from tests.utils.stub_scanner_registry import refusal_text, words

        config = probe.config("default_scanners:\n  only: ['']\n")

        refusal = probe.local_refusal(config=config)

        assert refusal.code == ASH_EXIT_USAGE_ERROR, refusal_text(refusal)
        assert (
            "default_scanners.only names no scanner: an empty name is not a "
            "scanner name"
        ) in words(refusal_text(refusal))

    def test_control_only_is_the_allowlist(self, probe):
        """Control: ``--only-scanners`` is handed over as the allowlist."""
        assert probe.local(only_scanners=["stub-beta"]) == {"stub-beta"}
        assert probe.allowlist() == ["stub-beta"]

    def test_control_names_joined_by_a_comma_are_two_names(self, probe):
        """Control: a comma joins two names, which the fold splits."""
        assert probe.local(only_scanners=["stub-alpha,stub-beta"]) == {
            "stub-alpha",
            "stub-beta",
        }

    def test_control_an_exclusion_alone_hands_no_allowlist(self, probe):
        """Control: exclusions narrow in the scan phase, and the engine is handed
        no allowlist."""
        assert probe.local(exclude=["stub-beta"]) == {"stub-alpha", "stub-gamma"}
        assert probe.allowlist() == []

    def test_control_only_cancelled_by_its_exclusions_is_still_refused(self, probe):
        """Control: the command line's exclusions reach the engine on their own,
        which refuses an allowlist they cancel."""
        from tests.utils.stub_scanner_registry import refusal_text

        refusal = probe.local_refusal(
            only_scanners=["stub-beta"], exclude=["stub-beta"]
        )

        assert refusal.code == ASH_EXIT_USAGE_ERROR, refusal_text(refusal)
        assert "cancels itself" in refusal_text(refusal)

    def test_control_every_scanner_named_and_excluded_is_refused(self, probe):
        """Control: ``--only-scanners`` and ``--exclude-scanners`` naming every
        registered scanner hand the engine the three names beside the three
        exclusions, and it refuses a selection its exclusions cancel. It guards
        that refusal: a fold judged on coverage alone would hand the engine no
        allowlist here, start nothing and report the run clean."""
        from tests.utils.stub_scanner_registry import refusal_text, words

        refusal = probe.local_refusal(
            only_scanners=list(UNIVERSE), exclude=list(UNIVERSE)
        )

        assert refusal.code == ASH_EXIT_USAGE_ERROR, refusal_text(refusal)
        assert (
            "so the selection cancels itself: selected stub-alpha, stub-beta, "
            "stub-gamma; excluded stub-alpha, stub-beta, stub-gamma"
        ) in words(refusal_text(refusal))

    def test_control_an_add_whose_exclusions_take_out_every_scanner_is_refused(
        self, probe
    ):
        """Control: an addition beside exclusions of every registered scanner is
        refused, though no list was stated. Only the refusal's words that do not
        depend on the selected list are asserted."""
        from tests.utils.stub_scanner_registry import refusal_text, words

        refusal = probe.local_refusal(
            add_scanners=["stub-alpha"], exclude=list(UNIVERSE)
        )

        assert refusal.code == ASH_EXIT_USAGE_ERROR, refusal_text(refusal)
        text = words(refusal_text(refusal))
        assert "so the selection cancels itself" in text
        assert "excluded stub-alpha, stub-beta, stub-gamma" in text

    def test_control_a_stated_list_of_every_scanner_is_handed_over(self, probe):
        """Control: ``--only-scanners`` naming every registered scanner is handed
        to the engine as that list, in the order given. A fold judged on coverage
        alone would hand it no allowlist."""
        assert probe.local(only_scanners=list(UNIVERSE)) == set(UNIVERSE)
        assert probe.allowlist() == list(UNIVERSE)

    def test_control_a_stated_full_list_leaves_out_a_scanner_with_no_name(
        self, nameless_probe
    ):
        """Control: beside the three named stubs the engine holds a scanner class
        that declares no name, so no selection can name it. A stated list of every
        named scanner stays explicit, which keeps that class out of the run;
        handed no allowlist, the engine would run it."""
        selected = nameless_probe.local(only_scanners=list(UNIVERSE))

        assert selected == set(UNIVERSE)
        assert nameless_probe.allowlist() == list(UNIVERSE)
        assert len(nameless_probe.classes_declaring_no_name()) == 1

    def test_control_precommit_add_extends_the_five(self, precommit_probe):
        """Control: in precommit mode an addition extends the mode's five
        scanners."""
        selected = precommit_probe.local(
            mode=RunMode.precommit, add_scanners=["stub-extra-one"]
        )

        assert selected == {*PRECOMMIT_MODE_SCANNERS, "stub-extra-one"}
