"""The scanner selection's refusals, word for word: the fold's and the config's.

Why this file exists
--------------------
A refusal is all a refused run says, so its words are what the reader acts on:
which list or key was wrong, and what to write instead. Several of these refusals
share their phrases ("needs at least one value", "cannot be combined with", "names
no scanner", "was renamed before release"), so a test that matches one phrase
passes for a refusal that names the wrong list or the wrong key. Every test here
compares the whole text.

Four kinds are compared:

- The fold's refusals of command-line lists, for a caller that builds
  ``SelectionLayers`` itself: a list that was given and names no scanner, and the
  pairs that mix a whole selection with an addition. The command line and
  ``run_ash_scan`` refuse those first, in their own words, so only a library caller
  meets these.
- The fold's refusals of a config section's edit, through a local run over stub
  scanners: an ``only`` or ``add`` list of empty names, and an ``exclude`` that
  leaves no scanner. Each names its key or its section, ``default_scanners`` or
  ``precommit.default_scanners``.
- The config model's refusals: ``precommit.default_scanners`` with both ``only``
  and ``add``, and the two precommit keys renamed before release, alone or
  together.
- The notes a results file's reader logs for a renamed precommit key in the
  configuration the results recorded: the key is read under its new name, or left
  out beside the new section, and the note says which.

No scanner runs. The local runs use the stub registry and the scan recorder of
tests/utils/stub_scanner_registry.py; the config documents go through
``build_config``, the model validation every config file goes through; the results
documents go through ``AshAggregatedResults.model_validate``, as every reader of a
results file does.
"""

from __future__ import annotations

import logging
from typing import Any, Callable, Dict, Iterator, List, Tuple

import pytest
from pydantic import ValidationError

from automated_security_helper.config.resolve_config import build_config
from automated_security_helper.core.constants import (
    ASH_EXIT_USAGE_ERROR,
    PRECOMMIT_MODE_SCANNERS,
)
from automated_security_helper.core.enums import RunMode
from automated_security_helper.core.exceptions import ScannerSelectionError
from automated_security_helper.models.asharp_model import AshAggregatedResults
from automated_security_helper.utils.log import ASH_LOGGER

pytestmark = pytest.mark.unit

#: The stub universe (tests/utils/stub_scanner_registry.py's UNIVERSE).
UNIVERSE = ("stub-alpha", "stub-beta", "stub-gamma")

#: The scanners beside the precommit five in the precommit universe.
PRECOMMIT_EXTRAS = ("stub-extra-one", "stub-extra-two")

#: The fold's refusal of a command-line ``only`` list that names no scanner.
ONLY_SCANNERS_NAMES_NONE = (
    "only_scanners needs at least one value; omit it to use the configured list."
)

#: The fold's refusal of a command-line ``add`` list that names no scanner.
ADD_SCANNERS_NAMES_NONE = (
    "add_scanners needs at least one value; omit it to use the configured list."
)

#: The fold's refusal of a deprecated ``scanners`` list that names no scanner.
SCANNERS_NAMES_NONE = (
    "scanners needs at least one value; omit it to use the configured list."
)

#: The fold's refusal of an ``only`` list beside an ``add`` list.
ONLY_BESIDE_ADD = (
    "only_scanners cannot be combined with add_scanners: only_scanners already "
    "states the whole selection."
)

#: The fold's refusal of an ``only`` list beside the deprecated ``scanners``.
ONLY_BESIDE_LEGACY = (
    "only_scanners cannot be combined with scanners, which is deprecated: "
    "only_scanners already states the whole selection."
)

#: The fold's refusal of the deprecated ``scanners`` beside an ``add`` list.
LEGACY_BESIDE_ADD = (
    "scanners cannot be combined with add_scanners: scanners is deprecated and "
    "states the whole selection outside precommit mode. Use only_scanners for the "
    "whole selection, or move every name to add_scanners."
)

#: A config list of empty names, by its key.
CONFIG_LIST_NAMES_NONE = {
    key: (
        f"{key} names no scanner: an empty name is not a scanner name. Refused "
        "rather than read as no narrowing."
    )
    for key in (
        "default_scanners.only",
        "default_scanners.add",
        "precommit.default_scanners.only",
        "precommit.default_scanners.add",
    )
}

#: A config section whose ``exclude`` leaves no scanner, by its section.
CONFIG_EXCLUDE_LEAVES_NONE = {
    section: (
        f"{section} in the ASH config selects no scanner: its exclude takes out "
        "every name its only and add give. Refused rather than run: an empty "
        "selection would mean every scanner further down."
    )
    for section in ("default_scanners", "precommit.default_scanners")
}

#: The precommit section's refusal of ``only`` beside ``add``.
PRECOMMIT_ONLY_WITH_ADD = (
    "precommit.default_scanners.only and precommit.default_scanners.add cannot be "
    "set together: only already states the whole selection. Put every name in "
    "only, or drop it and keep add."
)

#: The refusal of a config file that sets ``precommit.only_scanners``.
RENAMED_ONLY = (
    "precommit.only_scanners was renamed before release: use "
    "precommit.default_scanners.only."
)

#: The refusal of a config file that sets ``precommit.add_scanners``.
RENAMED_ADD = (
    "precommit.add_scanners was renamed before release: use "
    "precommit.default_scanners.add."
)

#: The refusal of a config file that sets both: one sentence per key, the only
#: key's first.
RENAMED_BOTH = f"{RENAMED_ONLY} {RENAMED_ADD}"

#: The note for a stored ``precommit.only_scanners`` read as the new key.
NOTE_ONLY_READ = (
    "The configuration stored in these results has precommit.only_scanners, "
    "which is read as precommit.default_scanners.only: the key was renamed before "
    "release. A configuration file that sets precommit.only_scanners is refused."
)

#: The note for a stored ``precommit.add_scanners`` read as the new key.
NOTE_ADD_READ = (
    "The configuration stored in these results has precommit.add_scanners, "
    "which is read as precommit.default_scanners.add: the key was renamed before "
    "release. A configuration file that sets precommit.add_scanners is refused."
)

#: The note for a stored ``precommit.only_scanners`` beside the new section.
NOTE_ONLY_BESIDE = (
    "The configuration stored in these results has precommit.only_scanners "
    "beside precommit.default_scanners, so precommit.only_scanners is left out: "
    "it was renamed before release. A configuration file that sets "
    "precommit.only_scanners is refused."
)

#: The note for a stored ``precommit.add_scanners`` beside the new section.
NOTE_ADD_BESIDE = (
    "The configuration stored in these results has precommit.add_scanners "
    "beside precommit.default_scanners, so precommit.add_scanners is left out: "
    "it was renamed before release. A configuration file that sets "
    "precommit.add_scanners is refused."
)


def _edit(**edit: Any) -> Any:
    from automated_security_helper.core.scanner_selection import ListEdit

    return ListEdit(**edit)


def _layers(**layers: Any) -> Any:
    from automated_security_helper.core.scanner_selection import SelectionLayers

    return SelectionLayers(**layers)


#: Command-line layers whose given list names no scanner, by case.
EMPTY_COMMAND_LINE_LISTS: Dict[str, Callable[[], Any]] = {
    "only-empty-list": lambda: _layers(cli=_edit(only=())),
    "only-blank-names": lambda: _layers(cli=_edit(only=("", " , "))),
    "add-blank-names": lambda: _layers(cli=_edit(add=("", " , "))),
    "legacy-blank-names": lambda: _layers(legacy=("", " , ")),
}

#: Command-line layers that mix a whole selection with an addition, by case.
CONTRADICTING_COMMAND_LINE_LISTS: Dict[str, Callable[[], Any]] = {
    "only-with-add": lambda: _layers(
        cli=_edit(only=("stub-alpha",), add=("stub-beta",))
    ),
    "only-with-legacy": lambda: _layers(
        cli=_edit(only=("stub-alpha",)), legacy=("stub-beta",)
    ),
    "legacy-with-add": lambda: _layers(
        cli=_edit(add=("stub-beta",)), legacy=("stub-alpha",)
    ),
}


def _validator_refusals(error: ValidationError) -> List[Tuple[Tuple[Any, ...], str]]:
    """Each refusal a model's own validator raised: where, and its text as written.

    pydantic reports such a refusal as a ``value_error`` and puts "Value error, "
    before its text; the exception the validator raised is kept in the error's
    context, and its text is the refusal's own.
    """
    return [
        (tuple(item["loc"]), str((item.get("ctx") or {}).get("error", item["msg"])))
        for item in error.errors()
        if item["type"] == "value_error"
    ]


class _Warnings(logging.Handler):
    """Keeps the text of every record at WARNING or above."""

    def __init__(self) -> None:
        super().__init__(level=logging.WARNING)
        self.messages: List[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage())


@pytest.fixture
def ash_warnings() -> Iterator[List[str]]:
    """What ``ASH_LOGGER`` warns while the test runs.

    The logger does not propagate, so ``caplog`` sees none of it: a handler of the
    test's own is attached instead, and the logger's level is lowered to WARNING
    for the test when something set it higher.
    """
    handler = _Warnings()
    level = ASH_LOGGER.level
    if ASH_LOGGER.getEffectiveLevel() > logging.WARNING:
        ASH_LOGGER.setLevel(logging.WARNING)
    ASH_LOGGER.addHandler(handler)
    try:
        yield handler.messages
    finally:
        ASH_LOGGER.removeHandler(handler)
        ASH_LOGGER.setLevel(level)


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


# --------------------------------------------------------------------------- #
# The fold's refusals of command-line lists, for a library caller
# --------------------------------------------------------------------------- #


class TestTheFoldRefusesACommandLineListThatNamesNoScanner:
    @pytest.mark.parametrize(
        "case, refusal",
        [
            ("only-empty-list", ONLY_SCANNERS_NAMES_NONE),
            ("only-blank-names", ONLY_SCANNERS_NAMES_NONE),
            ("add-blank-names", ADD_SCANNERS_NAMES_NONE),
            ("legacy-blank-names", SCANNERS_NAMES_NONE),
        ],
        ids=[
            "only-empty-list",
            "only-blank-names",
            "add-blank-names",
            "legacy-blank-names",
        ],
    )
    def test_refused_in_the_api_parameters_name(self, case, refusal):
        """A command-line list that was given and names no scanner (an empty
        ``only``, or names that are all blank) is refused by the fold in the API
        parameter's name, every word of it, for a caller that builds the layers
        itself.

        Each of the three texts differs only in the list it names, and the
        deprecated list's name is inside the other two, so only the whole text
        tells them apart. Without the refusal an empty ``only`` would reach the
        engine as an empty allowlist, which means every scanner, and an empty
        addition would hide a typo.
        """
        layers = EMPTY_COMMAND_LINE_LISTS[case]()

        with pytest.raises(ScannerSelectionError) as raised:
            layers.fold(UNIVERSE)

        assert str(raised.value) == refusal


class TestTheFoldRefusesCommandLineListsThatContradictEachOther:
    @pytest.mark.parametrize(
        "case, refusal",
        [
            ("only-with-add", ONLY_BESIDE_ADD),
            ("only-with-legacy", ONLY_BESIDE_LEGACY),
            ("legacy-with-add", LEGACY_BESIDE_ADD),
        ],
        ids=["only-with-add", "only-with-legacy", "legacy-with-add"],
    )
    def test_refused_in_whole_words(self, case, refusal):
        """Two command-line lists that mix a whole selection with an addition are
        refused by the fold in the whole text of that pair's refusal, for a caller
        that builds the layers itself.

        "scanners cannot be combined with add_scanners" is inside the refusal of
        ``only`` beside ``add``, so a phrase cannot tell the pairs apart. Without
        the refusal the fold would keep one list and drop the other without a
        word.
        """
        layers = CONTRADICTING_COMMAND_LINE_LISTS[case]()

        with pytest.raises(ScannerSelectionError) as raised:
            layers.fold(UNIVERSE)

        assert str(raised.value) == refusal


# --------------------------------------------------------------------------- #
# The fold's refusals of a config section's edit, through a local run
# --------------------------------------------------------------------------- #


class TestAConfigListOfEmptyNamesIsRefusedNamingItsKey:
    @pytest.mark.parametrize("key", ["only", "add"])
    def test_in_the_operator_section(self, probe, key):
        """``default_scanners.only`` or ``.add`` that holds only an empty name is
        refused with the usage-error code, in the words that name that key, before
        any scan starts.

        An empty name is no scanner name. Read as given, an empty ``only`` is
        taken for a scanner nothing registers and refused in other words, and an
        empty ``add`` adds nothing and the run starts.
        """
        from tests.utils.stub_scanner_registry import describe

        config = probe.config(f"default_scanners:\n  {key}: ['']\n")
        refusal = CONFIG_LIST_NAMES_NONE[f"default_scanners.{key}"]

        exited = probe.local_refusal(config=config)

        assert exited.code == ASH_EXIT_USAGE_ERROR, describe(exited)
        assert getattr(exited, "message", None) == refusal

    @pytest.mark.parametrize("key", ["only", "add"])
    def test_in_the_precommit_section(self, precommit_probe, key):
        """In a precommit run, ``precommit.default_scanners.only`` or ``.add`` that
        holds only an empty name is refused with the usage-error code, in the words
        that name the precommit key, before any scan starts.

        The precommit section's key is named, not the operator's. A precommit
        section that does not take ``default_scanners`` refuses the whole config
        file instead, with the invalid-config code.
        """
        from tests.utils.stub_scanner_registry import describe

        config = precommit_probe.config(
            f"precommit:\n  default_scanners:\n    {key}: ['']\n"
        )
        refusal = CONFIG_LIST_NAMES_NONE[f"precommit.default_scanners.{key}"]

        exited = precommit_probe.local_refusal(mode=RunMode.precommit, config=config)

        assert exited.code == ASH_EXIT_USAGE_ERROR, describe(exited)
        assert getattr(exited, "message", None) == refusal


class TestAConfigExcludeThatLeavesNoScannerIsRefusedNamingItsSection:
    @pytest.mark.parametrize(
        "body",
        [
            "default_scanners:\n  only: [stub-beta]\n  exclude: [stub-beta]\n",
            "default_scanners:\n  exclude: [stub-alpha, stub-beta, stub-gamma]\n",
        ],
        ids=["only-and-exclude", "exclude-only"],
    )
    def test_in_the_operator_section(self, probe, body):
        """A ``default_scanners`` whose ``exclude`` takes out every name it
        selects, or every registered scanner, is refused with the usage-error
        code, in the whole text that names the section, before any scan starts.

        An empty selection would mean every scanner further down, so the run must
        not start. A section that does not take ``exclude`` refuses the whole
        config file instead, with the invalid-config code.
        """
        from tests.utils.stub_scanner_registry import describe

        refusal = CONFIG_EXCLUDE_LEAVES_NONE["default_scanners"]

        exited = probe.local_refusal(config=probe.config(body))

        assert exited.code == ASH_EXIT_USAGE_ERROR, describe(exited)
        assert getattr(exited, "message", None) == refusal

    @pytest.mark.parametrize(
        "body",
        [
            (
                "precommit:\n  default_scanners:\n"
                f"    only: [{PRECOMMIT_MODE_SCANNERS[0]}]\n"
                f"    exclude: [{PRECOMMIT_MODE_SCANNERS[0]}]\n"
            ),
            (
                "precommit:\n  default_scanners:\n"
                f"    exclude: [{', '.join(PRECOMMIT_MODE_SCANNERS)}]\n"
            ),
        ],
        ids=["only-and-exclude", "exclude-only"],
    )
    def test_in_the_precommit_section(self, precommit_probe, body):
        """In a precommit run, a ``precommit.default_scanners`` whose ``exclude``
        takes out every name it selects, or the mode's whole default set, is
        refused with the usage-error code, in the whole text that names the
        precommit section, before any scan starts.

        The precommit section is named, not the operator's. A precommit section
        that does not take ``default_scanners`` refuses the whole config file
        instead, with the invalid-config code.
        """
        from tests.utils.stub_scanner_registry import describe

        config = precommit_probe.config(body)
        refusal = CONFIG_EXCLUDE_LEAVES_NONE["precommit.default_scanners"]

        exited = precommit_probe.local_refusal(mode=RunMode.precommit, config=config)

        assert exited.code == ASH_EXIT_USAGE_ERROR, describe(exited)
        assert getattr(exited, "message", None) == refusal


# --------------------------------------------------------------------------- #
# The config model's refusals
# --------------------------------------------------------------------------- #


class TestThePrecommitSectionRefusesOnlyBesideAdd:
    def test_refused_naming_the_section(self):
        """``precommit.default_scanners`` with both ``only`` and ``add`` is refused
        by the model, at that section, in the whole text that names its two keys.

        ``only`` already states the whole selection, so an ``add`` beside it is
        refused rather than resolved to either reading. A precommit section that
        does not take ``default_scanners`` refuses it as an unknown key, with no
        word of this refusal.
        """
        document = {
            "project_name": "t",
            "precommit": {
                "default_scanners": {"only": ["bandit"], "add": ["grype"]},
            },
        }

        with pytest.raises(ValidationError) as raised:
            build_config(document)

        assert _validator_refusals(raised.value) == [
            (("precommit", "default_scanners"), PRECOMMIT_ONLY_WITH_ADD)
        ], raised.value.errors()


class TestTheRenamedPrecommitKeysAreRefusedNamingTheNewKeys:
    @pytest.mark.parametrize(
        "precommit, refusal",
        [
            ({"only_scanners": ["bandit"]}, RENAMED_ONLY),
            ({"add_scanners": ["grype"]}, RENAMED_ADD),
            ({"only_scanners": ["bandit"], "add_scanners": ["grype"]}, RENAMED_BOTH),
            ({"add_scanners": ["grype"], "only_scanners": ["bandit"]}, RENAMED_BOTH),
        ],
        ids=["only_scanners", "add_scanners", "both", "both-add-first"],
    )
    def test_refused_in_whole_words(self, precommit, refusal):
        """A config file that sets ``precommit.only_scanners`` or
        ``precommit.add_scanners`` is refused at the precommit section, one
        sentence per key it sets, each naming the key of
        ``precommit.default_scanners`` its names go to. With both, the sentence
        for ``only_scanners`` comes first, in whichever order the file wrote them.

        The two keys never shipped in a release, so they get no alias. Read as
        keys of their own, either one alone loads, and the two together are
        refused only as a pair that cannot be set together.
        """
        with pytest.raises(ValidationError) as raised:
            build_config({"project_name": "t", "precommit": precommit})

        assert _validator_refusals(raised.value) == [(("precommit",), refusal)], (
            raised.value.errors()
        )


# --------------------------------------------------------------------------- #
# The notes a results file's reader logs for a renamed precommit key
# --------------------------------------------------------------------------- #


class TestAStoredConfigWithARenamedPrecommitKeyLoadsWithItsNote:
    @pytest.mark.parametrize(
        "precommit, old_key, note, read",
        [
            (
                {"only_scanners": ["bandit"]},
                "only_scanners",
                NOTE_ONLY_READ,
                {"only": ["bandit"], "add": []},
            ),
            (
                {"add_scanners": ["grype"]},
                "add_scanners",
                NOTE_ADD_READ,
                {"only": [], "add": ["grype"]},
            ),
            (
                {"only_scanners": ["bandit"], "default_scanners": {"add": ["grype"]}},
                "only_scanners",
                NOTE_ONLY_BESIDE,
                {"only": [], "add": ["grype"]},
            ),
            (
                {"add_scanners": ["grype"], "default_scanners": {"only": ["bandit"]}},
                "add_scanners",
                NOTE_ADD_BESIDE,
                {"only": ["bandit"], "add": []},
            ),
        ],
        ids=["only-read", "add-read", "only-beside", "add-beside"],
    )
    def test_the_note_says_how_the_key_was_read(
        self, ash_warnings, precommit, old_key, note, read
    ):
        """A results file whose recorded configuration holds a renamed precommit
        key still loads, and the reader warns once, in the whole sentence of that
        key's note: the key is read as its ``precommit.default_scanners`` key, or
        left out when the recorded section already holds ``default_scanners``. The
        section then holds what the note says.

        The note is a sentence of its own: put inside the sentence the reader
        uses for its other notes, it would say the value is kept as written and
        does not apply, which is false for a key read under its new name. A
        reader that took the old keys as keys of their own would load such a file
        and warn about nothing, or refuse it when the new section sits beside
        them.
        """
        results = AshAggregatedResults.model_validate(
            {"ash_config": {"project_name": "t", "precommit": precommit}}
        )

        warned = [text for text in ash_warnings if f"precommit.{old_key}" in text]
        assert warned == [note], ash_warnings
        section = results.ash_config.precommit.default_scanners
        assert {"only": list(section.only), "add": list(section.add)} == read
