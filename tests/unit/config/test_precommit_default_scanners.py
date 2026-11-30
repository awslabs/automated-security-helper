"""``precommit.default_scanners``, and the list forms of ``default_scanners``.

Why this file exists
--------------------
The precommit section's two selection keys, ``precommit.only_scanners`` and
``precommit.add_scanners``, are replaced by one ``precommit.default_scanners``
section shaped like the operator's ``default_scanners``: ``only`` replaces the
mode's five scanners, ``add`` appends to them and ``exclude`` takes names out,
the same three words the command line uses. The two old keys never shipped in a
release, so they get no alias: a config file that still spells them is refused,
and the refusal names the new key. Both sections also accept a plain list, read
as ``only``, and a plain empty list narrows nothing.

The documents load through the loader's own steps, ``build_config`` (the model
validation every config file goes through) and ``load_config_file`` (the file
loader), and a precommit run's selection is read through ``_selection_layers``.
No scanner runs: nothing here builds an orchestrator or an engine.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest

from automated_security_helper.config.resolve_config import (
    ConfigFileRefused,
    build_config,
    load_config_file,
)
from automated_security_helper.core.enums import RunMode
from automated_security_helper.interactions.run_ash_scan import (
    PRECOMMIT_MODE_SCANNERS,
    ScanOptions,
    _selection_layers,
)

pytestmark = pytest.mark.unit

#: Every scanner the selections below can name. The fold starts from an explicit
#: universe, so each test states what "every scanner" is.
_UNIVERSE: Tuple[str, ...] = (*PRECOMMIT_MODE_SCANNERS, "grype", "semgrep")

#: Where each section sits in a config document.
_SECTIONS: Dict[str, Tuple[str, ...]] = {
    "default_scanners": ("default_scanners",),
    "precommit.default_scanners": ("precommit", "default_scanners"),
}


class _RecordingLogger:
    """Only the members the selection code calls; a Mock would fabricate more."""

    def __init__(self) -> None:
        self.records: List[str] = []

    def _record(self, message: Any, **kwargs: Any) -> None:
        self.records.append(str(message))

    verbose = debug = info = warning = error = _record


def _document(section: str, value: Any) -> Dict[str, Any]:
    """A config document that sets *section* to *value*."""
    document: Dict[str, Any] = {"project_name": "t"}
    *parents, key = _SECTIONS[section]
    holder = document
    for parent in parents:
        holder = holder.setdefault(parent, {})
    holder[key] = value
    return document


def _loaded_section(section: str, value: Any) -> Any:
    """*section* as the model holds it after the loader validated *value*."""
    loaded: Any = build_config(_document(section, value))
    for part in _SECTIONS[section]:
        loaded = getattr(loaded, part)
    return loaded


def _precommit_scan(tmp_path: Path, key: str, names: List[str]) -> ScanOptions:
    """A precommit scan whose config file sets ``precommit.default_scanners.<key>``."""
    lines = ["project_name: t", "precommit:", "  default_scanners:", f"    {key}:"]
    lines += [f"      - {name}" for name in names]
    config = tmp_path / "selection.ash.yaml"
    config.write_text("\n".join(lines) + "\n", encoding="utf-8")
    source = tmp_path / "src"
    source.mkdir()
    output = tmp_path / "out"
    output.mkdir()
    return ScanOptions(
        source_dir=source,
        output_dir=output,
        mode=RunMode.precommit,
        config=str(config),
    )


@pytest.mark.parametrize(
    ("key", "names", "expected"),
    [
        pytest.param("only", ["bandit"], ["bandit"], id="only-replaces"),
        pytest.param(
            "add", ["grype"], [*PRECOMMIT_MODE_SCANNERS, "grype"], id="add-appends"
        ),
        pytest.param(
            "exclude",
            ["bandit"],
            [name for name in PRECOMMIT_MODE_SCANNERS if name != "bandit"],
            id="exclude-removes",
        ),
    ],
)
def test_precommit_default_scanners_edits_a_precommit_runs_selection(
    tmp_path, key, names, expected
):
    """``precommit.default_scanners`` loads and edits the precommit set.

    ``only`` replaces the mode's five scanners, ``add`` appends after them in
    the order given, and ``exclude`` takes a name out; the fold reports the
    precommit section as the layer that set the selection.
    """
    section = _loaded_section("precommit.default_scanners", {key: names})
    assert list(getattr(section, key)) == names

    scan = _precommit_scan(tmp_path, key, names)
    folded = _selection_layers(scan, _RecordingLogger()).fold(universe=_UNIVERSE)

    assert list(folded.names) == expected
    assert folded.origin == "precommit"


@pytest.mark.parametrize("old_key", ["only_scanners", "add_scanners"])
def test_the_old_precommit_keys_are_refused_naming_the_new_key(tmp_path, old_key):
    """A config file that spells a removed precommit key is refused.

    ``precommit.only_scanners`` and ``precommit.add_scanners`` never shipped in
    a release, so they get no alias, and the refusal names
    ``default_scanners`` so the reader knows where the names go now.
    """
    config = tmp_path / "old-keys.ash.yaml"
    config.write_text(
        f"project_name: t\nprecommit:\n  {old_key}:\n    - bandit\n",
        encoding="utf-8",
    )

    with pytest.raises(ConfigFileRefused) as refusal:
        load_config_file(config)

    message = str(refusal.value)
    assert f"precommit.{old_key}" in message
    assert "default_scanners" in message


@pytest.mark.parametrize("section", sorted(_SECTIONS))
@pytest.mark.parametrize(
    ("value", "only"),
    [
        pytest.param(["bandit"], ["bandit"], id="names"),
        pytest.param([], [], id="empty"),
    ],
)
def test_a_plain_list_loads_as_only(section, value, only):
    """A plain list is the section's ``only``; a plain empty list narrows nothing.

    ``default_scanners: [bandit]`` reads as ``{only: [bandit]}``, so the
    common case needs no nesting, and ``default_scanners: []`` reads as an
    empty section, as ``only: []`` always has: no narrowing. The same holds
    for ``precommit.default_scanners``.
    """
    loaded = _loaded_section(section, value)

    assert list(loaded.only) == only
    assert list(loaded.add) == []
    assert list(loaded.exclude) == []


@pytest.mark.parametrize("section", sorted(_SECTIONS))
def test_exclude_loads_in_both_sections(section):
    """``exclude`` is a key of ``default_scanners`` and of its precommit twin.

    The standard's third word, beside ``only`` and ``add``.
    """
    loaded = _loaded_section(section, {"exclude": ["bandit"]})

    assert list(loaded.exclude) == ["bandit"]
    assert list(loaded.only) == []
    assert list(loaded.add) == []
