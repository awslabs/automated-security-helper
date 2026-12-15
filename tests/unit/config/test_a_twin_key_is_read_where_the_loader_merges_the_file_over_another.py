"""A file's twin keys are read where the loader merges the file over another document.

``global-settings`` is the ``-``/``_`` twin of ``global_settings``, and the model reads
only the second. The merge reads the first as the same key onto a key a lower document
holds, so the loader reads the twin keys of a file it merges over another document: a
file that holds ``extends``, a base that is not the first of its parent's ``extends``
list (it is merged over the bases before it), a base of a file that is itself merged
over another document (the document that file returns carries the base's keys into the
merge), and an operator's overlay (it is layered over the project's document). A file
merged over nothing, a standalone file or the first base of an unlayered file, keeps
its twin keys as written, and the model drops them.

The loader decides this where the layering is known and records the decision for each
file (``ResolvedConfigDocument.twin_keys``). A ``patch`` operation's pointer reads a
twin segment exactly when the file's keys do, and every view of a file as it was
written reads the file's twin keys exactly when the loader's fold did, so the views
pair with the loaded configuration key for key.

The chain the cases share: ``.ash.yaml`` extends ``org.yaml`` and ``team.yaml``;
``org.yaml`` writes ``global_settings``; ``team.yaml`` writes the section as the twin
``global-settings``, with a suppression whose expiry is under its old spelling
``expiration``. ``team.yaml`` is the second base, so the merge reads its section as
``global_settings``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest
import yaml

import automated_security_helper
from automated_security_helper.config import client_config_policy
from automated_security_helper.config import config_validator
from automated_security_helper.config import resolve_config as resolve_config_module
from automated_security_helper.config import spellings
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.config_sources import resolve_config_document
from automated_security_helper.config.resolve_config import (
    _load_overlay,
    _operator_paths,
    _written_key_mappings,
    resolve_config,
)
from automated_security_helper.core.exceptions import ASHConfigValidationError
from automated_security_helper.models.asharp_model import AshAggregatedResults

pytestmark = [
    pytest.mark.unit,
    pytest.mark.filterwarnings("ignore::DeprecationWarning"),
]

LIVE_RELEASE = "3.99.0"
REMOVAL_RELEASE = "4.0.0"
_RELEASES = [LIVE_RELEASE, REMOVAL_RELEASE]

#: The key the model reads, and its ``-``/``_`` twin.
CANONICAL = "global_settings"
TWIN = "global-settings"

#: What the deprecation line of ``expiration`` says.
DEPRECATION = "deprecated spelling of 'expires'"

#: The variable a file reads one expiry from, and the date it gives. The date is
#: valid and appears nowhere else, so a record that holds it holds the value.
EXPIRY_VARIABLE = "ASH_TWIN_RECORD_EXPIRY"
EXPIRY_VALUE = "2093-04-05"


@pytest.fixture(autouse=True)
def _environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ASH_CONFIG", raising=False)
    monkeypatch.delenv("ASH_MCP_WORKSPACE_ROOT", raising=False)
    monkeypatch.setenv(EXPIRY_VARIABLE, EXPIRY_VALUE)


@pytest.fixture
def running(monkeypatch: pytest.MonkeyPatch):
    """Set the version ASH reports while the test runs."""

    def _set(version: str) -> None:
        monkeypatch.setattr(automated_security_helper, "__version__", version)

    return _set


def _write(path: Path, document: Dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    return path


def _suppression(**expiry: str) -> Dict[str, Any]:
    return {"rule_id": "B101", "path": "src/app.py", "reason": "reviewed", **expiry}


def _replacing(section: str, key: str, value: str) -> List[Dict[str, Any]]:
    """A ``patch`` that replaces one suppression's expiry through ``section``, naming
    the entry's key as ``key``."""
    path = f"/{section}/suppressions/0/{key}"
    return [{"op": "replace", "path": path, "value": value}]


def _chain(
    tmp_path: Path,
    *,
    section: str = TWIN,
    root: Optional[Dict[str, Any]] = None,
    team: Optional[Dict[str, Any]] = None,
) -> Path:
    """The two-base chain; ``section`` is how ``team.yaml`` spells the settings."""
    cfg = tmp_path / "cfg"
    _write(cfg / "org.yaml", {CANONICAL: {"ignore_paths": []}})
    expiring = [_suppression(expiration="2099-01-01")]
    _write(cfg / "team.yaml", {section: {"suppressions": expiring}, **(team or {})})
    bases = {"extends": ["org.yaml", "team.yaml"], **(root or {})}
    return _write(cfg / ".ash.yaml", bases)


def _deprecation_lines(config: AshConfig) -> List[str]:
    return [line for line in config._resolution_warnings if DEPRECATION in line]


# ---------------------------------------------------------------------------
# A base that is not the first of its parent's list
# ---------------------------------------------------------------------------


def test_a_twin_section_in_a_later_base_is_refused_at_the_removal_release(
    tmp_path: Path, running
) -> None:
    running(REMOVAL_RELEASE)
    root = _chain(tmp_path)

    with pytest.raises(ASHConfigValidationError) as refused:
        AshConfig.from_file(root)

    message = str(refused.value)
    assert "team.yaml" in message
    assert "global-settings.suppressions[0]" in message
    assert "'expiration'" in message
    assert "'expires'" in message


def test_a_twin_section_in_a_later_base_says_its_old_spelling_naming_its_file(
    tmp_path: Path, running
) -> None:
    running(LIVE_RELEASE)

    config = AshConfig.from_file(_chain(tmp_path))

    assert config.global_settings.suppressions[0].expires == "2099-01-01"
    lines = _deprecation_lines(config)
    assert len(lines) == 1, lines
    assert "team.yaml" in lines[0], lines


def test_a_patch_names_the_canonical_key_under_a_later_bases_twin_section(
    tmp_path: Path, running
) -> None:
    running(LIVE_RELEASE)
    patch = _replacing(CANONICAL, "expires", "2100-01-01")

    config = AshConfig.from_file(_chain(tmp_path, root={"patch": patch}))

    assert config.global_settings.suppressions[0].expires == "2100-01-01"


def test_a_patch_names_the_old_spelling_under_a_later_bases_twin_section(
    tmp_path: Path, running
) -> None:
    running(LIVE_RELEASE)
    patch = _replacing(CANONICAL, "expiration", "2100-01-01")

    config = AshConfig.from_file(_chain(tmp_path, root={"patch": patch}))

    assert config.global_settings.suppressions[0].expires == "2100-01-01"


def test_a_later_base_patches_its_own_twin_section_through_the_twin_pointer(
    tmp_path: Path, running
) -> None:
    running(LIVE_RELEASE)
    patch = _replacing(TWIN, "expiration", "2100-01-01")

    config = AshConfig.from_file(_chain(tmp_path, team={"patch": patch}))

    assert config.global_settings.suppressions[0].expires == "2100-01-01"


def test_the_loader_records_which_files_read_their_twin_keys(
    tmp_path: Path, running
) -> None:
    running(LIVE_RELEASE)
    root = _chain(tmp_path)

    resolved = resolve_config_document(root)

    cfg = root.parent
    assert resolved.twin_keys == {
        root.resolve(): True,
        (cfg / "org.yaml").resolve(): False,
        (cfg / "team.yaml").resolve(): True,
    }


def test_a_canonical_section_in_a_later_base_is_refused_at_the_removal_release(
    tmp_path: Path, running
) -> None:
    """The control: the section the model reads is refused naming the base."""
    running(REMOVAL_RELEASE)
    root = _chain(tmp_path, section=CANONICAL)

    with pytest.raises(ASHConfigValidationError) as refused:
        AshConfig.from_file(root)

    message = str(refused.value)
    assert "team.yaml" in message
    assert "'expiration'" in message
    assert "'expires'" in message


def test_a_patch_applies_over_a_later_bases_canonical_section(
    tmp_path: Path, running
) -> None:
    """The control: the same patch over a base that writes the section as the model
    reads it."""
    running(LIVE_RELEASE)
    patch = _replacing(CANONICAL, "expires", "2100-01-01")

    config = AshConfig.from_file(
        _chain(tmp_path, section=CANONICAL, root={"patch": patch})
    )

    assert config.global_settings.suppressions[0].expires == "2100-01-01"


@pytest.mark.parametrize(
    ("parents", "plain_reads"),
    [
        (["second.yaml", "first.yaml"], False),
        (["first.yaml", "second.yaml"], True),
    ],
    ids=["second-first", "first-second"],
)
def test_a_file_reached_at_positions_that_decide_differently_reads_its_twin_keys(
    tmp_path: Path, running, parents: List[str], plain_reads: bool
) -> None:
    """``org.yaml`` is the first base of one parent and the second of another. It
    reads its twin keys when any of its places in the chain merges it over another
    document, whichever place the walk meets first. ``plain.yaml`` has one place,
    the first base of ``second.yaml``, so it follows ``second.yaml``."""
    running(LIVE_RELEASE)
    cfg = tmp_path / "cfg"
    expiring = [_suppression(expiration="2099-01-01")]
    _write(cfg / "org.yaml", {TWIN: {"suppressions": expiring}})
    _write(cfg / "plain.yaml", {"project_name": "plain"})
    _write(cfg / "second.yaml", {"extends": ["plain.yaml", "org.yaml"]})
    _write(cfg / "first.yaml", {"extends": ["org.yaml"]})
    root = _write(cfg / ".ash.yaml", {"extends": parents})

    resolved = resolve_config_document(root)

    assert resolved.twin_keys[(cfg / "org.yaml").resolve()] is True
    assert resolved.twin_keys[(cfg / "plain.yaml").resolve()] is plain_reads


def _nested(tmp_path: Path, parents: List[str]) -> Path:
    """``second.yaml`` extends ``inner.yaml``, which writes the twin section, and the
    root extends ``parents``, the two bases ``first.yaml`` and ``second.yaml``."""
    cfg = tmp_path / "cfg"
    expiring = [_suppression(expiration="2099-01-01")]
    _write(cfg / "first.yaml", {CANONICAL: {"ignore_paths": []}})
    _write(cfg / "inner.yaml", {TWIN: {"suppressions": expiring}})
    _write(cfg / "second.yaml", {"extends": ["inner.yaml"]})
    return _write(cfg / ".ash.yaml", {"extends": parents})


def test_the_first_base_of_a_later_base_reads_its_twin_keys(
    tmp_path: Path, running
) -> None:
    """``second.yaml`` is merged over ``first.yaml``, and the document it returns
    carries the keys of ``inner.yaml`` into that merge, so the twin section of
    ``inner.yaml`` reaches the configuration though it is the first base of its
    parent."""
    running(LIVE_RELEASE)
    root = _nested(tmp_path, ["first.yaml", "second.yaml"])

    resolved = resolve_config_document(root)

    cfg = root.parent
    assert resolved.twin_keys == {
        root.resolve(): True,
        (cfg / "first.yaml").resolve(): False,
        (cfg / "second.yaml").resolve(): True,
        (cfg / "inner.yaml").resolve(): True,
    }


def test_a_twin_section_in_the_first_base_of_a_later_base_is_refused_at_removal(
    tmp_path: Path, running
) -> None:
    running(REMOVAL_RELEASE)
    root = _nested(tmp_path, ["first.yaml", "second.yaml"])

    with pytest.raises(ASHConfigValidationError) as refused:
        AshConfig.from_file(root)

    message = str(refused.value)
    assert "inner.yaml" in message
    assert "'expiration'" in message
    assert "'expires'" in message


def test_a_twin_section_in_the_first_base_of_a_later_base_says_its_old_spelling(
    tmp_path: Path, running
) -> None:
    running(LIVE_RELEASE)

    config = AshConfig.from_file(_nested(tmp_path, ["first.yaml", "second.yaml"]))

    assert config.global_settings.suppressions[0].expires == "2099-01-01"
    lines = _deprecation_lines(config)
    assert len(lines) == 1, lines
    assert "inner.yaml" in lines[0], lines


def test_the_first_base_of_an_unlayered_file_reads_no_twin_keys(
    tmp_path: Path, running
) -> None:
    """The control: ``second.yaml`` is the first base of the root, merged over
    nothing, so nothing carries the keys of ``inner.yaml`` into a merge over another
    document, and its twin section is a key the model drops."""
    running(REMOVAL_RELEASE)
    root = _nested(tmp_path, ["second.yaml", "first.yaml"])

    config = AshConfig.from_file(root)
    resolved = resolve_config_document(root)

    cfg = root.parent
    assert config.global_settings.suppressions == []
    assert resolved.twin_keys == {
        root.resolve(): True,
        (cfg / "second.yaml").resolve(): True,
        (cfg / "inner.yaml").resolve(): False,
        (cfg / "first.yaml").resolve(): True,
    }


def test_the_bases_of_an_overlay_read_their_twin_keys(tmp_path: Path, running) -> None:
    """The overlay is layered over the project's document, and the document it
    returns carries the keys of its bases into that merge."""
    running(LIVE_RELEASE)
    expiring = [_suppression(expiration="2099-01-01")]
    settings = {CANONICAL: {"ignore_paths": []}}
    project = _write(tmp_path / "repo" / ".ash.yaml", settings)
    shared = {TWIN: {"suppressions": expiring}}
    _write(tmp_path / "operator" / "shared.yaml", shared)
    overlay = {"extends": ["shared.yaml"]}
    operator = _write(tmp_path / "operator" / "overlay.yaml", overlay)

    config = resolve_config(
        config_path=project,
        source_dir=tmp_path / "repo",
        trusted_config_path=operator,
        overlay_config_path=operator,
    )

    assert config.global_settings.suppressions[0].expires == "2099-01-01"
    lines = _deprecation_lines(config)
    assert len(lines) == 1, lines
    assert "shared.yaml" in lines[0], lines


@pytest.mark.parametrize("empty", [[], None], ids=["empty-list", "null"])
def test_a_file_holding_an_empty_extends_is_refused_for_a_twin_key_at_removal(
    tmp_path: Path, running, empty: Any
) -> None:
    """The key is what the loader tests: a file that holds ``extends`` reads its twin
    keys whether or not the list names a base."""
    running(REMOVAL_RELEASE)
    expiring = [_suppression(expiration="2099-01-01")]
    only = _write(
        tmp_path / "cfg" / "only.yaml",
        {"extends": empty, TWIN: {"suppressions": expiring}},
    )

    with pytest.raises(ASHConfigValidationError) as refused:
        AshConfig.from_file(only)

    assert "only.yaml" in str(refused.value)


@pytest.mark.parametrize("empty", [[], None], ids=["empty-list", "null"])
def test_the_loader_records_a_file_holding_an_empty_extends_as_reading_twin_keys(
    tmp_path: Path, running, empty: Any
) -> None:
    running(LIVE_RELEASE)
    expiring = [_suppression(expiration="2099-01-01")]
    only = _write(
        tmp_path / "cfg" / "only.yaml",
        {"extends": empty, TWIN: {"suppressions": expiring}},
    )

    resolved = resolve_config_document(only)

    assert resolved.twin_keys == {only.resolve(): True}


# ---------------------------------------------------------------------------
# A file merged over nothing
# ---------------------------------------------------------------------------


def _lone_file(tmp_path: Path, section: str, operation: Dict[str, Any]) -> Path:
    """A file with no ``extends`` that writes one suppression under ``section``, and
    a ``patch`` of one operation."""
    expiring = [_suppression(expiration="2099-01-01")]
    return _write(
        tmp_path / "cfg" / "only.yaml",
        {section: {"suppressions": expiring}, "patch": [operation]},
    )


@pytest.mark.parametrize("release", _RELEASES)
def test_a_file_merged_over_nothing_keeps_its_twin_section_and_pointer_as_written(
    tmp_path: Path, running, release: str
) -> None:
    """The model drops the twin section of a file merged over nothing, as it does for
    the same file without its patch; the pointer names the entry as the file wrote
    it, so the patch applies to the document the file holds."""
    running(release)
    (operation,) = _replacing(TWIN, "expiration", "2100-01-01")

    config = AshConfig.from_file(_lone_file(tmp_path, TWIN, operation))

    assert config.global_settings.suppressions == []


def test_the_same_file_written_with_the_canonical_section_loads_with_its_patch_applied(
    tmp_path: Path, running
) -> None:
    """The control: the section the model reads takes the patch and its value."""
    running(LIVE_RELEASE)
    (operation,) = _replacing(CANONICAL, "expiration", "2100-01-01")

    config = AshConfig.from_file(_lone_file(tmp_path, CANONICAL, operation))

    assert config.global_settings.suppressions[0].expires == "2100-01-01"


_ENTRY_POINTER = f"/{TWIN}/suppressions/0/expiration"

_OTHER_OPERATIONS: Dict[str, Dict[str, Any]] = {
    "remove": {"op": "remove", "path": _ENTRY_POINTER},
    "move": {
        "op": "move",
        "from": _ENTRY_POINTER,
        "path": f"/{TWIN}/suppressions/0/moved",
    },
    "copy": {
        "op": "copy",
        "from": _ENTRY_POINTER,
        "path": f"/{TWIN}/suppressions/0/copied",
    },
    "test": {"op": "test", "path": _ENTRY_POINTER, "value": "2099-01-01"},
}


@pytest.mark.parametrize("release", _RELEASES)
@pytest.mark.parametrize("shape", ["remove", "test"])
def test_each_operation_over_a_twin_section_in_a_file_merged_over_nothing_loads(
    tmp_path: Path, running, release: str, shape: str
) -> None:
    """``remove`` and ``test`` name the entry as the file wrote it, and each applies
    to it."""
    running(release)

    config = AshConfig.from_file(_lone_file(tmp_path, TWIN, _OTHER_OPERATIONS[shape]))

    assert config.global_settings.suppressions == []


@pytest.mark.parametrize("release", _RELEASES)
@pytest.mark.parametrize("shape", ["move", "copy"])
def test_move_and_copy_are_refused_as_ops_the_loader_does_not_allow(
    tmp_path: Path, running, release: str, shape: str
) -> None:
    """The loader's patch takes add, remove, replace and test. A ``move`` or a
    ``copy`` is refused for its op whatever its pointers name, and the refusal says
    nothing of the entry's old spelling."""
    running(release)

    with pytest.raises(ASHConfigValidationError) as refused:
        AshConfig.from_file(_lone_file(tmp_path, TWIN, _OTHER_OPERATIONS[shape]))

    message = str(refused.value)
    assert "only.yaml" in message
    assert "not one of the allowed ops" in message
    assert "'expiration'" not in message


def test_a_pointer_in_the_canonical_spelling_over_an_entry_written_old_is_refused(
    tmp_path: Path, running
) -> None:
    """Where the file's twin keys are not read the pointer is left as written, and the
    entry holds ``expiration``: a pointer to ``expires`` names a key the file's own
    document lacks, which a patch refuses as it refuses any pointer to a missing key."""
    running(LIVE_RELEASE)
    (operation,) = _replacing(TWIN, "expires", "2100-01-01")

    with pytest.raises(ASHConfigValidationError) as refused:
        AshConfig.from_file(_lone_file(tmp_path, TWIN, operation))

    message = str(refused.value)
    assert "only.yaml" in message
    assert f"/{TWIN}/suppressions/0/expires" in message


# ---------------------------------------------------------------------------
# An operator's overlay
# ---------------------------------------------------------------------------


def _overlay_document(section: str) -> Dict[str, Any]:
    """An overlay with no ``extends``: one suppression under ``section``, and a
    ``patch`` that replaces its expiry through the same section."""
    expiring = [_suppression(expiration="2099-01-01")]
    return {
        section: {"suppressions": expiring},
        "patch": _replacing(section, "expiration", "2100-01-01"),
    }


def _layered(tmp_path: Path, section: str) -> AshConfig:
    """The project's config, which writes ``global_settings``, with the operator's
    overlay layered over it."""
    settings = {CANONICAL: {"ignore_paths": []}}
    project = _write(tmp_path / "repo" / ".ash.yaml", settings)
    overlay = _overlay_document(section)
    operator = _write(tmp_path / "operator" / "overlay.yaml", overlay)
    return resolve_config(
        config_path=project,
        source_dir=tmp_path / "repo",
        trusted_config_path=operator,
        overlay_config_path=operator,
    )


def test_an_overlay_patches_its_own_twin_section_before_it_is_layered(
    tmp_path: Path, running
) -> None:
    """The overlay is folded as a file merged over another document: its old spelling
    is respelled and said naming the overlay, and its pointer follows its keys."""
    running(LIVE_RELEASE)

    config = _layered(tmp_path, TWIN)

    assert config.global_settings.suppressions[0].expires == "2100-01-01"
    lines = _deprecation_lines(config)
    assert len(lines) == 1, lines
    assert "overlay.yaml" in lines[0], lines


def test_an_overlay_patches_its_own_canonical_section_before_it_is_layered(
    tmp_path: Path, running
) -> None:
    """The control: the overlay writes the section as the model reads it."""
    running(LIVE_RELEASE)

    config = _layered(tmp_path, CANONICAL)

    assert config.global_settings.suppressions[0].expires == "2100-01-01"


def test_the_loader_reads_the_twin_keys_of_an_overlay_that_extends_nothing(
    tmp_path: Path,
) -> None:
    operator = _write(tmp_path / "operator" / "ash.yaml", {"project_name": "ops"})

    overlay = _load_overlay(operator, None, None, lambda path: False)

    assert overlay.twin_keys == {operator.resolve(): True}


def test_an_overlay_that_stands_alone_reads_its_twin_keys_as_when_it_is_layered(
    tmp_path: Path, running
) -> None:
    """The decision is made when the overlay is loaded, before the project's document
    is known: where the project has no config the overlay is the whole configuration,
    the model drops its twin section, and the old spelling under it is said for the
    file all the same."""
    running(LIVE_RELEASE)
    (tmp_path / "repo").mkdir()
    expiring = [_suppression(expiration="2099-01-01")]
    operator = _write(
        tmp_path / "operator" / "ash.yaml", {TWIN: {"suppressions": expiring}}
    )

    config = resolve_config(
        source_dir=tmp_path / "repo",
        trusted_config_path=operator,
        overlay_config_path=operator,
    )

    lines = _deprecation_lines(config)
    assert len(lines) == 1, lines
    assert "ash.yaml" in lines[0], lines
    assert config.global_settings.suppressions == []


# ---------------------------------------------------------------------------
# Every view of a file as it was written reads what the loader's fold read
# ---------------------------------------------------------------------------

_REFERENCED_TEAM = (
    "{section}:\n"
    "  suppressions:\n"
    "    - rule_id: B101\n"
    "      path: src/app.py\n"
    "      reason: reviewed\n"
    "      expiration: ${{{variable}}}\n"
)


def _referencing_chain(tmp_path: Path, section: str) -> Path:
    """The chain of the cases, whose ``team.yaml`` reads its entry's expiry from the
    environment."""
    cfg = tmp_path / "cfg"
    _write(cfg / "org.yaml", {CANONICAL: {"ignore_paths": []}})
    (cfg / "team.yaml").write_text(
        _REFERENCED_TEAM.format(section=section, variable=EXPIRY_VARIABLE),
        encoding="utf-8",
    )
    return _write(cfg / ".ash.yaml", {"extends": ["org.yaml", "team.yaml"]})


def _record_of(root: Path) -> Dict[str, Any]:
    """The results file a scan with this configuration writes, as a dict."""
    config = resolve_config(root)
    assert config.global_settings.suppressions[0].expires == EXPIRY_VALUE
    results = AshAggregatedResults(ash_config=config)
    results.metadata.project_name = config.project_name
    return json.loads(results.model_dump_json(by_alias=True))


@pytest.mark.parametrize("section", [TWIN, CANONICAL], ids=["twin", "canonical"])
def test_the_record_of_a_later_bases_reference_is_the_reference(
    tmp_path: Path, running, section: str
) -> None:
    running(LIVE_RELEASE)

    record = _record_of(_referencing_chain(tmp_path, section))

    entry = record["ash_config"]["global_settings"]["suppressions"][0]
    assert f"${{{EXPIRY_VARIABLE}}}" in entry.values(), entry


@pytest.mark.parametrize("section", [TWIN, CANONICAL], ids=["twin", "canonical"])
def test_the_record_of_a_later_bases_reference_holds_no_value(
    tmp_path: Path, running, section: str
) -> None:
    running(LIVE_RELEASE)

    record = _record_of(_referencing_chain(tmp_path, section))

    assert EXPIRY_VALUE not in json.dumps(record)


def test_a_later_bases_reference_is_recorded_under_the_key_the_fold_made(
    tmp_path: Path, running
) -> None:
    """The reference is at the entry's canonical key in the file's own document, the
    place the loaded configuration holds it."""
    running(LIVE_RELEASE)

    resolved = resolve_config_document(_referencing_chain(tmp_path, TWIN))

    (reference,) = resolved.environment_references
    assert tuple(reference.path) == (TWIN, "suppressions", 0, "expires")


def test_the_environment_record_reads_a_file_as_the_loader_folded_it(
    tmp_path: Path, running
) -> None:
    running(LIVE_RELEASE)
    root = _referencing_chain(tmp_path, TWIN)
    team = (root.parent / "team.yaml").resolve()
    resolved = resolve_config_document(root)

    _, handed = config_validator.environment_record_read(
        [team], {}, {}, twin_keys=resolved.twin_keys
    )
    _, alone = config_validator.environment_record_read([team], {}, {})

    (handed_rewrite,) = handed
    (alone_rewrite,) = alone
    assert tuple(handed_rewrite.path)[-1] == "expires"
    # With no decision the file's own keys decide, and a file that extends nothing
    # reads no twin key.
    assert tuple(alone_rewrite.path)[-1] == "expiration"


def _spy_on(monkeypatch: pytest.MonkeyPatch, module: Any) -> List[Any]:
    """Each ``twin_keys`` the fold of a written document is given through ``module``,
    in call order."""
    seen: List[Any] = []
    real = module.fold_written_spellings

    def spy(document: Any, **kwargs: Any) -> Any:
        seen.append(kwargs.get("twin_keys", "no decision"))
        return real(document, **kwargs)

    monkeypatch.setattr(module, "fold_written_spellings", spy)
    return seen


def test_the_environment_record_passes_each_file_the_loaders_decision(
    tmp_path: Path, running, monkeypatch: pytest.MonkeyPatch
) -> None:
    running(LIVE_RELEASE)
    resolved = resolve_config_document(_referencing_chain(tmp_path, TWIN))
    seen = _spy_on(monkeypatch, config_validator)

    config_validator.environment_record_read(
        resolved.chain, {}, {}, twin_keys=resolved.twin_keys
    )

    decided = [resolved.twin_keys[path] for path in dict.fromkeys(resolved.chain)]
    assert decided == [False, True, True]
    # Each file is folded twice, as the loader read it and as it was written.
    assert seen == [decision for decision in decided for _ in range(2)]


def test_the_written_key_mappings_pass_each_file_the_loaders_decision(
    tmp_path: Path, running, monkeypatch: pytest.MonkeyPatch
) -> None:
    running(LIVE_RELEASE)
    resolved = resolve_config_document(_referencing_chain(tmp_path, TWIN))
    seen = _spy_on(monkeypatch, resolve_config_module)

    _written_key_mappings(resolved.chain, {}, twin_keys=resolved.twin_keys)

    assert seen == [False, True, True]


def test_the_client_marks_pass_each_file_the_loaders_decision(
    tmp_path: Path, running, monkeypatch: pytest.MonkeyPatch
) -> None:
    running(LIVE_RELEASE)
    resolved = resolve_config_document(_referencing_chain(tmp_path, TWIN))
    seen = _spy_on(monkeypatch, spellings)

    client_config_policy._mark_client_supplied(
        AshConfig(),
        resolved.documents,
        AshConfig(),
        lambda path: False,
        twin_keys=resolved.twin_keys,
    )

    assert seen == [resolved.twin_keys[path] for path in resolved.documents]
    assert sorted(seen) == [False, True, True]


def test_the_operator_paths_pass_the_root_the_loaders_decision(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The operator's root names a base inside the scanned tree, so the record is of
    the root's own writes, folded as the loader folded the root."""
    scan_root = tmp_path / "repo"
    base = _write(scan_root / "base.yaml", {CANONICAL: {"ignore_paths": []}})
    own = {"extends": "../repo/base.yaml", TWIN: {"suppressions": []}}
    root = _write(tmp_path / "operator" / "ash.yaml", own)
    seen = _spy_on(monkeypatch, resolve_config_module)

    _operator_paths(
        [base, root],
        [],
        [root],
        scan_root,
        {CANONICAL: {"ignore_paths": []}},
        untrusted=False,
        overrides=[],
        reads={root.resolve(): own},
        twin_keys={root.resolve(): True},
    )

    assert seen == [True]
