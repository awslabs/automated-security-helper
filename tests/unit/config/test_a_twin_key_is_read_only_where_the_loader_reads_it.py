"""A key written as the twin of a field's name is read as the field only where the
loader reads it.

``global-settings`` is the ``-``/``_`` twin of ``global_settings``, and the model
reads only the second. The merge reads the first as the same key, but only for a
file merged over another: ``deep_merge`` maps a key onto the key a lower document
already holds (``_resolve_dict_key``). The loader merges a file over another
document when the file ``extends`` a base, when it is a later base of its parent's
``extends`` list, when it is a base of a file that is itself merged over another
document, and when it is the operator's overlay; it hands the fold that decision
(``twin_keys``), and a document handed none reads a twin key when it holds
``extends`` (``reads_twin_keys``, which lint reads too). In a file merged over
nothing the twin is an unknown key, which the model drops, so no entry under it is
read. The fold leaves such a section alone: it says no line for an old spelling in
it, and refuses none at the release that removes the old spelling, since a refusal
would stop a file that loads.

Two readings differ. A pointer is resolved against the document a ``patch`` is
applied to, which is the file's own document as the fold leaves it, so a pointer's
twin segment is read exactly when the file's keys are: in a file merged over nothing
the pointer is left as written, beside the keys it names. The value an operation
writes is written whole, never merged, so a key inside it is read only as itself.
A document an override or a patch is applied to is merged over the configuration,
which holds every field under its own name, so the removal check reads a twin key
in any document, a pointer's twin segment included.
"""

from pathlib import Path
from typing import Any, Dict

import pytest
import yaml

import automated_security_helper
from automated_security_helper.config import spellings
from automated_security_helper.config.ash_config import AshConfig

pytestmark = [
    pytest.mark.unit,
    pytest.mark.filterwarnings("ignore::DeprecationWarning"),
]

SOURCE = "cfg.yaml"
LIVE_RELEASE = "3.99.0"
REMOVAL_RELEASE = "4.0.0"

_VERSIONS = [LIVE_RELEASE, REMOVAL_RELEASE]

_SUPPRESSION = {
    "rule_id": "B101",
    "path": "src/app.py",
    "reason": "reviewed",
    "expiration": "2099-01-01",
}
_IGNORED = {"path": "dist/", "reason": "generated", "expiration": "2099-01-01"}

#: A section and a list written as the twin of the key the model reads.
_SECTION_TWIN: Dict[str, Any] = {"global-settings": {"suppressions": [_SUPPRESSION]}}
_LIST_TWIN: Dict[str, Any] = {"global_settings": {"ignore-paths": [_IGNORED]}}

#: An operation that writes a section whose list is the twin of the key the model
#: reads.
_PATCH_VALUE_TWIN: Dict[str, Any] = {
    "patch": [
        {
            "op": "add",
            "path": "/global_settings",
            "value": {"ignore-paths": [_IGNORED]},
        }
    ]
}


@pytest.mark.parametrize("version", _VERSIONS)
@pytest.mark.parametrize(
    "document",
    [_SECTION_TWIN, _LIST_TWIN],
    ids=["section-twin", "list-twin"],
)
def test_a_twin_key_in_a_file_that_extends_nothing_is_left_alone(
    document: Dict[str, Any], version: str
) -> None:
    """The section under the twin has no effect, so an old spelling in it is not
    respelled, said or refused, at the live release or at the one that removes it."""
    folded = spellings.fold_spellings(document, SOURCE, version=version)

    assert folded.document == document
    assert folded.warnings == ()
    assert folded.renamed == ()


def test_a_twin_section_in_a_file_that_extends_a_base_says_the_old_spelling() -> None:
    """The merge maps the twin onto the base's key, so the entry under it is read:
    its old spelling is respelled and said once, naming the file."""
    document = {"extends": "base.yaml", **_SECTION_TWIN}

    folded = spellings.fold_spellings(document, SOURCE, version=LIVE_RELEASE)

    (entry,) = folded.document["global-settings"]["suppressions"]
    assert entry["expires"] == "2099-01-01"
    assert "expiration" not in entry
    assert len(folded.warnings) == 1
    assert SOURCE in folded.warnings[0]


@pytest.mark.parametrize(
    "twin,place",
    [
        (_SECTION_TWIN, "global-settings.suppressions[0]"),
        (_LIST_TWIN, "global_settings.ignore-paths[0]"),
    ],
    ids=["section-twin", "list-twin"],
)
def test_a_twin_key_in_a_file_that_extends_a_base_is_refused_at_removal(
    twin: Dict[str, Any], place: str
) -> None:
    """The same entry is refused at the release that removes the old spelling,
    naming the key as the file wrote it."""
    document = {"extends": "base.yaml", **twin}

    with pytest.raises(spellings.SpellingRefused) as refused:
        spellings.fold_spellings(document, SOURCE, version=REMOVAL_RELEASE)

    message = str(refused.value)
    assert place in message
    assert "'expiration'" in message
    assert "'expires'" in message


@pytest.mark.parametrize("version", _VERSIONS)
@pytest.mark.parametrize("extends", [False, True], ids=["no-extends", "extends"])
def test_a_twin_key_in_the_value_of_an_operation_is_left_alone(
    extends: bool, version: str
) -> None:
    """An operation writes its value whole, so a twin key inside it is a key the
    model does not read, whether or not the file extends a base."""
    document = {**_PATCH_VALUE_TWIN}
    if extends:
        document["extends"] = "base.yaml"

    folded = spellings.fold_spellings(document, SOURCE, version=version)

    assert folded.document == document
    assert folded.warnings == ()


@pytest.mark.parametrize(
    "document",
    [
        {**_SECTION_TWIN},
        {"extends": "base.yaml", **_SECTION_TWIN},
        {**_LIST_TWIN},
        {"extends": "base.yaml", **_LIST_TWIN},
    ],
    ids=["section-no-extends", "section-extends", "list-no-extends", "list-extends"],
)
def test_the_written_view_reads_a_twin_key_as_the_fold_does(
    document: Dict[str, Any],
) -> None:
    """The as-written copy of a file pairs with the folded data key for key: it
    reads a twin where the fold does, and leaves it where the fold leaves it."""
    folded = spellings.fold_spellings(document, SOURCE, version=LIVE_RELEASE)

    assert spellings.fold_written_spellings(document) == folded.document


def test_the_removal_check_reads_a_twin_key_in_any_document() -> None:
    """A document an override or a patch is applied to is merged over a
    configuration that holds every field under its own name, so its twin key is the
    field's whether or not the document extends anything."""
    with pytest.raises(spellings.SpellingRefused) as refused:
        spellings.refuse_removed_spellings(
            _SECTION_TWIN, "override_yaml", version=REMOVAL_RELEASE
        )

    assert "global-settings.suppressions[0]" in str(refused.value)


_TWIN_POINTER = "/global-settings/suppressions/0/expiration"


def _pointer_document(*, extends: bool) -> Dict[str, Any]:
    """A file whose one operation names an entry through the twin of its section."""
    operation = {"op": "replace", "path": _TWIN_POINTER, "value": "2099-01-01"}
    document: Dict[str, Any] = {"patch": [operation]}
    return {"extends": "base.yaml", **document} if extends else document


def test_a_twin_in_a_pointer_is_read_in_a_file_that_extends_a_base() -> None:
    """A pointer is resolved against the document the operation applies to, which is
    the file's own document as the fold leaves it. The file's twin keys are read, so
    the pointer's twin segment names that section and its old key is respelled."""
    document = _pointer_document(extends=True)

    folded = spellings.fold_spellings(document, SOURCE, version=LIVE_RELEASE)

    (operation,) = folded.document["patch"]
    assert operation["path"] == "/global-settings/suppressions/0/expires"


def test_a_pointer_twin_is_left_as_written_in_a_file_that_extends_nothing() -> None:
    """The file's twin keys are not read, so the document the patch applies to holds
    the entry under the key the file wrote: the pointer names it as written, and the
    fold says nothing about it, at the release that removes the old spelling as
    before it."""
    document = _pointer_document(extends=False)

    for version in _VERSIONS:
        folded = spellings.fold_spellings(document, SOURCE, version=version)

        assert folded.document == document
        assert folded.warnings == ()
        assert folded.renamed == ()


def test_the_decision_handed_to_the_fold_replaces_the_documents_own_keys() -> None:
    """The loader merges a later base over another document without the base holding
    ``extends``, so it hands the fold the decision: the keys and the pointers of the
    file are read as twins, or left alone, as it says."""
    document = {**_SECTION_TWIN, **_pointer_document(extends=False)}

    read = spellings.fold_spellings(
        document,
        SOURCE,
        version=LIVE_RELEASE,
        twin_keys=True,
    )

    (entry,) = read.document["global-settings"]["suppressions"]
    assert entry["expires"] == "2099-01-01"
    assert "expiration" not in entry
    (operation,) = read.document["patch"]
    assert operation["path"] == "/global-settings/suppressions/0/expires"
    assert len(read.warnings) == 1

    held = {"extends": "base.yaml", **document}
    left = spellings.fold_spellings(
        held,
        SOURCE,
        version=LIVE_RELEASE,
        twin_keys=False,
    )
    assert left.document == held
    assert left.warnings == ()


@pytest.mark.parametrize("decision", [True, False], ids=["read", "left"])
def test_the_written_view_takes_the_decision_the_fold_took(decision: bool) -> None:
    """The as-written copy of a file pairs with the folded data key for key, so it is
    given the decision the fold was."""
    document = {**_SECTION_TWIN, **_pointer_document(extends=False)}

    folded = spellings.fold_spellings(
        document,
        SOURCE,
        version=LIVE_RELEASE,
        twin_keys=decision,
    )

    written = spellings.fold_written_spellings(document, twin_keys=decision)
    assert written == folded.document
    assert (written != document) is decision


def test_the_removal_check_reads_a_pointers_twin_segment_in_any_document() -> None:
    """A document an override or a patch is applied to is merged over a
    configuration that holds every field under its own name, so the removal check
    reads a pointer's twin segment whether or not the document extends anything."""
    with pytest.raises(spellings.SpellingRefused) as refused:
        spellings.refuse_removed_spellings(
            _pointer_document(extends=False),
            "override_yaml",
            version=REMOVAL_RELEASE,
        )

    message = str(refused.value)
    assert "patch[0].path" in message
    assert "'expiration'" in message


def test_field_at_reads_a_twin_unless_told_not_to() -> None:
    found = spellings.field_at(AshConfig, "global-settings")
    assert found is not None
    assert found[1] == "global_settings"

    assert spellings.field_at(AshConfig, "global-settings", twins=False) is None
    # The name the model declares is read either way.
    declared = spellings.field_at(AshConfig, "global_settings", twins=False)
    assert declared is not None
    assert declared[1] == "global_settings"


def test_key_in_finds_a_twin_key_unless_told_not_to() -> None:
    mapping: Dict[Any, Any] = {"global-settings": {}}

    assert spellings.key_in(AshConfig, mapping, "global_settings") == "global-settings"
    assert spellings.key_in(AshConfig, mapping, "global_settings", twins=False) is None
    assert (
        spellings.key_in(
            AshConfig, {"global_settings": {}}, "global_settings", twins=False
        )
        == "global_settings"
    )


@pytest.mark.parametrize(
    "document,expected",
    [
        pytest.param({"extends": "base.yaml"}, True, id="one-base"),
        pytest.param({"extends": ["a.yaml", "b.yaml"], "x": 1}, True, id="two-bases"),
        pytest.param({"patch": []}, False, id="patch-only"),
        pytest.param({"global_settings": {}}, False, id="no-extends"),
        pytest.param({}, False, id="empty"),
        pytest.param([{"extends": "base.yaml"}], False, id="a-list"),
        pytest.param("extends", False, id="a-string"),
        pytest.param(None, False, id="nothing"),
    ],
)
def test_a_twin_key_is_read_in_a_document_that_extends_a_base(
    document: Any, expected: bool
) -> None:
    """The loader merges a file over another only when it holds the ``extends`` key
    (``config_sources``'s test for a file with nothing to merge)."""
    assert spellings.reads_twin_keys(document) is expected


def test_a_file_writing_a_twin_section_and_no_base_loads_at_the_removal_release(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The section is dropped as an unknown key, the file loaded before the old
    spelling was removed, and it still loads: renaming the key in it would change
    nothing the scan reads."""
    monkeypatch.setattr(automated_security_helper, "__version__", REMOVAL_RELEASE)
    config_file = tmp_path / "ash.yaml"
    config_file.write_text(yaml.safe_dump(_SECTION_TWIN), encoding="utf-8")

    config = AshConfig.from_file(config_file)

    assert config.global_settings.suppressions == []
