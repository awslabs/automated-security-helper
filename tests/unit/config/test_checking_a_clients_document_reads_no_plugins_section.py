"""Checking a client's document for a removed spelling reads no plugin's section.

A scanner ASH ships whose manifest gives it no typed section (guarddog's) has its
section read as the scanner's own config class. Reading it imports the scanner's
plugin module, which registers the scanner in the process whatever the document
says. The loader's fold of a file, and lint, read the section that way.

A check of a document a client wrote (a profile's ``override_yaml``, an op of a
runtime patch, the config overrides of a workspace call) is a denial, and a
denial imports no plugin, as ``field_at`` says of every reader that must import
none. Such a section is not walked there, whether or not the document writes an
old spelling. The operator's own ``--config-overrides`` keep the read, and a
reader that wants it asks for it by name.

The reads are watched at the one function that makes them, so the cases hold
whatever the process imported before them; the fresh-interpreter case of
test_a_denials_pointer_respelling_imports_no_plugin.py watches the imports
themselves.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

import pytest

from automated_security_helper.config import runtime_patch, spellings
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.config.resolve_config import apply_config_overrides

pytestmark = [
    pytest.mark.unit,
    pytest.mark.filterwarnings("ignore::DeprecationWarning"),
]

#: A release before the one that removes ``expiration``.
LIVE_RELEASE = "3.99.0"

SECTIONS = pytest.mark.parametrize(
    "section", ["guarddog", "GuardDog"], ids=["manifest-name", "case-variant"]
)


@pytest.fixture
def section_reads(monkeypatch: pytest.MonkeyPatch) -> List[str]:
    """The names of the scanners whose section a walk read, in the order it read
    them.

    The read itself is replaced by one that finds no section, so nothing is
    imported and the walk goes on as it does for a section it cannot read.
    """
    reads: List[str] = []

    def read(name: str) -> None:
        reads.append(name)

    monkeypatch.setattr(spellings, "_known_plugin_field", read)
    return reads


def _excluded(**fields: str) -> Dict[str, str]:
    return {"path": "tests/", "reason": "reviewed", **fields}


def _document(section: str) -> Dict[str, Any]:
    """A document whose scanner section ``section`` holds one excluded path that
    writes the old spelling of its expiry."""
    return {
        "scanners": {
            section: {
                "options": {"excluded_paths": [_excluded(expiration="2099-01-01")]}
            }
        }
    }


def _op(section: str, how: str) -> Dict[str, Any]:
    """An op into the section's excluded paths: the old spelling in its pointer,
    or in the value it adds."""
    base = f"/scanners/{section}/options/excluded_paths"
    if how == "pointer":
        return {"op": "replace", "path": f"{base}/0/expiration", "value": "2099-01-01"}
    return {
        "op": "add",
        "path": f"{base}/-",
        "value": _excluded(expiration="2099-01-01"),
    }


@SECTIONS
def test_a_document_is_checked_without_reading_a_known_scanners_section(
    section_reads: List[str], section: str
) -> None:
    """The section is a key of the client's document, under the name the
    scanner's manifest declares or a case variant of it."""
    spellings.refuse_removed_spellings(
        _document(section), "override_yaml", version=LIVE_RELEASE
    )

    assert section_reads == []


@SECTIONS
@pytest.mark.parametrize("how", ["pointer", "value"])
def test_an_op_is_checked_without_reading_a_known_scanners_section(
    section_reads: List[str], section: str, how: str
) -> None:
    """The section is a segment of an op's pointer, and the old spelling is in
    the pointer or in the value the op adds."""
    spellings.refuse_removed_spellings(
        {"patch": [_op(section, how)]}, "runtime patch", version=LIVE_RELEASE
    )

    assert section_reads == []


@SECTIONS
@pytest.mark.parametrize("how", ["pointer", "value"])
def test_the_runtime_patch_reads_no_known_scanners_section_to_refuse_an_op(
    section_reads: List[str], section: str, how: str
) -> None:
    """The refusal of a runtime patch's op is the check a client's op goes
    through (``check_runtime_ops``)."""
    runtime_patch._refuse_a_removed_spelling([_op(section, how)])

    assert section_reads == []


def test_a_reader_that_asks_for_the_section_reads_it(
    section_reads: List[str],
) -> None:
    """The control: the check reads the section when it is asked to, so the
    cases above are silent because it was not asked."""
    spellings.refuse_removed_spellings(
        _document("guarddog"),
        "config override",
        version=LIVE_RELEASE,
        known_plugins=True,
    )

    assert section_reads == ["guarddog"]


def test_the_loaders_fold_still_reads_a_known_scanners_section(
    section_reads: List[str],
) -> None:
    """The control: a config file the loader reads is folded with its sections
    read as the scanners' own config classes."""
    spellings.fold_spellings(_document("guarddog"), "cfg.yaml")

    assert "guarddog" in section_reads


def _guarddog_override() -> str:
    return "scanners.guarddog.options.excluded_paths=" + json.dumps([_excluded()])


def test_a_config_override_reads_the_section_unless_its_caller_says_not_to(
    section_reads: List[str],
) -> None:
    """The operator's ``--config-overrides`` read the section a removed spelling
    would be refused in. A caller whose overrides a client wrote says not to."""
    apply_config_overrides(AshConfig(), [_guarddog_override()])
    assert "guarddog" in section_reads

    section_reads.clear()
    apply_config_overrides(AshConfig(), [_guarddog_override()], known_plugins=False)
    assert section_reads == []
