"""A plugin module that fails to import leaves the walk of a document whole.

The section of a scanner ASH ships whose manifest gives it no typed section
(guarddog's) is read as the scanner's own config class, and reading it imports the
scanner's plugin module. The read is best effort: a section that cannot be read is
not walked (the module docstring of ``config/spellings.py``). A module that raises
while it imports is such a section, whatever it raises, and it must not take the
walk down with it.

The cost of letting it through is wide. Lint finds the lists of entries by asking
every shipped scanner of that kind for its section, whatever the configuration
holds, so one module that raised would stop every ``ash config lint`` and every
load of a configuration that names its section, and the failed import would run
again at each walk since nothing was kept of it.

The import is replaced by ``resolve_ref``, the one place a manifest's plugin is
imported, and the walk is given a new index of the table, so nothing an earlier
test read is asked again.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Dict, List, NamedTuple

import pytest
import yaml
from pydantic.errors import PydanticUserError

from automated_security_helper.base import plugin_manifest
from automated_security_helper.config import spellings
from automated_security_helper.config.config_linter import ConfigLinter, LintCategory
from automated_security_helper.models.core import IgnorePathWithReason
from automated_security_helper.utils.log import ASH_LOGGER

pytestmark = [
    pytest.mark.unit,
    pytest.mark.filterwarnings("ignore::DeprecationWarning"),
]

#: What a module's own code can raise as it imports, besides the three the
#: manifest reader names (a bad reference, a missing module, a missing name).
FAILURES = [
    pytest.param(RuntimeError("module-level code failed"), id="runtime-error"),
    pytest.param(OSError("a data file is missing"), id="os-error"),
    pytest.param(
        PydanticUserError("a model is declared wrongly", code=None),
        id="pydantic-user-error",
    ),
    pytest.param(SyntaxError("a source file does not parse"), id="syntax-error"),
    # The control: the failure the reader already catches.
    pytest.param(ImportError("a module is not installed"), id="import-error"),
]


class _Failing(NamedTuple):
    #: The references the walk asked ``resolve_ref`` to import.
    refs: List[str]
    #: What every one of them raised.
    failure: BaseException


@pytest.fixture(params=FAILURES)
def failing(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> _Failing:
    """Every plugin module a manifest names raises ``request.param`` as it is
    imported, and the walk starts from an index of the table with no section read."""
    refs: List[str] = []

    def refuse(ref: str) -> Any:
        refs.append(ref)
        raise request.param

    monkeypatch.setattr(plugin_manifest, "resolve_ref", refuse)
    monkeypatch.setattr(spellings, "_INDEX", None)
    return _Failing(refs, request.param)


def _document() -> Dict[str, Any]:
    """A document with an old spelling in a typed list, and a section the walk
    would have to import a plugin module to read."""
    entry = {"rule_id": "B101", "path": "src/app.py", "reason": "reviewed"}
    return {
        "global_settings": {"suppressions": [{**entry, "expiration": "2099-01-01"}]},
        "scanners": {
            "guarddog": {
                "options": {
                    "excluded_paths": [
                        {"path": "tests/", "reason": "r", "expiration": "2099-01-01"}
                    ]
                }
            }
        },
    }


def test_the_places_of_the_entries_are_found_without_the_section_that_failed(
    failing: _Failing,
) -> None:
    places = spellings.entry_paths(IgnorePathWithReason)

    assert ("global_settings", "suppressions") in places
    assert ("scanners", "guarddog", "options", "excluded_paths") not in places
    # The control: the walk did try to read the section.
    assert failing.refs


def test_the_fold_goes_on_past_the_section_it_cannot_read(failing: _Failing) -> None:
    document = _document()

    folded = spellings.fold_spellings(document, "cfg.yaml")

    (suppression,) = folded.document["global_settings"]["suppressions"]
    assert suppression["expires"] == "2099-01-01"
    assert "expiration" not in suppression
    # Not walked, so left as the file wrote it.
    assert folded.document["scanners"] == document["scanners"]
    assert failing.refs


def test_the_failed_read_is_made_once(failing: _Failing) -> None:
    # One fold reads only the section the document names; the places walk reads
    # every other shipped scanner's section too. Both run once before the count.
    spellings.fold_spellings(_document(), "cfg.yaml")
    spellings.entry_paths(IgnorePathWithReason)
    first = list(failing.refs)

    spellings.fold_spellings(_document(), "cfg.yaml")
    spellings.entry_paths(IgnorePathWithReason)

    assert first
    assert failing.refs == first


def test_lint_reports_an_old_spelling_while_a_plugin_module_fails(
    failing: _Failing, tmp_path: Path
) -> None:
    config = tmp_path / ".ash.yaml"
    config.write_text(yaml.safe_dump(_document(), sort_keys=False), encoding="utf-8")

    issues = ConfigLinter.lint(config, source_dir=tmp_path).issues

    assert [i for i in issues if i.category == LintCategory.DEPRECATED_SPELLING]
    assert failing.refs


def test_the_failure_is_logged_at_debug_by_its_type_alone(failing: _Failing) -> None:
    """The line names the scanner and the kind of failure. The failure's own
    text can carry a path or a value, so no line holds it."""
    lines: List[str] = []

    class _Collect(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            if record.levelno == logging.DEBUG:
                lines.append(record.getMessage())

    handler = _Collect(level=logging.DEBUG)
    previous = ASH_LOGGER.level
    ASH_LOGGER.addHandler(handler)
    ASH_LOGGER.setLevel(logging.DEBUG)
    try:
        spellings.entry_paths(IgnorePathWithReason)
    finally:
        ASH_LOGGER.removeHandler(handler)
        ASH_LOGGER.setLevel(previous)

    named = [line for line in lines if "guarddog" in line]
    assert any(type(failing.failure).__name__ in line for line in named), lines
    assert not [line for line in lines if str(failing.failure) in line], lines
