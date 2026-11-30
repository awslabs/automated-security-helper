"""``ash config lint --fix`` edits the suppression list that lint found.

Lint finds the suppressions where the file writes them: under ``global_settings``
or under ``global-settings``, its ``-``/``_`` twin, which the loader reads as the
same section. Each issue lint raises about an entry (an expired one, a
``line_start`` with no ``line_end``, a reason on several lines) is marked
auto-fixable, so the fixers must read the list from the same place. A fixer that
read only the key ``global_settings`` found no entry under the twin, fixed
nothing, and left the issue raised and still marked fixable.

Each case lints a twin-spelled file, gives the fixable issues to ``fix`` as the
command does, writes what ``fix`` returns, and lints the file again. The entry is
edited where it stands and the section keeps the key the file wrote. The control
is the same document under ``global_settings``, fixed the same way: the twin's
fixed file is that file with the section's key respelled.
"""

from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest
import yaml

from automated_security_helper.config.config_linter import (
    ConfigLinter,
    LintCategory,
    LintIssue,
    LintResult,
)

pytestmark = pytest.mark.unit

TWIN = "global-settings"
LITERAL = "global_settings"


def _entry(**fields: Any) -> Dict[str, Any]:
    return {"rule_id": "B101", "path": "src/app.py", "reason": "reviewed", **fields}


def _write(path: Path, document: Dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    return path


def _of(issues: List[LintIssue], category: LintCategory) -> List[LintIssue]:
    return [i for i in issues if i.category == category]


def _lint_fix_lint(config: Path) -> Tuple[LintResult, List[LintIssue], LintResult]:
    """What ``ash config lint --fix`` does with ``config``: lint it, give the
    fixable issues to ``fix``, write what ``fix`` returns when it fixed
    something, and lint the file again. Returns the first lint, the issues
    ``fix`` fixed, and the second lint."""
    source_dir = config.parent
    linted = ConfigLinter.lint(config, source_dir=source_dir)
    fixed_content, fixed_issues = ConfigLinter.fix(
        config, linted.fixable_issues, source_dir=source_dir
    )
    if fixed_issues:
        config.write_bytes(fixed_content.encode("utf-8"))
    return linted, fixed_issues, ConfigLinter.lint(config, source_dir=source_dir)


KEPT = _entry(rule_id="B103", path="src/keep.py")
EXPIRED = _entry(rule_id="B102", path="src/old.py", expires="2020-01-01")
OPEN_ENDED = _entry(rule_id="B102", path="src/range.py", line_start=10)
TWO_LINES = _entry(rule_id="B102", path="src/reason.py", reason="two\nlines")

#: The category lint raises, the entry that raises it, and the entries the file
#: holds after the fix: the expired entry is removed, the others are edited in
#: place.
CASES = [
    pytest.param(LintCategory.SUPPRESSION_EXPIRED, EXPIRED, [KEPT], id="expired"),
    pytest.param(
        LintCategory.SUPPRESSION_LINE_RANGE,
        OPEN_ENDED,
        [KEPT, {**OPEN_ENDED, "line_end": 10}],
        id="line-range",
    ),
    pytest.param(
        LintCategory.SUPPRESSION_MULTILINE_REASON,
        TWO_LINES,
        [KEPT, {**TWO_LINES, "reason": "two lines"}],
        id="multiline-reason",
    ),
]


@pytest.mark.parametrize(("category", "flagged", "survivors"), CASES)
def test_lint_fix_edits_the_list_lint_found_under_the_twin_of_its_sections_key(
    tmp_path: Path,
    category: LintCategory,
    flagged: Dict[str, Any],
    survivors: List[Dict[str, Any]],
) -> None:
    twin = _write(
        tmp_path / "twin" / ".ash.yaml",
        {TWIN: {"suppressions": [KEPT, flagged]}},
    )

    linted, fixed, relinted = _lint_fix_lint(twin)

    # Lint raises the issue for the flagged entry, the second one of the list,
    # and marks it fixable.
    place = f"{TWIN}.suppressions[1]"
    raised = _of(linted.issues, category)
    assert [(i.path, i.fixable) for i in raised] == [(place, True)]
    # Fix fixes that entry, so the second lint no longer raises the issue.
    assert [i.path for i in _of(fixed, category)] == [place]
    assert _of(relinted.issues, category) == []
    # The entry is edited where it stands, and the section keeps the key the
    # file wrote.
    twin_text = twin.read_text(encoding="utf-8")
    twin_data = yaml.safe_load(twin_text)
    assert list(twin_data) == [TWIN]
    assert twin_data[TWIN]["suppressions"] == survivors

    # The same document under global_settings, fixed the same way, is fixed to
    # the same bytes but for the section's key.
    literal = _write(
        tmp_path / "literal" / ".ash.yaml",
        {LITERAL: {"suppressions": [KEPT, flagged]}},
    )
    _, literal_fixed, _ = _lint_fix_lint(literal)
    control_place = f"{LITERAL}.suppressions[1]"
    assert [i.path for i in _of(literal_fixed, category)] == [control_place]
    literal_text = literal.read_text(encoding="utf-8")
    assert literal_text.replace(f"{LITERAL}:", f"{TWIN}:") == twin_text
