"""Builders for the workspace-file data-loss suites.

Pure builders plus two writers; the only I/O is under the caller's directory.
Import by dotted path:

    from tests.unit.data_loss.workspace_files.dl_workspace_fixtures import (
        DEFINITION,
        write_definition,
    )
"""

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Optional

from tests.unit.data_loss.dl_kit.dl_mutations import (
    json_text,
    json_text_with_repeated_member,
    with_member,
    without_member,
    write_bytes,
    write_text,
)

PROJECTS = ("api", "web", "docs")

DEFINITION = {
    "folders": [{"path": "api"}, {"path": "web"}, {"path": "docs"}],
    "settings": {"files.exclude": {"build": True}},
}

POLICY = {
    "workspace": {
        "max_severity_threshold": "MEDIUM",
        "suppressions": [
            {"path": "api/src/a.py", "reason": "vendored copy"},
            {"path": "web/src/b.py", "reason": "generated"},
            {"path": "docs/conf.py", "reason": "sample code"},
        ],
        "ignore_paths": [
            {"path": "api/vendor/", "reason": "third party"},
            {"path": "web/dist/", "reason": "build output"},
            {"path": "docs/_build/", "reason": "build output"},
        ],
        "additional_scanners": ["bandit", "semgrep", "checkov"],
    }
}

PUSH_POLICY = without_member(
    without_member(POLICY, "/workspace/max_severity_threshold"),
    "/workspace/additional_scanners",
)


def make_projects(root: Path, keys=PROJECTS) -> None:
    """Make one directory under *root* for each key."""
    root.mkdir(parents=True, exist_ok=True)
    for key in keys:
        (root / key).mkdir(parents=True, exist_ok=True)


def write_definition(
    root: Path,
    document: Any = DEFINITION,
    *,
    text: Optional[str] = None,
    data: Optional[bytes] = None,
    name: str = "dev.code-workspace",
) -> Path:
    """Write a workspace definition under *root*: *data* if given, else *text*,
    else the JSON text of *document*."""
    root.mkdir(parents=True, exist_ok=True)
    path = root / name
    if data is not None:
        return write_bytes(path, data)
    return write_text(path, text if text is not None else json_text(document))


def write_policy(
    root: Path,
    document: Any = POLICY,
    *,
    text: Optional[str] = None,
    data: Optional[bytes] = None,
    name: str = "ash-workspace.json",
) -> Path:
    """Write a workspace policy file at the workspace root: *data* if given,
    else *text*, else the JSON text of *document*."""
    root.mkdir(parents=True, exist_ok=True)
    path = root / name
    if data is not None:
        return write_bytes(path, data)
    return write_text(path, text if text is not None else json_text(document))


def recorder(monkeypatch, module: Any, name: str) -> list:
    """Replace ``module.<name>`` with a wrapper that records its arguments in
    the returned list and calls the original."""
    original = getattr(module, name)
    calls: list = []

    def wrapper(*args, **kwargs):
        calls.append((args, kwargs))
        return original(*args, **kwargs)

    monkeypatch.setattr(module, name, wrapper)
    return calls


def sarif_result(index: int) -> dict:
    """One SARIF result as the project's own reporter writes it."""
    return {
        "ruleId": f"rule-{index}",
        "level": "error",
        "message": {"text": f"finding {index}"},
        "properties": {"scanner_name": "bandit", "issue_severity": "HIGH"},
        "locations": [
            {"physicalLocation": {"artifactLocation": {"uri": f"src/f{index}.py"}}}
        ],
    }


def sarif_report(*runs: list) -> dict:
    """A SARIF document holding one run per list of results."""
    return {
        "version": "2.1.0",
        "runs": [
            {"tool": {"driver": {"name": "ASH"}}, "results": list(results)}
            for results in runs
        ],
    }


def verdict_inputs(
    tmp_path: Path,
    *,
    text: Optional[str] = None,
    data: Optional[bytes] = None,
    model_count: int = 4,
    report_name: str = "ash.sarif",
) -> tuple:
    """The four things ``_verdict_results`` takes: the scan results naming the
    report, the model's first run (ruleIds ``model-1`` upward), the project's
    output directory (holding ``reports/<report_name>`` when text or data is
    given) and the project."""
    project_output = tmp_path / "out" / "projects" / "api"
    reports = project_output / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    if data is not None:
        write_bytes(reports / report_name, data)
    elif text is not None:
        write_text(reports / report_name, text)
    results = SimpleNamespace(
        validation_checkpoints=[
            {
                "type": "reports_written",
                "metadata": {"formats": {report_name: "sarif"}},
            }
        ]
    )
    run = {
        "results": [
            {"ruleId": f"model-{number}", "level": "error", "message": {"text": "m"}}
            for number in range(1, model_count + 1)
        ]
    }
    project = SimpleNamespace(key="api", policy_scanners=[])
    return results, run, project_output, project


DEEP_TEXT = "[" * 5000 + "]" * 5000
"""Text nested far past what a JSON parser reads before it gives up."""

_DEEP_MARKER = "dldeeppart"


def deep_report_text(report: Any, *, repeated: Optional[tuple] = None) -> str:
    """*report* as JSON text with ``DEEP_TEXT`` as the last member of its first
    run, and, when *repeated* is a ``(pointer, second value)`` pair, the member
    at that pointer written twice before it."""
    document = with_member(report, "/runs/0", "nested", _DEEP_MARKER)
    if repeated is None:
        text = json_text(document)
    else:
        text = json_text_with_repeated_member(document, *repeated)
    return text.replace(json.dumps(_DEEP_MARKER), DEEP_TEXT)


def parse_overflows_on_deep_text(monkeypatch) -> str:
    """Make ``json.loads`` raise RecursionError for a text that holds
    ``DEEP_TEXT``; return it.

    CPython 3.10 to 3.13 raise it for text nested that deep, and 3.14's
    stack-sized guard reads far deeper, so a row about that refusal would depend
    on the interpreter. A parser reads left to right: each object that closes
    before the deep part reaches ``object_pairs_hook`` first, and a hook that
    refuses raises before the overflow does. That is read here from the text with
    the deep part made shallow, and then the overflow is raised. Every other text
    is parsed as before. An object that closes AFTER the deep part is read here
    too, which a real parser never reaches, so a repeated key belongs before it.
    """
    real_loads = json.loads

    def loads(text, *args, **kwargs):
        if isinstance(text, str) and DEEP_TEXT in text:
            real_loads(text.replace(DEEP_TEXT, "[]"), *args, **kwargs)
            raise RecursionError("maximum recursion depth exceeded")
        return real_loads(text, *args, **kwargs)

    monkeypatch.setattr(json, "loads", loads)
    return DEEP_TEXT
