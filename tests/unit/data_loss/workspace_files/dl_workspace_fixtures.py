"""Builders for the workspace-file data-loss suites.

Pure builders plus two writers; the only I/O is under the caller's directory.
Import by dotted path:

    from tests.unit.data_loss.workspace_files.dl_workspace_fixtures import (
        DEFINITION,
        write_definition,
    )
"""

from pathlib import Path
from types import SimpleNamespace
from typing import Any, Optional

from tests.unit.data_loss.dl_kit.dl_mutations import (
    json_text,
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
