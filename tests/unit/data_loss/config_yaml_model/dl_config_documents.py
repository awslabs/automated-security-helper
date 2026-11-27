"""Benign documents and readers for the configuration data-loss tests.

Only builders and readers live here, no assertions. Import by dotted path:

    from tests.unit.data_loss.config_yaml_model.dl_config_documents import DOCUMENT
"""

import copy
from pathlib import Path
from typing import Any

from tests.unit.data_loss.dl_kit.dl_mutations import write_text, yaml_text

SUPPRESSIONS = [
    {"rule_id": "B101", "path": "tests/**", "reason": "asserts in tests"},
    {"rule_id": "B105", "path": "src/settings.py", "reason": "a fixed test value"},
    {"rule_id": "B602", "path": "tools/run.py", "reason": "a reviewed shell call"},
]

IGNORE_PATHS = [
    {"path": "build/", "reason": "generated"},
    {"path": "dist/", "reason": "packaged"},
    {"path": "docs/_site/", "reason": "rendered"},
]

SCANNERS = {
    "bandit": {"enabled": True},
    "checkov": {"enabled": False},
    "semgrep": {"enabled": True},
}

REPORTERS = {
    "sarif": {"enabled": True},
    "html": {"enabled": False},
    "csv": {"enabled": True},
}

DOCUMENT = {
    "project_name": "demo",
    "global_settings": {
        "severity_threshold": "MEDIUM",
        "suppressions": SUPPRESSIONS,
        "ignore_paths": IGNORE_PATHS,
    },
    "scanners": SCANNERS,
    "reporters": REPORTERS,
}


def document() -> dict:
    """A fresh copy of DOCUMENT that a test may mutate."""
    return copy.deepcopy(DOCUMENT)


def write_config(tmp_path: Path, text: str, name: str = ".ash.yaml") -> Path:
    """Write *text* as the configuration file *name* under *tmp_path*."""
    return write_text(tmp_path / name, text)


def write_document(tmp_path: Path, name: str = ".ash.yaml") -> Path:
    return write_config(tmp_path, yaml_text(DOCUMENT), name)


def survivors_of(plain: Any) -> dict:
    """The fields the tests compare, read from a plain document."""
    settings = plain.get("global_settings", {})
    return {
        "project_name": plain.get("project_name"),
        "suppressions": [
            (s["rule_id"], s["path"], s["reason"])
            for s in settings.get("suppressions", [])
        ],
        "ignore_paths": [p["path"] for p in settings.get("ignore_paths", [])],
        "severity_threshold": settings.get("severity_threshold"),
        "scanners": {
            name: section.get("enabled")
            for name, section in plain.get("scanners", {}).items()
        },
        "reporters": {
            name: section.get("enabled")
            for name, section in plain.get("reporters", {}).items()
        },
    }


def survivors(config: Any) -> dict:
    """The same fields read from a loaded configuration. Only the names the
    document wrote are read from the scanner and reporter sections."""
    dump = config.model_dump(mode="json", by_alias=True)
    wanted = survivors_of(DOCUMENT)
    settings = dump.get("global_settings", {})
    return {
        "project_name": dump.get("project_name"),
        "suppressions": [
            (s["rule_id"], s["path"], s["reason"])
            for s in settings.get("suppressions", [])
        ],
        "ignore_paths": [p["path"] for p in settings.get("ignore_paths", [])],
        "severity_threshold": settings.get("severity_threshold"),
        "scanners": {
            name: dump.get("scanners", {}).get(name, {}).get("enabled")
            for name in wanted["scanners"]
        },
        "reporters": {
            name: dump.get("reporters", {}).get(name, {}).get("enabled")
            for name in wanted["reporters"]
        },
    }


def line_of(text: str, needle: str, occurrence: int = 1) -> int:
    """The 1-based number of the *occurrence*-th line that starts, after its
    indent, with *needle*, so expected line numbers come from the built text."""
    seen = 0
    for number, line in enumerate(text.splitlines(), start=1):
        if line.lstrip().startswith(needle):
            seen += 1
            if seen == occurrence:
                return number
    raise ValueError(f"fewer than {occurrence} lines start with {needle!r}")
