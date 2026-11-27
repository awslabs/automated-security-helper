"""Shared fixtures for the config rewrite suites (update, wizard, lint --fix).

Import by dotted path:

    from tests.unit.data_loss.config_rewrites.dl_config_rewrites import run_config
"""

from pathlib import Path
from typing import Any, List, Optional

import yaml
from typer.testing import CliRunner

from automated_security_helper.cli.config import (
    _get_reporter_names,
    _get_scanner_names,
    config_app,
)
from tests.unit.data_loss.dl_kit.dl_mutations import CANARY

# Line numbers are part of the oracle of the suites that use this text.
COMMENTED_CONFIG = f"""\
# Settings for the demo service.
project_name: demo
global_settings:
  severity_threshold: MEDIUM  # agreed in review
  suppressions:
    # Reviewed entries {CANARY}.
    - rule_id: B101
      path: src/one.py
      reason: reviewed one
    - rule_id: B102
      path: src/two.py
      reason: "reviewed two"
    - rule_id: B103
      path: src/three.py
      reason: reviewed three
build:
  build_mode: ONLINE
"""

SCHEMA_LINE_CONFIG = COMMENTED_CONFIG.replace(
    "# Settings for the demo service.",
    "# yaml-language-server: $schema=https://example.invalid/AshConfig.json",
    1,
)
for _comment in ("  # agreed in review", f"    # Reviewed entries {CANARY}.\n"):
    SCHEMA_LINE_CONFIG = SCHEMA_LINE_CONFIG.replace(_comment, "", 1)

SUPPRESSION_IDS = ("B101", "B102", "B103")

LINT_FIXTURE = """\
# Settings for the demo service.
project_name: demo
global_settings:
  severity_threshold: MEDIUM  # agreed in review
  suppressions:
    # Reviewed entries.
    - rule_id: B102
      path: src/two.py
      reason: "reviewed two"
    - rule_id: B101
      path: src/one.py
      line_start: 10
      reason: reviewed one
    - rule_id: B103
      path: src/three.py
      reason: reviewed three
    # Retired 2026-01-01, kept for the audit trail:
    # - rule_id: B104
    #   path: src/four.py
    #   reason: reviewed four
"""


def run_config(args: List[str], *, stdin: Optional[str] = None):
    """Invoke the config command group in-process."""
    return CliRunner().invoke(config_app, args, input=stdin)


def wizard_answers(project_name: str) -> str:
    """Answers that keep every existing choice and set the project name."""
    lines = [project_name]
    lines += [""] * len(_get_scanner_names())
    lines += [""] * len(_get_reporter_names())
    lines.append("n")  # the ASH_OFFLINE reminder comment
    lines.append("")  # no plugin modules
    return "\n".join(lines) + "\n"


def suppressions_of(path: Path) -> List[dict]:
    data: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
    return data["global_settings"]["suppressions"]


def rule_fields(entries: List[dict]) -> List[tuple]:
    """The comparable part of each suppression: its rule, path and reason."""
    return [(e.get("rule_id"), e.get("path"), e.get("reason")) for e in entries]
