"""What trivy prints about ``--misconfig-scanners``, for the tests that stand in for it.

ASH reads trivy's default list for that flag from the help text of the subcommand it
runs (``trivy_default_misconfig_scanners`` reads ``trivy repository --help``), so a
test that wants the list read, or not read, has to give the probe a help text. The
trivy-repo unit tests answer the probe with these texts, and the characterization
double for trivy prints them, so the two agree on what trivy says.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Callable, Iterable, List, Optional, Sequence

#: trivy 0.75.0's default for ``--misconfig-scanners``, in the order its help prints it.
DEFAULT_MISCONFIG_SCANNERS = (
    "azure-arm",
    "cloudformation",
    "dockerfile",
    "helm",
    "kubernetes",
    "terraform",
    "terraformplan-json",
    "terraformplan-snapshot",
    "ansible",
)

#: The same list without the Terraform checks: what an online trivy-repo scan passes
#: unless the operator turns the module fetch on.
WITHOUT_TERRAFORM = tuple(
    name for name in DEFAULT_MISCONFIG_SCANNERS if name != "terraform"
)


def help_text(names: Iterable[str] = DEFAULT_MISCONFIG_SCANNERS) -> str:
    """``trivy repository --help`` as the probe reads it, with ``names`` as the
    default list of ``--misconfig-scanners``."""
    return (
        "Scan a repository\n\n"
        "Usage:\n"
        "  trivy repository [flags] (REPO_PATH | REPO_URL)\n\n"
        "Flags:\n"
        "      --misconfig-scanners strings        comma-separated list of "
        "misconfig scanners to use for misconfiguration scanning "
        f"(default [{','.join(names)}])\n"
    )


#: A help text the probe cannot read a list from: the flag is there, worded in a shape
#: the probe's pattern does not match (a release that spells its default another way).
HELP_WITHOUT_THE_LIST = (
    "Scan a repository\n\n"
    "Usage:\n"
    "  trivy repository [flags] (REPO_PATH | REPO_URL)\n\n"
    "Flags:\n"
    "      --misconfig-scanners strings        comma-separated list of "
    "misconfig scanners to use for misconfiguration scanning "
    "(default: every scanner)\n"
)


def is_the_help_probe(command: Sequence[object]) -> bool:
    """Whether ``command`` is ASH asking a trivy for its help text, which is
    ``<trivy> <subcommand> --help``."""
    words = [str(word) for word in command]
    return (
        len(words) >= 2
        and words[-1] == "--help"
        and Path(words[0]).stem.lower() == "trivy"
    )


def the_probe_asks_trivy(monkeypatch) -> None:
    """Take away the memo the unit tests' tool guard puts in front of the probe.

    The guard (``tests/utils/tool_guard.stub_tool_probes``) answers what ASH asks
    trivy for its misconfiguration scanners from a memo, so ``<trivy> <subcommand>
    --help`` is never run. A test whose subject is that conversation, or whose double
    is the trivy that answers it, puts back a real, empty memo, and the probe runs
    through whatever stands in for trivy: ``the_help_answers`` below, or the
    characterization harness's double.
    """
    from automated_security_helper.plugin_modules.ash_builtin.scanners import (
        _trivy_scanner_base,
    )

    monkeypatch.setattr(_trivy_scanner_base, "_DEFAULT_MISCONFIG_SCANNERS", {})


def _prints_the_default_list() -> object:
    return SimpleNamespace(stdout=help_text(), stderr="", returncode=0)


def the_help_answers(
    monkeypatch, answer: Optional[Callable[[], object]] = None
) -> List[List[str]]:
    """Answer ``<trivy> <subcommand> --help`` with ``answer()``, or with what it raises.

    ``answer`` is trivy 0.75.0's help, as ``help_text`` prints it, when it is not
    given. The answer is patched over whatever answered before it, and every other
    command goes on to that earlier ``run_command``, so a test can answer the probe
    again with another help after an autouse fixture answered it first. Returns the
    probes asked after this patch, each as the argv it was run with. Nothing is
    started: this takes the place of trivy, and the probe's memo has to be a real
    one for the probe to run (``the_probe_asks_trivy``).
    """
    from automated_security_helper.utils import subprocess_utils

    previous = subprocess_utils.run_command
    probes: List[List[str]] = []
    reply = answer if answer is not None else _prints_the_default_list

    def run_command(command, *args, **kwargs):
        if is_the_help_probe(command):
            probes.append([str(part) for part in command])
            return reply()
        return previous(command, *args, **kwargs)

    monkeypatch.setattr(subprocess_utils, "run_command", run_command)
    return probes
