"""What trivy prints about ``--misconfig-scanners``, for the tests that stand in for it.

ASH reads trivy's default list for that flag from the help text of the subcommand it
runs (``trivy_default_misconfig_scanners`` reads ``trivy repository --help``), so a
test that wants the list read, or not read, has to give the probe a help text. The
trivy-repo unit tests answer the probe with these texts, and the characterization
double for trivy prints them, so the two agree on what trivy says.
"""

from __future__ import annotations

from pathlib import Path
from typing import Iterable, Sequence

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
