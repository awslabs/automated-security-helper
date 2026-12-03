"""The trivy double answers ``repository --help`` the way ASH's probe reads it.

An online trivy-repo scan reads trivy's default ``--misconfig-scanners`` list from
``trivy repository --help`` (``trivy_default_misconfig_scanners``) to leave the
Terraform checks out, so a cell that scans online meets that conversation first.
These run the real probe against the double, both ways it can go (a list it reads, and
a help it cannot read one from), and pin the flag the scan then passes.
"""

from types import SimpleNamespace

import pytest

from automated_security_helper.plugin_modules.ash_trivy_plugins.trivy_repo_scanner import (
    trivy_default_misconfig_scanners,
)
from automated_security_helper.utils import subprocess_utils
from tests.unit.characterization._harness import Exit, ToolCall
from tests.unit.characterization._trivy_repo_double import TrivyDouble
from tests.utils.trivy_help import DEFAULT_MISCONFIG_SCANNERS, HELP_WITHOUT_THE_LIST

pytestmark = pytest.mark.unit


def _call(*args: str) -> ToolCall:
    return ToolCall(
        tool="trivy",
        args=list(args),
        via=(),
        argv=["trivy", *args],
        env=None,
        cwd=None,
        harness=None,
    )


def _list_read_from(monkeypatch, double: TrivyDouble):
    """What the probe reads when ``double`` is the trivy it runs ``--help`` on."""

    def run_command(command, **kwargs):
        outcome = double.run(_call(*command[1:]))
        return SimpleNamespace(
            stdout=outcome.stdout, stderr=outcome.stderr, returncode=outcome.returncode
        )

    monkeypatch.setattr(subprocess_utils, "run_command", run_command)
    return trivy_default_misconfig_scanners("trivy", ["repository"])


def test_the_probe_reads_the_default_list_from_the_doubles_help(monkeypatch):
    assert _list_read_from(monkeypatch, TrivyDouble()) == list(
        DEFAULT_MISCONFIG_SCANNERS
    )


def test_a_help_with_no_list_the_probe_can_read_reads_as_unknown(monkeypatch):
    double = TrivyDouble(repository_help=Exit(0, stdout=HELP_WITHOUT_THE_LIST))

    assert _list_read_from(monkeypatch, double) is None


def test_a_failed_help_reads_as_unknown(monkeypatch):
    double = TrivyDouble(repository_help=Exit(1, stderr="trivy: could not start\n"))

    assert _list_read_from(monkeypatch, double) is None


def test_the_doubles_repository_takes_the_misconfig_scanners_flag_glued():
    parsed = TrivyDouble.REPOSITORY.parse(
        _call(),
        ["--misconfig-scanners=dockerfile,helm", "--format", "sarif", "/target"],
    )

    assert parsed.last("--misconfig-scanners") == "dockerfile,helm"
    assert parsed.positionals == ["/target"]
