# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The environment variables the scan commands read, from the CLI's own command tree.

Every option of a scan can be set by an environment variable as well as on the command
line (``envvar=`` on the engine's parameters in cli/scan.py, and the FILE argument of
``ash scan workspace``). A test that runs a scan command reads whatever the shell or the
CI job exported under those names, in-process or through a child that inherits the
environment. So tests/conftest.py takes every one of them but ``OCI_RUNNER`` out of the
run's environment when it is imported, and unsets every one of them, ``OCI_RUNNER``
included, for each unit test.

The two clears read the names differently. The one for each unit test reads them from
the commands (``scan_command_variables``), so a variable an option gains is unset with
it. The one at import has to come before anything imports the CLI, so it cannot read the
commands and takes the names typed out in ``AMBIENT_SCAN_VARIABLES``;
tests/unit/test_scan_variables_are_cleared_for_the_run.py keeps that list equal to what
the commands read.
"""

from __future__ import annotations

import functools
from collections.abc import Mapping

#: The scan variable the CI jobs export for the tests on purpose: ``OCI_RUNNER`` names
#: the runtime the integration and e2e container runs use (ash-unified-ci.yml), so it
#: stays in the run's environment.
EXPORTED_ON_PURPOSE = frozenset({"OCI_RUNNER"})

#: Every other variable a scan command reads: the ones no caller's shell or job may hand
#: a test. Sorted, so a variable an option gains has one place to go.
AMBIENT_SCAN_VARIABLES = (
    "ASH_BASELINE",
    "ASH_BASE_REF",
    "ASH_CHANGED_FILES_ONLY",
    "ASH_CONFIG",
    "ASH_DEBUG",
    "ASH_EXCLUDED_SCANNERS",
    "ASH_MODE",
    "ASH_OUTPUT_DIR",
    "ASH_PLUGIN_MODULES",
    "ASH_SCANNERS",
    "ASH_SHARD_COUNT",
    "ASH_SHARD_INDEX",
    "ASH_SOURCE_DIR",
    "ASH_STAGED",
    "ASH_VERBOSE",
    "ASH_WORKSPACE",
    "ASH_WORKSPACE_CONFIG",
)


@functools.lru_cache(maxsize=None)
def scan_command_variables() -> tuple[str, ...]:
    """Every ``envvar`` a parameter binds on the root, ``ash scan fs``, ``ash scan
    workspace`` and the form with no subject, sorted.

    Read from whichever CLI this process imports, which in a run of the docs tests
    against another tree's code is that tree's: a code tree from before the scan group
    has a ``scan`` command with no subjects, and its own options are read.
    """
    import typer.main

    from automated_security_helper.cli.main import app

    root = typer.main.get_command(app)
    scan = root.commands["scan"]
    commands = [root, scan, *getattr(scan, "commands", {}).values()]
    legacy_command = getattr(scan, "legacy_command", None)
    if legacy_command is not None:
        commands.append(legacy_command())
    names: set[str] = set()
    for command in commands:
        for param in command.params:
            if isinstance(param.envvar, str):
                names.add(param.envvar)
            elif param.envvar:
                names.update(param.envvar)
    return tuple(sorted(names))


def without_scan_variables(env: Mapping[str, str]) -> dict[str, str]:
    """A copy of *env* without the ambient scan variables, for a child built from an
    environment the root conftest did not clear, as in a run of the docs tests that cuts
    that conftest off with ``--confcutdir``. ``OCI_RUNNER`` stays."""
    dropped = set(AMBIENT_SCAN_VARIABLES)
    return {name: value for name, value in env.items() if name not in dropped}
