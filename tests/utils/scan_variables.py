"""The environment variables the scan commands read, from the CLI's own command tree.

Every option of a scan can be set by an environment variable as well as on the command
line (``envvar=`` on the engine's parameters in cli/scan.py, and the FILE argument of
``ash scan workspace``). A test that runs a scan command in-process reads whatever the
shell or the CI job exported under those names, so tests/conftest.py unsets them for
every unit test. The names are read from the commands, never typed, so a variable an
option gains is unset with it.
"""

from __future__ import annotations

import functools


@functools.lru_cache(maxsize=None)
def scan_command_variables() -> tuple[str, ...]:
    """Every ``envvar`` a parameter binds on the root, ``ash scan fs``, ``ash scan
    workspace`` and the form with no subject, sorted."""
    import typer.main

    from automated_security_helper.cli.main import app

    root = typer.main.get_command(app)
    scan = root.commands["scan"]
    names: set[str] = set()
    for command in (
        root,
        *scan.commands.values(),
        scan.legacy_command(),
    ):
        for param in command.params:
            if isinstance(param.envvar, str):
                names.add(param.envvar)
            elif param.envvar:
                names.update(param.envvar)
    return tuple(sorted(names))
