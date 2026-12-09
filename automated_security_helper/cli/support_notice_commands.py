# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""What the support notices read from the CLI.

An upgrade path of the support register can name a command to type, such as ``ash scan
--mode container``. The notice module (``core/support_notices.py``) builds each one from
this app's own declarations, so a renamed command or option changes the notice with no
edit there. That module is in the engine layer, which does not import the CLI layer, so
the CLI hands the declarations over: importing ``cli.main`` registers them.

Registering imports nothing but the notice module, which imports only the standard
library. The declarations are read when a notice builds a command, and not before:
``tests/unit/cli/test_version_startup_budget.py`` holds the lazily built commands of
``main.py`` to staying unimported until one is asked for.
"""

from __future__ import annotations

from automated_security_helper.core import support_notices

#: The module and the name that the app's lazy table gives the container commands.
_CONTAINER_GROUP = ("automated_security_helper.cli.container", "container_app")


def declarations() -> support_notices.CliDeclarations:
    """The app's declarations as they are now."""
    import typer.main

    from automated_security_helper.cli.image import build_ash_image_cli_command
    from automated_security_helper.cli.main import _LAZY_SUBCOMMANDS, app
    from automated_security_helper.cli.scan import run_ash_scan_cli_command

    return support_notices.CliDeclarations(
        root=lambda: typer.main.get_command(app),
        scan_function=run_ash_scan_cli_command,
        image_build_function=build_ash_image_cli_command,
        container_group_name=next(
            (
                name
                for name, target in _LAZY_SUBCOMMANDS.items()
                if target == _CONTAINER_GROUP
            ),
            None,
        ),
    )


def register() -> None:
    """Give the notice module the CLI's declarations. ``cli.main`` calls it once."""
    support_notices.register_cli_declarations(declarations)
