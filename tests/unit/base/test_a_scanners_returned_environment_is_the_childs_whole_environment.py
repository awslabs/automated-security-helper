# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The environment a template scanner returns is the one its tool starts from.

Why this file exists
--------------------
``ScannerPluginBase._execute_scan`` returns ``(final_args, results_file,
subprocess_env)``. ``scan()`` hands ``subprocess_env`` to ``_run_subprocess`` as
``env``, and the runner hands it to the spawn. A dict there is not merged with
``os.environ``: a name the parent holds and the dict leaves out is absent from the
child. KICS leaves out ``SENTRY_DSN`` and every ``KICS_*`` name this way, and
Dependency-Check drops a spelling of its two telemetry opt-outs that differs only in
case. The base class's docstring said the dict was "merged with os.environ", which
would not have removed any of them, and no test held the behavior the two scanners
rely on.

The child does not always get the dict as it is. ASH adds settings of its own to it
(the offline, runtime-compat and uv variables, and its decision on in-tree tools),
drops a ``UV_PYTHON`` that names an interpreter inside the scanned tree, and cleans
PATH. With the scanner sandbox on, the child starts from the sandbox plan's
environment instead: the dict reduced to the sandbox's allowlist. The docstring of
``_execute_scan`` says which is which. This file runs with the sandbox off, its
default, and pins what the two scanners rely on there: a name the dict leaves out is
not in the environment the spawn gets, and a name only the dict holds is.

The spawn is stubbed at the plain runner, ``subprocess_utils._run_plain``, which sits
underneath ``_run_subprocess`` and the runner that calls it, so the dict reaches the
stub as production hands it on. The control is the same runner with no environment
given: the child then inherits the parent's, the name included.
"""

import errno
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from automated_security_helper.base.plugin_context import PluginContext
from automated_security_helper.base.scanner_plugin import (
    ScannerPluginBase,
    ScannerPluginConfigBase,
)
from automated_security_helper.config.ash_config import AshConfig
from automated_security_helper.core.exceptions import ScannerError
from automated_security_helper.models.asharp_model import AshAggregatedResults
from automated_security_helper.utils.process_env import snapshot_environ

PluginContext.model_rebuild()
AshConfig.model_rebuild()
AshAggregatedResults.model_rebuild()

_PLAIN_RUNNER = "automated_security_helper.utils.subprocess_utils._run_plain"

#: A name the parent holds and the scanner's environment leaves out.
PARENT_ONLY = "ASH_TEST_NAME_ONLY_THE_PARENT_HOLDS"
#: A name only the scanner's environment holds.
SCANNER_ONLY = "ASH_TEST_NAME_ONLY_THE_SCANNER_SETS"


class _Config(ScannerPluginConfigBase):
    name: str = "returns-an-environment"


class _ReturnsAnEnvironment(ScannerPluginBase):
    """A template scanner that builds its environment as KICS does: the parent's,
    without one name, and with one of its own."""

    def validate_plugin_dependencies(self) -> bool:
        return True

    def _execute_scan(self, target, target_type, global_ignore_paths):
        env = {
            name: value
            for name, value in snapshot_environ().items()
            if name != PARENT_ONLY
        }
        env[SCANNER_ONLY] = "set-by-the-scanner"
        return (
            [sys.executable, "-c", "pass"],
            Path(self.results_dir) / "returns-an-environment.sarif",
            env,
        )


def _context(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_text("print('x')\n")
    output = tmp_path / "output"
    output.mkdir()
    return PluginContext(
        source_dir=source,
        output_dir=output,
        work_dir=tmp_path / "work",
        config=AshConfig(project_name="test"),
    )


@pytest.mark.unit
def test_a_name_the_returned_environment_lacks_is_not_in_the_childs(
    tmp_path, monkeypatch
):
    monkeypatch.setenv(PARENT_ONLY, "held-by-the-parent")
    context = _context(tmp_path)
    scanner = _ReturnsAnEnvironment(config=_Config(), context=context)
    refused = OSError(errno.ENOENT, "no tool starts in this test")

    # The control: given no environment the child inherits the parent's, the name
    # included, so the stub below can see a name that is there.
    with patch(_PLAIN_RUNNER, side_effect=refused) as inherited:
        scanner._run_subprocess(
            command=[sys.executable, "-c", "pass"],
            results_dir=tmp_path / "results",
            env=None,
        )
    assert inherited.call_args.kwargs["env"][PARENT_ONLY] == "held-by-the-parent"

    # The scan: scan() takes the environment _execute_scan returns and the spawn gets
    # it as the environment the child starts from (the sandbox, which would start the
    # child from its own plan's environment instead, is off here).
    with (
        patch(_PLAIN_RUNNER, side_effect=refused) as run,
        pytest.raises(ScannerError),
    ):
        scanner.scan(target=context.source_dir, target_type="source")

    assert run.call_count == 1, run.call_count
    child_env = run.call_args.kwargs["env"]
    # By its names: a failure would print the whole environment.
    child_names = set(child_env)
    assert PARENT_ONLY not in child_names, sorted(child_names)
    assert child_env[SCANNER_ONLY] == "set-by-the-scanner"
