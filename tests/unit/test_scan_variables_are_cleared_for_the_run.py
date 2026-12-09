# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""A test sees none of the caller's scan variables but ``OCI_RUNNER``.

Every option of a scan can be set by an environment variable as well as on the command
line, so a value the developer's shell or a CI job exported changes what a scan selects,
scans or refuses (tests/utils/scan_variables.py names them). tests/conftest.py's
``_clear_the_callers_scan_variables`` takes all of them but ``OCI_RUNNER``, which the
integration and e2e jobs export on purpose for their container runs, out of the run's
environment when pytest imports it. A function fixture cannot do that: a module-scoped
fixture runs before one, and an integration or e2e test, which the unit fixture
``_no_scan_variable_from_the_shell`` leaves alone, starts its children with a copy of
``os.environ``. That fixture still unsets every one of them, ``OCI_RUNNER`` included,
for each unit test.

The pin runs this module's probes in a child pytest whose environment holds every scan
variable, each set, and checks what each tier sees there:

* a module-scoped fixture finds ``OCI_RUNNER`` and nothing else;
* a unit test finds none, and may set one itself;
* an integration test finds ``OCI_RUNNER`` and nothing else, and so does a child it
  starts with the run's environment.

The probes run only in that child (``_PROBE_FLAG``). The tests that start no child check
the list the import-time clear takes and the helper that cuts a mapping.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from tests.utils.helpers import CHILD_TIMEOUT_SECONDS, REPO_ROOT, checkout_env
from tests.utils.scan_variables import scan_command_variables

_PROBE_FLAG = "ASH_TEST_SCAN_VARIABLE_PROBE"

#: The probes, by name: the pin's child runs these and nothing else of this module.
_PROBES = (
    "test_probe_a_module_scoped_fixture_sees_only_the_runtime",
    "test_probe_a_unit_test_sees_no_scan_variable",
    "test_probe_a_unit_test_may_set_a_scan_variable_itself",
    "test_probe_an_integration_test_and_its_child_see_only_the_runtime",
)

_IN_THE_PINS_CHILD = pytest.mark.skipif(
    os.environ.get(_PROBE_FLAG) != "1", reason="the probe runs in the pin's child"
)

#: A child's program: the names among its arguments that its environment holds.
_WHICH_ARE_SET = (
    "import os, sys; print(' '.join(n for n in sys.argv[1:] if n in os.environ))"
)


def _present() -> dict[str, str]:
    """Each scan variable this process has, with its value."""
    return {
        name: os.environ[name]
        for name in scan_command_variables()
        if name in os.environ
    }


def _exported_by_the_caller(name: str) -> str:
    """What the pin's child is handed for *name*: a runtime for ``OCI_RUNNER``, and for
    any other a value no scan would take."""
    return "docker" if name == "OCI_RUNNER" else f"from-the-caller-{name.lower()}"


@pytest.fixture(scope="module")
def seen_at_module_scope() -> dict[str, str]:
    """The scan variables a module-scoped fixture finds. It is set up before any
    function-scoped fixture, so these are what the run's environment held."""
    return _present()


@pytest.mark.unit
@_IN_THE_PINS_CHILD
def test_probe_a_module_scoped_fixture_sees_only_the_runtime(seen_at_module_scope):
    assert seen_at_module_scope == {"OCI_RUNNER": "docker"}


@pytest.mark.unit
@_IN_THE_PINS_CHILD
def test_probe_a_unit_test_sees_no_scan_variable():
    assert _present() == {}


@pytest.mark.unit
@_IN_THE_PINS_CHILD
def test_probe_a_unit_test_may_set_a_scan_variable_itself(monkeypatch):
    monkeypatch.setenv("ASH_SCANNERS", "its-own")

    assert _present() == {"ASH_SCANNERS": "its-own"}


@pytest.mark.integration
@_IN_THE_PINS_CHILD
def test_probe_an_integration_test_and_its_child_see_only_the_runtime():
    """No unit fixture reaches this test, and its child is started with a copy of the
    run's environment, as the children of the integration and e2e tests are."""
    assert _present() == {"OCI_RUNNER": "docker"}

    completed = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            _WHICH_ARE_SET,
            *scan_command_variables(),
        ],
        env=checkout_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=CHILD_TIMEOUT_SECONDS,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.split() == ["OCI_RUNNER"], completed.stdout


@pytest.mark.unit
def test_the_pin_runs_every_probe_of_this_module():
    probes = sorted(name for name in globals() if name.startswith("test_probe_"))

    assert probes == sorted(_PROBES)


@pytest.mark.integration
def test_a_test_sees_no_scan_variable_but_the_runtime_from_its_caller(tmp_path):
    # What ties a child to this run stays behind: pytest-xdist, pytest-cov and pytest
    # keep per-run state in PYTEST_*, COV_CORE_* and COVERAGE_* variables, and the
    # root conftest keeps its session directory in ASH_TEST_* ones.
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("PYTEST_", "COV_CORE_", "COVERAGE_", "ASH_TEST_"))
    }
    env.update(
        {name: _exported_by_the_caller(name) for name in scan_command_variables()}
    )
    env[_PROBE_FLAG] = "1"

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            *(f"{__file__}::{name}" for name in _PROBES),
            # The probe of the integration tier is skipped without its flag.
            "--run-integration",
            # The repository's addopts run every CPU and write the JUnit report CI
            # publishes; neither belongs to a child run.
            "-o",
            "addopts=",
            "-p",
            "no:cacheprovider",
            "-p",
            "no:randomly",
            "-q",
            f"--basetemp={tmp_path / 'basetemp'}",
        ],
        cwd=REPO_ROOT,
        env=checkout_env(env),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=600,
    )

    output = result.stdout + result.stderr
    assert result.returncode == 0, output[-3000:]
    assert f"{len(_PROBES)} passed" in result.stdout, output[-3000:]


@pytest.mark.unit
def test_the_list_the_import_clear_takes_is_what_the_commands_read_but_the_runtime():
    from tests.utils.scan_variables import (
        AMBIENT_SCAN_VARIABLES,
        EXPORTED_ON_PURPOSE,
    )

    read = set(scan_command_variables())
    typed = set(AMBIENT_SCAN_VARIABLES)
    missing = sorted(read - typed - EXPORTED_ON_PURPOSE)
    unread = sorted(typed - read)

    assert (missing, unread) == ([], []), (
        "AMBIENT_SCAN_VARIABLES in tests/utils/scan_variables.py leaves out "
        f"{missing} and names {unread}, which no scan command reads"
    )
    assert len(typed) == len(AMBIENT_SCAN_VARIABLES), "a name is listed twice"
    assert not typed & EXPORTED_ON_PURPOSE, "a variable the jobs export is cleared"


@pytest.mark.unit
def test_the_variable_the_jobs_export_on_purpose_is_one_a_scan_reads():
    from tests.utils.scan_variables import EXPORTED_ON_PURPOSE

    assert EXPORTED_ON_PURPOSE <= set(scan_command_variables())


@pytest.mark.unit
def test_a_mapping_cut_of_the_scan_variables_keeps_the_runtime_and_every_other_name():
    from tests.utils.scan_variables import without_scan_variables

    given = dict.fromkeys(scan_command_variables(), "x")
    given.update(PATH="/usr/bin", ASH_OFFLINE="YES", ASH_BIN_PATH="/ash-bin")
    before = dict(given)

    kept = without_scan_variables(given)

    assert sorted(kept) == ["ASH_BIN_PATH", "ASH_OFFLINE", "OCI_RUNNER", "PATH"]
    assert given == before, "the mapping it was given is not changed"
