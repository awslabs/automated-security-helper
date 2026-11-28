"""A host planted in a child ASH process, and a scan that runs nothing.

Why this exists
---------------
The support notices of a scan are decided by what the host reader answers, and no
environment variable plants that answer in a real run. A test that wants a processor
without AVX2, or a polyfill, or a row the shipped register does not have, so runs ASH in
a child process whose interpreter loads a ``sitecustomize`` module from a directory
the test made. The module installs an import hook, and the hook changes four things as
the modules that hold them are imported, and nothing else:

* ``utils.host_facts.read_host_facts`` answers the planted reading;
* ``base.support_register.REGISTER`` gains the planted rows, when a test gives any;
* ``interactions.run_ash_scan._run_local_mode`` returns no results and runs nothing,
  once the start check, which comes before it, has run. No scanner starts, so a child
  scan needs no tool and touches no tool's cache;
* ``express.runtime.express_supported`` answers what the test says, when it says one, so
  a Linux or macOS desk can stand in for a platform that has no express mode.

The child runs the real CLI otherwise: the same argument parsing, logging, console and
summary as a scan. The scan ends in exit code 1 with the "no results" line, which no
case here depends on.

A child started with ``-I`` or ``-E`` ignores ``PYTHONPATH``, and so this plant: it is
for ``python -m automated_security_helper.cli.main`` and for the express daemon, which
a client starts with the client's own flags. Every launch here routes the child to this
checkout with ``checkout_env``, as the suite's child-process gate requires.
"""

from __future__ import annotations

import json
import os
import subprocess  # nosec B404 - runs this interpreter on the CLI, fixed argv
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

from tests.utils.helpers import checkout_env

#: A supported Linux host, as the host reader would answer for it.
SUPPORTED_READING: dict[str, Any] = {
    "os": "linux",
    "host_os": "linux",
    "os_release": "Planted Linux 1",
    "arch": "amd64",
    "translation": "native",
    "cpu_level": "full",
    "polars_runtime": "runtime-32",
    "libc": "glibc",
    "python_in_range": "yes",
    "python_build": "standard",
    "install_channel": "uv-tool",
    "wsl": "no",
    "express_available": "yes",
    "cpu_missing_flags": [],
    "python_version": "3.12.1",
    "requires_python": ">=3.11,<3.14",
}

#: A Windows host: what the reader answers there for the facts that differ from Linux.
WINDOWS_READING: dict[str, Any] = {
    "os": "windows",
    "host_os": "windows",
    "os_release": "Planted Windows 1",
    "libc": "n/a",
    "wsl": "n/a",
    "express_available": "no",
}


def reading(**changes: Any) -> dict[str, Any]:
    """A supported host with *changes* on it."""
    return {**SUPPORTED_READING, **changes}


def windows_reading(**changes: Any) -> dict[str, Any]:
    """A Windows host with *changes* on it."""
    return reading(**{**WINDOWS_READING, **changes})


def host_reading(**changes: Any):
    """The same reading as a ``HostReading``, for a test that plants it in process."""
    from automated_security_helper.utils.host_facts import HostReading

    fields = reading(**changes)
    fields["cpu_missing_flags"] = tuple(fields["cpu_missing_flags"])
    return HostReading(**fields)


def plant_in_process(monkeypatch: Any, **changes: Any) -> Any:
    """Make this process's host reader answer ``host_reading(**changes)``.

    The reader is replaced on its module, which is where the notices read it
    (``core/support_notices.py`` asks the module, never a copy of the name).
    """
    from automated_security_helper.utils import host_facts

    planted = host_reading(**changes)

    def read_host_facts(sources=None, *, express_supported=None):
        return planted

    monkeypatch.setattr(host_facts, "read_host_facts", read_host_facts)
    return planted


def degraded_row_without_cli(row_id: str = "host.test.degraded-without-cli") -> dict:
    """A degraded start row the shipped register has no example of: it asks for no
    stderr text (``cli`` false). It matches a host installed with pipx."""
    return {
        "id": row_id,
        "level": "degraded",
        "match": {"install_channel": ["pipx"]},
        "reason": "A planted configuration that loses a planted function.",
        "lost": "A planted configuration that loses a planted function.",
        "paths": ["ci-runner"],
        "cli": False,
    }


_BODY = """
import importlib.abc
import importlib.machinery
import json
import sys

READING = json.loads(READING_JSON)
EXTRA_ROWS = json.loads(EXTRA_ROWS_JSON)
EXPRESS_SUPPORTED = json.loads(EXPRESS_SUPPORTED_JSON)


def _patch_host_facts(module):
    planted = module.HostReading(
        **{**READING, "cpu_missing_flags": tuple(READING.get("cpu_missing_flags", ()))}
    )

    def read_host_facts(sources=None, *, express_supported=None):
        return planted

    module.read_host_facts = read_host_facts


def _patch_register(module):
    if not EXTRA_ROWS:
        return
    rows = []
    for spec in EXTRA_ROWS:
        rows.append(
            module.SupportRow(
                id=spec["id"],
                scope=spec.get("scope", "ash"),
                dimension=spec.get("dimension", "platform"),
                match=module.Match(
                    **{name: tuple(tokens) for name, tokens in spec["match"].items()}
                ),
                level=module.SupportLevel(spec["level"]),
                behavior=module.Behavior(spec.get("behavior", "continues")),
                notify=module.Notify(spec.get("notify", "start")),
                reason=spec["reason"],
                cell=spec.get("cell", "planted configuration"),
                polyfill=spec.get("polyfill"),
                lost=spec.get("lost"),
                paths=tuple(spec.get("paths", ())),
                cli=spec.get("cli"),
                results=spec.get("results", True),
            )
        )
    module.REGISTER = module.REGISTER.extended(rows=rows)


def _patch_run_ash_scan(module):
    def a_scan_that_runs_nothing(opts, logger):
        return None, None

    module._run_local_mode = a_scan_that_runs_nothing


def _patch_express_runtime(module):
    if EXPRESS_SUPPORTED is None:
        return
    answer = bool(EXPRESS_SUPPORTED)
    module.express_supported = lambda: answer


PATCHES = {
    "automated_security_helper.utils.host_facts": _patch_host_facts,
    "automated_security_helper.base.support_register": _patch_register,
    "automated_security_helper.interactions.run_ash_scan": _patch_run_ash_scan,
    "automated_security_helper.express.runtime": _patch_express_runtime,
}


class _PatchingLoader(importlib.abc.Loader):
    def __init__(self, loader, patch):
        self._loader = loader
        self._patch = patch

    def create_module(self, spec):
        return self._loader.create_module(spec)

    def exec_module(self, module):
        self._loader.exec_module(module)
        self._patch(module)

    def __getattr__(self, name):
        return getattr(self._loader, name)


class _Finder(importlib.abc.MetaPathFinder):
    def find_spec(self, name, path=None, target=None):
        patch = PATCHES.get(name)
        if patch is None:
            return None
        spec = importlib.machinery.PathFinder.find_spec(name, path)
        if spec is None or spec.loader is None:
            return None
        spec.loader = _PatchingLoader(spec.loader, patch)
        return spec


sys.meta_path.insert(0, _Finder())
"""


def write_plant(
    directory: Path,
    host: Mapping[str, Any] | None = None,
    rows: Sequence[Mapping[str, Any]] = (),
    express_supported: bool | None = None,
) -> Path:
    """Write the ``sitecustomize`` that plants *host* and *rows* into *directory*.

    Returns *directory*, for ``PYTHONPATH``. *host* is a reading (``reading()`` builds
    one); *rows* are the planted register rows, as ``degraded_row_without_cli`` gives;
    *express_supported*, when a bool, is what the express runtime answers about the
    platform, and None leaves the real answer.
    """
    directory.mkdir(parents=True, exist_ok=True)
    header = (
        f"READING_JSON = {json.dumps(dict(host or SUPPORTED_READING))!r}\n"
        f"EXTRA_ROWS_JSON = {json.dumps([dict(row) for row in rows])!r}\n"
        f"EXPRESS_SUPPORTED_JSON = {json.dumps(express_supported)!r}\n"
    )
    (directory / "sitecustomize.py").write_text(header + _BODY, encoding="utf-8")
    return directory


def child_environment(
    tmp_path: Path, plant: Path, extra: Mapping[str, str] | None = None
) -> dict[str, str]:
    """The environment of a planted child: no ASH setting and no CI marker of the
    caller's, a home and a temporary directory of the test's own, the plant on
    ``PYTHONPATH``, and *extra* on top.

    The caller puts this checkout first on ``PYTHONPATH`` with ``checkout_env``, which
    keeps the plant after it.
    """
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("ASH_")
        and key not in ("CI", "OCI_RUNNER", "OCI_RUNNER_WRAPPER", "PYTHONPATH")
    }
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    env.update(
        PYTHONPATH=str(plant),
        TMPDIR=str(tmp_path),
        HOME=str(home),
        USERPROFILE=str(home),
        **(extra or {}),
    )
    return env


def scan_arguments(tmp_path: Path, *extra: str, express: str = "no") -> list[str]:
    """``scan`` over a one-file project under *tmp_path*, output into ``out`` there.

    *express* is ``no`` for ``--no-express``, ``yes`` for ``--express`` and ``default``
    for neither.
    """
    source = tmp_path / "src"
    source.mkdir(exist_ok=True)
    (source / "app.py").write_text("print('hello')\n", encoding="utf-8")
    flag = {"no": ["--no-express"], "yes": ["--express"], "default": []}[express]
    return [
        "scan",
        "--source-dir",
        str(source),
        "--output-dir",
        str(tmp_path / "out"),
        "--no-progress",
        "--no-color",
        *flag,
        *extra,
    ]


def run_planted(
    tmp_path: Path,
    plant: Path,
    *argv: str,
    extra_env: Mapping[str, str] | None = None,
    timeout: int = 300,
) -> "subprocess.CompletedProcess[str]":
    """``ash <argv>`` as a child with *plant* on its path, stdout and stderr apart."""
    return subprocess.run(  # nosec B603 - this interpreter, fixed module
        [sys.executable, "-m", "automated_security_helper.cli.main", *argv],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        cwd=tmp_path,
        env=checkout_env(child_environment(tmp_path, plant, extra_env)),
    )


def run_a_planted_scan(
    tmp_path: Path,
    plant: Path,
    *args: str,
    extra_env: Mapping[str, str] | None = None,
    express: str = "no",
) -> "subprocess.CompletedProcess[str]":
    """``ash scan --source-dir <a one-file project> ...`` in a child with *plant* on
    its path, stdout and stderr captured apart.

    The scan runs in local mode and runs nothing (see the module docstring), so no
    scanner, container runtime or network is reached.
    """
    return run_planted(
        tmp_path,
        plant,
        *scan_arguments(tmp_path, *args, express=express),
        extra_env=extra_env,
    )
