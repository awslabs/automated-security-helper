# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The modes matrices: run modes, Nix systems, wrappers and shells, sandbox backends and
pre-commit hooks.

Five families, one collector. Each is a table of what ASH says it supports, built from
the code that says it, with the CI evidence kept apart from the declaration:

* Run modes: one row for every member of the run mode enumeration, with where the scan
  runs, what the machine needs, and the scanner set the shared availability reader
  (``scripts/_install_routes.py``) gives for the mode. The reader is called, never
  copied: this module keeps no rule about which scanner runs where.
* Nix systems: one row for every system ``flake.nix`` declares, read by a parser that
  refuses any form of the ``systems`` binding it does not know.
* Wrappers and shells: ``./ash``, the POSIX shell helper and the PowerShell helper with
  its PowerShell 7.3 and later, PowerShell 7.0 to 7.2 and Windows PowerShell 5.1
  branches. The shell of a script is read from its first line, and each PowerShell
  threshold is bound to the line of the helper that holds it.
* Sandbox backends: every sandbox mode beyond off and auto, with its platforms, the CPU
  architectures of the socket filter the Linux backends share, what it needs and its
  position in the order the auto mode tries.
* Pre-commit hooks: one row for every id in ``.pre-commit-hooks.yaml``, with the run mode
  its entry selects, its extra dependencies and what the host must provide.

Declared and tested are different statements
--------------------------------------------
A row says what the code declares. Whether a workflow job runs it is a second statement,
read through ``scripts/_ci_matrix.py`` (the one reader of the workflow matrices): the
events a workflow runs on, the legs a job has on each, the runner label of each leg and
whether the step that runs the validator applies in that leg. A cell says ``tested on``
followed by the runner labels, the events and the workflow, or ``declared, not tested``.
It never says a job passed, only that one runs it. A runner label the reader does not
list fails through the reader, and a workflow shape it does not read is refused by name.

Hand-stated limits are cited facts
----------------------------------
A sentence this module states by hand (a platform a Nix needs, a PowerShell threshold, a
host requirement) is a ``Cited``: its text, the file it rests on and a needle that file
must still hold. ``check_cited`` fails, naming the row and the file, when the needle has
left, so a reworded threshold or a removed requirement stops the generator instead of
leaving a stale cell.

Totality
--------
A new member of an enumeration is shown or refused, never skipped. A run mode, a sandbox
mode or a hook id with no declared facts is refused by name, and so is a hook that the
repository's own check does not run and that no declared twin stands for. A planted
input appears in the table, because the builders are pure functions of their inputs.

Where the data comes from, in one place
---------------------------------------
The ``read_*`` functions read the world once and build inputs; the matrix builders are
pure functions of those inputs, so a unit test plants any input it likes and the page for
a real tree is the same function over real inputs. ASH is imported only inside the read
functions and the second sources, never at module level, so loading this file costs
nothing. Every file this module reads or cites is in ``SOURCE_FILES``, which a test
copies to plant a defect without writing the checkout.

Limits
------
* The local mode's scanner set is counted for a Linux x86-64 machine with every tool, the
  cdk extra, Node.js, npm and Ruby installed, which is the most a local scan can run. The
  cell says so, as does the cell of any mode whose count differs from one machine to
  another: the shared reader is asked about every operating system and CPU it knows,
  and a count that differs ends with the machine it is for. The Scanners column
  does the same for its list, in the same words: a list whose names or reasons differ
  from one machine to another starts with the machine it holds for, in parentheses,
  which the scanner name check drops like any other note.
* A workflow that is reached only through ``workflow_call`` has no event of its own, so
  it gives no evidence and its legs read as untested.
* No workflow runs the helper under PowerShell 7.0 to 7.2 or under Windows PowerShell
  5.1, so those rows are declared and untested by construction.
* The column that says how each platform degrades is not here: the support register
  tokens it needs are not in this tree yet.
"""

from __future__ import annotations

import ast
import contextlib
import importlib
import importlib.util
import json
import re
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

_SCRIPTS = Path(__file__).resolve().parent
_REPO_ROOT = _SCRIPTS.parent
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))

from _support_model import (
    DOCS,
    NAME,
    README,
    STATE,
    VALUE,
    CollectContext,
    Column,
    Matrix,
    ModelError,
    Row,
    SecondSource,
)

MATRIX_RUN_MODES = "run-modes"
MATRIX_NIX = "nix-systems"
MATRIX_WRAPPERS = "wrappers-and-shells"
MATRIX_SANDBOX = "sandbox-backends"
MATRIX_HOOKS = "pre-commit-hooks"

#: The files this module reads or cites, as repository-relative paths.
SCAN_PY = "automated_security_helper/cli/scan.py"
RUN_NIX_PY = "automated_security_helper/interactions/run_ash_nix.py"
RUN_CONTAINER_PY = "automated_security_helper/interactions/run_ash_container.py"
BACKENDS_PY = "automated_security_helper/utils/sandbox/backends.py"
LANDLOCK_PY = "automated_security_helper/utils/sandbox/landlock_exec.py"
FLAKE = "flake.nix"
HOOKS = ".pre-commit-hooks.yaml"
ASH_SCRIPT = "ash"
SH_HELPER = "utils/ash_helpers.sh"
PS_HELPER = "utils/ash_helpers.ps1"
RUN_SCAN_TEST = ".github/actions/run-scan-test/action.yml"
VALIDATE_INSTALL = ".github/actions/validate-install/action.yml"
PRE_COMMIT_SH = ".github/actions/validate-install/pre-commit.sh"

#: The local actions whose use in a workflow step is evidence, as ``uses:`` spells them.
NIX_ACTION = "./.github/actions/validate-nix"
INSTALL_ACTION = "./.github/actions/validate-install"
SCAN_ACTION = "./.github/actions/run-scan-test"
_EVIDENCE_ACTIONS = (NIX_ACTION, INSTALL_ACTION, SCAN_ACTION)

#: The state phrases of the closed vocabulary that this module chooses between.
UNTESTED = "declared, not tested"
STUB_TESTED = "stub runtime: build and run calls checked"
TESTED_ON = "tested on "

_CI_MATRIX_NAME = "_ash_ci_matrix"

_BOTH = frozenset({README, DOCS})
_DOCS_ONLY = frozenset({DOCS})
_README_ONLY = frozenset({README})

#: A cell of prose or code spans: the model has already refused anything that is not
#: one plain line, so the pattern only has to say the cell is not empty.
_TEXT = r"\S.*"
#: The machine a count is for, said when the count differs from one machine to another:
#: ``on Linux x86-64 with every tool, the cdk extra and Node.js installed``.
_HOST_PATTERN = r" on [A-Za-z]+ [A-Za-z0-9-]+(?: with [A-Za-z0-9., -]+ installed)?"
_SET_PATTERN = (
    r"(?:all built-in|[0-9]+ of [0-9]+ built-in|[0-9]+ \(the precommit set\))"
    rf"(?:{_HOST_PATTERN})?"
)
_NAME_ITEM = r"`[a-z0-9][a-z0-9-]*`(?: \([^()]*\))?"
#: The machine a list of names holds for, said before the list in parentheses, where the
#: scanner name check drops it like any other note and reads the names unchanged:
#: ``(on Linux x86-64 with every tool installed) `bandit`, `cdk-nag```.
_HOST_NOTE_PATTERN = rf"\({_HOST_PATTERN.lstrip()}\) "
_NAMES_PATTERN = rf"(?:{_HOST_NOTE_PATTERN})?{_NAME_ITEM}(?:, {_NAME_ITEM})*"
_SELECTED_PATTERN = r"`--mode [a-z][a-z0-9-]*`"
_ARCH_PATTERN = r"[a-z0-9-]+(?: and [a-z0-9-]+)*|not declared"
_PLATFORM_PATTERN = r"(?:Linux|macOS|Windows)(?: and (?:Linux|macOS|Windows))*"
_AUTO_PATTERN = (
    r"(?:[0-9]+ of [0-9]+ on [A-Za-z]+)(?: and [0-9]+ of [0-9]+ on [A-Za-z]+)*"
    r"|not tried by auto"
)
_EXTRAS_PATTERN = r"none|`[^`]+`(?:, `[^`]+`)*"


# ---------------------------------------------------------------------------
# Cited facts
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Cited:
    """A sentence stated by hand, with the file and the text that hold it up."""

    text: str
    path: str
    needle: str


def check_cited(root: Path | str, fact: Cited, where: str) -> str:
    """The text of ``fact``, after checking that its file still holds its needle.

    ``where`` names the row the fact is for and starts the refusal, which also names
    the file, so a reader knows which row to read again and where.
    """
    try:
        source = (Path(root) / fact.path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise ModelError(
            f"{where}: {fact.path} cannot be read ({type(error).__name__}), so "
            f"{fact.text!r} cannot be checked against it"
        ) from error
    if fact.needle not in source:
        raise ModelError(
            f"{where}: {fact.path} no longer holds {fact.needle!r}, the text that "
            f"{fact.text!r} rests on; read the file again, then restate the cell or "
            "drop it"
        )
    return fact.text


def _checked(root: Path, facts: Sequence[Cited], where: str) -> list[str]:
    return [check_cited(root, fact, where) for fact in facts]


def _read_text(root: Path | str, rel: str, what: str) -> str:
    try:
        return (Path(root) / rel).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise ModelError(
            f"{rel}, {what}, cannot be read ({type(error).__name__})"
        ) from error


def _join(items: Sequence[str], word: str = "and") -> str:
    """``a``, ``a and b``, ``a, b and c``: the items with the last one joined by ``word``."""
    parts = list(items)
    if len(parts) < 2:
        return "".join(parts)
    return f"{', '.join(parts[:-1])} {word} {parts[-1]}"


# ---------------------------------------------------------------------------
# What is declared by hand, each sentence with its source
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _ModeFacts:
    where: tuple[Cited, ...]
    needs: tuple[Cited, ...]


#: The run modes, in the order the table lists them. The facts are the mode's own help
#: text in the scan command, and the host requirements the code and the hook manifest
#: state. A RunMode member with no entry here is refused by name.
_MODE_FACTS: dict[str, _ModeFacts] = {
    "local": _ModeFacts(
        where=(
            Cited(
                "in this process",
                SCAN_PY,
                "'local' (default) runs the scan in this",
            ),
        ),
        needs=(
            Cited(
                "the scanner tools installed on this machine",
                SCAN_PY,
                "process with the scanner tools installed on this machine",
            ),
        ),
    ),
    "container": _ModeFacts(
        where=(
            Cited(
                "in a container image that ASH builds",
                SCAN_PY,
                "'container' builds the ASH container",
            ),
        ),
        needs=(
            Cited(
                "a container runtime",
                RUN_CONTAINER_PY,
                "candidates = [oci_runner] if oci_runner else _OCI_RUNNER_CANDIDATES",
            ),
        ),
    ),
    "nix": _ModeFacts(
        where=(
            Cited(
                "inside `nix develop`, which supplies pinned scanner versions",
                SCAN_PY,
                "whose shell supplies pinned scanner versions",
            ),
        ),
        needs=(
            Cited(
                "Nix, on Linux and macOS only (on Windows, WSL2)",
                RUN_NIX_PY,
                "(Linux and macOS; on Windows use WSL2)",
            ),
            Cited(
                "ASH installed with the cdk extra, for cdk-nag",
                FLAKE,
                "cdk-nag is deliberately absent: its scanner sets "
                'self.command = "python" and runs',
            ),
        ),
    ),
    "precommit": _ModeFacts(
        where=(
            Cited(
                "in this process, on a fixed set of scanners",
                SCAN_PY,
                "'precommit' is a local scan that runs only",
            ),
        ),
        needs=(
            Cited(
                "ASH installed with the cdk extra",
                HOOKS,
                "cdk-nag needs the `cdk` extra",
            ),
            Cited(
                "Node.js and npm on PATH, for cdk-nag and npm-audit",
                HOOKS,
                "cdk-nag and npm-audit also need Node.js and npm on PATH",
            ),
        ),
    ),
}

#: How each mode is provisioned for the scanner-set reader, as a function of the
#: ``_install_routes`` module. The machine is Linux x86-64 in every one, because the
#: question the table answers is which scanners a mode runs, and the per-platform
#: answers belong to the scanners table.
_MODE_PROVISIONS: dict[str, Callable[[Any], Any]] = {
    "precommit": lambda routes: routes.Provision(kind="precommit"),
    # ``--mode container`` builds the non-root stage unless a target is named, and the
    # image counts as providing every tool it carries.
    "container": lambda routes: routes.Provision(
        kind="image", image_stage="non-root", tools=routes.ALL_TOOLS
    ),
    # The most a local scan can run: every tool, the cdk extra and all three runtimes.
    "local": lambda routes: routes.Provision(
        kind="host",
        extras=frozenset({"cdk"}),
        tools=routes.ALL_TOOLS,
        runtimes=frozenset({"node", "npm", "ruby"}),
    ),
    # The flake's shell carries Node.js for npm audit. The cdk extra is ASH's own, so
    # the shell does not supply it.
    "nix": lambda routes: routes.Provision(
        kind="nix", runtimes=frozenset({"node", "npm"})
    ),
}


@dataclass(frozen=True)
class _Wrapper:
    key: str
    entry: str
    shell: str
    #: The script whose first line names the shell, and the line it must be.
    script: str | None
    shebang: str | None
    #: The scan method whose legs run the wrapper, None when no workflow does.
    method: str | None
    limit: tuple[Cited, ...]
    #: What ties the scan method to this wrapper in the scan action: the step that runs
    #: for the method, written with its gate, and the call that step makes under the
    #: default config, which is the one every leg of these methods runs. A step's name
    #: alone would pass for a step rewritten to call something else.
    binding: tuple[Cited, ...]


_WRAPPERS = (
    _Wrapper(
        key="ash-bash",
        entry="`./ash`",
        shell="bash",
        script=ASH_SCRIPT,
        shebang="#!/bin/bash",
        method="bash",
        limit=(),
        binding=(
            Cited(
                "the bash scan method has a step of its own in the scan action",
                RUN_SCAN_TEST,
                "- name: Validate ASH using Bash\n      if: inputs.method == 'bash'\n",
            ),
            Cited(
                "the bash scan method runs the entry script itself",
                RUN_SCAN_TEST,
                "else\n          ./ash --build-target ci --verbose",
            ),
        ),
    ),
    _Wrapper(
        key="helper-sh",
        entry="`invoke-ash`, after sourcing `utils/ash_helpers.sh`",
        shell="POSIX sh",
        script=SH_HELPER,
        shebang="#!/bin/sh",
        method="sh-helper",
        limit=(
            Cited(
                "dash and other POSIX shells need ASH_ROOT_DIR set first",
                SH_HELPER,
                "and other POSIX shells do not, so there set ASH_ROOT_DIR to the "
                "checkout",
            ),
        ),
        binding=(
            Cited(
                "the sh-helper scan method has a step of its own in the scan action",
                RUN_SCAN_TEST,
                "- name: Validate ASH using ash_helpers.sh\n"
                "      if: inputs.method == 'sh-helper'\n",
            ),
            Cited(
                "the sh-helper scan method sources the helper",
                RUN_SCAN_TEST,
                ". ./utils/ash_helpers.sh",
            ),
            Cited(
                "the sh-helper scan method runs invoke-ash",
                RUN_SCAN_TEST,
                "else\n          invoke-ash --build-target ci --verbose",
            ),
        ),
    ),
    _Wrapper(
        key="helper-ps1-7",
        entry="`Invoke-ASH`, after loading `utils/ash_helpers.ps1`",
        shell="PowerShell 7.3 and later",
        script=None,
        shebang=None,
        method="powershell",
        limit=(),
        binding=(
            Cited(
                "the powershell scan method runs the helper under pwsh",
                RUN_SCAN_TEST,
                "- name: Validate ASH using PowerShell\n"
                "      if: inputs.method == 'powershell'\n"
                "      shell: pwsh -File {0}\n",
            ),
            Cited(
                "the powershell scan method loads the helper",
                RUN_SCAN_TEST,
                ". ./utils/ash_helpers.ps1",
            ),
            Cited(
                "the powershell scan method runs Invoke-ASH",
                RUN_SCAN_TEST,
                "} else {\n            Invoke-ASH -BuildTarget ci",
            ),
        ),
    ),
    # The branch below 7.3 is a row of its own because no workflow runs it, and a limit
    # of that branch beside the tested row would read as tested.
    _Wrapper(
        key="helper-ps1-7-0",
        entry="`Invoke-ASH`, after loading `utils/ash_helpers.ps1`",
        shell="PowerShell 7.0 to 7.2",
        script=None,
        shebang=None,
        method=None,
        limit=(
            Cited(
                "before 7.3, argument values the legacy quoting rules cannot pass "
                "whole are refused",
                PS_HELPER,
                "$legacyArgumentsOnly = $PSVersionTable.PSVersion -lt [version]'7.3'",
            ),
        ),
        binding=(),
    ),
    _Wrapper(
        key="helper-ps1-5-1",
        entry="`Invoke-ASH`, after loading `utils/ash_helpers.ps1`",
        shell="Windows PowerShell 5.1",
        script=None,
        shebang=None,
        method=None,
        limit=(
            Cited(
                "read as Windows",
                PS_HELPER,
                "$onWindows = ($PSVersionTable.PSVersion.Major -le 5) -or $IsWindows",
            ),
            Cited(
                "image stage ci by default",
                PS_HELPER,
                "$BuildTarget = $(if ($PSVersionTable.PSVersion.Major -le 5 -or "
                '$IsWindows) { "ci" } else { "non-root" })',
            ),
            Cited(
                "legacy argument rules only",
                PS_HELPER,
                "before 7.3 has only the legacy rules",
            ),
        ),
        binding=(),
    ),
)

#: The scan methods the scan action takes, and the wrapper row each one tests. A method
#: with no row is one that runs no wrapper of this table, and says so.
_SCAN_WRAPPERS = {
    wrapper.method: wrapper.key for wrapper in _WRAPPERS if wrapper.method
}
_SCAN_NON_WRAPPERS = frozenset({"python-local", "python-container"})

#: What each backend needs, as the backend's own availability check words it. The first
#: tuple is the sentence of the cell; the landlock entry adds the ABI the module holds.
_BACKEND_FACTS: dict[str, tuple[Cited, ...]] = {
    "bwrap": (
        Cited(
            "the bubblewrap package",
            BACKENDS_PY,
            "install the 'bubblewrap' package",
        ),
        Cited(
            "unprivileged user namespaces",
            BACKENDS_PY,
            "namespaces may be disabled",
        ),
    ),
    "firejail": (
        Cited("the firejail program", BACKENDS_PY, "firejail is not installed"),
    ),
    "landlock": (
        Cited(
            "Linux 6.2 or newer",
            BACKENDS_PY,
            "The first Landlock ABI that controls truncation (Linux 6.2)",
        ),
        Cited(
            "enabled in the kernel",
            LANDLOCK_PY,
            "add 'landlock' to the lsm=",
        ),
    ),
    "sandbox-exec": (
        Cited(
            "the `/usr/bin/sandbox-exec` program, which a macOS can lack",
            BACKENDS_PY,
            "it has been removed from this macOS",
        ),
    ),
}

#: Facts that hold a derived cell to the constant or the path it was derived from.
_BACKEND_BINDINGS: dict[str, tuple[Cited, ...]] = {
    "landlock": (
        Cited(
            "the Landlock ABI floor that the Linux 6.2 sentence is about",
            BACKENDS_PY,
            "MIN_LANDLOCK_ABI = 3",
        ),
    ),
    "sandbox-exec": (
        Cited(
            "the program the backend looks for",
            BACKENDS_PY,
            'executable = "/usr/bin/sandbox-exec"',
        ),
    ),
}

#: The Linux backends that run the socket filter, which the architecture list below is
#: the table of, and the ones declared not to. A Linux backend in neither set is refused
#: by name, so a new one is shown with the list only after someone says it runs the
#: filter.
_SOCKET_FILTER_BACKENDS = frozenset({"bwrap", "firejail", "landlock"})
_NO_SOCKET_FILTER_BACKENDS: frozenset[str] = frozenset()

#: Why those backends share one architecture list: each runs the same socket filter.
_ARCH_FACTS = (
    Cited(
        "bwrap and firejail run the Landlock wrapper for its socket filter",
        BACKENDS_PY,
        "which bwrap and firejail also run inside their sandbox",
    ),
    Cited(
        "the filter refuses a machine whose architecture its table lacks",
        LANDLOCK_PY,
        "no seccomp socket filter for architecture",
    ),
)

_PLATFORM_WORDS = {"linux": "Linux", "darwin": "macOS", "windows": "Windows"}
_ARCH_WORDS = {"x86_64": "x86-64", "aarch64": "arm64", "arm64": "arm64"}
#: The words for the CPUs and runtimes the shared reader spells, which spell them as
#: ``amd64`` and ``node``. A name with no word here is said as the reader spells it.
_HOST_ARCH_WORDS = {"amd64": "x86-64", "arm64": "arm64"}
_RUNTIME_WORDS = {"node": "Node.js", "npm": "npm", "ruby": "Ruby"}
_SANDBOX_OFF = ("off", "auto")


@dataclass(frozen=True)
class _HookCheck:
    """How the repository's own check treats one hook of the manifest."""

    #: "real" runs the hook, "stub" runs it against a stand-in container runtime and
    #: "twin" does not run it because it is held identical to ``twin_of``.
    kind: str
    twin_of: str | None
    facts: tuple[Cited, ...]


_HOOK_CHECKS: dict[str, _HookCheck] = {
    "ash": _HookCheck(
        kind="real",
        twin_of=None,
        facts=(
            Cited(
                "the check runs the hook on a clean repository and on one with a "
                "finding",
                PRE_COMMIT_SH,
                "`ash` runs for real and must exit 0 when the STAGED change is clean",
            ),
        ),
    ),
    "ash-simple-scan": _HookCheck(
        kind="twin",
        twin_of="ash",
        facts=(
            Cited(
                "the check does not run the twin, a test holds it identical",
                PRE_COMMIT_SH,
                "`ash-simple-scan` is not run: "
                "tests/unit/test_pre_commit_hooks_manifest.py",
            ),
        ),
    ),
    "ash-full-scan": _HookCheck(
        kind="stub",
        twin_of=None,
        facts=(
            Cited(
                "the check runs the hook against a stub container runtime",
                PRE_COMMIT_SH,
                "here a stub `finch`",
            ),
            Cited(
                "the stub check does not run on Windows",
                PRE_COMMIT_SH,
                "ash-full-scan: not checked on Windows",
            ),
        ),
    ),
}

#: What the host must provide for a hook that runs in a mode. The container sentence
#: is completed with the runtimes the code tries, in its order.
_HOOK_NEEDS: dict[str, tuple[Cited, ...]] = {
    "precommit": (
        Cited(
            "Node.js and npm on PATH, for cdk-nag and npm-audit",
            HOOKS,
            "cdk-nag and npm-audit also need Node.js and npm on PATH",
        ),
    ),
    "container": (
        Cited(
            "a container runtime",
            HOOKS,
            "the host needs a container runtime (finch, docker, nerdctl or podman)",
        ),
    ),
}

#: The hooks run for real only on the cells that pass the run-hooks input, and the
#: action says so in the condition of its step.
_HOOK_RUN_GUARD = (
    Cited(
        "the hooks run for real only when the run-hooks input is true",
        VALIDATE_INSTALL,
        "inputs.method == 'pre-commit' && inputs.pre-commit-run-hooks == 'true'",
    ),
)

NIX_WINDOWS_FACT = Cited(
    "native Windows Nix cannot supply the toolchain, so Windows goes through WSL2, "
    "which the Linux systems serve",
    FLAKE,
    "Windows is absent on purpose and is not an oversight",
)


def declared_facts() -> list[tuple[str, Cited]]:
    """Every hand-stated fact, with the name of the row it is for.

    The list a test walks to remove each needle in turn and require a refusal that
    names the row and the file.
    """
    facts: list[tuple[str, Cited]] = []
    for value, entry in _MODE_FACTS.items():
        facts += [(f"run-modes row {value} (where it runs)", f) for f in entry.where]
        facts += [(f"run-modes row {value} (what it needs)", f) for f in entry.needs]
    facts.append(("nix-systems note (Windows)", NIX_WINDOWS_FACT))
    for wrapper in _WRAPPERS:
        name = f"wrappers-and-shells row {wrapper.key}"
        facts += [(f"{name} (limit)", f) for f in wrapper.limit]
        facts += [(f"{name} (scan method)", f) for f in wrapper.binding]
    for backend, group in _BACKEND_FACTS.items():
        facts += [(f"sandbox-backends row {backend} (needs)", f) for f in group]
    for backend, group in _BACKEND_BINDINGS.items():
        facts += [(f"sandbox-backends row {backend} (source)", f) for f in group]
    facts += [("sandbox-backends (architectures)", f) for f in _ARCH_FACTS]
    for hook, check in _HOOK_CHECKS.items():
        facts += [(f"pre-commit-hooks row {hook} (the check)", f) for f in check.facts]
    facts += [("pre-commit-hooks (the run-hooks input)", f) for f in _HOOK_RUN_GUARD]
    for mode, group in _HOOK_NEEDS.items():
        facts += [(f"pre-commit-hooks (needs in mode {mode})", f) for f in group]
    return facts


def _source_files() -> tuple[str, ...]:
    read = {FLAKE, HOOKS, ASH_SCRIPT, SH_HELPER, PS_HELPER, PRE_COMMIT_SH}
    read |= {RUN_CONTAINER_PY, LANDLOCK_PY}
    return tuple(sorted(read | {fact.path for _where, fact in declared_facts()}))


#: Every file the readers open or cite, besides the workflows, which are found by name.
SOURCE_FILES = _source_files()


# ---------------------------------------------------------------------------
# Loading the sibling scripts and the workflow reader
# ---------------------------------------------------------------------------


@contextlib.contextmanager
def _scripts_on_path() -> Iterator[None]:
    """Have scripts/ on ``sys.path`` while the sibling scripts load, then leave it as found.

    The scripts import each other by plain name. A caller that imported this file from
    somewhere else may have taken the directory off the path again, so an import made
    when a collector runs cannot rely on what the path held at load time.
    """
    added = str(_SCRIPTS) not in sys.path
    if added:
        sys.path.insert(0, str(_SCRIPTS))
    try:
        yield
    finally:
        if added:
            with contextlib.suppress(ValueError):
                sys.path.remove(str(_SCRIPTS))


def _routes() -> Any:
    """scripts/_install_routes.py, the scanner-availability reader the deploy tables share."""
    return importlib.import_module("_install_routes")


def _registers() -> Any:
    routes = _routes()
    try:
        return routes.Registers.read()
    except routes.RouteError as error:
        raise ModelError(f"the scanner registers cannot be read: {error}") from error


def _ci_matrix() -> Any:
    """scripts/_ci_matrix.py under the one name the tests share, loaded once.

    The workflow reader keeps its runner label table in the module, so a test that
    changes the table must reach the same module this file reads through.
    """
    module = sys.modules.get(_CI_MATRIX_NAME)
    if module is None:
        path = _SCRIPTS / "_ci_matrix.py"
        spec = importlib.util.spec_from_file_location(_CI_MATRIX_NAME, path)
        if spec is None or spec.loader is None:
            raise ModelError(f"{path.name} cannot be loaded")
        module = importlib.util.module_from_spec(spec)
        sys.modules[_CI_MATRIX_NAME] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(_CI_MATRIX_NAME, None)
            raise
    return module


@contextlib.contextmanager
def _ci_reading(where: str) -> Iterator[None]:
    """Turn a refusal of the workflow reader into this module's, naming ``where``."""
    try:
        yield
    except _ci_matrix().CiMatrixError as error:
        raise ModelError(f"{where}: {error}") from error


# ---------------------------------------------------------------------------
# Workflow evidence
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Observation:
    """One leg of one job, on one event, that runs a step the evidence is read from."""

    workflow: str
    event: str
    path_filtered: bool
    label: str
    cell: Mapping[str, Any]


_EVENT_WORDS = {
    "push": "push",
    "pull_request": "pull request",
    "merge_group": "merge queue entry",
    "workflow_dispatch": "manual run",
}


def _version_key(text: str) -> tuple[int, ...]:
    return tuple(int(part) if part.isdigit() else 0 for part in text.split("."))


def evidence_phrase(observations: Sequence[Observation]) -> str | None:
    """The ``tested on`` phrase for a set of observations, or None when there are none.

    One part for each workflow, by workflow name, listing the runner labels by name
    with the events that start the job: "tested on macos-15 (push) in First;
    windows-latest (GitHub's current image; push) in Second with Python 3.12". A label
    that ends in ``-latest`` is whichever image GitHub currently maps it to, and an
    event is "path-filtered" when the workflow limits it to some files, whether it is a
    push or a pull request. The Python versions close the phrase only when every leg
    names one.
    """
    if not observations:
        return None
    position = {event: index for index, event in enumerate(_ci_matrix().EVENTS)}
    unknown = sorted({item.event for item in observations} - set(_EVENT_WORDS))
    if unknown:
        raise ModelError(
            f"the evidence names the event {unknown[0]!r}, which has no word"
        )
    by_workflow: dict[str, dict[str, list[Observation]]] = {}
    for item in observations:
        by_label = by_workflow.setdefault(item.workflow, {})
        by_label.setdefault(item.label, []).append(item)
    parts = []
    for workflow in sorted(by_workflow):
        pieces = []
        for label, seen in sorted(by_workflow[workflow].items()):
            words = []
            for event in sorted(
                {item.event for item in seen}, key=position.__getitem__
            ):
                filtered = all(
                    item.path_filtered for item in seen if item.event == event
                )
                words.append(
                    f"path-filtered {_EVENT_WORDS[event]}"
                    if filtered
                    else _EVENT_WORDS[event]
                )
            detail = ", ".join(words)
            if label.endswith("-latest"):
                detail = f"GitHub's current image; {detail}"
            pieces.append(f"{label} ({detail})")
        parts.append(f"{', '.join(pieces)} in {workflow}")
    phrase = TESTED_ON + "; ".join(parts)
    versions = [item.cell.get("python-version") for item in observations]
    if all(version is not None for version in versions):
        named = sorted({str(version) for version in versions}, key=_version_key)
        phrase += f" with Python {_join(named)}"
    return phrase


def _ci_cell(tested: str) -> str:
    """The README cell for a tested cell: ``yes`` when a job runs it, else the phrase."""
    return "yes" if tested.startswith(TESTED_ON) else tested


def _workflow_name(rel: str, workflow: Mapping[str, Any]) -> str:
    name = workflow.get("name")
    return name.strip() if isinstance(name, str) and name.strip() else Path(rel).stem


def read_workflows(root: Path | str) -> dict[str, Mapping[str, Any]]:
    """The workflows under ``.github/workflows`` that use a validator, parsed.

    A workflow that names none of the three actions the evidence is read from has
    nothing to give and is not parsed; one that names them and cannot be read is
    refused.
    """
    base = Path(root)
    found: dict[str, Mapping[str, Any]] = {}
    for path in sorted((base / ".github" / "workflows").glob("*.y*ml")):
        text = _read_text(base, path.relative_to(base).as_posix(), "a workflow")
        if not any(action in text for action in _EVIDENCE_ACTIONS):
            continue
        rel = path.relative_to(base).as_posix()
        with _ci_reading(rel):
            found[rel] = _ci_matrix().parse_workflow(text, rel)
    if not found:
        raise ModelError(
            "no workflow under .github/workflows runs a validator action "
            f"({', '.join(_EVIDENCE_ACTIONS)}), so nothing can say what is tested"
        )
    return found


def _observations(
    workflows: Mapping[str, Mapping[str, Any]],
    action: str,
    *,
    check_step: Callable[[Mapping[str, Any], str], None] | None = None,
    accept: Callable[[Mapping[str, Any], Mapping[str, Any]], bool] | None = None,
) -> list[Observation]:
    """Every leg, on every event, in which a step that uses ``action`` applies.

    ``check_step`` is asked once about each step that uses the action, and may refuse
    it. ``accept`` is asked about each step and leg before anything else is read from
    the step, so a step that is not the one wanted never has its condition evaluated.
    Then the step's condition and the job's must hold in the leg, and the leg's runner
    label must be one the workflow reader lists.
    """
    ci = _ci_matrix()
    found: list[Observation] = []
    for rel, workflow in workflows.items():
        name = _workflow_name(rel, workflow)
        with _ci_reading(rel):
            triggers = ci.triggers(workflow)
        for job_id, job in workflow["jobs"].items():
            steps = job.get("steps") if isinstance(job, Mapping) else None
            hits = [
                step
                for step in steps or ()
                if isinstance(step, Mapping) and step.get("uses") == action
            ]
            if not hits:
                continue
            where = f"{rel}, job {job_id}"
            for step in hits:
                if check_step is not None:
                    check_step(step, where)
            for event in ci.EVENTS:
                trigger = triggers.get(event)
                if trigger is None:
                    continue
                with _ci_reading(where):
                    for leg in ci.cells(job, event):
                        for step in hits:
                            if accept is not None and not _accepted(
                                accept, step, leg, where
                            ):
                                continue
                            if not ci.step_runs(step, leg):
                                continue
                            if "if" in job and not ci.evaluate_condition(
                                job["if"], leg
                            ):
                                continue
                            label = ci.runs_on(job, leg, workflow)
                            ci.runner_label(label)
                            found.append(
                                Observation(
                                    workflow=name,
                                    event=event,
                                    path_filtered=trigger.path_filtered,
                                    label=label,
                                    cell=dict(leg),
                                )
                            )
    return found


def _accepted(
    accept: Callable[[Mapping[str, Any], Mapping[str, Any]], bool],
    step: Mapping[str, Any],
    leg: Mapping[str, Any],
    where: str,
) -> bool:
    try:
        return accept(step, leg)
    except ModelError as error:
        raise ModelError(f"{where}: {error}") from error


def nix_observations(
    workflows: Mapping[str, Mapping[str, Any]],
) -> list[Observation]:
    """The legs that run the Nix validator."""
    return _observations(workflows, NIX_ACTION)


_RUN_HOOKS = re.compile(
    r"\$\{\{ matrix\.python-version == '(?P<python>[0-9]+(?:\.[0-9]+)*)' && "
    r"contains\(fromJSON\('(?P<oses>\[[^'\]]*\])'\), matrix\.os\) \}\}"
)


def run_hooks_holds(expression: object, cell: Mapping[str, Any]) -> bool:
    """Whether the run-hooks input is true in ``cell``, for the one shape the workflows use.

    The shape is ``${{ matrix.python-version == '<version>' && contains(fromJSON('[...]'),
    matrix.os) }}``. Any other form, a boolean or a missing value included, is refused:
    reading a different expression as this one would say the hooks run where they may
    not.
    """
    if not isinstance(expression, str):
        raise ModelError(
            f"the run-hooks input is {expression!r}, not the expression of the form "
            "that names a Python version and a list of runner labels"
        )
    match = _RUN_HOOKS.fullmatch(expression)
    if match is None:
        raise ModelError(
            f"the run-hooks input {expression!r} is not the one expression this reader "
            "knows: a Python version compared with matrix.python-version, and a list "
            "of runner labels that must hold matrix.os"
        )
    try:
        labels = json.loads(match.group("oses"))
    except ValueError as error:
        raise ModelError(
            f"the runner labels in the run-hooks input {expression!r} are not a JSON list"
        ) from error
    if not isinstance(labels, list) or not all(
        isinstance(label, str) and label for label in labels
    ):
        raise ModelError(
            f"the runner labels in the run-hooks input {expression!r} are not a list "
            "of names"
        )
    return (
        str(cell.get("python-version")) == match.group("python")
        and cell.get("os") in labels
    )


def _runs_hooks(step: Mapping[str, Any], leg: Mapping[str, Any]) -> bool:
    """Whether a validate-install step runs the hooks for real in ``leg``."""
    given = step.get("with")
    given = given if isinstance(given, Mapping) else {}
    method = given.get("method")
    if method == "${{ matrix.method }}":
        method = leg.get("method")
    elif isinstance(method, str) and "${{" in method:
        raise ModelError(
            f"the install method {method!r} of a validate-install step is an "
            "expression other than the matrix method, so which method runs cannot be read"
        )
    if method != "pre-commit":
        return False
    expression = given.get("pre-commit-run-hooks")
    if expression is None:
        return False
    return run_hooks_holds(expression, leg)


def hook_observations(
    workflows: Mapping[str, Mapping[str, Any]],
) -> list[Observation]:
    """The legs in which the pre-commit install check runs the hooks for real."""
    return _observations(workflows, INSTALL_ACTION, accept=_runs_hooks)


_MATRIX_METHOD = "${{ matrix.method }}"


def _check_scan_step(step: Mapping[str, Any], where: str) -> None:
    given = step.get("with")
    method = given.get("method") if isinstance(given, Mapping) else None
    if method != _MATRIX_METHOD:
        raise ModelError(
            f"{where}: the step that runs the scan action passes the method "
            f"{method!r} and not {_MATRIX_METHOD}, so the legs of the job do not each "
            "run the method they are named for and no leg's method can be read"
        )


def _scan_method(step: Mapping[str, Any], leg: Mapping[str, Any]) -> bool:
    """Whether the leg's scan method runs a wrapper of the table; refuse an unknown one."""
    method = leg.get("method")
    if method in _SCAN_WRAPPERS:
        return True
    if method in _SCAN_NON_WRAPPERS:
        return False
    raise ModelError(
        f"the scan method {method!r} is not one the wrapper rows classify (they know "
        f"{sorted(_SCAN_WRAPPERS)} as wrappers and {sorted(_SCAN_NON_WRAPPERS)} as "
        "methods that run none); say which wrapper it runs, or that it runs none"
    )


def scan_observations(
    workflows: Mapping[str, Mapping[str, Any]],
) -> dict[str, list[Observation]]:
    """The wrapper-running legs of the scan job, by scan method."""
    found: dict[str, list[Observation]] = {}
    for item in _observations(
        workflows, SCAN_ACTION, check_step=_check_scan_step, accept=_scan_method
    ):
        found.setdefault(str(item.cell["method"]), []).append(item)
    return found


# ---------------------------------------------------------------------------
# Run modes
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ModeInput:
    """What the run modes matrix says about one mode, read once from the code."""

    value: str
    where: str
    needs: str
    scanner_set: str
    scanners: str


def mode_environment(mode: Any) -> Any | None:
    """The environment the scanner-set reader is asked about for ``mode``, or None.

    ``mode`` is a run mode or its value. The machine is Linux x86-64; what each mode
    provides is in ``_MODE_PROVISIONS``. None for a mode that has no recipe.
    """
    value = getattr(mode, "value", mode)
    recipe = _MODE_PROVISIONS.get(value)
    if recipe is None:
        return None
    with _scripts_on_path():
        routes = _routes()
        return routes.Env(
            os="linux",
            arch="amd64",
            mode=routes.RunMode(value),
            provision=recipe(routes),
        )


def host_clause(env: Any) -> str:
    """The machine ``env`` stands for, in the words a cell of a count says it in.

    ``on Linux x86-64 with every tool, the cdk extra, Node.js, npm and Ruby installed``:
    the operating system and CPU, then what the environment's provision says is
    installed there. The words follow the provision, so a recipe that installs less
    says less, and a provision that installs nothing says only the machine.
    """
    with _scripts_on_path():
        routes = _routes()
    provision = env.provision
    installed = (
        ["every tool"]
        if isinstance(provision.tools, routes.AllTools)
        else sorted(provision.tools)
    )
    installed += [f"the {extra} extra" for extra in sorted(provision.extras)]
    installed += [_RUNTIME_WORDS.get(name, name) for name in sorted(provision.runtimes)]
    system = _PLATFORM_WORDS.get(env.os, env.os)
    cpu = _HOST_ARCH_WORDS.get(env.arch, env.arch)
    clause = f"on {system} {cpu}"
    return f"{clause} with {_join(installed)} installed" if installed else clause


def _differs_by_machine(routes: Any, env: Any, cell: str, registers: Any) -> bool:
    """Whether the shared reader renders another scanner-set cell on another machine.

    The reader is asked about every operating system and CPU it knows, with the same
    provision, so this module keeps no rule about which scanner runs where. What is
    compared is the rendered cell, the count a reader of the table sees: another
    scanner can be missing on another machine and leave the count where it was, and a
    cell that names a machine must have a count that depends on the machine.
    """
    from automated_security_helper.base.scanner_operational_facets import PLATFORMS_ALL

    for pair in PLATFORMS_ALL:
        os_name, arch = pair.split("/")
        if (os_name, arch) == (env.os, env.arch):
            continue
        other = routes.scanners_for(replace(env, os=os_name, arch=arch), registers)
        if routes.scanner_set_cell(other) != cell:
            return True
    return False


def _names_differ_by_machine(routes: Any, env: Any, names: Any, registers: Any) -> bool:
    """Whether the shared reader names other scanners or reasons on another machine.

    The Scanners column lists the names view, which gives a reason for each built-in
    scanner the mode cannot run and leaves out each alpha scanner it cannot run, so a
    list can differ from one machine to another when no count does. The reader is asked
    about every operating system and CPU it knows, as ``_differs_by_machine`` asks it.
    """
    from automated_security_helper.base.scanner_operational_facets import PLATFORMS_ALL

    for pair in PLATFORMS_ALL:
        os_name, arch = pair.split("/")
        if (os_name, arch) == (env.os, env.arch):
            continue
        other = routes.scanners_for(replace(env, os=os_name, arch=arch), registers)
        if routes.scanner_names(other) != names:
            return True
    return False


def _oci_runners(root: Path) -> tuple[str, ...]:
    """The container runtimes the code tries, in its order, read without importing it."""
    value = _literal_assignment(root / RUN_CONTAINER_PY, "_OCI_RUNNER_CANDIDATES")
    if (
        not isinstance(value, (list, tuple))
        or not value
        or not all(isinstance(runner, str) and runner for runner in value)
    ):
        raise ModelError(
            f"{RUN_CONTAINER_PY}: _OCI_RUNNER_CANDIDATES is not a list of runtime names"
        )
    return tuple(value)


def _container_needs(root: Path, fact_text: str) -> str:
    return f"{fact_text}: {_join(_oci_runners(root), 'or')}, tried in that order"


def _alpha_item(item: str) -> str:
    """A name from the reader's alpha list, marked, inside its parenthetical if it has one."""
    return f"{item[:-1]}; alpha)" if item.endswith(")") else f"{item} (alpha)"


def _scanner_cells(value: str, registers: Any) -> tuple[str, str, Any]:
    """The scanner-set cell, the names cell and the availability for one mode."""
    routes = _routes()
    env = mode_environment(value)
    if env is None:
        raise ModelError(
            f"run mode {value!r} has no provisioning recipe in _MODE_PROVISIONS, so "
            "its scanner set cannot be asked of the shared reader"
        )
    try:
        availability = routes.scanners_for(env, registers)
        cell = routes.scanner_set_cell(availability)
        names = routes.scanner_names(availability)
        if _differs_by_machine(routes, env, cell, registers):
            cell = f"{cell} {host_clause(env)}"
        names_differ = _names_differ_by_machine(routes, env, names, registers)
    except routes.RouteError as error:
        raise ModelError(f"run mode {value!r}: {error}") from error
    items = [*names.builtin, *(_alpha_item(item) for item in names.alpha)]
    if not items:
        raise ModelError(f"run mode {value!r}: the reader names no scanner for it")
    listed = ", ".join(items)
    if names_differ:
        listed = f"({host_clause(env)}) {listed}"
    return cell, listed, availability


def _expect_nix_cdk(availability: Any) -> None:
    """The Nix sentence about the cdk extra holds only while the reader says so too.

    The reader says so when it gives cdk-nag as missing, with a reason that names the
    cdk extra. A row that reads available, or gives no reason, no longer says it.
    """
    routes = _routes()
    rows = [row for row in availability.rows if row.scanner == "cdk-nag"]
    if (
        len(rows) != 1
        or rows[0].status is not routes.Status.MISSING
        or "cdk extra" not in (rows[0].reason or "")
    ):
        raise ModelError(
            "run mode 'nix': the reader no longer says that cdk-nag needs the cdk "
            "extra there, so the needs cell that says it is stale; read the reader's "
            "answer again and restate the cell"
        )


def read_mode_inputs(root: Path | str, regs: Any | None = None) -> list[ModeInput]:
    """One ``ModeInput`` for each run mode, read from the code.

    The modes are the enumeration's members, and each must have declared facts and a
    provisioning recipe; one that lacks either is refused by name. The scanner cells are
    the shared reader's answers, so they follow the precommit constant and the manifests.
    """
    with _scripts_on_path():
        return _read_mode_inputs(Path(root), regs)


def _read_mode_inputs(root: Path, regs: Any | None) -> list[ModeInput]:
    from automated_security_helper.core import enums

    members = [member.value for member in enums.RunMode]
    undeclared = [value for value in members if value not in _MODE_FACTS]
    if undeclared:
        raise ModelError(
            f"the run modes {undeclared} have no declared facts in _MODE_FACTS, so "
            "the table cannot say where they run or what they need; declare them in "
            "the change that adds the mode"
        )
    stale = [value for value in _MODE_FACTS if value not in members]
    if stale:
        raise ModelError(
            f"_MODE_FACTS declares the run modes {stale}, which the enumeration no "
            "longer has; drop their facts"
        )
    texts = {}
    for value, facts in _MODE_FACTS.items():
        where = _checked(root, facts.where, f"run-modes row {value} (where it runs)")
        needs = _checked(root, facts.needs, f"run-modes row {value} (what it needs)")
        if value == "container":
            needs = [_container_needs(root, needs[0]), *needs[1:]]
        texts[value] = ("; ".join(where), "; ".join(needs))
    registers = regs if regs is not None else _registers()
    inputs = []
    for value, (where_text, needs_text) in texts.items():
        scanner_set, scanners, availability = _scanner_cells(value, registers)
        if value == "nix":
            _expect_nix_cdk(availability)
        inputs.append(
            ModeInput(
                value=value,
                where=where_text,
                needs=needs_text,
                scanner_set=scanner_set,
                scanners=scanners,
            )
        )
    return inputs


RUN_MODES_COLUMNS = (
    Column(
        key="mode",
        header="Mode",
        views=_BOTH,
        kind=NAME,
        source="The members of the run mode enumeration in the code, one row each.",
    ),
    Column(
        key="selected",
        header="Selected with",
        views=_BOTH,
        kind=VALUE,
        pattern=_SELECTED_PATTERN,
        source="The option of the scan command that chooses the mode, with its value.",
    ),
    Column(
        key="where",
        header="Where it runs",
        views=_BOTH,
        kind=VALUE,
        pattern=_TEXT,
        source=(
            "The mode's own help text in the scan command. Each sentence is checked "
            "against the file it came from every time the table is built."
        ),
    ),
    Column(
        key="needs",
        header="Needs",
        views=_BOTH,
        kind=VALUE,
        pattern=_TEXT,
        source=(
            "What the code, or the hook manifest's own comments, say the machine must "
            "provide, checked against those files every time the table is built. The "
            "container runtimes are read from the order the code tries them in."
        ),
    ),
    Column(
        key="scanner_set",
        header="Scanner set",
        views=_BOTH,
        kind=VALUE,
        pattern=_SET_PATTERN,
        source=(
            "The shared scanner-availability reader's answer for the mode, counted "
            "over the built-in scanners. The precommit set is read from the constant "
            "that holds it. When the reader's answer differs from one machine to "
            "another, the cell ends with the machine it counts and what is installed "
            "on it."
        ),
    ),
    Column(
        key="scanners",
        header="Scanners",
        views=_DOCS_ONLY,
        kind=VALUE,
        pattern=_NAMES_PATTERN,
        source=(
            "The names behind the count. A built-in scanner the mode cannot run is "
            "named with the reason, and an alpha scanner is named when the mode can "
            "run it once its module is listed. When the reader's names or reasons "
            "differ from one machine to another, the list starts with the machine it "
            "holds for and what is installed on it, in parentheses."
        ),
    ),
)

RUN_MODES_INTRO = (
    "One row for every run mode ASH has. A mode decides where a scan runs and what the "
    "machine must provide, and it decides which scanners run: the scanner set counts "
    "the built-in scanners the mode runs, and the Scanners column names them."
)

RUN_MODES_NOTES = (
    (
        "`all built-in` means every built-in scanner is available in the mode, "
        "`N of M built-in` means N of the M are, and `N (the precommit set)` is the "
        "size of the fixed set the precommit mode runs. A count that differs from one "
        "machine to another ends with the machine it counts and what is installed on "
        "it, and a list of names that differs starts with the machine it holds for, "
        "in parentheses, in the same words."
    ),
    (
        "A local scan is counted on a Linux x86-64 machine with every tool, the cdk "
        "extra, Node.js, npm and Ruby installed, which is the most a local scan can "
        "run. A container scan is counted for the default image stage, which carries "
        "every tool that is in the image at all. A Nix scan is counted for the "
        "flake's shell and leaves out cdk-nag, which runs from ASH's own environment "
        "and needs the cdk extra there."
    ),
)


def run_modes_matrix(inputs: Sequence[ModeInput]) -> Matrix:
    """The run modes matrix of ``inputs``: a row each, in the order given."""
    rows = tuple(
        Row(
            key=item.value,
            cells={
                "mode": item.value,
                "selected": f"`--mode {item.value}`",
                "where": item.where,
                "needs": item.needs,
                "scanner_set": item.scanner_set,
                "scanners": item.scanners,
            },
        )
        for item in inputs
    )
    return Matrix(
        name=MATRIX_RUN_MODES,
        title="Run modes",
        columns=RUN_MODES_COLUMNS,
        rows=rows,
        members=frozenset(item.value for item in inputs),
        intro=RUN_MODES_INTRO,
        notes=RUN_MODES_NOTES,
    )


# ---------------------------------------------------------------------------
# Nix systems
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _NixToken:
    kind: str
    text: str
    line: int
    plain: bool = True


_NIX_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_'-]*")
_NIX_NUMBER = re.compile(r"[0-9]+(?:\.[0-9]+)?")
_NIX_OPERATORS = ("==", "!=", "<=", ">=", "->", "//", "++", "&&", "||", "...")
_SYSTEM = re.compile(r"[a-z0-9_]+-[a-z0-9_]+")
_SYSTEMS_SHAPE = 'systems = [ "<cpu>-<os>" ... ];, a list of plain strings'


def _nix_string(text: str, start: int, source: str, line: int) -> tuple[int, bool, int]:
    """A ``"..."`` string at ``start``: the index after it, whether it is plain, its lines."""
    position = start + 1
    plain = True
    newlines = 0
    while position < len(text):
        char = text[position]
        if char == '"':
            return position + 1, plain, newlines
        if char == "\\":
            plain = False
            newlines += text[position + 1 : position + 2] == "\n"
            position += 2
        elif text.startswith("${", position):
            plain = False
            position, inner = _nix_interpolation(text, position + 2, source, line)
            newlines += inner
        else:
            newlines += char == "\n"
            position += 1
    raise ModelError(f"{source}: line {line}: a string that is never closed")


def _nix_indented(
    text: str, start: int, source: str, line: int
) -> tuple[int, bool, int]:
    """A ``''...''`` string at ``start``: the index after it, whether it is plain, its lines."""
    position = start + 2
    plain = True
    newlines = 0
    while position < len(text):
        if text.startswith(("'''", "''$"), position):
            plain = False
            position += 3
        elif text.startswith("''\\", position):
            plain = False
            position += 4
        elif text.startswith("${", position):
            plain = False
            position, inner = _nix_interpolation(text, position + 2, source, line)
            newlines += inner
        elif text.startswith("''", position):
            return position + 2, plain, newlines
        else:
            newlines += text[position] == "\n"
            position += 1
    raise ModelError(f"{source}: line {line}: a string that is never closed")


def _nix_interpolation(
    text: str, position: int, source: str, line: int
) -> tuple[int, int]:
    """The index after the ``}`` that closes an interpolation opened before ``position``."""
    depth = 1
    newlines = 0
    while position < len(text):
        char = text[position]
        if char == '"':
            position, _plain, inner = _nix_string(text, position, source, line)
            newlines += inner
        elif text.startswith("''", position):
            position, _plain, inner = _nix_indented(text, position, source, line)
            newlines += inner
        elif char == "#":
            end = text.find("\n", position)
            position = len(text) if end < 0 else end
        else:
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    return position + 1, newlines
            newlines += char == "\n"
            position += 1
    raise ModelError(f"{source}: line {line}: an interpolation that is never closed")


def _nix_tokens(text: str, source: str) -> list[_NixToken]:
    """The tokens of a Nix file, with comments dropped and each string read whole."""
    tokens: list[_NixToken] = []
    position = 0
    line = 1
    while position < len(text):
        char = text[position]
        if char == "\n":
            line += 1
            position += 1
        elif char.isspace():
            position += 1
        elif char == "#":
            end = text.find("\n", position)
            position = len(text) if end < 0 else end
        elif text.startswith("/*", position):
            end = text.find("*/", position + 2)
            if end < 0:
                raise ModelError(
                    f"{source}: line {line}: a comment that is never closed"
                )
            line += text.count("\n", position, end)
            position = end + 2
        elif char == '"':
            end, plain, newlines = _nix_string(text, position, source, line)
            tokens.append(
                _NixToken("string", text[position + 1 : end - 1], line, plain)
            )
            line += newlines
            position = end
        elif text.startswith("''", position):
            end, plain, newlines = _nix_indented(text, position, source, line)
            tokens.append(
                _NixToken("string", text[position + 2 : end - 2], line, plain)
            )
            line += newlines
            position = end
        else:
            word = _NIX_IDENT.match(text, position)
            number = _NIX_NUMBER.match(text, position)
            if word:
                tokens.append(_NixToken("ident", word.group(0), line))
                position = word.end()
            elif number:
                tokens.append(_NixToken("number", number.group(0), line))
                position = number.end()
            else:
                two = next(
                    (op for op in _NIX_OPERATORS if text.startswith(op, position)), None
                )
                tokens.append(_NixToken("punct", two or char, line))
                position += len(two or char)
    return tokens


def _is_punct(token: _NixToken | None, text: str) -> bool:
    return token is not None and token.kind == "punct" and token.text == text


def flake_systems(text: str, source: str = "flake.nix") -> tuple[str, ...]:
    """The systems ``text`` declares, in order, from its one ``systems = [ ... ];`` binding.

    A small lexer reads the file first, so a comment or a string that says "systems =" is
    skipped, and the interpolation of a string is read to its end. The binding must be
    one list of plain ``<cpu>-<os>`` strings closed by a semicolon. A binding to
    anything else (a function, an addition of lists, an interpolated string, a name), a
    system named twice, a list with nothing in it, and two bindings are refused by
    name, so a flake that builds its list some other way is read by a person and not
    guessed at.
    """
    tokens = _nix_tokens(text, source)
    bindings = [
        index
        for index, token in enumerate(tokens[:-1])
        if token.kind in ("ident", "string")
        and token.plain
        and token.text == "systems"
        and _is_punct(tokens[index + 1], "=")
    ]
    if not bindings:
        raise ModelError(
            f"{source}: no binding of `systems` was found, so the systems the flake "
            f"declares cannot be read; this reader knows only {_SYSTEMS_SHAPE}"
        )
    if len(bindings) > 1:
        lines = ", ".join(str(tokens[index].line) for index in bindings)
        raise ModelError(
            f"{source}: `systems` is bound more than once (lines {lines}), so which "
            "list the flake uses cannot be read"
        )
    index = bindings[0]
    where = f"{source}: line {tokens[index].line}"
    if index > 0 and _is_punct(tokens[index - 1], "."):
        raise ModelError(
            f"{where}: `systems` is bound through an attribute path, which this reader "
            f"does not know; it knows only {_SYSTEMS_SHAPE}"
        )
    start = index + 2
    opener = tokens[start] if start < len(tokens) else None
    if not _is_punct(opener, "["):
        found = repr(opener.text) if opener else "the end of the file"
        raise ModelError(
            f"{where}: `systems` is bound to {found}, not to a list written out; this "
            f"reader knows only {_SYSTEMS_SHAPE}"
        )
    systems: list[str] = []
    position = start + 1
    while position < len(tokens) and not _is_punct(tokens[position], "]"):
        token = tokens[position]
        if token.kind != "string" or not token.plain:
            raise ModelError(
                f"{where}: the systems list holds {token.text!r}, which is not a plain "
                f"string; this reader knows only {_SYSTEMS_SHAPE}"
            )
        if not _SYSTEM.fullmatch(token.text):
            raise ModelError(
                f"{where}: {token.text!r} in the systems list is not a <cpu>-<os> system"
            )
        if token.text in systems:
            raise ModelError(f"{where}: the systems list names {token.text!r} twice")
        systems.append(token.text)
        position += 1
    if position >= len(tokens):
        raise ModelError(f"{where}: the systems list is never closed")
    closer = tokens[position + 1] if position + 1 < len(tokens) else None
    if not _is_punct(closer, ";"):
        after = repr(closer.text) if closer else "the end of the file"
        raise ModelError(
            f"{where}: the systems list is followed by {after} and not by `;`, so "
            f"something is done to it before it is bound; this reader knows only "
            f"{_SYSTEMS_SHAPE}"
        )
    if not systems:
        raise ModelError(f"{where}: the systems list is empty")
    return tuple(systems)


_NIX_OS_FAMILIES = {"linux": "linux", "macos": "darwin"}
_NIX_CPUS = {"x86_64": "x86_64", "arm64": "aarch64"}
_NIX_OS_WORDS = {"linux": "Linux", "darwin": "macOS"}
_NIX_CPU_WORDS = {"x86_64": "x86-64", "aarch64": "arm64"}


def _runner_system(label: str) -> str | None:
    """The Nix system a runner label is a machine of, or None when Nix has none for it."""
    row = _ci_matrix().runner_label(label)
    family = _NIX_OS_FAMILIES.get(row.os_family)
    if family is None:
        return None
    cpu = _NIX_CPUS.get(row.architecture)
    if cpu is None:
        raise ModelError(
            f"the runner label {label!r} has the architecture {row.architecture!r}, "
            "which has no Nix system word"
        )
    return f"{cpu}-{family}"


@dataclass(frozen=True)
class NixInput:
    """One system the flake declares, and what the workflows say about testing it."""

    system: str
    tested: str


def read_nix_inputs(
    root: Path | str, workflows: Mapping[str, Mapping[str, Any]] | None = None
) -> list[NixInput]:
    """One ``NixInput`` for each system in the flake.

    A leg of the Nix validator on a runner whose system the flake does not declare, or
    on a runner Nix has no system for, is refused naming the label: the table would
    otherwise tell a reader a system is tested that it never declared.
    """
    base = Path(root)
    systems = flake_systems(_read_text(base, FLAKE, "the flake"), FLAKE)
    found = read_workflows(base) if workflows is None else workflows
    by_system: dict[str, list[Observation]] = {system: [] for system in systems}
    for item in nix_observations(found):
        system = _runner_system(item.label)
        if system is None:
            raise ModelError(
                f"{item.workflow}: a leg of the Nix validator runs on {item.label}, "
                "which has no Nix system, so no row of the table can carry it"
            )
        if system not in by_system:
            raise ModelError(
                f"{item.workflow}: a leg of the Nix validator runs on {item.label}, a "
                f"{system} machine, and {FLAKE} does not declare {system}"
            )
        by_system[system].append(item)
    return [
        NixInput(system=system, tested=evidence_phrase(seen) or UNTESTED)
        for system, seen in by_system.items()
    ]


NIX_COLUMNS = (
    Column(
        key="system",
        header="System",
        views=_BOTH,
        kind=NAME,
        source=(
            "The systems list of the flake, read by a parser that refuses any form of "
            "it that it does not know. The name writes the system with hyphens."
        ),
    ),
    Column(
        key="nix_system",
        header="Nix system",
        views=_BOTH,
        kind=VALUE,
        pattern=r"`[a-z0-9_]+-[a-z0-9_]+`",
        source="The system as the flake spells it.",
    ),
    Column(
        key="os",
        header="Operating system",
        views=_BOTH,
        kind=VALUE,
        pattern=r"[A-Za-z][A-Za-z0-9-]*",
        source="The operating system the system word names.",
    ),
    Column(
        key="cpu",
        header="CPU",
        views=_BOTH,
        kind=VALUE,
        pattern=r"[A-Za-z0-9][A-Za-z0-9-]*",
        source="The CPU architecture the system word names.",
    ),
    Column(
        key="tested",
        header="Tested in CI",
        views=_DOCS_ONLY,
        kind=STATE,
        source=(
            "The workflow jobs that run the Nix method, read through the workflow "
            "reader: the runner labels of the legs whose machine is this system, the "
            "events that start the job and the workflow."
        ),
    ),
    Column(
        key="ci",
        header="Tested in CI",
        views=_README_ONLY,
        kind=STATE,
        source="Yes when a workflow job runs the Nix method on this system.",
    ),
)

NIX_INTRO = (
    "One row for every system the flake declares. A row is tested when a workflow job "
    "runs the Nix method on a runner of that system, and a system with no such job is "
    "declared and not tested."
)


def _nix_words(system: str) -> tuple[str, str]:
    cpu, _, family = system.partition("-")
    return (
        _NIX_CPU_WORDS.get(cpu, cpu.replace("_", "-")),
        _NIX_OS_WORDS.get(family, family),
    )


def nix_matrix(inputs: Sequence[NixInput]) -> Matrix:
    """The Nix systems matrix of ``inputs``: a row each, in the order given."""
    rows = []
    for item in inputs:
        key = item.system.replace("_", "-")
        cpu, family = _nix_words(item.system)
        rows.append(
            Row(
                key=key,
                cells={
                    "system": key,
                    "nix_system": f"`{item.system}`",
                    "os": family,
                    "cpu": cpu,
                    "tested": item.tested,
                    "ci": _ci_cell(item.tested),
                },
            )
        )
    return Matrix(
        name=MATRIX_NIX,
        title="Nix systems",
        columns=NIX_COLUMNS,
        rows=tuple(rows),
        members=frozenset(row.key for row in rows),
        intro=NIX_INTRO,
        notes=(
            f"{NIX_WINDOWS_FACT.text[0].upper()}{NIX_WINDOWS_FACT.text[1:]}.",
            *_state_notes(MATRIX_NIX, rows, NIX_COLUMNS),
        ),
    )


# ---------------------------------------------------------------------------
# Wrappers and shells
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WrapperInput:
    """What the wrappers matrix says about one way to start a scan from a shell."""

    key: str
    entry: str
    shell: str
    limit: str
    tested: str


def shebang_of(root: Path | str, rel: str) -> str:
    """The first line of ``rel``, without its line end: the shell a script names."""
    try:
        with (Path(root) / rel).open(encoding="utf-8") as handle:
            return handle.readline().rstrip("\r\n")
    except (OSError, UnicodeDecodeError) as error:
        raise ModelError(f"{rel} cannot be read ({type(error).__name__})") from error


def read_wrapper_inputs(
    root: Path | str, workflows: Mapping[str, Mapping[str, Any]] | None = None
) -> list[WrapperInput]:
    """One ``WrapperInput`` for each declared wrapper, read from the scripts and the CI.

    The shell of a script is its first line, and a first line other than the declared
    one is refused naming the row. Each limit is a cited fact, so a reworded PowerShell
    threshold fails naming its row and the helper. The evidence is the legs of the scan
    job whose method runs the wrapper.
    """
    base = Path(root)
    found = read_workflows(base) if workflows is None else workflows
    observed = scan_observations(found)
    inputs = []
    for wrapper in _WRAPPERS:
        where = f"wrappers-and-shells row {wrapper.key}"
        if wrapper.script is not None:
            line = shebang_of(base, wrapper.script)
            if line != wrapper.shebang:
                raise ModelError(
                    f"{where}: {wrapper.script} starts with {line!r}, and the row says "
                    f"it is a {wrapper.shell} script that starts with "
                    f"{wrapper.shebang!r}; read the file, then change the row or its "
                    "shell"
                )
        limits = _checked(base, wrapper.limit, f"{where} (limit)")
        _checked(base, wrapper.binding, f"{where} (scan method)")
        seen = observed.get(wrapper.method, []) if wrapper.method else []
        inputs.append(
            WrapperInput(
                key=wrapper.key,
                entry=wrapper.entry,
                shell=wrapper.shell,
                limit=", ".join(limits) if limits else "not declared",
                tested=evidence_phrase(seen) or UNTESTED,
            )
        )
    return inputs


WRAPPER_COLUMNS = (
    Column(
        key="wrapper",
        header="Wrapper",
        views=_BOTH,
        kind=NAME,
        source=(
            "The scripts the repository ships to start a scan from a shell, with the "
            "PowerShell helper once for each branch that behaves differently."
        ),
    ),
    Column(
        key="entry",
        header="Entry point",
        views=_BOTH,
        kind=VALUE,
        pattern=_TEXT,
        source="How the script is called.",
    ),
    Column(
        key="shell",
        header="Shell",
        views=_BOTH,
        kind=VALUE,
        pattern=_TEXT,
        source=(
            "The first line of a shell script, which names the shell, and the "
            "PowerShell versions the helper's own checks tell apart."
        ),
    ),
    Column(
        key="limit",
        header="Limit",
        views=_BOTH,
        kind=VALUE,
        pattern=_TEXT,
        source=(
            "What the script says about where it does not work as it does elsewhere, "
            "each sentence checked against the file it came from every time the table "
            "is built. A script that states none says so."
        ),
    ),
    Column(
        key="tested",
        header="Tested in CI",
        views=_DOCS_ONLY,
        kind=STATE,
        source=(
            "The legs of the scan job whose method runs the script, read through the "
            "workflow reader: the runner labels, the events that start the job and "
            "the workflow."
        ),
    ),
    Column(
        key="ci",
        header="Tested in CI",
        views=_README_ONLY,
        kind=STATE,
        source="Yes when a scan job runs the script.",
    ),
)

WRAPPER_INTRO = (
    "One row for every way the repository starts a scan from a shell: the entry script, "
    "its POSIX shell helper, and the PowerShell helper, whose PowerShell 7.3 and later, "
    "PowerShell 7.0 to 7.2 and Windows PowerShell 5.1 branches differ. A row is tested "
    "when a scan job runs it."
)


def wrappers_matrix(inputs: Sequence[WrapperInput]) -> Matrix:
    """The wrappers and shells matrix of ``inputs``: a row each, in the order given."""
    rows = tuple(
        Row(
            key=item.key,
            cells={
                "wrapper": item.key,
                "entry": item.entry,
                "shell": item.shell,
                "limit": item.limit,
                "tested": item.tested,
                "ci": _ci_cell(item.tested),
            },
        )
        for item in inputs
    )
    return Matrix(
        name=MATRIX_WRAPPERS,
        title="Wrappers and shells",
        columns=WRAPPER_COLUMNS,
        rows=rows,
        members=frozenset(item.key for item in inputs),
        intro=WRAPPER_INTRO,
        notes=_state_notes(MATRIX_WRAPPERS, rows, WRAPPER_COLUMNS),
    )


# ---------------------------------------------------------------------------
# Sandbox backends
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BackendInput:
    """What the sandbox matrix says about one backend, read once from the code."""

    name: str
    platforms: tuple[str, ...]
    architectures: tuple[str, ...]
    needs: str
    auto: tuple[str, ...]


def _assigned_value(node: ast.stmt, name: str) -> ast.expr | None:
    """The value a top-level statement assigns to ``name``, or None."""
    if isinstance(node, ast.Assign):
        if any(
            isinstance(target, ast.Name) and target.id == name
            for target in node.targets
        ):
            return node.value
    elif (
        isinstance(node, ast.AnnAssign)
        and isinstance(node.target, ast.Name)
        and node.target.id == name
    ):
        return node.value
    return None


def _literal_assignment(path: Path, name: str) -> Any:
    """The literal ``name`` is assigned at the top level of ``path``, read without importing it."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), str(path))
    except (OSError, SyntaxError, UnicodeDecodeError, ValueError) as error:
        raise ModelError(
            f"{path.name} cannot be read as Python ({type(error).__name__}), so "
            f"{name} cannot be read from it"
        ) from error
    values = [
        value
        for node in tree.body
        if (value := _assigned_value(node, name)) is not None
    ]
    if not values:
        raise ModelError(f"{path.name} has no top-level assignment of {name}")
    if len(values) > 1:
        raise ModelError(f"{path.name} assigns {name} more than once")
    try:
        return ast.literal_eval(values[0])
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError) as error:
        raise ModelError(
            f"{path.name}: {name} is not a literal, so it cannot be read without "
            "importing the module, which does work at import"
        ) from error


def read_seccomp_arches(path: Path | str) -> dict[str, tuple[Any, ...]]:
    """The architectures table of the Landlock wrapper, read without importing it.

    The wrapper loads the C library when it is imported, so the table is read from the
    source as a literal. A table that is not one, or whose entries do not start with the
    audit architecture, is refused.
    """
    value = _literal_assignment(Path(path), "ARCHES")
    if not isinstance(value, dict) or not value:
        raise ModelError(f"{Path(path).name}: ARCHES is not a table of architectures")
    for key, entry in value.items():
        if (
            not isinstance(key, str)
            or not isinstance(entry, tuple)
            or not entry
            or not isinstance(entry[0], int)
        ):
            raise ModelError(
                f"{Path(path).name}: the ARCHES entry {key!r} is not a tuple that starts "
                "with the audit architecture"
            )
    return value


def sandbox_architectures(mapping: Mapping[str, Sequence[Any]]) -> tuple[str, ...]:
    """The architecture words of the socket filter's table, one for each audit architecture.

    A name that shares its audit architecture with an earlier one (``arm64`` with
    ``aarch64``) is the same architecture and is not listed twice.
    """
    seen: dict[Any, None] = {}
    words: list[str] = []
    for name, entry in mapping.items():
        if entry[0] in seen:
            continue
        seen[entry[0]] = None
        words.append(_ARCH_WORDS.get(name, name.replace("_", "-")))
    return tuple(dict.fromkeys(words))


def read_backend_inputs(root: Path | str | None = None) -> list[BackendInput]:
    """One ``BackendInput`` for each sandbox mode beyond off and auto, read from the code.

    The modes are the enumeration's members. A mode with no backend, a backend no mode
    names, and a backend with no declared requirement are each refused by name.
    """
    base = Path(root) if root is not None else _REPO_ROOT
    with _scripts_on_path():
        return _read_backend_inputs(base)


def _read_backend_inputs(root: Path) -> list[BackendInput]:
    from automated_security_helper.core import enums
    from automated_security_helper.utils.sandbox import backends

    modes = [m.value for m in enums.SandboxMode if m.value not in _SANDBOX_OFF]
    tables = backends.BACKENDS
    missing = [value for value in modes if value not in tables]
    if missing:
        raise ModelError(
            f"the sandbox modes {missing} have no backend in BACKENDS, so the table "
            "cannot say where they run"
        )
    extra = [name for name in tables if name not in modes]
    if extra:
        raise ModelError(
            f"BACKENDS holds {extra}, which no sandbox mode selects; a row would be "
            "published for a backend nobody can name"
        )
    undeclared = [name for name in modes if name not in _BACKEND_FACTS]
    if undeclared:
        raise ModelError(
            f"the sandbox backends {undeclared} have no declared requirement in "
            "_BACKEND_FACTS; declare what each needs in the change that adds it"
        )
    for label, declared in (
        ("_BACKEND_FACTS", _BACKEND_FACTS),
        ("_BACKEND_BINDINGS", _BACKEND_BINDINGS),
        ("_SOCKET_FILTER_BACKENDS", _SOCKET_FILTER_BACKENDS),
        ("_NO_SOCKET_FILTER_BACKENDS", _NO_SOCKET_FILTER_BACKENDS),
    ):
        stale = sorted(name for name in declared if name not in modes)
        if stale:
            raise ModelError(
                f"{label} declares the sandbox backends {stale}, which no sandbox "
                "mode selects any more; drop their entries"
            )
    unclassified = [
        name
        for name in modes
        if "linux" in tables[name].platforms
        and name not in _SOCKET_FILTER_BACKENDS | _NO_SOCKET_FILTER_BACKENDS
    ]
    if unclassified:
        raise ModelError(
            f"the Linux sandbox backends {unclassified} are in neither "
            "_SOCKET_FILTER_BACKENDS nor _NO_SOCKET_FILTER_BACKENDS, so the table "
            "cannot say whether the architectures of the socket filter apply to "
            "them; classify each in the change that adds it"
        )
    for name, order in backends.AUTO_ORDER.items():
        unknown = [member for member in order if member not in tables]
        if unknown:
            raise ModelError(
                f"AUTO_ORDER for {name} names {unknown}, which BACKENDS does not hold"
            )
    arch_facts = _checked(root, _ARCH_FACTS, "sandbox-backends (architectures)")
    arches = sandbox_architectures(read_seccomp_arches(root / LANDLOCK_PY))
    inputs = []
    for name in modes:
        where = f"sandbox-backends row {name}"
        texts = _checked(root, _BACKEND_FACTS[name], f"{where} (needs)")
        _checked(root, _BACKEND_BINDINGS.get(name, ()), f"{where} (source)")
        if name == "landlock":
            needs = (
                f"Landlock ABI {backends.MIN_LANDLOCK_ABI} or newer ({texts[0]}), "
                f"{_join(texts[1:])}"
            )
        else:
            needs = " and ".join(texts)
        platforms = tuple(tables[name].platforms)
        order = {
            platform: places
            for platform, places in backends.AUTO_ORDER.items()
            if name in places
        }
        inputs.append(
            BackendInput(
                name=name,
                platforms=platforms,
                architectures=(
                    arches if name in _SOCKET_FILTER_BACKENDS and arch_facts else ()
                ),
                needs=needs,
                auto=tuple(
                    f"{places.index(name) + 1} of {len(places)} on "
                    f"{_PLATFORM_WORDS.get(platform, platform)}"
                    for platform, places in order.items()
                ),
            )
        )
    return inputs


SANDBOX_COLUMNS = (
    Column(
        key="backend",
        header="Backend",
        views=_BOTH,
        kind=NAME,
        source=(
            "The sandbox modes in the code beyond off and auto, each with the backend "
            "that implements it."
        ),
    ),
    Column(
        key="platform",
        header="Platform",
        views=_BOTH,
        kind=VALUE,
        pattern=_PLATFORM_PATTERN,
        source="The platforms the backend's class declares.",
    ),
    Column(
        key="architecture",
        header="Architecture",
        views=_BOTH,
        kind=VALUE,
        pattern=_ARCH_PATTERN,
        source=(
            "The CPU architectures the socket filter of the Linux backends supports, "
            "from its table in the code. A backend that does not use the filter "
            "declares none."
        ),
    ),
    Column(
        key="needs",
        header="Needs",
        views=_BOTH,
        kind=VALUE,
        pattern=_TEXT,
        source=(
            "What the backend's own availability check asks for, each sentence checked "
            "against the file it came from every time the table is built. The Landlock "
            "ABI is read from the constant that holds it."
        ),
    ),
    Column(
        key="auto",
        header="Auto mode position",
        views=_BOTH,
        kind=VALUE,
        pattern=_AUTO_PATTERN,
        source=(
            "The backend's place in the order the auto mode tries on each platform, "
            "from the code. A backend the auto mode never tries says so."
        ),
    ),
)

SANDBOX_INTRO = (
    "One row for every sandbox backend beyond off and auto: the platforms it runs on, "
    "the CPU architectures its socket filter supports, what it needs, and where the "
    "auto mode tries it."
)


def sandbox_matrix(inputs: Sequence[BackendInput]) -> Matrix:
    """The sandbox backends matrix of ``inputs``: a row each, in the order given."""
    rows = []
    for item in inputs:
        unknown = [p for p in item.platforms if p not in _PLATFORM_WORDS]
        if unknown:
            raise ModelError(
                f"sandbox backend {item.name!r} names the platform {unknown[0]!r}, "
                f"which the table has no word for ({sorted(_PLATFORM_WORDS)})"
            )
        rows.append(
            Row(
                key=item.name,
                cells={
                    "backend": item.name,
                    "platform": " and ".join(
                        _PLATFORM_WORDS[p] for p in item.platforms
                    ),
                    "architecture": " and ".join(item.architectures) or "not declared",
                    "needs": item.needs,
                    "auto": " and ".join(item.auto) or "not tried by auto",
                },
            )
        )
    covered = {platform for item in inputs for platform in item.platforms}
    without = [w for p, w in _PLATFORM_WORDS.items() if p not in covered]
    notes = [
        (
            "The Linux backends run one socket filter, whose table lists the "
            "architectures shown, and a machine outside the table is refused. A "
            "backend that does not run the filter declares none."
        )
    ]
    if without:
        verb = "is" if len(without) == 1 else "are"
        notes.append(
            f"{_join(without)} {verb} listed by no backend, so a scan there has no "
            "sandbox backend to use."
        )
    return Matrix(
        name=MATRIX_SANDBOX,
        title="Sandbox backends",
        columns=SANDBOX_COLUMNS,
        rows=tuple(rows),
        members=frozenset(item.name for item in inputs),
        intro=SANDBOX_INTRO,
        notes=tuple(notes),
    )


# ---------------------------------------------------------------------------
# Pre-commit hooks
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HookInput:
    """What the hooks matrix says about one hook of the manifest, read once."""

    id: str
    mode: str
    language: str
    extras: tuple[str, ...]
    needs: str
    scanner_set: str
    scanners: str
    tested: str


_RUN_HOOK = re.compile(r"^[ \t]*run_hook[ \t]+([a-z0-9][a-z0-9-]*)", re.MULTILINE)
_MODE_OPTION = re.compile(r"--mode(?:=|[ \t]+)([A-Za-z0-9_-]+)")
_HOOK_ID = re.compile(r"[a-z0-9][a-z0-9-]*")


def _hook_entries(data: object) -> list[dict[str, Any]]:
    if not isinstance(data, list) or not data:
        raise ModelError(f"{HOOKS} is not a list of hooks")
    hooks: list[dict[str, Any]] = []
    seen: set[str] = set()
    for number, entry in enumerate(data, start=1):
        if not isinstance(entry, dict):
            raise ModelError(f"{HOOKS}: hook {number} is not a mapping")
        hook_id = entry.get("id")
        if not isinstance(hook_id, str) or not _HOOK_ID.fullmatch(hook_id):
            raise ModelError(f"{HOOKS}: hook {number} has no usable id ({hook_id!r})")
        if hook_id in seen:
            raise ModelError(f"{HOOKS}: the hook id {hook_id!r} is given twice")
        seen.add(hook_id)
        for key in ("entry", "language"):
            if not isinstance(entry.get(key), str) or not entry[key]:
                raise ModelError(f"{HOOKS}: the hook {hook_id!r} has no {key}")
        extras = entry.get("additional_dependencies", [])
        if not isinstance(extras, list) or not all(
            isinstance(item, str) and item for item in extras
        ):
            raise ModelError(
                f"{HOOKS}: the hook {hook_id!r} has additional_dependencies that are "
                "not a list of names"
            )
        hooks.append(entry)
    return hooks


def _hook_mode(hook: Mapping[str, Any], modes: set[str]) -> str:
    found = _MODE_OPTION.findall(hook["entry"])
    if len(found) != 1:
        raise ModelError(
            f"{HOOKS}: the hook {hook['id']!r} names its run mode {len(found)} times in "
            f"its entry {hook['entry']!r}; the table reads exactly one --mode option"
        )
    if found[0] not in modes:
        raise ModelError(
            f"{HOOKS}: the hook {hook['id']!r} selects the mode {found[0]!r}, which the "
            f"run mode enumeration does not have ({sorted(modes)})"
        )
    return found[0]


def _check_hook_totality(
    hook_ids: Sequence[str], script: str, hooks: Mapping[str, Mapping[str, Any]]
) -> None:
    """Every hook is run by the check or is the declared twin of one that is."""
    ran = set(_RUN_HOOK.findall(script))
    for hook_id in hook_ids:
        check = _HOOK_CHECKS.get(hook_id)
        if check is None:
            how = "runs it" if hook_id in ran else "does not run it"
            raise ModelError(
                f"{HOOKS}: the hook {hook_id!r} has no declared check in _HOOK_CHECKS, "
                f"and {PRE_COMMIT_SH} {how}; declare how the check treats it, or have "
                "the check run it"
            )
        if check.kind in ("real", "stub") and hook_id not in ran:
            raise ModelError(
                f"the hook {hook_id!r} is declared as run by {PRE_COMMIT_SH}, which has "
                "no run_hook line for it, so no check runs it any more"
            )
        if check.kind == "twin":
            if hook_id in ran:
                raise ModelError(
                    f"the hook {hook_id!r} is declared a twin, but {PRE_COMMIT_SH} runs "
                    "it, so it is not one"
                )
            _check_twin(hook_id, check, hooks, ran)
    unknown = sorted(ran - set(hook_ids))
    if unknown:
        raise ModelError(
            f"{PRE_COMMIT_SH} runs {unknown}, which {HOOKS} does not define"
        )
    stale = sorted(set(_HOOK_CHECKS) - set(hook_ids))
    if stale:
        raise ModelError(
            f"_HOOK_CHECKS declares {stale}, which {HOOKS} no longer defines"
        )


#: The keys of a hook that its twin may differ in: the id a configuration names and the
#: words a person reads. Every other key changes what pre-commit runs, or when it does.
_TWIN_FREE_KEYS = frozenset({"id", "name", "description"})


def _check_twin(
    hook_id: str,
    check: _HookCheck,
    hooks: Mapping[str, Mapping[str, Any]],
    ran: set[str],
) -> None:
    original = hooks.get(check.twin_of or "")
    if original is None:
        raise ModelError(
            f"the hook {hook_id!r} is declared the twin of {check.twin_of!r}, which "
            f"{HOOKS} does not define"
        )
    if check.twin_of not in ran:
        raise ModelError(
            f"the hook {hook_id!r} is declared the twin of {check.twin_of!r}, but "
            f"{PRE_COMMIT_SH} does not run {check.twin_of!r}, so the check runs "
            "neither of them"
        )
    twin = hooks[hook_id]
    for key in sorted((set(twin) | set(original)) - _TWIN_FREE_KEYS):
        if twin.get(key) != original.get(key):
            raise ModelError(
                f"the hook {hook_id!r} is declared the twin of {check.twin_of!r}, but "
                f"their {key} differ in {HOOKS}, so the check that runs only "
                f"{check.twin_of!r} says nothing about it"
            )


def read_hook_inputs(
    root: Path | str,
    workflows: Mapping[str, Mapping[str, Any]] | None = None,
    regs: Any | None = None,
) -> list[HookInput]:
    """One ``HookInput`` for each hook of the manifest, read from the manifest and the CI.

    The manifest is read by the strict YAML reader. Each hook's mode is the one
    ``--mode`` option of its entry and must be a run mode. Every hook must be run by the
    check or be a declared twin of one that is, and a hook that is neither is refused by
    name. The scanner cells are the shared reader's answers for the hook's mode.
    """
    with _scripts_on_path():
        return _read_hook_inputs(Path(root), workflows, regs)


def _read_hook_inputs(
    root: Path, workflows: Mapping[str, Mapping[str, Any]] | None, regs: Any | None
) -> list[HookInput]:
    from automated_security_helper.core import enums

    strict = importlib.import_module("_strict_yaml")
    try:
        data = strict.load(
            _read_text(root, HOOKS, "the hook manifest"), HOOKS, "the hook manifest"
        )
    except strict.StrictYamlError as error:
        raise ModelError(str(error)) from error
    entries = _hook_entries(data)
    modes = {member.value for member in enums.RunMode}
    chosen = {hook["id"]: _hook_mode(hook, modes) for hook in entries}
    by_id = {hook["id"]: hook for hook in entries}
    script = _read_text(root, PRE_COMMIT_SH, "the pre-commit check")
    _check_hook_totality(list(by_id), script, by_id)
    _checked(root, _HOOK_RUN_GUARD, "pre-commit-hooks (the run-hooks input)")
    needs_by_mode = {}
    for mode in sorted(set(chosen.values())):
        group = _HOOK_NEEDS.get(mode)
        if group is None:
            raise ModelError(
                f"a hook of {HOOKS} runs in the mode {mode!r}, and _HOOK_NEEDS declares "
                "nothing the host must provide for it"
            )
        texts = _checked(root, group, f"pre-commit-hooks (needs in mode {mode})")
        if mode == "container":
            texts = [_container_needs(root, texts[0]), *texts[1:]]
        needs_by_mode[mode] = "; ".join(texts)
    for hook_id, check in _HOOK_CHECKS.items():
        _checked(root, check.facts, f"pre-commit-hooks row {hook_id} (the check)")
    found = read_workflows(root) if workflows is None else workflows
    real = hook_observations(found)
    registers = regs if regs is not None else _registers()
    cells = {mode: _scanner_cells(mode, registers) for mode in needs_by_mode}
    ci = _ci_matrix()
    stub = [item for item in real if ci.runner_label(item.label).os_family != "windows"]
    inputs = []
    for hook_id, hook in by_id.items():
        kind = _HOOK_CHECKS[hook_id].kind
        if kind == "real":
            tested = evidence_phrase(real) or UNTESTED
        elif kind == "stub":
            tested = STUB_TESTED if stub else UNTESTED
        else:
            tested = UNTESTED
        mode = chosen[hook_id]
        scanner_set, scanners, _availability = cells[mode]
        inputs.append(
            HookInput(
                id=hook_id,
                mode=mode,
                language=hook["language"],
                extras=tuple(hook.get("additional_dependencies", [])),
                needs=needs_by_mode[mode],
                scanner_set=scanner_set,
                scanners=scanners,
                tested=tested,
            )
        )
    return inputs


HOOK_COLUMNS = (
    Column(
        key="hook",
        header="Hook",
        views=_BOTH,
        kind=NAME,
        source="The id of each hook in the repository's hook manifest.",
    ),
    Column(
        key="mode",
        header="Mode",
        views=_BOTH,
        kind=VALUE,
        pattern=_SELECTED_PATTERN,
        source="The one mode option in the hook's entry, which must be a run mode.",
    ),
    Column(
        key="language",
        header="Language",
        views=_DOCS_ONLY,
        kind=VALUE,
        pattern=r"[a-z][a-z0-9_-]*",
        source="The hook's language in the manifest.",
    ),
    Column(
        key="extras",
        header="Extra dependencies",
        views=_DOCS_ONLY,
        kind=VALUE,
        pattern=_EXTRAS_PATTERN,
        source="The additional dependencies the manifest gives the hook's environment.",
    ),
    Column(
        key="needs",
        header="Needs",
        views=_BOTH,
        kind=VALUE,
        pattern=_TEXT,
        source=(
            "What the host must provide that the hook's environment cannot, from the "
            "manifest's own comments, checked against them every time the table is "
            "built. The container runtimes are read from the order the code tries them "
            "in."
        ),
    ),
    Column(
        key="scanner_set",
        header="Scanner set",
        views=_BOTH,
        kind=VALUE,
        pattern=_SET_PATTERN,
        source=(
            "The shared scanner-availability reader's answer for the hook's mode, "
            "counted over the built-in scanners."
        ),
    ),
    Column(
        key="scanners",
        header="Scanners",
        views=_DOCS_ONLY,
        kind=VALUE,
        pattern=_NAMES_PATTERN,
        source=(
            "The names behind the count, with the reason for a built-in scanner the "
            "mode cannot run."
        ),
    ),
    Column(
        key="tested",
        header="Tested in CI",
        views=_DOCS_ONLY,
        kind=STATE,
        source=(
            "How the repository's own check treats the hook, and the legs that run it "
            "for real, read through the workflow reader. A hook the check does not run "
            "is the declared twin of one it does."
        ),
    ),
    Column(
        key="ci",
        header="Tested in CI",
        views=_README_ONLY,
        kind=STATE,
        source="Yes when a workflow job runs the hook for real.",
    ),
)

HOOK_INTRO = (
    "One row for every hook the hook manifest defines: the run mode its entry selects, "
    "what the host must provide, and whether the repository's own check runs it. A hook "
    "the check does not run is the declared twin of one it does."
)


def hooks_matrix(inputs: Sequence[HookInput]) -> Matrix:
    """The pre-commit hooks matrix of ``inputs``: a row each, in the order given."""
    rows = tuple(
        Row(
            key=item.id,
            cells={
                "hook": item.id,
                "mode": f"`--mode {item.mode}`",
                "language": item.language,
                "extras": ", ".join(f"`{extra}`" for extra in item.extras) or "none",
                "needs": item.needs,
                "scanner_set": item.scanner_set,
                "scanners": item.scanners,
                "tested": item.tested,
                "ci": _ci_cell(item.tested),
            },
        )
        for item in inputs
    )
    return Matrix(
        name=MATRIX_HOOKS,
        title="Pre-commit hooks",
        columns=HOOK_COLUMNS,
        rows=rows,
        members=frozenset(item.id for item in inputs),
        intro=HOOK_INTRO,
        notes=_state_notes(MATRIX_HOOKS, rows, HOOK_COLUMNS),
    )


# ---------------------------------------------------------------------------
# The state phrases the tables use, each explained once
# ---------------------------------------------------------------------------

_STATE_NOTES = {
    "tested on <runner label>": (
        "a workflow job runs it. The cell names each runner label, the events that "
        "start the job and the workflow. A label that ends in -latest names whichever "
        "image GitHub currently maps it to, and a push or a pull request marked "
        "path-filtered starts the job only when the change touches a file the "
        "workflow's path filter admits. "
        "A closing `with Python` names the interpreter versions of the legs."
    ),
    UNTESTED: "the code or the file declares it, and no workflow job runs it.",
    "yes": "a workflow job runs it; the reference page names the workflow and the runner.",
    STUB_TESTED: (
        "the check runs the hook against a stand-in container runtime that records the "
        "build and run commands it is sent, and passes when the hook asked it to build "
        "the image and then run it. No image is built, and the check does not run on "
        "Windows."
    ),
}


def _phrase(cell: str) -> str:
    return "tested on <runner label>" if cell.startswith(TESTED_ON) else cell


def _state_notes(
    name: str, rows: Sequence[Row], columns: Sequence[Column]
) -> tuple[str, ...]:
    """One sentence for each state phrase the rows use; a phrase with none is refused."""
    keys = [column.key for column in columns if column.kind == STATE]
    used = {_phrase(row.cells[key]) for row in rows for key in keys}
    unexplained = sorted(used - set(_STATE_NOTES))
    if unexplained:
        raise ModelError(
            f"the {name} matrix uses {unexplained}, which _STATE_NOTES does not "
            "explain; add a sentence for each"
        )
    return tuple(
        f"`{phrase}`: {note}" for phrase, note in _STATE_NOTES.items() if phrase in used
    )


# ---------------------------------------------------------------------------
# The second sources and the collector
# ---------------------------------------------------------------------------

_DESTINATIONS = "_matrix_destinations.py"


def _rendered_matrices(directory: Path | str | None) -> frozenset[str]:
    """The matrices some page of the registry renders as a section, read as data."""
    path = Path(directory if directory is not None else _SCRIPTS) / _DESTINATIONS
    pages = _literal_assignment(path, "PAGES")
    if not isinstance(pages, (list, tuple)):
        raise ModelError(f"{path.name}: PAGES is not a tuple of entries")
    names: set[str] = set()
    for page in pages:
        sections = page.get("sections") if isinstance(page, dict) else None
        if not isinstance(sections, (list, tuple)):
            raise ModelError(f"{path.name}: a PAGES entry has no sections")
        names.update(name for name in sections if isinstance(name, str))
    return frozenset(names)


def _mode_names() -> dict[str, str]:
    from automated_security_helper.core import enums

    return {member.value: f"RunMode.{member.name}" for member in enums.RunMode}


def _backend_names() -> dict[str, str]:
    from automated_security_helper.core import enums

    return {
        member.value: f"SandboxMode.{member.name}"
        for member in enums.SandboxMode
        if member.value not in _SANDBOX_OFF
    }


def _hook_names() -> dict[str, str]:
    """The hook ids by a scan of the manifest's lines, which does not parse it."""
    text = _read_text(_REPO_ROOT, HOOKS, "the hook manifest")
    return dict.fromkeys(re.findall(r"^- id: (\S+)", text, re.MULTILINE), HOOKS)


class ModesCollector:
    """The collector the generator finds in this module."""

    name = "modes"

    def __init__(self, registry_directory: Path | str | None = None) -> None:
        self._registry_directory = registry_directory

    def collect(self, context: CollectContext) -> Sequence[Matrix]:
        root = Path(context.docs_root)
        workflows = read_workflows(root)
        with _scripts_on_path():
            registers = _registers()
        mode_inputs = read_mode_inputs(root, registers)
        # The Windows sentence of the Nix note is checked here, not where the flake's
        # systems are read: it rests on a comment of the real flake, which a test that
        # reads a flake of its own does not carry.
        check_cited(root, NIX_WINDOWS_FACT, "nix-systems note (Windows)")
        return [
            run_modes_matrix(mode_inputs),
            nix_matrix(read_nix_inputs(root, workflows)),
            wrappers_matrix(read_wrapper_inputs(root, workflows)),
            sandbox_matrix(read_backend_inputs(root)),
            hooks_matrix(read_hook_inputs(root, workflows, registers)),
        ]

    def all_second_sources(self) -> list[SecondSource]:
        """The inventories of the three families whose members another place lists."""
        return [
            SecondSource(
                label="Run modes support matrix",
                matrix=MATRIX_RUN_MODES,
                header_cell=RUN_MODES_COLUMNS[0].header,
                names=_mode_names,
            ),
            SecondSource(
                label="Sandbox backends support matrix",
                matrix=MATRIX_SANDBOX,
                header_cell=SANDBOX_COLUMNS[0].header,
                names=_backend_names,
            ),
            SecondSource(
                label="Pre-commit hooks support matrix",
                matrix=MATRIX_HOOKS,
                header_cell=HOOK_COLUMNS[0].header,
                names=_hook_names,
            ),
        ]

    def second_sources(self) -> list[SecondSource]:
        """The sources whose matrix a page of the registry renders.

        The freshness gate fails a source whose matrix no page renders, so a family
        that no page of the registry holds yet offers none, and offers its source as
        soon as a page lists the family as a section.
        """
        rendered = _rendered_matrices(self._registry_directory)
        return [
            source for source in self.all_second_sources() if source.matrix in rendered
        ]


COLLECTOR = ModesCollector()
