# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""The environments matrices: platforms, Python versions, install channels, extras and
ASH version upgrades.

One collector (``COLLECTOR``) returns five matrices for the support-matrix generator.
Each says what ASH supports in one respect and, in columns of their own, what CI runs
there. Declared status and CI evidence never share a column, so a platform that is
declared and never tested reads as exactly that.

What each cell is read from
---------------------------
* Declared cells that no code states are declared here, once, word for word from the
  install page: ``PLATFORM_ROWS`` (its requirements list), ``CHANNELS`` (its table of
  methods) and ``EXTRA_PURPOSES`` (what each extra is needed for). A unit test holds
  each to the page, and a totality check holds each to what it describes: an install
  method a workflow validates that no channel row names, an extra in ``pyproject.toml``
  with no purpose row (or a purpose row for an extra it does not have), an interpreter
  version that ``requires-python`` does not admit. Each is refused, never repaired.
* Python versions: the minors ``requires-python`` admits (read by the platform wheels
  checker, which refuses a shape it does not enumerate), the classifiers, the Python of
  the Homebrew formula and of the Dockerfile's base image, and the pinned interpreter
  request of each scanner's runtime compatibility facet.
* CI evidence is read only through ``scripts/_ci_matrix.py``: the legs of the unit,
  integration, end-to-end and install jobs of ``ash-unified-ci.yml`` and of the
  validate job of ``ash-install-methods.yml``, on each event, with the runner each leg
  runs on and the install methods whose validator steps run in it (step conditions
  evaluated, the unified bundle leg included). Each cell names its workflow, so the
  evidence of a path-filtered workflow reads as such. A runner label the reader does not
  list fails through the reader.
* Extras: the extras of ``pyproject.toml`` and the recorded platform wheel measurements
  (``scripts/platform_wheels.json``, a committed file: nothing here reads a network).
  The caveat of an extra is where the base install resolves from wheels and the base
  install with the extra does not.
* ASH version upgrades: the arms of ``ash-upgrade-paths.yml``, one row each. The matrix
  is titled for versions and never for paths.

Second sources
--------------
Python versions, extras and upgrade arms each have an independent inventory (the
requires-python minors, the extras table, the workflow's own matrix). The generator
refuses a second source whose matrix no page of the registry renders, so
``COLLECTOR.second_sources`` offers only those of a registered matrix: a publish unit
that registers a matrix switches its check on, and a matrix nobody renders yet is held
to nothing.

Limits
------
* The unified workflow's ``homebrew-macos`` job is not read: the install-validation
  job runs the same formula on the same image.
* An end-to-end job sets up its Python in a step, not in its matrix, so it counts for
  platforms and not for Python versions.
* The wheel measurements of the base install on macOS Intel and Windows arm64 (the base
  install itself fails there) are not shown by the platforms matrix; the extras
  matrix leaves them out of an extra's caveat because the extra did not cause them.
* ASH is imported only by ``read_scanner_python_pins``, never at module level, so
  loading this file costs nothing and every other part runs without ASH.
"""

from __future__ import annotations

import ast
import fnmatch
import importlib.util
import re
import sys
import tomllib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any

_SCRIPTS = Path(__file__).resolve().parent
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

_REPO_ROOT = _SCRIPTS.parent

MATRIX_NAMES = (
    "ash-platforms",
    "python-versions",
    "ash-install-channels",
    "extras",
    "ash-version-upgrades",
)

# --- what is read -------------------------------------------------------------------

WORKFLOWS = ".github/workflows"
UNIFIED = "ash-unified-ci.yml"
INSTALL_METHODS = "ash-install-methods.yml"
UPGRADE_PATHS = "ash-upgrade-paths.yml"
#: The order a cell names the workflows in; one that is not listed comes after them.
WORKFLOW_ORDER = (UNIFIED, INSTALL_METHODS, UPGRADE_PATHS)

PYPROJECT = "pyproject.toml"
FORMULA = "Formula/ash.rb"
DOCKERFILE = "Dockerfile"
RECORD = "scripts/platform_wheels.json"

#: The jobs whose legs are environment evidence, by workflow, as ``fnmatch`` patterns of
#: job ids. A pattern that matches no job is refused: a renamed job would otherwise
#: take its evidence with it and nothing would say so.
EVIDENCE_JOBS: dict[str, tuple[str, ...]] = {
    UNIFIED: (
        "unit-test-*",
        "integration-test-*",
        "e2e-test-*",
        "install-validation",
    ),
    INSTALL_METHODS: ("validate",),
}
#: The job whose matrix lists the arms of the upgrade workflow.
UPGRADE_JOBS = ("upgrade-path",)

#: The events a cell names, in the order it names them, with the words it uses.
EVENT_WORDS = {
    "push": "push",
    "merge_group": "merge queue",
    "pull_request": "pull requests",
    "workflow_dispatch": "manual runs",
}
PATH_FILTERED_WORDS = "path-filtered pull requests"

#: The local actions that validate an install method, by the input that names the
#: method (``with:``), and the ones that validate one method with no input.
ACTIONS_DIR = "./.github/actions/"
VALIDATOR_INPUTS = {"validate-install": "method", "validate-container": "runtime"}
VALIDATOR_FIXED = {"validate-mcp": "mcp", "validate-nix": "nix"}

# --- what is declared ---------------------------------------------------------------

#: The sentence of the install page's requirements that names the platforms ASH runs
#: on. The page also says "Intel Macs and Windows on arm64 are not tested.", which the
#: platforms matrix shows as CI evidence and not as a declaration.
PLATFORM_STATEMENT = "Linux (x86-64 or arm64), macOS, or Windows (x86-64)."

#: One row per platform: its key, whether the sentence above declares it, and its C
#: library. macOS is declared whole, so both CPUs read yes; Windows is declared for
#: x86-64 only; Linux on musl is a platform the wheel measurements treat as its own and
#: the page does not name.
PLATFORM_ROWS = (
    ("linux-x86-64", "yes", "glibc"),
    ("linux-arm64", "yes", "glibc"),
    ("linux-musl", "not declared", "musl"),
    ("macos-apple-silicon", "yes", "not applicable"),
    ("macos-intel", "yes", "not applicable"),
    ("windows-x86-64", "yes", "not applicable"),
    ("windows-arm64", "not declared", "not applicable"),
)

#: The platform a runner label is, by the operating system family and CPU the CI reader
#: records for it.
RUNNER_PLATFORMS = {
    ("linux", "x86_64"): "linux-x86-64",
    ("linux", "arm64"): "linux-arm64",
    ("macos", "arm64"): "macos-apple-silicon",
    ("macos", "x86_64"): "macos-intel",
    ("windows", "x86_64"): "windows-x86-64",
    ("windows", "arm64"): "windows-arm64",
}
#: The Linux runner images whose C library is recorded, by label prefix: Ubuntu links
#: glibc. Any other Linux label is refused until its C library is recorded here.
GLIBC_LABEL_PREFIXES = ("ubuntu-",)

#: How the platform wheel record names a platform, in the order its caveats are listed.
RECORD_PLATFORM_LABELS = {
    "linux-x86_64-glibc": "Linux x86-64 with glibc",
    "linux-aarch64-glibc": "Linux arm64 with glibc",
    "linux-x86_64-musl": "Linux x86-64 with musl",
    "linux-aarch64-musl": "Linux arm64 with musl",
    "macos-aarch64": "macOS Apple silicon",
    "macos-x86_64": "macOS Intel",
    "windows-x86_64": "Windows x86-64",
    "windows-aarch64": "Windows arm64",
}


@dataclass(frozen=True)
class Channel:
    """One row of the install page's table of methods.

    ``label``, ``use_when`` and ``status`` are the page's three cells with the links
    removed. ``methods`` are the CI method names that install ASH this way, as they
    appear on a workflow's method axis or as the input of a validator step.
    """

    key: str
    label: str
    use_when: str
    status: str
    methods: tuple[str, ...]


#: The install page's table of methods (docs/content/how-to/install.md.template), in its
#: order. ``uv-tool`` is no method of any workflow today, so the first row reads not
#: tested; a workflow that starts to validate that method turns the row into evidence
#: with no edit here.
CHANNELS = (
    Channel(
        key="uv-tool-install",
        label="`uv tool install`",
        use_when="you want `ash` on your `PATH` in its own environment",
        status="recommended",
        methods=("uv-tool",),
    ),
    Channel(
        key="uvx",
        label="`uvx`",
        use_when="you want to run ASH without installing it",
        status="supported",
        methods=("uvx",),
    ),
    Channel(
        key="pipx",
        label="`pipx`",
        use_when="you already use pipx",
        status="supported",
        methods=("pipx",),
    ),
    Channel(
        key="pip",
        label="`pip` in a virtual environment",
        use_when="you manage Python environments yourself",
        status="supported",
        methods=("pip",),
    ),
    Channel(
        key="container-image",
        label="Container image",
        use_when="you want every scanner without installing them",
        status="build it yourself",
        methods=("podman", "finch", "nerdctl"),
    ),
    Channel(
        key="nix",
        label="Nix mode",
        use_when="you use Nix",
        status="supported",
        methods=("nix",),
    ),
    Channel(
        key="homebrew",
        label="Homebrew",
        use_when="you install your tools with Homebrew, on macOS or Linux",
        status="supported",
        methods=("homebrew",),
    ),
    Channel(
        key="pre-commit",
        label="pre-commit",
        use_when="you want a scan on every commit",
        status="see Run ASH with pre-commit",
        methods=("pre-commit",),
    ),
    Channel(
        key="from-a-clone",
        label="From a clone",
        use_when="you are changing ASH",
        status="see Contribute to ASH",
        methods=(),
    ),
)

#: The channel each CI install method belongs to.
CHANNEL_OF_METHOD = {
    method: channel.key for channel in CHANNELS for method in channel.methods
}

#: Methods a workflow names that are not a way to install ASH, each with the reason.
#: ``bundle`` is no install of its own: it is the unified job's leg that runs the pip,
#: pipx, uvx, pre-commit and mcp validators as steps, each counted under its own name.
NOT_A_CHANNEL = {
    "bundle": "a leg that runs several validators as steps, each counted by itself",
    "mcp": "starts the MCP server of an ASH that is already installed",
}

#: What each extra is needed for, from the install page's table of extras. A later unit
#: adds the alpha extra's row here.
EXTRA_PURPOSES = {
    "cdk": "the cdk-nag scanner, which also needs Node.js",
    "symbols": "`symbol` in suppressions",
}

#: Where each arm of the upgrade workflow starts, from the workflow's own description of
#: its arms. An arm the workflow gains and this table lacks reads not declared.
UPGRADE_STARTS = {
    "direct": "a clean environment",
    "from-release": "the latest release tag",
    "from-prev-commit": "the previous commit",
}

#: The channels that bring a Python of their own: the channel, the file that names it
#: and the pattern that reads its minor version out of that file.
INTERPRETER_SOURCES = (
    (
        "container-image",
        DOCKERFILE,
        re.compile(r"^ARG BASE_IMAGE=\S*python:(3\.\d+)", re.MULTILINE),
    ),
    (
        "homebrew",
        FORMULA,
        re.compile(r'^\s*depends_on "python@(3\.\d+)"', re.MULTILINE),
    ),
)

NOT_MEASURED = "not measured"
NONE = "none"

# --- the matrices' columns ----------------------------------------------------------

_BOTH = frozenset({README, DOCS})
_DOCS_ONLY = frozenset({DOCS})

_CODE = r"`[A-Za-z0-9][A-Za-z0-9._-]*`"
_CODE_LIST = rf"{_CODE}(?:, {_CODE})*"
_CODE_LIST_OR_NONE = rf"none|{_CODE_LIST}"
_IMAGE = r"[a-z0-9][a-z0-9.-]*(?: \(GitHub's current image\))?"
_IMAGES_PATTERN = rf"none|{_IMAGE}(?:, {_IMAGE})*"
_PYTHONS_PATTERN = r"none|3\.\d+(?:, 3\.\d+)*"

PLATFORM_COLUMNS = (
    Column(
        key="platform",
        header="Platform",
        views=_BOTH,
        kind=NAME,
        source=(
            "One row for each operating system and CPU the install page or CI names, "
            "and for Linux with musl, which the wheel measurements treat as a platform "
            "of its own."
        ),
    ),
    Column(
        key="declared",
        header="Declared",
        views=_BOTH,
        kind=STATE,
        source=(
            "The requirements list of the install page: Linux on x86-64 and arm64, "
            "macOS, and Windows on x86-64. A platform it does not name is not "
            "declared."
        ),
    ),
    Column(
        key="libc",
        header="C library",
        views=_DOCS_ONLY,
        kind=VALUE,
        pattern=r"glibc|musl|not applicable",
        source=(
            "The C library of the platform: glibc on the Linux runner images, musl on "
            "Alpine, and not applicable on macOS and Windows."
        ),
    ),
    Column(
        key="ci",
        header="Tested in CI",
        views=_BOTH,
        kind=STATE,
        source=(
            "The unit, integration, end-to-end and install jobs of the workflows, read "
            "through the CI matrix reader: each workflow that runs a job on the "
            "platform, with the events it runs it on."
        ),
    ),
    Column(
        key="images",
        header="Runner images",
        views=_DOCS_ONLY,
        kind=VALUE,
        pattern=_IMAGES_PATTERN,
        source=(
            "The runner labels of those jobs. A label that ends in latest names no "
            "version."
        ),
    ),
)

PYTHON_COLUMNS = (
    Column(
        key="python",
        header="Python",
        views=_BOTH,
        kind=NAME,
        source="The minor versions that requires-python in pyproject.toml admits.",
    ),
    Column(
        key="requires",
        header="Allowed by requires-python",
        views=_BOTH,
        kind=STATE,
        source="requires-python in pyproject.toml.",
    ),
    Column(
        key="classifier",
        header="Packaging classifier",
        views=_DOCS_ONLY,
        kind=STATE,
        source="The Python classifiers in pyproject.toml.",
    ),
    Column(
        key="ci_linux",
        header="Tested on Linux",
        views=_DOCS_ONLY,
        kind=STATE,
        source=(
            "The jobs that set up this Python version on a Linux image, read through "
            "the CI matrix reader, with the workflow and events of each."
        ),
    ),
    Column(
        key="ci_macos",
        header="Tested on macOS",
        views=_DOCS_ONLY,
        kind=STATE,
        source=(
            "The jobs that set up this Python version on a macOS image, read through "
            "the CI matrix reader, with the workflow and events of each."
        ),
    ),
    Column(
        key="ci_windows",
        header="Tested on Windows",
        views=_DOCS_ONLY,
        kind=STATE,
        source=(
            "The jobs that set up this Python version on a Windows image, read through "
            "the CI matrix reader, with the workflow and events of each."
        ),
    ),
    Column(
        key="interpreters",
        header="Interpreter brought by",
        views=_BOTH,
        kind=VALUE,
        pattern=_CODE_LIST_OR_NONE,
        source=(
            "The Python minor the Homebrew formula depends on and the one the "
            "Dockerfile's base image carries."
        ),
    ),
    Column(
        key="scanner_pins",
        header="Scanners pinned to another interpreter",
        views=_DOCS_ONLY,
        kind=VALUE,
        pattern=_CODE_LIST_OR_NONE,
        source=(
            "The runtime compatibility facets of the scanner classes: a scanner whose "
            "pinned interpreter request does not admit this version."
        ),
    ),
)

CHANNEL_COLUMNS = (
    Column(
        key="channel",
        header="Channel",
        views=_BOTH,
        kind=NAME,
        source="One row for each method in the install page's table of methods.",
    ),
    Column(
        key="use_when",
        header="Use it when",
        views=_DOCS_ONLY,
        kind=VALUE,
        pattern=r"you .+",
        source="The install page's Use it when cell for the method.",
    ),
    Column(
        key="status",
        header="Status",
        views=_BOTH,
        kind=VALUE,
        pattern=r"recommended|supported|build it yourself|see .+",
        source="The install page's Status cell for the method.",
    ),
    Column(
        key="ci",
        header="Tested in CI",
        views=_BOTH,
        kind=STATE,
        source=(
            "The install jobs of the workflows, read through the CI matrix reader: "
            "each workflow that runs a validator of the channel, with the events it "
            "runs it on."
        ),
    ),
    Column(
        key="ci_platforms",
        header="CI platforms",
        views=_DOCS_ONLY,
        kind=VALUE,
        pattern=_CODE_LIST_OR_NONE,
        source="The platforms of the runner images those validators run on.",
    ),
    Column(
        key="ci_python",
        header="CI Python",
        views=_DOCS_ONLY,
        kind=VALUE,
        pattern=_PYTHONS_PATTERN,
        source="The Python versions those validators run with.",
    ),
)

EXTRA_COLUMNS = (
    Column(
        key="extra",
        header="Extra",
        views=_BOTH,
        kind=NAME,
        source="The extras of pyproject.toml's optional dependencies.",
    ),
    Column(
        key="packages",
        header="Adds",
        views=_BOTH,
        kind=VALUE,
        pattern=_CODE_LIST_OR_NONE,
        source="The distributions the extra's requirements name.",
    ),
    Column(
        key="purpose",
        header="Needed for",
        views=_BOTH,
        kind=VALUE,
        pattern=r".+",
        source=(
            "What the install page says the extra is needed for, declared once in the "
            "collector because no code states it."
        ),
    ),
    Column(
        key="caveat",
        header="Platform caveat",
        views=_BOTH,
        kind=VALUE,
        pattern=r"none|not measured|(?:Linux|macOS|Windows) .+",
        source=(
            "The recorded platform wheel measurements: where the base install "
            "resolves from wheels and the base install with the extra does not."
        ),
    ),
)

UPGRADE_COLUMNS = (
    Column(
        key="upgrade",
        header="Upgrade",
        views=_BOTH,
        kind=NAME,
        source="The arms of the matrix of the upgrade workflow's job.",
    ),
    Column(
        key="starts_from",
        header="Starts from",
        views=_BOTH,
        kind=VALUE,
        pattern=r"not declared|(?:a|the) [a-z ]+",
        source=(
            "The starting point the workflow describes for the arm, declared once in "
            "the collector."
        ),
    ),
    Column(
        key="ci",
        header="Tested in CI",
        views=_BOTH,
        kind=STATE,
        source=(
            "The upgrade workflow, read through the CI matrix reader, with the events "
            "it runs the arm on."
        ),
    ),
)

#: What each column holds, by matrix: a ``name`` is the row's key, ``declared`` is a
#: statement the install page or the project metadata makes, ``evidence`` is what the
#: workflows run, and ``measured`` is read from a recorded measurement. Evidence and
#: declaration never share a column, and a test holds every row to it.
COLUMN_ROLES = {
    "ash-platforms": {
        "platform": "name",
        "declared": "declared",
        "libc": "declared",
        "ci": "evidence",
        "images": "evidence",
    },
    "python-versions": {
        "python": "name",
        "requires": "declared",
        "classifier": "declared",
        "ci_linux": "evidence",
        "ci_macos": "evidence",
        "ci_windows": "evidence",
        "interpreters": "declared",
        "scanner_pins": "declared",
    },
    "ash-install-channels": {
        "channel": "name",
        "use_when": "declared",
        "status": "declared",
        "ci": "evidence",
        "ci_platforms": "evidence",
        "ci_python": "evidence",
    },
    "extras": {
        "extra": "name",
        "packages": "declared",
        "purpose": "declared",
        "caveat": "measured",
    },
    "ash-version-upgrades": {
        "upgrade": "name",
        "starts_from": "declared",
        "ci": "evidence",
    },
}

#: What each state phrase means, in the order the notes list them. A phrase a row uses
#: with no entry here is refused, so the notes explain every phrase a table shows.
_PHRASE_NOTES = {
    "yes": "the source named under the column states it.",
    "no": "the source named under the column does not state it.",
    "not declared": (
        "the install page does not state it, and the table does not claim it."
    ),
    "tested on <events>": (
        "each workflow named runs a job that matches the row, on the events listed "
        "before its name; a pull request that runs only when certain files change is "
        "listed as path-filtered pull requests."
    ),
    "not tested": "no workflow runs a job that matches the row.",
}

_INTROS = {
    "ash-platforms": (
        "One row for each platform the install page or CI names. Declared says what "
        "the install page states about the platform and Tested in CI says what the "
        "workflows run on it. The two never share a column: a platform can be declared "
        "and not tested, and tested and not declared."
    ),
    "python-versions": (
        "One row for each Python minor version that requires-python admits. The first "
        "columns say what the packaging states, the next three say what CI runs on "
        "each operating system, and the last two say which channels bring an "
        "interpreter of their own and which scanner tools run on another one."
    ),
    "ash-install-channels": (
        "One row for each way the install page offers to get ASH. Status repeats the "
        "page's word for the channel, and the CI columns say which workflows install "
        "ASH that way, on which platforms and with which Python versions."
    ),
    "extras": (
        "One row for each extra in pyproject.toml. Adds lists the distributions the "
        "extra requires and Platform caveat reads the recorded wheel measurements."
    ),
    "ash-version-upgrades": (
        "One row for each arm of the upgrade workflow. Each arm installs a starting "
        "version into a fresh environment, upgrades it to the commit under test and "
        "checks the result."
    ),
}

_STATIC_NOTES = {
    "ash-platforms": (
        (
            "A runner image whose label ends in latest is shown as that label with "
            "GitHub's current image and no version, because the image behind the "
            "label moves."
        ),
    ),
    "python-versions": (
        (
            "Interpreter brought by lists the channels that supply a Python of their "
            "own, read from the Homebrew formula and the Dockerfile; any other channel "
            "uses the interpreter you run it with."
        ),
        (
            "Scanners pinned to another interpreter lists the scanner tools whose "
            "runtime compatibility declaration pins an interpreter request that does "
            "not admit the version; such a tool runs on an interpreter that uv "
            "selects for it."
        ),
    ),
    "ash-install-channels": (
        (
            "Status is the install page's word and is not a measurement: a channel "
            "can be recommended and not tested."
        ),
        "From a clone names no install method of any workflow, so it reads not tested.",
    ),
    "extras": (
        (
            "Platform caveat names a platform where the base install resolves from "
            "wheels and the base install with the extra does not, or settles on older "
            "releases of a package. A platform where the base install fails as well "
            "is not a caveat of the extra, and not measured means the record has no "
            "row for the extra."
        ),
    ),
    "ash-version-upgrades": (
        (
            "Starts from is declared once in the collector: an arm the workflow gains "
            "and the collector does not describe reads not declared."
        ),
    ),
}


# --- loading the sibling scripts ----------------------------------------------------


def _load_script(name: str, filename: str) -> ModuleType:
    """scripts/<filename>, loaded by path once and shared by its registered name."""
    module = sys.modules.get(name)
    if module is None:
        path = _SCRIPTS / filename
        spec = importlib.util.spec_from_file_location(name, path)
        if spec is None or spec.loader is None:
            raise ModelError(f"cannot load {path}")
        module = importlib.util.module_from_spec(spec)
        # Registered first, so the dataclasses the script defines can resolve.
        sys.modules[name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(name, None)
            raise
    return module


def _ci() -> Any:
    """scripts/_ci_matrix.py, the one reader of the workflow matrices."""
    return _load_script("_ash_ci_matrix", "_ci_matrix.py")


def _wheels() -> Any:
    """scripts/check_platform_wheels.py, which reads the recorded wheel measurements."""
    return _load_script("_ash_check_platform_wheels", "check_platform_wheels.py")


# --- platforms, runner images and the CI cell ---------------------------------------


def _minor_key(minor: str) -> tuple[int, ...]:
    return tuple(int(part) for part in minor.split("."))


def _runner(label: str, where: str) -> Any:
    """The CI reader's row for a runner label; a label it does not list is refused."""
    ci = _ci()
    try:
        return ci.runner_label(label)
    except ci.UnknownRunnerLabel as error:
        raise ModelError(f"{where}: {error}") from error


def _platform_of(label: str, runner: Any) -> str:
    if runner.os_family == "linux" and not label.startswith(GLIBC_LABEL_PREFIXES):
        raise ModelError(
            f"runner label {label!r} is a Linux image with no recorded C library; "
            "record it in GLIBC_LABEL_PREFIXES, or add the rule for its library, "
            "before the platforms matrix places it"
        )
    try:
        return RUNNER_PLATFORMS[(runner.os_family, runner.architecture)]
    except KeyError:
        raise ModelError(
            f"runner label {label!r} is {runner.os_family} on {runner.architecture}, "
            "which RUNNER_PLATFORMS has no platform row for"
        ) from None


def platform_of_label(label: str) -> str:
    """The platform row a runner label is: its operating system, CPU and C library."""
    return _platform_of(label, _runner(label, "the platforms matrix"))


def image_word(label: str) -> str:
    """A runner label as a cell shows it: a latest label has no version to state."""
    return f"{label} (GitHub's current image)" if label.endswith("-latest") else label


def _workflow_order(names: Iterable[str]) -> list[str]:
    present = set(names)
    listed = [name for name in WORKFLOW_ORDER if name in present]
    return listed + sorted(present - set(WORKFLOW_ORDER))


def _event_word(workflow: str, event: str, path_filtered: Mapping) -> str:
    if event == "pull_request" and path_filtered.get((workflow, event)):
        return PATH_FILTERED_WORDS
    return EVENT_WORDS[event]


def ci_cell(
    events_by_workflow: Mapping[str, Iterable[str]],
    path_filtered: Mapping[tuple[str, str], bool],
) -> str:
    """The CI evidence cell: each workflow, with the events it runs the row's job on.

    A workflow that runs the row on no event is not named, and a row with no workflow
    reads ``not tested``. ``path_filtered`` says which ``(workflow, event)`` pairs run
    only when certain files change.
    """
    groups = []
    for workflow in _workflow_order(events_by_workflow):
        events = set(events_by_workflow[workflow])
        unknown = sorted(events - set(EVENT_WORDS))
        if unknown:
            raise ModelError(
                f"{workflow}: the events {unknown} have no words; EVENT_WORDS names "
                f"{list(EVENT_WORDS)}"
            )
        words = [
            _event_word(workflow, event, path_filtered)
            for event in EVENT_WORDS
            if event in events
        ]
        if words:
            groups.append(f"{', '.join(words)} ({workflow})")
    return f"tested on {'; '.join(groups)}" if groups else "not tested"


# --- reading the workflows ----------------------------------------------------------


@dataclass(frozen=True)
class Leg:
    """One job a workflow starts on one event: where it runs and what it validates."""

    workflow: str
    job: str
    event: str
    label: str
    platform: str
    family: str
    python: str | None
    methods: frozenset[str]


@dataclass(frozen=True, eq=False)
class CiRead:
    """The legs of the evidence jobs, which pull-request triggers are path filtered, and
    every install method a method axis or a validator step names."""

    legs: tuple[Leg, ...]
    path_filtered: Mapping[tuple[str, str], bool]
    methods_named: frozenset[str]


_MATRIX_REFERENCE = re.compile(r"\$\{\{ matrix\.([A-Za-z_][A-Za-z0-9_-]*) \}\}")
_PYTHON_MINOR = re.compile(r"3\.\d+")


def _load_workflow(
    root: Path, name: str
) -> tuple[Mapping[str, Any], Mapping[str, Any]]:
    """The workflow ``name`` under ``root`` and the events it runs on."""
    ci = _ci()
    try:
        workflow = ci.load_workflow(Path(root) / WORKFLOWS / name)
        return workflow, ci.triggers(workflow)
    except (OSError, ci.CiMatrixError) as error:
        raise ModelError(f"{name}: {error}") from error


def _evidence_jobs(
    name: str, workflow: Mapping[str, Any], patterns: Iterable[str]
) -> list[str]:
    """The ids of the jobs that match ``patterns``; a pattern with no job is refused."""
    chosen: list[str] = []
    for pattern in patterns:
        matched = [job for job in workflow["jobs"] if fnmatch.fnmatchcase(job, pattern)]
        if not matched:
            raise ModelError(
                f"{name}: no job matches the evidence pattern {pattern!r}, so the "
                "evidence it stands for would go unread; change the pattern with the "
                "job"
            )
        chosen += [job for job in matched if job not in chosen]
    return chosen


def _refuse_unread_job(name: str, job_id: str, job: Mapping[str, Any]) -> None:
    """Refuse a job whose legs are not the legs its matrix lists on each event."""
    if "if" in job:
        raise ModelError(
            f"{name}: job {job_id} has a job-level condition, so which of its legs run "
            "on an event is not what its matrix says, and the evidence reads no such "
            "job"
        )
    if "container" in job:
        raise ModelError(
            f"{name}: job {job_id} runs in a container, so its operating system is "
            "not its runner's, and the evidence reads no such job"
        )
    if "uses" in job:
        raise ModelError(
            f"{name}: job {job_id} calls a reusable workflow, which names no runner of "
            "its own, and the evidence reads no such job"
        )


def _python_of(cell: Mapping[str, Any], where: str) -> str | None:
    value = cell.get("python-version")
    if value is None:
        return None
    text = str(value)
    if not _PYTHON_MINOR.fullmatch(text):
        raise ModelError(
            f"{where}: python-version {value!r} is not a Python minor such as 3.12"
        )
    return text


def _validator(step: Mapping[str, Any]) -> str | None:
    """The local validator action a step runs, or None."""
    uses = step.get("uses")
    if not isinstance(uses, str) or not uses.startswith(ACTIONS_DIR):
        return None
    action = uses.removeprefix(ACTIONS_DIR)
    if action in VALIDATOR_INPUTS or action in VALIDATOR_FIXED:
        return action
    return None


def _validated_method(
    step: Mapping[str, Any], action: str, cell: Mapping[str, Any], where: str
) -> str:
    """The install method a validator step validates in the leg ``cell``."""
    if action in VALIDATOR_FIXED:
        return VALIDATOR_FIXED[action]
    field = VALIDATOR_INPUTS[action]
    given = step.get("with")
    value = given.get(field) if isinstance(given, Mapping) else None
    if not isinstance(value, str):
        raise ModelError(
            f"{where}: a {action} step has no text for its {field} input, so the "
            "method it validates is not read"
        )
    reference = _MATRIX_REFERENCE.fullmatch(value.strip())
    if reference is not None:
        key = reference.group(1)
        if key not in cell:
            raise ModelError(
                f"{where}: a {action} step reads matrix.{key} for its {field} input, "
                f"and the leg {dict(cell)!r} has no such key"
            )
        return str(cell[key])
    if "${{" in value:
        raise ModelError(
            f"{where}: a {action} step gives its {field} input as {value!r}, an "
            "expression this reader does not know"
        )
    return value


def _job_legs(
    name: str,
    workflow: Mapping[str, Any],
    events: Mapping[str, Any],
    job_id: str,
    job: Mapping[str, Any],
) -> list[Leg]:
    """Every leg of ``job`` on each event the workflow runs on."""
    ci = _ci()
    where = f"{name}: job {job_id}"
    steps = job.get("steps") or []
    legs = []
    for event in ci.EVENTS:
        if event not in events:
            continue
        for cell in ci.cells(job, event):
            label = ci.runs_on(job, cell, workflow)
            runner = _runner(label, where)
            methods = set()
            for step in steps:
                action = _validator(step)
                if action is not None and ci.step_runs(step, cell):
                    methods.add(_validated_method(step, action, cell, where))
            legs.append(
                Leg(
                    workflow=name,
                    job=job_id,
                    event=event,
                    label=label,
                    platform=_platform_of(label, runner),
                    family=runner.os_family,
                    python=_python_of(cell, where),
                    methods=frozenset(methods),
                )
            )
    return legs


def read_ci(root: Path) -> CiRead:
    """The legs of every evidence job under ``root``, read through the CI matrix reader.

    A runner label the reader does not list, a matrix or a condition it cannot expand, a
    job it cannot read the legs of (a job-level condition, a container, a call to a
    reusable workflow) and an evidence pattern that matches no job are each refused.
    """
    ci = _ci()
    legs: list[Leg] = []
    path_filtered: dict[tuple[str, str], bool] = {}
    named: set[str] = set()
    for name, patterns in EVIDENCE_JOBS.items():
        workflow, events = _load_workflow(root, name)
        for event in ci.EVENTS:
            if event in events:
                path_filtered[(name, event)] = events[event].path_filtered
        for job_id in _evidence_jobs(name, workflow, patterns):
            job = workflow["jobs"][job_id]
            _refuse_unread_job(name, job_id, job)
            try:
                found = _job_legs(name, workflow, events, job_id, job)
                named.update(str(value) for value in ci.matrix_values(job, "method"))
            except ci.CiMatrixError as error:
                raise ModelError(f"{name}: job {job_id}: {error}") from error
            named.update(method for leg in found for method in leg.methods)
            legs += found
    return CiRead(
        legs=tuple(dict.fromkeys(legs)),
        path_filtered=path_filtered,
        methods_named=frozenset(named),
    )


def check_channel_totality(ci: CiRead) -> None:
    """Refuse an install method the workflows name that no channel row accounts for."""
    for method in sorted(ci.methods_named):
        if method not in CHANNEL_OF_METHOD and method not in NOT_A_CHANNEL:
            raise ModelError(
                f"the install method {method!r} is named by a CI method axis or "
                "validated by a CI step, and no channel row lists it: add it to the "
                "methods of the channel it installs, or to NOT_A_CHANNEL with the "
                "reason it is not a way to install ASH"
            )


def _events_by_workflow(legs: Iterable[Leg]) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    for leg in legs:
        found.setdefault(leg.workflow, set()).add(leg.event)
    return found


# --- the project metadata -----------------------------------------------------------


def _read_pyproject(root: Path) -> Mapping[str, Any]:
    """The ``[project]`` table of pyproject.toml under ``root``."""
    path = Path(root) / PYPROJECT
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))["project"]
    except (OSError, tomllib.TOMLDecodeError, KeyError) as error:
        raise ModelError(
            f"{PYPROJECT} cannot be read for its project table "
            f"({type(error).__name__}: {error})"
        ) from error


def python_key(minor: str) -> str:
    """The row key of a Python minor version: 3.12 is ``python-3-12``."""
    return "python-" + minor.replace(".", "-")


def python_minors(root: Path) -> tuple[str, ...]:
    """The Python minors ``requires-python`` admits, in the wheels checker's words."""
    spec = _read_pyproject(root).get("requires-python")
    if not isinstance(spec, str):
        raise ModelError(f"{PYPROJECT} has no requires-python text")
    wheels = _wheels()
    try:
        return tuple(wheels.python_versions(spec))
    except ValueError as error:
        raise ModelError(
            f"{PYPROJECT}: requires-python {spec!r} is not a shape the reader knows "
            f"({error})"
        ) from error


_CLASSIFIER = re.compile(r"Programming Language :: Python :: (3\.\d+)")


def _classifier_minors(root: Path, minors: Sequence[str]) -> frozenset[str]:
    """The minors the classifiers name, refusing one that ``requires-python`` bars."""
    found = set()
    for text in _read_pyproject(root).get("classifiers") or ():
        match = _CLASSIFIER.fullmatch(str(text))
        if match is not None:
            found.add(match.group(1))
    refused = sorted(found - set(minors), key=_minor_key)
    if refused:
        raise ModelError(
            f"{PYPROJECT} has a classifier for Python {', '.join(refused)}, which "
            f"requires-python does not admit (it admits {', '.join(minors)})"
        )
    return frozenset(found)


def _interpreter_minors(root: Path, minors: Sequence[str]) -> dict[str, str]:
    """The Python minor each channel with an interpreter of its own brings."""
    found = {}
    for channel, filename, pattern in INTERPRETER_SOURCES:
        try:
            text = (Path(root) / filename).read_text(encoding="utf-8")
        except OSError as error:
            raise ModelError(f"{filename} cannot be read ({error})") from error
        named = pattern.findall(text)
        if len(named) != 1:
            raise ModelError(
                f"{filename} names {len(named)} Python interpreters for the "
                f"{channel} channel; the Python versions matrix reads exactly one"
            )
        if named[0] not in minors:
            raise ModelError(
                f"{filename} names Python {named[0]}, which requires-python does not "
                f"admit (it admits {', '.join(minors)})"
            )
        found[channel] = named[0]
    return found


def python_names(root: Path) -> dict[str, str]:
    """The row keys of the Python versions matrix, by what names each one."""
    return {
        python_key(minor): f"requires-python in {PYPROJECT}"
        for minor in python_minors(root)
    }


def request_admits(request: str, minor: str) -> bool:
    """Whether the PEP 440 interpreter request ``request`` admits the Python ``minor``.

    A pre-release of the minor counts, as the facets' own range reader counts it.
    """
    from packaging.specifiers import InvalidSpecifier, SpecifierSet
    from packaging.version import InvalidVersion, Version

    try:
        return bool(SpecifierSet(request).contains(Version(minor), prereleases=True))
    except (InvalidSpecifier, InvalidVersion) as error:
        raise ModelError(
            f"the interpreter request {request!r} and the version {minor!r} are not "
            f"PEP 440 ({error})"
        ) from error


def read_scanner_python_pins() -> dict[str, str]:
    """Each scanner's pinned Python request, from its runtime compatibility facet.

    A scanner with several pin rows has them combined (every clause must hold). One
    with none is absent.
    """
    from automated_security_helper import plugin_manifests
    from automated_security_helper.base.plugin_manifest import resolve_ref
    from automated_security_helper.base.scanner_operational_facets import (
        CompatResolution,
        RuntimeName,
        declared_runtime_compat,
    )

    pins = {}
    for manifest in plugin_manifests.scanner_manifests():
        facet = declared_runtime_compat(resolve_ref(manifest.entry_points.scanner))
        requests = [
            row.runtime_request
            for row in (facet.rows if facet else ())
            if row.runtime is RuntimeName.PYTHON
            and row.resolution is CompatResolution.PIN
        ]
        if requests:
            pins[manifest.name] = ",".join(requests)
    return pins


# --- extras and the wheel record ----------------------------------------------------

_DISTRIBUTION = re.compile(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def _extras(root: Path) -> dict[str, tuple[str, ...]]:
    """Each extra of pyproject.toml with the distributions its requirements name."""
    table = _read_pyproject(root).get("optional-dependencies")
    if not isinstance(table, Mapping) or not table:
        raise ModelError(f"{PYPROJECT} has no [project.optional-dependencies] table")
    extras = {}
    for extra, requirements in table.items():
        names = set()
        for requirement in requirements:
            match = _DISTRIBUTION.match(str(requirement))
            if match is None:
                raise ModelError(
                    f"{PYPROJECT}: the requirement {requirement!r} of the extra "
                    f"{extra!r} names no distribution"
                )
            names.add(re.sub(r"[-_.]+", "-", match.group(1)).lower())
        extras[str(extra)] = tuple(sorted(names))
    return extras


def extra_names(root: Path) -> dict[str, str]:
    """The row keys of the extras matrix, by what names each one."""
    return dict.fromkeys(
        _extras(root), f"[project.optional-dependencies] in {PYPROJECT}"
    )


def _read_record(root: Path) -> Mapping[str, Any]:
    """The ``sets`` of the platform wheel record, with every platform known."""
    wheels = _wheels()
    try:
        record = wheels.load_record(Path(root) / RECORD)
    except wheels.RecordError as error:
        raise ModelError(f"{RECORD}: {error}") from error
    sets = record["sets"]
    if "core" not in sets:
        raise ModelError(
            f"{RECORD} has no core set, so no extra can be compared with the base "
            "install"
        )
    unknown = sorted(
        {key for rows in sets.values() for key in rows} - set(RECORD_PLATFORM_LABELS)
    )
    if unknown:
        raise ModelError(
            f"{RECORD} names the platforms {unknown}, which RECORD_PLATFORM_LABELS has "
            "no label for"
        )
    return sets


_BACKTRACKED_ENTRY = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*) \S+ -> ")


def _package_names(status: str, detail: str) -> tuple[str, ...]:
    """The distributions a record cell's detail names; none when it names none."""
    names = set()
    if status == _wheels().FAIL:
        names.update(part.strip() for part in detail.split(",") if part.strip())
    else:
        for part in detail.split("; "):
            entry = _BACKTRACKED_ENTRY.match(part)
            if entry is not None:
                names.add(entry.group(1))
    return tuple(sorted(names))


def _minor_list(minors: Sequence[str]) -> str:
    if len(minors) <= 2:
        return " and ".join(minors)
    return f"{', '.join(minors[:-1])} and {minors[-1]}"


def _caveat_clause(
    label: str,
    status: str,
    names: Sequence[str],
    minors: Sequence[str],
    *,
    everywhere: bool,
) -> str:
    where = label if everywhere else f"{label} on Python {_minor_list(minors)}"
    listed = ", ".join(names)
    if status == _wheels().FAIL:
        what = (
            f"builds from source, no wheel for {listed}"
            if names
            else "does not resolve from wheels"
        )
    else:
        what = (
            f"installs older releases of {listed}"
            if names
            else "installs older releases of some packages"
        )
    return f"{where}: {what}"


def extra_caveat(sets: Mapping[str, Any], extra: str) -> str:
    """Where the extra needs more than the base install does, from the wheel record.

    A cell counts when its status is worse than the base install's on the same platform
    and Python version (ok, then backtracked, then fail), so a failure the base install
    has too is never the extra's. An extra the record has no set for is not measured.
    """
    own = sets.get(f"core+{extra}")
    if own is None:
        return NOT_MEASURED
    wheels = _wheels()
    rank = wheels.STATUSES.index
    base = sets["core"]
    clauses = []
    for key, label in RECORD_PLATFORM_LABELS.items():
        cells = own.get(key)
        if not cells:
            continue
        groups: dict[tuple[str, tuple[str, ...]], list[str]] = {}
        for minor in sorted(cells, key=_minor_key):
            if minor not in base.get(key, {}):
                raise ModelError(
                    f"{RECORD}: the core set has no cell for {key} on Python {minor}, "
                    f"so the cell of core+{extra} cannot be compared with it"
                )
            status, detail = wheels.parse_cell(cells[minor])
            base_status, _ = wheels.parse_cell(base[key][minor])
            if rank(status) > rank(base_status):
                names = _package_names(status, detail)
                groups.setdefault((status, names), []).append(minor)
        for (status, names), minors in groups.items():
            everywhere = set(minors) == set(cells)
            clauses.append(
                _caveat_clause(label, status, names, minors, everywhere=everywhere)
            )
    return "; ".join(clauses) if clauses else NONE


# --- the upgrade workflow -----------------------------------------------------------


@dataclass(frozen=True, eq=False)
class UpgradeRead:
    """The upgrade workflow's arms, the events each runs on and the path filters."""

    arms: tuple[str, ...]
    events: Mapping[str, frozenset[str]]
    path_filtered: Mapping[tuple[str, str], bool]


def read_upgrade_arms(root: Path) -> UpgradeRead:
    """The arms of the upgrade workflow's matrix and the events each arm runs on."""
    ci = _ci()
    workflow, triggered = _load_workflow(root, UPGRADE_PATHS)
    arms: dict[str, set[str]] = {}
    path_filtered = {}
    for job_id in _evidence_jobs(UPGRADE_PATHS, workflow, UPGRADE_JOBS):
        job = workflow["jobs"][job_id]
        _refuse_unread_job(UPGRADE_PATHS, job_id, job)
        try:
            for arm in ci.matrix_values(job, "from"):
                arms.setdefault(str(arm), set())
            for event in ci.EVENTS:
                if event not in triggered:
                    continue
                path_filtered[(UPGRADE_PATHS, event)] = triggered[event].path_filtered
                for cell in ci.cells(job, event):
                    if "from" in cell:
                        arms.setdefault(str(cell["from"]), set()).add(event)
        except ci.CiMatrixError as error:
            raise ModelError(f"{UPGRADE_PATHS}: job {job_id}: {error}") from error
    if not arms:
        raise ModelError(f"{UPGRADE_PATHS} names no upgrade arm in its matrix")
    return UpgradeRead(
        arms=tuple(arms),
        events={arm: frozenset(events) for arm, events in arms.items()},
        path_filtered=path_filtered,
    )


def upgrade_names(root: Path) -> dict[str, str]:
    """The row keys of the version upgrades matrix, by what names each one."""
    return dict.fromkeys(
        read_upgrade_arms(root).arms,
        f"the matrix of the {UPGRADE_JOBS[0]} job in {UPGRADE_PATHS}",
    )


# --- the matrices -------------------------------------------------------------------


def _code_list(names: Iterable[str]) -> str:
    return ", ".join(f"`{name}`" for name in names) or NONE


def _phrase(cell: str) -> str:
    return "tested on <events>" if cell.startswith("tested on ") else cell


def _notes(
    name: str, rows: Sequence[Row], columns: Sequence[Column]
) -> tuple[str, ...]:
    """One sentence for each state phrase the rows use, then the matrix's own notes."""
    state_keys = [column.key for column in columns if column.kind == STATE]
    used = {_phrase(row.cells[key]) for row in rows for key in state_keys}
    unexplained = sorted(used - set(_PHRASE_NOTES))
    if unexplained:
        raise ModelError(
            f"the {name} matrix uses {unexplained}, which _PHRASE_NOTES does not "
            "explain; add a sentence for each"
        )
    explained = (
        f"`{phrase}`: {note}"
        for phrase, note in _PHRASE_NOTES.items()
        if phrase in used
    )
    return (*explained, *_STATIC_NOTES[name])


def _matrix(
    name: str, title: str, columns: Sequence[Column], rows: Sequence[Row]
) -> Matrix:
    return Matrix(
        name=name,
        title=title,
        columns=tuple(columns),
        rows=tuple(rows),
        members=frozenset(row.key for row in rows),
        intro=_INTROS[name],
        notes=_notes(name, rows, columns),
    )


def platform_matrix(ci: CiRead) -> Matrix:
    """One row for each platform: what the page declares and what CI runs on it."""
    rows = []
    for key, declared, libc in PLATFORM_ROWS:
        legs = [leg for leg in ci.legs if leg.platform == key]
        labels = sorted({leg.label for leg in legs})
        cells = {
            "platform": key,
            "declared": declared,
            "libc": libc,
            "ci": ci_cell(_events_by_workflow(legs), ci.path_filtered),
            "images": ", ".join(image_word(label) for label in labels) or NONE,
        }
        rows.append(Row(key, cells))
    return _matrix("ash-platforms", "ASH platforms", PLATFORM_COLUMNS, rows)


def _python_ci(ci: CiRead, minor: str, family: str) -> str:
    legs = [leg for leg in ci.legs if leg.python == minor and leg.family == family]
    return ci_cell(_events_by_workflow(legs), ci.path_filtered)


def python_matrix(root: Path, ci: CiRead, scanner_pins: Mapping[str, str]) -> Matrix:
    """One row for each Python minor that requires-python admits."""
    minors = python_minors(root)
    classifiers = _classifier_minors(root, minors)
    interpreters = _interpreter_minors(root, minors)
    rows = []
    for minor in minors:
        key = python_key(minor)
        bringing = sorted(
            channel for channel, brought in interpreters.items() if brought == minor
        )
        pinned = sorted(
            scanner
            for scanner, request in scanner_pins.items()
            if not request_admits(request, minor)
        )
        cells = {
            "python": key,
            "requires": "yes",
            "classifier": "yes" if minor in classifiers else "no",
            "ci_linux": _python_ci(ci, minor, "linux"),
            "ci_macos": _python_ci(ci, minor, "macos"),
            "ci_windows": _python_ci(ci, minor, "windows"),
            "interpreters": _code_list(bringing),
            "scanner_pins": _code_list(pinned),
        }
        rows.append(Row(key, cells))
    return _matrix("python-versions", "Python versions", PYTHON_COLUMNS, rows)


def channel_matrix(ci: CiRead) -> Matrix:
    """One row for each install channel: the page's words and what CI installs."""
    order = {key: index for index, (key, _declared, _libc) in enumerate(PLATFORM_ROWS)}
    rows = []
    for channel in CHANNELS:
        wanted = set(channel.methods)
        legs = [leg for leg in ci.legs if leg.methods & wanted]
        platforms = sorted({leg.platform for leg in legs}, key=order.__getitem__)
        pythons = sorted({leg.python for leg in legs if leg.python}, key=_minor_key)
        cells = {
            "channel": channel.key,
            "use_when": channel.use_when,
            "status": channel.status,
            "ci": ci_cell(_events_by_workflow(legs), ci.path_filtered),
            "ci_platforms": _code_list(platforms),
            "ci_python": ", ".join(pythons) or NONE,
        }
        rows.append(Row(channel.key, cells))
    return _matrix(
        "ash-install-channels", "ASH install channels", CHANNEL_COLUMNS, rows
    )


def extras_matrix(root: Path) -> Matrix:
    """One row for each extra of pyproject.toml, each with a declared purpose."""
    extras = _extras(root)
    lacking = sorted(set(extras) - set(EXTRA_PURPOSES))
    if lacking:
        raise ModelError(
            f"the extras {lacking} of {PYPROJECT} have no row in EXTRA_PURPOSES; "
            "declare what each is needed for"
        )
    stale = sorted(set(EXTRA_PURPOSES) - set(extras))
    if stale:
        raise ModelError(
            f"EXTRA_PURPOSES has rows for {stale}, which {PYPROJECT} has no extra for"
        )
    sets = _read_record(root)
    rows = []
    for extra, packages in extras.items():
        cells = {
            "extra": extra,
            "packages": _code_list(packages),
            "purpose": EXTRA_PURPOSES[extra],
            "caveat": extra_caveat(sets, extra),
        }
        rows.append(Row(extra, cells))
    return _matrix("extras", "Extras", EXTRA_COLUMNS, rows)


def upgrade_matrix(root: Path) -> Matrix:
    """One row for each arm of the upgrade workflow."""
    read = read_upgrade_arms(root)
    stale = sorted(set(UPGRADE_STARTS) - set(read.arms))
    if stale:
        raise ModelError(
            f"UPGRADE_STARTS describes the arms {stale}, which {UPGRADE_PATHS} has no "
            "arm for"
        )
    rows = []
    for arm in read.arms:
        cells = {
            "upgrade": arm,
            "starts_from": UPGRADE_STARTS.get(arm, "not declared"),
            "ci": ci_cell({UPGRADE_PATHS: read.events[arm]}, read.path_filtered),
        }
        rows.append(Row(arm, cells))
    return _matrix(
        "ash-version-upgrades", "ASH version upgrades", UPGRADE_COLUMNS, rows
    )


def environment_matrices(
    root: Path, scanner_pins: Mapping[str, str] | None = None
) -> list[Matrix]:
    """The five matrices of the tree at ``root``, in ``MATRIX_NAMES`` order.

    ``scanner_pins`` maps a scanner name to its pinned interpreter request. None reads
    them from the scanners' runtime compatibility facets, which imports ASH.
    """
    root = Path(root)
    ci = read_ci(root)
    check_channel_totality(ci)
    pins = read_scanner_python_pins() if scanner_pins is None else dict(scanner_pins)
    return [
        platform_matrix(ci),
        python_matrix(root, ci, pins),
        channel_matrix(ci),
        extras_matrix(root),
        upgrade_matrix(root),
    ]


# --- the second sources and the registry --------------------------------------------


def registered_matrices(scripts: Path | None = None) -> frozenset[str]:
    """The names of the matrices a page of the destination registry renders.

    The registry is read as data, the way the generator reads it, and a block does not
    count as a page: only a page's sections hold a whole matrix.
    """
    path = (_SCRIPTS if scripts is None else Path(scripts)) / "_matrix_destinations.py"
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), path.name)
    except (OSError, SyntaxError, UnicodeDecodeError) as error:
        raise ModelError(f"{path.name} cannot be read: {error}") from error
    pages = None
    for node in tree.body:
        if not (isinstance(node, ast.Assign) and len(node.targets) == 1):
            continue
        target = node.targets[0]
        if not (isinstance(target, ast.Name) and target.id == "PAGES"):
            continue
        if pages is not None:
            raise ModelError(f"{path.name} assigns PAGES more than once")
        try:
            pages = ast.literal_eval(node.value)
        except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
            raise ModelError(
                f"{path.name}: PAGES is not a literal, so it cannot be read without "
                "running the file"
            ) from None
    if not isinstance(pages, (tuple, list)):
        raise ModelError(f"{path.name} does not assign PAGES a tuple of entries")
    return frozenset(
        str(name)
        for page in pages
        if isinstance(page, Mapping)
        for name in page.get("sections", ())
    )


def second_sources(root: Path) -> list[SecondSource]:
    """The matrices' independent inventories, read under ``root``."""
    return [
        SecondSource(
            label="Python versions support matrix",
            matrix="python-versions",
            header_cell="Python",
            names=lambda: python_names(root),
        ),
        SecondSource(
            label="Extras support matrix",
            matrix="extras",
            header_cell="Extra",
            names=lambda: extra_names(root),
        ),
        SecondSource(
            label="ASH version upgrades support matrix",
            matrix="ash-version-upgrades",
            header_cell="Upgrade",
            names=lambda: upgrade_names(root),
        ),
    ]


class _EnvironmentCollector:
    """The collector the generator finds in this module."""

    name = "environments"

    def collect(self, context: CollectContext) -> Sequence[Matrix]:
        return environment_matrices(context.docs_root)

    def second_sources(self) -> Sequence[SecondSource]:
        registered = registered_matrices()
        return [
            source
            for source in second_sources(_REPO_ROOT)
            if source.matrix in registered
        ]


COLLECTOR = _EnvironmentCollector()
