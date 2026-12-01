"""``scripts/check_platform_wheels.py`` and the workflow that runs it.

Why this file exists
--------------------
ASH installs from wheels: nothing in its install path builds a package from source on
the platforms the install page names. Whether that stays true depends on what PyPI
publishes, which changes without a commit here, and on what a new requirement drags
in. The script resolves ASH's requirements with ``uv pip compile --no-build`` for each
platform and Python version, keeps the outcome of every cell in
``scripts/platform_wheels.json`` and fails when

* a measured cell no longer matches its record,
* an alpha member has no recorded row,
* adding the alpha requirements moves a version in the base install's closure.

A second mode plants the two requirements that must break it (a package with no musl
wheels, a pin below the base closure's version) and fails when they do not.

How it is tested
----------------
Nothing here reaches a network. ``uv`` is replaced by ``FakeUv``, which answers from
planted facts, so each outcome the script reports has a test that sets the fact the
script reads: a cell that changes without a re-record, a member with no recorded row,
a clean record, a backtracked pin, a resolution that fails, and an index that cannot
be reached, which must never be recorded as a failed cell.

The tests of the script start no real tool, so nothing here runs ``uv``. That the
``uv`` the workflow installs accepts every flag and platform name the script passes is
measured by the workflow's own runs. One class does run real tools: the tests of the
workflow's first step, ``TestTheStepThatReadsWhatChanged``, run that step's shell and
``git`` for real, against a repository built in a sandbox. They need ``git`` and are
skipped without it (``needs_git``). They never run ``uv`` or the script.

What is not asserted
--------------------
What PyPI publishes today, and what that ``uv`` accepts. The workflow's runs, the weekly
one included, measure both.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tomllib
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from tests.utils.github_actions import (
    StepSandbox,
    base_context,
    load_workflow,
    read_github_output,
    run_step,
)

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "check_platform_wheels.py"
RECORD_PATH = REPO_ROOT / "scripts" / "platform_wheels.json"
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "ash-platform-wheels.yml"
PYPROJECT_PATH = REPO_ROOT / "pyproject.toml"
REGISTRY_PATH = (
    REPO_ROOT / "automated_security_helper" / "base" / "plugin_provisioning.py"
)

NOW = datetime(2026, 11, 27, 12, 0, 0, tzinfo=timezone.utc)
CUTOFF = "2026-11-20T12:00:00Z"
ENVIRONMENT = {"PATH": "/usr/bin", "HOME": "/home/ci"}
CORE = ("requests>=2.0,<3", "rich>=15.0,<16")

#: What a person types to record the matrix, spelled the way the script's usage text and
#: the workflow's comments spell it.
RERECORD = "python scripts/check_platform_wheels.py --record"

#: The files the check reads: what a person changes to move a cell, and so what makes a
#: change worth measuring. The workflow names them twice, as the paths of a push to
#: main and as the list its first step tests a pull request's or a queue entry's
#: changed files against.
INPUT_PATHS = frozenset(
    {
        "pyproject.toml",
        "uv.lock",
        "automated_security_helper/base/plugin_provisioning.py",
        "scripts/check_platform_wheels.py",
        "scripts/platform_wheels.json",
        ".github/workflows/ash-platform-wheels.yml",
    }
)

#: The platforms the script measures, with the name uv gives each. The table is the
#: specification: a platform is added or renamed here and in the script together.
PLATFORM_TABLE = {
    "linux-x86_64-glibc": "x86_64-unknown-linux-gnu",
    "linux-aarch64-glibc": "aarch64-unknown-linux-gnu",
    "linux-x86_64-musl": "x86_64-unknown-linux-musl",
    "linux-aarch64-musl": "aarch64-unknown-linux-musl",
    "macos-aarch64": "aarch64-apple-darwin",
    "macos-x86_64": "x86_64-apple-darwin",
    "windows-x86_64": "x86_64-pc-windows-msvc",
    "windows-aarch64": "aarch64-pc-windows-msvc",
}
MUSL_TRIPLES = frozenset(
    triple for key, triple in PLATFORM_TABLE.items() if key.endswith("-musl")
)

PYPROJECT_TEXT = """\
[project]
name = "demo"
requires-python = ">=3.11,<3.14"
dependencies = [
    "requests>=2.0,<3",
    "rich>=15.0,<16",
    "tomli>=2.0,<2.4; python_full_version < '3.11'",
]

[project.optional-dependencies]
cdk = ["constructs>=10.8,<11"]
symbols = ["tree-sitter>=0.26,<0.27"]
"""

LOCK_TEXT = """\
version = 1
revision = 5
requires-python = ">=3.11, <3.14"

[options]
exclude-newer = "0001-01-01T00:00:00Z" # no effect with a relative value
exclude-newer-span = "P7D"
"""

#: Wording of the failures uv reports, as the script has to read them. The texts are
#: representative, not captured output: the script classifies on the first sentence
#: and treats the rest as detail it may fail to read.
NO_SOLUTION = (
    "  x No solution found when resolving dependencies:\n"
    "  `-> Because {name}==1.0.0 has no usable wheels and you require "
    "{name}==1.0.0, we can conclude that your requirements are unsatisfiable.\n"
)
NETWORK_DOWN = (
    "error: Failed to fetch: `https://pypi.org/simple/{name}/`\n"
    "  Caused by: error sending request for url (https://pypi.org/simple/{name}/)\n"
)
#: What uv printed when it ran offline and a package was not in its cache, measured
#: with uv 0.13.5: the words of a failed resolution, with a hint that the network was
#: disabled.
OFFLINE = (
    "error: No solution found when resolving dependencies\n"
    "  cause: Because {name} was not found in the cache and you require {name}, we "
    "can conclude that your requirements are unsatisfiable.\n"
    "\n"
    "hint: Packages were unavailable because the network was disabled. When the "
    "network is disabled, registry packages may only be read from the cache.\n"
)
BASE_PINS = {"anyio": "4.16.0", "idna": "3.11"}

#: The releases of anyio the fake knows. A resolution settles on the newest one its
#: requirements allow, so a pin below the base closure's version has somewhere to land.
ANYIO_RELEASES = (
    "4.9.0",
    "4.10.0",
    "4.11.0",
    "4.12.0",
    "4.13.0",
    "4.14.0",
    "4.15.0",
    "4.16.0",
)


def _normalized(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


class FakeUv:
    """``uv`` as the script sees it: argv, stdin and an environment in, a result out.

    ``broken`` maps a distribution to the platform triples it cannot be resolved on
    (``"*"`` for every platform). ``versions`` overrides the version one platform
    resolves for one package. ``unreachable`` names distributions whose lookup dies
    with a network error rather than a failed resolution. ``base_pins`` is the closure
    every resolution carries: the newest version each package's own requirements
    allow.

    anyio is the one package with a version history, ``anyio_releases``. Its base pin
    is the newest release the core requirements allow, so a requirement can only
    lower it: ``anyio<V`` settles on the newest release below V that is not newer than
    the base pin, ``anyio>=V`` leaves out the releases below V, and a resolution with
    nothing left fails. ``moves_anyio`` names distributions that drag anyio to the
    release before the base pin, and ``ignore_anyio_plant`` makes an ``anyio<V``
    requirement change nothing.
    """

    def __init__(
        self,
        script,
        *,
        broken=None,
        versions=None,
        unreachable=(),
        moves_anyio=(),
        ignore_anyio_plant=False,
        base_pins=None,
        anyio_releases=ANYIO_RELEASES,
        banner="uv 0.13.4 (0123456789abcdef 2026-11-20)",
    ):
        self.script = script
        self.broken = broken or {}
        self.versions = versions or {}
        self.unreachable = frozenset(unreachable)
        self.moves_anyio = frozenset(moves_anyio)
        self.ignore_anyio_plant = ignore_anyio_plant
        self.base_pins = dict(BASE_PINS if base_pins is None else base_pins)
        self.anyio_releases = tuple(anyio_releases)
        self.banner = banner
        self.calls = []

    def _anyio(self, lines, dragged):
        """The anyio this resolution settles on, or None when no release is allowed."""
        top = _version(self.base_pins["anyio"])
        below = floor = None
        for line in lines:
            upper = re.fullmatch(r"anyio\s*<\s*([0-9][0-9.]*)", line)
            if upper and not self.ignore_anyio_plant:
                bound = _version(upper.group(1))
                below = bound if below is None else min(below, bound)
            lower = re.fullmatch(r"anyio\s*>=\s*([0-9][0-9.]*)", line)
            if lower:
                bound = _version(lower.group(1))
                floor = bound if floor is None else max(floor, bound)
        allowed = [
            release
            for release in {*map(_version, self.anyio_releases), top}
            if release <= top
            and (not dragged or release < top)
            and (below is None or release < below)
            and (floor is None or release >= floor)
        ]
        return ".".join(map(str, max(allowed))) if allowed else None

    def compiles(self):
        return [call for call in self.calls if call[0][1:3] == ["pip", "compile"]]

    def __call__(self, argv, stdin, env):
        self.calls.append((list(argv), stdin, dict(env)))
        if list(argv[1:]) == ["--version"]:
            return self.script.Result(0, self.banner + "\n", "")
        triple = None
        if "--python-platform" in argv:
            triple = argv[argv.index("--python-platform") + 1]
        lines = [line for line in stdin.splitlines() if line.strip()]
        names = [
            _normalized(re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*", line).group(0))
            for line in lines
        ]
        for name in names:
            if name in self.unreachable:
                return self.script.Result(1, "", NETWORK_DOWN.format(name=name))
            where = self.broken.get(name, ())
            if "*" in where or triple in where:
                return self.script.Result(1, "", NO_SOLUTION.format(name=name))
        pins = dict.fromkeys(names, "1.0.0")
        pins.update(self.base_pins)
        if "anyio" in self.base_pins:
            anyio = self._anyio(lines, bool(self.moves_anyio & set(names)))
            if anyio is None:
                return self.script.Result(1, "", NO_SOLUTION.format(name="anyio"))
            pins["anyio"] = anyio
        for (where_triple, name), version in self.versions.items():
            if where_triple == triple and name in pins:
                pins[name] = version
        body = "".join(f"{name}=={version}\n" for name, version in sorted(pins.items()))
        return self.script.Result(0, "# generated by uv\n" + body, "Resolved\n")


class ForkedUv:
    """``FakeUv`` for a package whose version depends on the platform and the Python.

    ``x`` is pinned at ``plain(triple, python)`` in a requirement set that carries no
    ``mover``, and at ``moved(triple, python)`` in one that does. The two can pin the
    same two versions across the grid and still move the boundary between them, which
    is what a comparison of the versions the whole grid uses cannot see.
    """

    def __init__(self, script, plain, moved):
        self.script = script
        self.plain = plain
        self.moved = moved
        self.fake = FakeUv(script, base_pins={**BASE_PINS, "x": "1.0.0"})

    def compiles(self):
        return self.fake.compiles()

    def __call__(self, argv, stdin, env):
        result = self.fake(argv, stdin, env)
        if result.returncode != 0 or list(argv[1:]) == ["--version"]:
            return result
        triple = argv[argv.index("--python-platform") + 1]
        python = argv[argv.index("--python-version") + 1]
        version = (self.moved if "mover" in stdin else self.plain)(triple, python)
        stdout = re.sub(r"(?m)^x==.*\n", lambda _: f"x=={version}\n", result.stdout)
        return self.script.Result(0, stdout, result.stderr)


def _swapped_between_platforms(first, second):
    """``plain`` and ``moved`` for ``ForkedUv``: *first* pins x at 1 and *second* at 2
    without the mover, and the other way round with it. Every other platform pins 1."""

    def plain(triple, python):
        return {first: "1.0.0", second: "2.0.0"}.get(triple, "1.0.0")

    def moved(triple, python):
        return {first: "2.0.0", second: "1.0.0"}.get(triple, "1.0.0")

    return plain, moved


def _boundary_moved_between_pythons(triple, python):
    """x is 1 below Python 3.12 and 2 from it on; with the mover, 1 below 3.13."""
    return "1.0.0" if python < "3.12" else "2.0.0"


def _boundary_moved_between_pythons_with_mover(triple, python):
    return "1.0.0" if python < "3.13" else "2.0.0"


@pytest.fixture(scope="module")
def script():
    spec = importlib.util.spec_from_file_location(
        "ash_check_platform_wheels", SCRIPT_PATH
    )
    assert spec is not None and spec.loader is not None, SCRIPT_PATH
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def register(script):
    return script.load_register(REGISTRY_PATH)


def _pin(register, name, *, spec="==1.0.0", extra="", reason=None, until="", **more):
    excluded = None
    if reason is not None:
        excluded = register.Exclusion(
            reason=register.ExclusionReason(reason),
            detail="planted",
            measured="planted",
            until=until,
        )
    return register.PypiPin(
        distribution=name,
        specifier=spec,
        runtime="uv-tool",
        extra=extra,
        excluded=excluded,
        **more,
    )


def _blocks(register, *pins):
    return {"planted": register.Provisioning(pypi_pins=tuple(pins))}


def _platforms(script, *keys):
    return [platform for platform in script.PLATFORMS if platform.key in keys]


def _real_pyproject():
    return tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))


class TestCells:
    @pytest.mark.parametrize(
        "text,expected",
        [
            ("ok", ("ok", "")),
            ("fail", ("fail", "")),
            ("fail: nono-py", ("fail", "nono-py")),
            ("fail: cryptography, nono-py", ("fail", "cryptography, nono-py")),
            (
                "backtracked: extractcode-7z 16.5.210531 -> 16.5.210525",
                ("backtracked", "extractcode-7z 16.5.210531 -> 16.5.210525"),
            ),
        ],
    )
    def test_a_cell_is_a_status_and_an_optional_detail(self, script, text, expected):
        assert script.parse_cell(text) == expected
        assert script.render_cell(*expected) == text

    @pytest.mark.parametrize(
        "text",
        [
            "",
            "OK",
            "okay",
            "ok: why",
            "fail:",
            "fail:x",
            "unmeasured",
            " ok",
            "ok ",
            "pass",
            "fail: a\nb",
        ],
    )
    def test_a_malformed_cell_is_refused(self, script, text):
        with pytest.raises(script.RecordError):
            script.parse_cell(text)

    def test_a_cell_is_rendered_only_from_a_known_status(self, script):
        with pytest.raises(ValueError):
            script.render_cell("unmeasured")
        with pytest.raises(ValueError):
            script.render_cell("ok", "a detail")


class TestTheCooldownWindow:
    @pytest.mark.parametrize(
        "text,expected",
        [
            ("P7D", timedelta(days=7)),
            ("P1W", timedelta(weeks=1)),
            ("P2W3D", timedelta(days=17)),
            ("PT36H", timedelta(hours=36)),
            ("P1DT12H", timedelta(days=1, hours=12)),
            ("PT90M", timedelta(minutes=90)),
            ("PT30S", timedelta(seconds=30)),
        ],
    )
    def test_an_iso_duration_is_read(self, script, text, expected):
        assert script.parse_duration(text) == expected

    @pytest.mark.parametrize(
        "text",
        ["", "P", "PT", "7 days", "P1M", "P1Y", "p7d", "P-7D", "P7", "PT7", "P1D2H"],
    )
    def test_a_duration_with_no_fixed_length_or_no_form_is_refused(self, script, text):
        with pytest.raises(ValueError):
            script.parse_duration(text)

    def test_the_cutoff_is_the_lock_span_before_now(self, script):
        cutoff = script.read_cutoff(LOCK_TEXT, NOW)
        assert script.format_timestamp(cutoff) == CUTOFF

    def test_the_placeholder_timestamp_is_not_a_cutoff(self, script):
        lock = LOCK_TEXT.replace("exclude-newer-span", "# exclude-newer-span")
        with pytest.raises(ValueError, match="exclude-newer"):
            script.read_cutoff(lock, NOW)

    def test_an_absolute_timestamp_is_used_when_the_lock_has_no_span(self, script):
        lock = LOCK_TEXT.replace(
            'exclude-newer = "0001-01-01T00:00:00Z"',
            'exclude-newer = "2026-11-19T19:11:25Z"',
        ).replace('exclude-newer-span = "P7D"\n', "")
        cutoff = script.read_cutoff(lock, NOW)
        assert script.format_timestamp(cutoff) == "2026-11-19T19:11:25Z"

    def test_the_span_wins_over_a_stored_timestamp(self, script):
        lock = LOCK_TEXT.replace(
            'exclude-newer = "0001-01-01T00:00:00Z"',
            'exclude-newer = "2026-01-01T00:00:00Z"',
        )
        assert script.format_timestamp(script.read_cutoff(lock, NOW)) == CUTOFF

    @pytest.mark.parametrize(
        "lock",
        ["", "version = 1\n", "[options]\n", "[options\nbroken"],
    )
    def test_a_lock_with_no_readable_cooldown_is_refused(self, script, lock):
        with pytest.raises(ValueError):
            script.read_cutoff(lock, NOW)

    def test_a_timestamp_drops_fractions_and_never_rounds_up(self, script):
        moment = datetime(2026, 11, 27, 12, 0, 0, 999999, tzinfo=timezone.utc)
        assert script.format_timestamp(moment) == "2026-11-27T12:00:00Z"

    def test_a_timestamp_without_a_zone_is_refused(self, script):
        with pytest.raises(ValueError):
            script.format_timestamp(datetime(2026, 11, 27, 12, 0, 0))

    def test_a_timestamp_reads_back_the_way_it_is_written(self, script):
        assert script.parse_timestamp(CUTOFF) == datetime(
            2026, 11, 20, 12, 0, 0, tzinfo=timezone.utc
        )
        with pytest.raises(ValueError):
            script.parse_timestamp("2026-11-20")


class TestPythonVersions:
    @pytest.mark.parametrize(
        "requires,expected",
        [
            (">=3.11,<3.15", ("3.11", "3.12", "3.13", "3.14")),
            (">=3.12,<3.14", ("3.12", "3.13")),
            (">= 3.11, < 3.15", ("3.11", "3.12", "3.13", "3.14")),
            ("<3.15,>=3.11", ("3.11", "3.12", "3.13", "3.14")),
        ],
    )
    def test_the_minors_between_the_bounds_are_measured(
        self, script, requires, expected
    ):
        assert script.python_versions(requires) == expected

    @pytest.mark.parametrize(
        "requires", [">=3.11", "~=3.11", ">=3.12,<3.12", ">=3.11,<4.0", "", "3.11"]
    )
    def test_a_range_that_cannot_be_enumerated_is_refused(self, script, requires):
        with pytest.raises(ValueError):
            script.python_versions(requires)


class TestRequirementSets:
    def test_the_sets_follow_the_real_pyproject(self, script, register):
        pyproject = _real_pyproject()
        sets = script.requirement_sets(pyproject, register.PROVISIONING)
        core = tuple(pyproject["project"]["dependencies"])
        assert sets["core"] == core
        extras = pyproject["project"].get("optional-dependencies", {})
        for extra, requirements in extras.items():
            if extra == "alpha":
                continue
            assert sets[f"core+{extra}"] == (*core, *requirements)

    def test_every_alpha_candidate_of_the_real_register_has_a_row(
        self, script, register
    ):
        pyproject = _real_pyproject()
        sets = script.requirement_sets(pyproject, register.PROVISIONING)
        candidates = {
            f"core+alpha:{_normalized(pin.distribution)}"
            for block in register.PROVISIONING.values()
            for pin in block.pypi_pins
            if pin.extra == "alpha"
            or (pin.excluded is not None and pin.excluded.reason.value == "owner_hold")
        }
        assert {row for row in sets if row.startswith("core+alpha:")} == candidates
        assert ("core+alpha" in sets) == bool(candidates)

    def test_a_pin_renders_with_its_markers_and_its_with_requirements(
        self, script, register
    ):
        pin = _pin(
            register,
            "scancode-toolkit",
            spec="==32.5.0",
            extra="alpha",
            with_requirements=("pluggy<1.7",),
            python_marker="python_version < '3.14'",
            platform_marker="sys_platform != 'win32'",
        )
        marker = "python_version < '3.14' and sys_platform != 'win32'"
        assert script.render_pin(pin) == (
            f"scancode-toolkit==32.5.0; {marker}",
            f"pluggy<1.7; {marker}",
        )

    def test_one_marker_stands_alone_and_none_leaves_the_bare_requirement(
        self, script, register
    ):
        one = _pin(
            register, "a", extra="alpha", platform_marker="sys_platform != 'win32'"
        )
        none = _pin(register, "b", spec=">=2,<3", extra="alpha")
        assert script.render_pin(one) == ("a==1.0.0; sys_platform != 'win32'",)
        assert script.render_pin(none) == ("b>=2,<3",)

    def test_a_marker_with_or_is_parenthesised_before_it_is_joined(
        self, script, register
    ):
        pin = _pin(
            register,
            "a",
            extra="alpha",
            python_marker="python_version < '3.12' or python_version >= '3.14'",
            platform_marker="sys_platform != 'win32'",
        )
        expected = (
            "a==1.0.0; (python_version < '3.12' or python_version >= '3.14') "
            "and sys_platform != 'win32'"
        )
        assert script.render_pin(pin) == (expected,)

    def test_members_and_held_pins_are_measured_and_the_rest_are_not(
        self, script, register
    ):
        blocks = _blocks(
            register,
            _pin(register, "Member_A", extra="alpha"),
            _pin(register, "held-b", reason="owner_hold"),
            _pin(register, "conflict-c", reason="core_pin_conflict"),
            _pin(register, "cooling-d", reason="cooldown", until="2026-12-01"),
        )
        pyproject = {"project": {"dependencies": list(CORE)}}
        sets = script.requirement_sets(pyproject, blocks)
        assert set(sets) == {
            "core",
            "core+alpha",
            "core+alpha:member-a",
            "core+alpha:held-b",
        }
        assert sets["core+alpha:member-a"] == (*CORE, "Member_A==1.0.0")
        assert sets["core+alpha"] == (*CORE, "held-b==1.0.0", "Member_A==1.0.0")

    def test_no_candidate_means_no_alpha_row_at_all(self, script, register):
        blocks = _blocks(register, _pin(register, "x", reason="no_wheels"))
        sets = script.requirement_sets(
            {"project": {"dependencies": list(CORE)}}, blocks
        )
        assert set(sets) == {"core"}

    def test_the_register_is_the_alpha_source_not_pyproject(self, script, register):
        pyproject = {
            "project": {
                "dependencies": list(CORE),
                "optional-dependencies": {"alpha": ["ghost>=1"], "cdk": ["c>=1"]},
            }
        }
        sets = script.requirement_sets(pyproject, _blocks(register))
        assert set(sets) == {"core", "core+cdk"}

    def test_only_members_must_have_a_recorded_row(self, script, register):
        blocks = _blocks(
            register,
            _pin(register, "member-a", extra="alpha"),
            _pin(register, "held-b", reason="owner_hold"),
        )
        assert script.member_rows(blocks) == {"core+alpha", "core+alpha:member-a"}
        assert script.member_rows(_blocks(register)) == set()


class TestTheCommands:
    def test_the_platform_table_is_the_specification(self, script):
        assert {p.key: p.triple for p in script.PLATFORMS} == PLATFORM_TABLE
        assert len({p.triple for p in script.PLATFORMS}) == len(script.PLATFORMS)

    def test_only_macos_sets_a_deployment_target(self, script):
        for platform in script.PLATFORMS:
            expected = (
                {"MACOSX_DEPLOYMENT_TARGET": "14.0"}
                if platform.key.startswith("macos-")
                else {}
            )
            assert dict(platform.env) == expected, platform.key

    def test_a_cell_is_one_no_build_compile_for_one_platform(self, script):
        platform = _platforms(script, "linux-x86_64-musl")[0]
        assert script.cell_command("uv", platform, "3.12", CUTOFF) == [
            "uv",
            "pip",
            "compile",
            "--no-build",
            "--no-config",
            "--default-index",
            "https://pypi.org/simple",
            "--python-platform",
            "x86_64-unknown-linux-musl",
            "--python-version",
            "3.12",
            "--exclude-newer",
            CUTOFF,
            "-",
        ]

    def test_the_command_the_record_describes_names_every_flag_a_cell_passes(
        self, script
    ):
        platform = _platforms(script, "linux-x86_64-glibc")[0]
        argv = script.cell_command("uv", platform, "3.12", CUTOFF)
        flags = [word for word in argv if word.startswith("--")]
        assert "--default-index" in flags and "--exclude-newer" in flags, flags
        for flag in flags:
            assert flag in script.COMMAND_TEMPLATE, flag

    def test_the_child_environment_keeps_the_runner_and_drops_the_index_settings(
        self, script
    ):
        base = {
            "PATH": "/usr/bin",
            "HOME": "/home/ci",
            "UV_CACHE_DIR": "/cache",
            "UV_INDEX_URL": "https://evil.invalid/simple",
            "UV_EXTRA_INDEX_URL": "https://evil.invalid/extra",
            "UV_DEFAULT_INDEX": "https://evil.invalid/simple",
            "UV_EXCLUDE_NEWER": "2000-01-01T00:00:00Z",
            "PIP_INDEX_URL": "https://evil.invalid/simple",
            "GITHUB_TOKEN": "not-for-a-resolver",
        }
        env = script.child_environment(base)
        assert env == {"PATH": "/usr/bin", "HOME": "/home/ci", "UV_CACHE_DIR": "/cache"}

    def test_a_macos_cell_carries_its_deployment_target(self, script):
        macos = _platforms(script, "macos-aarch64")[0]
        env = script.child_environment({"PATH": "/usr/bin"}, macos)
        assert env["MACOSX_DEPLOYMENT_TARGET"] == "14.0"
        linux = _platforms(script, "linux-x86_64-glibc")[0]
        assert "MACOSX_DEPLOYMENT_TARGET" not in script.child_environment(
            {"PATH": "/usr/bin"}, linux
        )


class TestReadingUvsAnswers:
    def test_pins_are_read_past_comments_markers_and_extras(self, script):
        output = (
            "# This file was autogenerated by uv via the following command:\n"
            "#    uv pip compile --no-build\n"
            "annotated-types==0.7.0\n"
            "    # via pydantic\n"
            "anyio==4.16.0 ; python_full_version >= '3.11'\n"
            "Typing_Extensions==4.15.0\n"
            "requests[socks]==2.34.0\n"
            "\n"
        )
        assert script.parse_pins(output) == {
            "annotated-types": ("0.7.0",),
            "anyio": ("4.16.0",),
            "typing-extensions": ("4.15.0",),
            "requests": ("2.34.0",),
        }

    def test_a_universal_fork_keeps_every_version_it_resolved(self, script):
        output = (
            "numpy==1.26.4 ; python_full_version < '3.12'\n"
            "numpy==2.0.1 ; python_full_version >= '3.12'\n"
        )
        assert script.parse_pins(output) == {"numpy": ("1.26.4", "2.0.1")}

    def test_only_a_failed_resolution_counts_as_a_failed_cell(self, script):
        assert script.resolution_failed(NO_SOLUTION.format(name="x"))
        assert script.resolution_failed(
            "x No solution found when resolving dependencies for split "
            "(python_full_version == '3.12.*'):"
        )
        for stderr in (
            "",
            NETWORK_DOWN.format(name="x"),
            "error: unexpected argument",
            OFFLINE.format(name="x"),
        ):
            assert not script.resolution_failed(stderr), stderr

    @pytest.mark.parametrize(
        "stderr,expected",
        [
            (
                (
                    "Because nono-py==0.16.0 has no usable wheels and you require "
                    "nono-py==0.16.0, we can conclude that your requirements are "
                    "unsatisfiable."
                ),
                ("nono-py",),
            ),
            (
                (
                    "Because only pygit2<=1.18.2 is available and pygit2==1.18.2 has "
                    "no usable wheels, we can conclude that all versions of pygit2 "
                    "cannot be used."
                ),
                ("pygit2",),
            ),
            (
                (
                    "Because cryptography==50.0.2 has no wheels with a matching "
                    "platform tag (e.g., `macosx_14_0_x86_64`) and you require "
                    "cryptography>=50.0.2"
                ),
                ("cryptography",),
            ),
            (
                (
                    "Because b==1 has no usable wheels. And because a==2 has no "
                    "usable wheels and b==1 has no usable wheels, a conclusion."
                ),
                ("a", "b"),
            ),
            (
                (
                    "Because tree-sitter>=0.26.0,<=0.26.3 has no usable wheels and "
                    "you require tree-sitter>=0.26.0, we can conclude that your "
                    "requirements are unsatisfiable."
                ),
                ("tree-sitter",),
            ),
            (
                (
                    "Because only pygit2>=1.18,<2 is available and pygit2>=1.18,<2 "
                    "has no wheels with a matching platform tag, we can conclude "
                    "that your requirements are unsatisfiable."
                ),
                ("pygit2",),
            ),
            ("Because nothing in this message names a wheel problem.", ()),
        ],
    )
    def test_the_blockers_are_the_distributions_with_no_usable_wheel(
        self, script, stderr, expected
    ):
        assert script.blockers(stderr) == expected

    def test_a_workflow_command_in_tool_output_is_defused(self, script):
        text = "ok\n::error::boom\r::warning::x\n  ::notice::y\nvalue ##[error]z"
        cleaned = script.defuse(text)
        assert all(not line.lstrip().startswith("::") for line in cleaned.splitlines())
        assert "##[" not in cleaned
        assert "boom" in cleaned and "value" in cleaned

    def test_plain_text_is_left_alone(self, script):
        assert script.defuse("Resolved 3 packages in 12ms\n") == (
            "Resolved 3 packages in 12ms\n"
        )

    def test_uvs_version_is_read_from_its_banner(self, script):
        fake = FakeUv(script)
        assert script.read_uv_version(fake, "uv", ENVIRONMENT) == "0.13.4"

    def test_a_banner_that_is_not_uvs_is_refused(self, script):
        fake = FakeUv(script, banner="not a version banner")
        with pytest.raises(script.ResolverError):
            script.read_uv_version(fake, "uv", ENVIRONMENT)


class TestMeasuring:
    def test_every_cell_of_every_set_is_measured_once(self, script):
        fake = FakeUv(script)
        sets = {"core": ("requests>=2",), "core+x": ("requests>=2", "x>=1")}
        measured = script.measure_sets(
            fake, "uv", sets, ("3.11", "3.12"), CUTOFF, ENVIRONMENT
        )
        assert set(measured) == set(sets)
        for rows in measured.values():
            assert set(rows) == set(PLATFORM_TABLE)
            for cells in rows.values():
                assert cells == {"3.11": "ok", "3.12": "ok"}
        assert len(fake.compiles()) == len(sets) * len(PLATFORM_TABLE) * 2
        assert fake.compiles()[0][1] == "requests>=2\n"

    def test_each_call_names_its_own_platform_and_python(self, script):
        fake = FakeUv(script)
        script.measure_sets(
            fake, "uv", {"core": ("a",)}, ("3.11", "3.13"), CUTOFF, ENVIRONMENT
        )
        seen = set()
        for argv, _, _ in fake.compiles():
            seen.add(
                (
                    argv[argv.index("--python-platform") + 1],
                    argv[argv.index("--python-version") + 1],
                )
            )
        assert seen == {
            (triple, python)
            for triple in PLATFORM_TABLE.values()
            for python in ("3.11", "3.13")
        }

    def test_a_failed_resolution_is_a_failed_cell_with_its_blocker(self, script):
        fake = FakeUv(script, broken={"tree-sitter": {"aarch64-unknown-linux-musl"}})
        sets = {"core": ("a",), "core+symbols": ("a", "tree-sitter>=0.26")}
        measured = script.measure_sets(fake, "uv", sets, ("3.12",), CUTOFF, ENVIRONMENT)
        assert measured["core+symbols"]["linux-aarch64-musl"] == {
            "3.12": "fail: tree-sitter"
        }
        assert measured["core+symbols"]["linux-x86_64-musl"] == {"3.12": "ok"}
        assert {
            cell for cells in measured["core"].values() for cell in cells.values()
        } == {"ok"}

    def test_an_unreachable_index_is_never_a_cell(self, script):
        fake = FakeUv(script, unreachable={"tree-sitter"})
        sets = {"core+symbols": ("a", "tree-sitter>=0.26")}
        with pytest.raises(script.ResolverError, match="Failed to fetch"):
            script.measure_sets(fake, "uv", sets, ("3.12",), CUTOFF, ENVIRONMENT)

    def test_a_flag_uv_does_not_know_is_not_a_cell_either(self, script):
        def runner(argv, stdin, env):
            return script.Result(2, "", "error: unexpected argument '--frobnicate'\n")

        with pytest.raises(script.ResolverError, match="unexpected argument"):
            script.measure_sets(
                runner, "uv", {"core": ("a",)}, ("3.12",), CUTOFF, ENVIRONMENT
            )

    def test_uvs_offline_mode_is_not_a_cell_either(self, script):
        def runner(argv, stdin, env):
            return script.Result(1, "", OFFLINE.format(name="a"))

        with pytest.raises(script.ResolverError, match="network was disabled"):
            script.measure_sets(
                runner, "uv", {"core": ("a",)}, ("3.12",), CUTOFF, ENVIRONMENT
            )

    def test_a_runner_that_gives_up_stops_the_measurement(self, script):
        def runner(argv, stdin, env):
            raise script.ResolverError("uv timed out after 300 s")

        with pytest.raises(script.ResolverError, match="timed out"):
            script.measure_sets(
                runner, "uv", {"core": ("a",)}, ("3.12",), CUTOFF, ENVIRONMENT
            )

    def test_a_runner_that_gives_up_names_the_cell_it_gave_up_on(self, script):
        def runner(argv, stdin, env):
            raise script.ResolverError("uv timed out after 300 s")

        with pytest.raises(script.ResolverError) as raised:
            script.measure_sets(
                runner, "uv", {"core+x": ("a",)}, ("3.12",), CUTOFF, ENVIRONMENT
            )
        message = str(raised.value)
        assert "core+x / linux-x86_64-glibc / 3.12" in message, message
        assert "timed out after 300 s" in message, message

    def test_the_runner_reports_a_timeout_without_naming_a_cell(
        self, script, monkeypatch
    ):
        # The cell is named once, by the caller: the test named
        # test_a_runner_that_gives_up_names_the_cell_it_gave_up_on puts it in front of
        # this text. The runner says what happened to uv and nothing else.
        def hang(argv, **kwargs):
            raise subprocess.TimeoutExpired(argv, kwargs["timeout"])

        monkeypatch.setattr(script.subprocess, "run", hang)
        platform = _platforms(script, "linux-aarch64-musl")[0]
        for argv in (
            script.cell_command("uv", platform, "3.12", CUTOFF),
            ["uv", "--version"],
        ):
            with pytest.raises(script.ResolverError) as raised:
                script.run_uv(argv, "a\n", {})
            assert str(raised.value) == "uv timed out after 300 s", argv

    def _requests_cells(self, script, versions, *, broken=None):
        """The ``core`` row's cells for Python 3.12 when the platforms named in
        *versions* (triple to version) resolve ``requests`` at that version, and every
        other platform resolves it at 1.0.0."""
        fake = FakeUv(
            script,
            broken=broken,
            versions={(triple, "requests"): v for triple, v in versions.items()},
        )
        measured = script.measure_sets(
            fake, "uv", {"core": ("requests>=0.1",)}, ("3.12",), CUTOFF, ENVIRONMENT
        )
        return {key: row["3.12"] for key, row in measured["core"].items()}

    def test_a_pin_older_than_the_newest_any_platform_resolved_is_backtracked(
        self, script
    ):
        cells = self._requests_cells(script, {"aarch64-unknown-linux-musl": "0.9.0"})
        assert cells["linux-aarch64-musl"] == "backtracked: requests 1.0.0 -> 0.9.0"
        assert {v for key, v in cells.items() if key != "linux-aarch64-musl"} == {"ok"}

    def test_a_platform_that_failed_to_resolve_is_no_reference(self, script):
        cells = self._requests_cells(
            script,
            {"aarch64-unknown-linux-musl": "0.9.0"},
            broken={"requests": {"x86_64-unknown-linux-gnu"}},
        )
        assert cells["linux-x86_64-glibc"] == "fail: requests"
        assert cells["linux-aarch64-glibc"] == "ok"
        assert cells["linux-aarch64-musl"] == "backtracked: requests 1.0.0 -> 0.9.0"

    def test_the_first_platform_is_the_one_that_backtracked_when_it_is_held_back(
        self, script
    ):
        first = script.PLATFORMS[0]
        cells = self._requests_cells(script, {first.triple: "0.9.0"})
        assert cells.pop(first.key) == "backtracked: requests 1.0.0 -> 0.9.0"
        assert set(cells.values()) == {"ok"}

    def test_both_glibc_platforms_held_back_are_the_two_that_backtracked(self, script):
        cells = self._requests_cells(
            script,
            {"x86_64-unknown-linux-gnu": "0.9.0", "aarch64-unknown-linux-gnu": "0.9.0"},
        )
        held = {"linux-x86_64-glibc", "linux-aarch64-glibc"}
        for key, cell in cells.items():
            expected = "backtracked: requests 1.0.0 -> 0.9.0" if key in held else "ok"
            assert cell == expected, key

    def test_a_platform_that_resolved_a_newer_version_is_not_the_one_that_backtracked(
        self, script
    ):
        cells = self._requests_cells(script, {"x86_64-pc-windows-msvc": "1.1.0"})
        assert cells["windows-x86_64"] == "ok"
        for key, cell in cells.items():
            if key != "windows-x86_64":
                assert cell == "backtracked: requests 1.1.0 -> 1.0.0", key

    @pytest.mark.parametrize(
        "older,newer",
        [
            ("1.9.0", "1.10.0"),
            ("1.0rc1", "1.0"),
            ("1.0.dev1", "1.0a1"),
            ("1.0a2", "1.0b1"),
            ("1.0b2", "1.0rc1"),
            ("1.0", "1.0.post1"),
            ("1.0.post1", "1.0.post2"),
            ("1.0", "1.0.0.1"),
            ("2.0", "1!0.5"),
            ("1.0+a", "1.0+b"),
            ("1.0+b", "1.0+1"),
            ("1.0+1", "1.0+2"),
            ("1.0", "1.0+a"),
            ("1.0a1", "1.0a2"),
            ("1.0.dev1", "1.0.dev2"),
            ("1.0a1.dev1", "1.0a1"),
            ("1.0.post1.dev1", "1.0.post1"),
        ],
    )
    def test_versions_are_ordered_the_way_pep_440_orders_them(
        self, script, older, newer
    ):
        # The first platform is the one held back, so a reference taken from it
        # would reverse every one of these labels.
        first, *others = script.PLATFORMS
        versions = {first.triple: older, **{p.triple: newer for p in others}}
        cells = self._requests_cells(script, versions)
        assert cells.pop(first.key) == f"backtracked: requests {newer} -> {older}"
        assert set(cells.values()) == {"ok"}

    @pytest.mark.parametrize(
        "spelled,other",
        [
            ("1.0", "1.0.0"),
            ("1.0.0", "1.0"),
            ("1.0a1", "1.0alpha1"),
            ("1.0b1", "1.0beta1"),
            ("1.0rc1", "1.0c1"),
            ("1.0rc1", "1.0preview1"),
            ("1.0rc1", "1.0RC1"),
            ("1.0.post1", "1.0-1"),
            ("1.0.post1", "1.0rev1"),
            ("1.0.dev1", "1.0dev1"),
            ("1.0", "v1.0"),
        ],
    )
    def test_one_version_spelled_two_ways_is_not_a_backtrack(
        self, script, spelled, other
    ):
        first, *others = script.PLATFORMS
        versions = {first.triple: spelled, **{p.triple: other for p in others}}
        assert set(self._requests_cells(script, versions).values()) == {"ok"}

    def test_versions_every_platform_agrees_on_are_never_ordered(self, script):
        # uv prints normalized versions, but nothing about a package every platform
        # pinned alike needs reading, so an odd one costs the run nothing.
        versions = {p.triple: "odd.version" for p in script.PLATFORMS}
        assert set(self._requests_cells(script, versions).values()) == {"ok"}

    def test_a_version_that_cannot_be_ordered_stops_the_measurement(self, script):
        first = script.PLATFORMS[0]
        with pytest.raises(script.ResolverError, match="cannot order.*odd.version"):
            self._requests_cells(script, {first.triple: "odd.version"})

    def _core_cells(self, script, runner, requirements):
        """The ``core`` row's cells for Python 3.12 under *runner*."""
        measured = script.measure_sets(
            runner, "uv", {"core": tuple(requirements)}, ("3.12",), CUTOFF, ENVIRONMENT
        )
        return {key: row["3.12"] for key, row in measured["core"].items()}

    def _pinned_twice(self, script, triple, first, second):
        """``uv`` for a ``requests`` row, except that the platform *triple* pins it at
        *second* as well as at *first*, as a resolution that holds different versions
        for different markers prints it."""
        fake = FakeUv(script, versions={(triple, "requests"): first})

        def runner(argv, stdin, env):
            result = fake(argv, stdin, env)
            if result.returncode == 0 and triple in argv:
                extra = f"requests=={second}\n"
                return script.Result(0, result.stdout + extra, result.stderr)
            return result

        return runner

    def test_a_platform_that_pinned_the_newest_among_several_versions_is_not_behind(
        self, script
    ):
        runner = self._pinned_twice(
            script, "aarch64-unknown-linux-musl", "1.0.0", "0.9.0"
        )
        cells = self._core_cells(script, runner, ["requests>=0.1"])
        assert set(cells.values()) == {"ok"}

    def test_a_platform_with_only_older_pins_names_every_one_of_them(self, script):
        runner = self._pinned_twice(
            script, "aarch64-unknown-linux-musl", "0.9.0", "0.8.0"
        )
        cells = self._core_cells(script, runner, ["requests>=0.1"])
        expected = "backtracked: requests 1.0.0 -> 0.8.0, 0.9.0"
        assert cells.pop("linux-aarch64-musl") == expected
        assert set(cells.values()) == {"ok"}

    @pytest.mark.parametrize("count", [5, 6, 8])
    def test_a_cell_names_five_packages_and_counts_the_rest(self, script, count):
        names = ["aa", "ab", "ac", "ad", "ae", "af", "ag", "ah"][:count]
        triple = "aarch64-unknown-linux-musl"
        fake = FakeUv(script, versions={(triple, name): "0.9.0" for name in names})
        cells = self._core_cells(script, fake, [f"{name}>=0.1" for name in names])
        shown = "; ".join(f"{name} 1.0.0 -> 0.9.0" for name in names[:5])
        rest = f"; and {count - 5} more" if count > 5 else ""
        assert cells["linux-aarch64-musl"] == f"backtracked: {shown}{rest}"

    def test_the_macos_target_reaches_the_resolver_and_the_index_settings_do_not(
        self, script
    ):
        fake = FakeUv(script)
        base = {**ENVIRONMENT, "UV_INDEX_URL": "https://evil.invalid/simple"}
        script.measure_sets(fake, "uv", {"core": ("a",)}, ("3.12",), CUTOFF, base)
        for argv, _, env in fake.compiles():
            triple = argv[argv.index("--python-platform") + 1]
            assert "UV_INDEX_URL" not in env
            assert ("MACOSX_DEPLOYMENT_TARGET" in env) == triple.endswith("-darwin")


class TestComparing:
    RECORDED = {
        "core": {
            "linux-x86_64-glibc": {"3.11": "ok", "3.12": "ok"},
            "linux-x86_64-musl": {"3.11": "ok", "3.12": "fail: nono-py"},
        }
    }

    def _measured(self):
        return json.loads(json.dumps(self.RECORDED))

    def test_a_clean_record_passes(self, script):
        assert script.compare(self.RECORDED, self._measured()) == []

    def test_a_cell_that_changes_without_a_rerecord_fails(self, script):
        measured = self._measured()
        measured["core"]["linux-x86_64-glibc"]["3.12"] = "fail: pygit2"
        findings = script.compare(self.RECORDED, measured)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.kind == "changed"
        assert finding.blocking
        assert finding.where == "core / linux-x86_64-glibc / 3.12"
        assert finding.message == "recorded ok, measured fail: pygit2"

    @pytest.mark.parametrize(
        "recorded,measured",
        [
            ("ok", "fail"),
            ("fail", "ok"),
            ("ok", "backtracked: a 1 -> 0"),
            ("backtracked: a 1 -> 0", "ok"),
            ("fail: a", "backtracked: a 1 -> 0"),
        ],
    )
    def test_any_change_of_status_is_a_change(self, script, recorded, measured):
        before = {"core": {"p": {"3.12": recorded}}}
        after = {"core": {"p": {"3.12": measured}}}
        assert [f.kind for f in script.compare(before, after)] == ["changed"]

    @pytest.mark.parametrize(
        "recorded,measured",
        [
            ("fail: nono-py", "fail: pygit2"),
            ("fail", "fail: nono-py"),
            ("backtracked: a 1 -> 0", "backtracked: b 2 -> 1"),
        ],
    )
    def test_a_change_of_detail_alone_is_not_a_change(self, script, recorded, measured):
        before = {"core": {"p": {"3.12": recorded}}}
        after = {"core": {"p": {"3.12": measured}}}
        assert script.compare(before, after) == []

    def test_a_member_with_no_recorded_row_fails(self, script):
        measured = {
            **self._measured(),
            "core+alpha:member-a": {"linux-x86_64-glibc": {"3.11": "ok", "3.12": "ok"}},
        }
        findings = script.compare(
            self.RECORDED, measured, members={"core+alpha:member-a"}
        )
        assert [(f.kind, f.where, f.blocking) for f in findings] == [
            ("member-row", "core+alpha:member-a", True)
        ]

    def test_a_row_that_is_not_a_member_is_a_note_until_completeness_is_required(
        self, script
    ):
        measured = {
            **self._measured(),
            "core+symbols": {"linux-x86_64-glibc": {"3.11": "ok", "3.12": "ok"}},
        }
        notes = script.compare(self.RECORDED, measured)
        assert [(f.kind, f.where, f.blocking) for f in notes] == [
            ("unrecorded-row", "core+symbols", False)
        ]
        strict = script.compare(self.RECORDED, measured, require_complete=True)
        assert [(f.kind, f.blocking) for f in strict] == [("unrecorded-row", True)]

    def test_a_row_that_fails_for_want_of_a_record_is_not_called_uncompared(
        self, script
    ):
        measured = {
            **self._measured(),
            "core+symbols": {"linux-x86_64-glibc": {"3.11": "ok", "3.12": "ok"}},
        }
        (note,) = script.compare(self.RECORDED, measured)
        (required,) = script.compare(self.RECORDED, measured, require_complete=True)
        assert "no recorded row" in note.message and "not compared" in note.message
        assert required.blocking
        assert "no recorded row" in required.message
        assert "not compared" not in required.message

    def test_a_recorded_row_that_is_no_longer_measured_fails(self, script):
        recorded = {**self.RECORDED, "core+gone": self.RECORDED["core"]}
        findings = script.compare(recorded, self._measured())
        assert [(f.kind, f.where, f.blocking) for f in findings] == [
            ("stale-row", "core+gone", True)
        ]

    def test_a_python_or_platform_the_record_lacks_is_a_shape_change(self, script):
        measured = self._measured()
        measured["core"]["linux-x86_64-glibc"]["3.13"] = "ok"
        measured["core"]["linux-aarch64-musl"] = {"3.11": "ok", "3.12": "ok"}
        findings = script.compare(self.RECORDED, measured)
        assert [(f.kind, f.where, f.blocking) for f in findings] == [
            ("shape", "core", True)
        ]
        assert "3.13" in findings[0].message
        assert "linux-aarch64-musl" in findings[0].message

    def test_a_cell_the_script_no_longer_measures_is_a_shape_change(self, script):
        measured = self._measured()
        del measured["core"]["linux-x86_64-musl"]
        findings = script.compare(self.RECORDED, measured)
        assert [f.kind for f in findings] == ["shape"]
        assert "linux-x86_64-musl" in findings[0].message

    def test_findings_come_back_in_a_fixed_order(self, script):
        measured = self._measured()
        measured["core"]["linux-x86_64-musl"]["3.11"] = "fail"
        measured["core"]["linux-x86_64-glibc"]["3.12"] = "fail"
        findings = script.compare(self.RECORDED, measured)
        assert [f.where for f in findings] == [
            "core / linux-x86_64-glibc / 3.12",
            "core / linux-x86_64-musl / 3.11",
        ]


class TestTheBaseClosure:
    CORE_CLOSURE = {"anyio": ("4.16.0",), "idna": ("3.11",), "rich": ("15.0.0",)}

    def test_a_moved_version_is_reported_with_both_versions(self, script):
        moved = {**self.CORE_CLOSURE, "anyio": ("4.15.0",)}
        lines = script.closure_differences(self.CORE_CLOSURE, moved)
        assert len(lines) == 1
        assert "anyio" in lines[0] and "4.16.0" in lines[0] and "4.15.0" in lines[0]

    def test_a_package_that_drops_out_is_reported(self, script):
        without = {k: v for k, v in self.CORE_CLOSURE.items() if k != "idna"}
        lines = script.closure_differences(self.CORE_CLOSURE, without)
        assert len(lines) == 1 and "idna" in lines[0]

    def test_a_new_package_and_a_second_fork_are_not_differences(self, script):
        grown = {**self.CORE_CLOSURE, "pygit2": ("1.18.2",)}
        assert script.closure_differences(self.CORE_CLOSURE, grown) == []

    def test_a_second_version_of_a_base_package_is_a_difference(self, script):
        forked = {**self.CORE_CLOSURE, "idna": ("3.11", "3.12")}
        assert len(script.closure_differences(self.CORE_CLOSURE, forked)) == 1

    def test_equal_closures_have_no_differences(self, script):
        assert script.closure_differences(self.CORE_CLOSURE, self.CORE_CLOSURE) == []

    @staticmethod
    def _findings(script, fake, *, pythons=("3.11",), alpha=("x>=1",)):
        """``closure_findings`` over what *fake* answers for the core, and for the core
        with *alpha*, on every platform and each of *pythons*."""
        sets = {"core": CORE, "core+alpha": (*CORE, *alpha)}
        resolved = script.resolve_sets(fake, "uv", sets, pythons, CUTOFF, ENVIRONMENT)
        return script.closure_findings(resolved["core"], resolved["core+alpha"])

    @staticmethod
    def _row(script, cells):
        """A row of ``resolve_sets`` from ``{(platform, python): pins}``."""
        row = {}
        for (platform, python), pins in cells.items():
            row.setdefault(platform, {})[python] = script.Resolution(True, pins, ())
        return row

    def test_a_requirement_that_does_not_move_the_base_passes(self, script):
        fake = FakeUv(script)
        assert self._findings(script, fake) == []
        compiles = fake.compiles()
        assert compiles
        assert all("--python-platform" in argv for argv, _, _ in compiles)
        assert not any("--universal" in argv for argv, _, _ in compiles)

    def test_a_requirement_that_moves_the_base_fails(self, script):
        lines = self._findings(script, FakeUv(script, moves_anyio={"x"}))
        assert len(lines) == 1 and "anyio" in lines[0]
        assert "linux-x86_64-glibc / 3.11 and 7 more cells" in lines[0], lines

    def test_an_alpha_set_that_resolves_nowhere_is_a_finding_not_an_error(self, script):
        lines = self._findings(script, FakeUv(script, broken={"x": {"*"}}))
        assert len(lines) == 1 and "was not compared" in lines[0], lines

    def test_a_cell_where_either_side_does_not_resolve_is_left_to_the_record(
        self, script
    ):
        fake = FakeUv(script, broken={"x": MUSL_TRIPLES}, moves_anyio={"x"})
        lines = self._findings(script, fake)
        assert len(lines) == 1 and "anyio" in lines[0], lines
        assert "linux-x86_64-glibc / 3.11 and 5 more cells" in lines[0], lines

    def test_a_cell_that_resolves_on_neither_side_is_not_a_finding(self, script):
        fake = FakeUv(script, broken={"requests": MUSL_TRIPLES})
        assert self._findings(script, fake) == []

    def test_an_unreachable_index_stops_the_closure_check(self, script):
        fake = FakeUv(script, unreachable={"x"})
        with pytest.raises(script.ResolverError):
            self._findings(script, fake)

    def test_a_version_that_moves_in_one_cell_is_named_with_that_cell(self, script):
        base = self._row(
            script,
            {("a", "3.11"): {"x": ("1.0.0",)}, ("a", "3.12"): {"x": ("1.0.0",)}},
        )
        widened = self._row(
            script,
            {("a", "3.11"): {"x": ("1.0.0",)}, ("a", "3.12"): {"x": ("2.0.0",)}},
        )
        expected = (
            "x: the base install resolves 1.0.0; with the alpha requirements it "
            "resolves 2.0.0 (a / 3.12)"
        )
        assert script.closure_findings(base, widened) == [expected]

    def test_two_cells_that_swap_the_same_two_versions_are_two_differences(
        self, script
    ):
        # Every version the grid uses is on both sides, and no cell has the version it
        # had: a comparison of the whole grid's versions reads these rows as equal.
        base = self._row(
            script,
            {("a", "3.12"): {"x": ("1.0.0",)}, ("b", "3.12"): {"x": ("2.0.0",)}},
        )
        widened = self._row(
            script,
            {("a", "3.12"): {"x": ("2.0.0",)}, ("b", "3.12"): {"x": ("1.0.0",)}},
        )
        lines = script.closure_findings(base, widened)
        assert len(lines) == 2, lines
        assert "resolves 1.0.0" in lines[0] and "(a / 3.12)" in lines[0]
        assert "resolves 2.0.0" in lines[1] and "(b / 3.12)" in lines[1]

    def test_cells_with_the_same_difference_share_a_line_named_by_the_first(
        self, script
    ):
        was, now = {"x": ("1.0.0",)}, {"x": ("2.0.0",)}
        cells = [("a", "3.11"), ("a", "3.12"), ("b", "3.11")]
        base = self._row(script, dict.fromkeys(cells, was))
        widened = self._row(script, dict.fromkeys(cells, now))
        (line,) = script.closure_findings(base, widened)
        assert line.endswith("(a / 3.11 and 2 more cells)"), line
        (pair,) = script.closure_findings(
            self._row(script, dict.fromkeys(cells[:2], was)),
            self._row(script, dict.fromkeys(cells[:2], now)),
        )
        assert pair.endswith("(a / 3.11 and 1 more cell)"), pair

    def test_a_cell_that_does_not_resolve_on_one_side_is_not_compared(self, script):
        base = self._row(script, {("a", "3.11"): {"x": ("1.0.0",)}})
        widened = self._row(script, {("a", "3.11"): {"x": ("2.0.0",)}})
        base["b"] = {"3.11": script.Resolution(False, {}, ("y",))}
        widened["b"] = {"3.11": script.Resolution(True, {"x": ("9.0.0",)}, ())}
        (line,) = script.closure_findings(base, widened)
        assert line.endswith("(a / 3.11)"), line

    def test_nothing_compared_is_a_finding_so_a_check_cannot_pass_on_nothing(
        self, script
    ):
        failed = {"a": {"3.11": script.Resolution(False, {}, ())}}
        for base, widened in [({}, {}), (failed, failed)]:
            (line,) = script.closure_findings(base, widened)
            assert "was not compared" in line, line


class TestTheControls:
    def _run(self, script, fake):
        return script.run_controls(
            fake, "uv", CORE, ("3.11", "3.12"), CUTOFF, ENVIRONMENT
        )

    def test_the_controls_pass_when_the_planted_requirements_break_what_they_must(
        self, script
    ):
        fake = FakeUv(script, broken={"scancode-toolkit": MUSL_TRIPLES})
        results = self._run(script, fake)
        assert [r.name for r in results] == ["scancode-musl", "anyio-closure"]
        assert all(r.passed for r in results), results

    def test_the_scancode_control_plants_the_member_and_its_with_requirement(
        self, script
    ):
        fake = FakeUv(script, broken={"scancode-toolkit": MUSL_TRIPLES})
        self._run(script, fake)
        planted = [
            call[1] for call in fake.compiles() if "scancode-toolkit==32.5.0" in call[1]
        ]
        assert planted and all("pluggy<1.7" in stdin for stdin in planted)

    def test_a_planted_scancode_that_stays_green_on_musl_fails_the_control(
        self, script
    ):
        results = self._run(script, FakeUv(script))
        scancode = results[0]
        assert not scancode.passed
        assert "musl" in scancode.message

    def test_one_musl_cell_staying_green_fails_the_control(self, script):
        one = {"x86_64-unknown-linux-musl"}
        results = self._run(script, FakeUv(script, broken={"scancode-toolkit": one}))
        assert not results[0].passed
        assert "linux-aarch64-musl" in results[0].message

    def test_a_planted_requirement_that_fails_everywhere_proves_nothing(self, script):
        fake = FakeUv(script, broken={"scancode-toolkit": {"*"}})
        scancode = self._run(script, fake)[0]
        assert not scancode.passed
        assert "linux-x86_64-glibc" in scancode.message

    def test_a_pin_that_moves_nothing_fails_the_closure_control(self, script):
        fake = FakeUv(
            script,
            broken={"scancode-toolkit": MUSL_TRIPLES},
            ignore_anyio_plant=True,
        )
        closure = self._run(script, fake)[1]
        assert not closure.passed
        assert "anyio" in closure.message

    def test_a_base_closure_without_anyio_cannot_run_the_control(self, script):
        fake = FakeUv(
            script,
            broken={"scancode-toolkit": MUSL_TRIPLES},
            base_pins={"idna": "3.11"},
        )
        closure = self._run(script, fake)[1]
        assert not closure.passed
        assert "not in the base closure" in closure.message

    def _closure(self, script, fake, *, core=CORE):
        results = script.run_controls(
            fake, "uv", core, ("3.11", "3.12"), CUTOFF, ENVIRONMENT
        )
        return results[1]

    @staticmethod
    def _planted(fake):
        """The requirement lists the fake was asked to resolve with an anyio bound."""
        return [stdin for _, stdin, _ in fake.compiles() if "anyio<" in stdin]

    def test_a_base_anyio_below_the_old_fixed_pin_still_gets_a_plant_that_moves_it(
        self, script
    ):
        fake = FakeUv(
            script,
            broken={"scancode-toolkit": MUSL_TRIPLES},
            base_pins={"anyio": "4.10.0", "idna": "3.11"},
        )
        closure = self._closure(script, fake)
        assert closure.passed, closure.message
        planted = self._planted(fake)
        assert planted and all("anyio<4.10.0" in stdin for stdin in planted), planted

    def test_a_floor_above_the_old_fixed_pin_does_not_make_the_plant_unmeetable(
        self, script
    ):
        fake = FakeUv(
            script,
            broken={"scancode-toolkit": MUSL_TRIPLES},
            base_pins={"anyio": "4.18.0", "idna": "3.11"},
            anyio_releases=(*ANYIO_RELEASES, "4.17.0", "4.18.0"),
        )
        closure = self._closure(script, fake, core=(*CORE, "anyio>=4.17"))
        assert closure.passed, closure.message
        planted = self._planted(fake)
        assert planted and all("anyio<4.18.0" in stdin for stdin in planted), planted

    def test_a_plant_the_base_cannot_meet_names_the_pin_it_planted(self, script):
        fake = FakeUv(
            script,
            broken={"scancode-toolkit": MUSL_TRIPLES},
            base_pins={"anyio": "4.17.0", "idna": "3.11"},
            anyio_releases=(*ANYIO_RELEASES, "4.17.0"),
        )
        closure = self._closure(script, fake, core=(*CORE, "anyio>=4.17"))
        assert not closure.passed
        assert "anyio<4.17.0" in closure.message, closure.message
        assert "lower the pin" not in closure.message, closure.message

    def test_an_anyio_that_resolves_at_several_versions_is_no_control(self, script):
        fake = FakeUv(script, broken={"scancode-toolkit": MUSL_TRIPLES})

        def forked(argv, stdin, env):
            result = fake(argv, stdin, env)
            if result.returncode != 0 or "anyio==" not in result.stdout:
                return result
            return script.Result(0, result.stdout + "anyio==4.1.0\n", result.stderr)

        results = script.run_controls(
            forked, "uv", CORE, ("3.11", "3.12"), CUTOFF, ENVIRONMENT
        )
        closure = results[1]
        assert not closure.passed
        assert "versions" in closure.message, closure.message

    def test_an_unreachable_index_stops_the_controls(self, script):
        fake = FakeUv(script, unreachable={"scancode-toolkit"})
        with pytest.raises(script.ResolverError):
            self._run(script, fake)


class TestTheCooldownReport:
    def test_a_cooldown_that_has_ended_is_reported_from_the_day_it_ends(
        self, script, register
    ):
        blocks = _blocks(
            register, _pin(register, "newpkg", reason="cooldown", until="2026-12-01")
        )
        assert script.cooldown_report(blocks, date(2026, 11, 30)) == []
        lines = script.cooldown_report(blocks, date(2026, 12, 1))
        assert len(lines) == 1
        assert "newpkg" in lines[0] and "2026-12-01" in lines[0]
        assert len(script.cooldown_report(blocks, date(2026, 12, 9))) == 1

    def test_other_exclusions_and_members_are_not_cooldowns(self, script, register):
        blocks = _blocks(
            register,
            _pin(register, "a", reason="owner_hold"),
            _pin(register, "b", reason="no_wheels"),
            _pin(register, "c", extra="alpha"),
        )
        assert script.cooldown_report(blocks, date(2030, 1, 1)) == []

    def test_a_timestamp_until_is_read_by_its_date(self, script, register):
        blocks = _blocks(
            register,
            _pin(register, "t", reason="cooldown", until="2026-12-01T00:00:00Z"),
        )
        assert len(script.cooldown_report(blocks, date(2026, 12, 1))) == 1

    def test_an_until_that_is_not_a_date_names_the_pin(self, script, register):
        blocks = _blocks(
            register, _pin(register, "oops", reason="cooldown", until="next week")
        )
        with pytest.raises(ValueError, match="oops"):
            script.cooldown_report(blocks, date(2026, 12, 1))

    def test_the_real_register_has_no_ended_cooldown_to_report(self, script, register):
        assert script.cooldown_report(register.PROVISIONING, date(2026, 11, 27)) == []


class TestTheRecordFile:
    def _record(self):
        return {
            "format": 1,
            "metadata": {"uv_version": "0.13.4"},
            "sets": {"core": {"p": {"3.12": "ok"}}},
        }

    def test_the_record_is_written_the_way_the_json_hook_writes_it(self, script):
        record = self._record()
        assert script.render_record(record) == (
            json.dumps(record, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
        )

    def test_a_record_reads_back_what_was_written(self, script, tmp_path):
        path = tmp_path / "record.json"
        path.write_text(script.render_record(self._record()), encoding="utf-8")
        assert script.load_record(path) == self._record()

    @pytest.mark.parametrize(
        "text",
        [
            "not json",
            "[]",
            '{"format": 2, "metadata": {}, "sets": {}}',
            '{"format": 1, "sets": {}}',
            '{"format": 1, "metadata": {}}',
            '{"format": 1, "metadata": {}, "sets": []}',
            '{"format": 1, "metadata": {}, "sets": {"core": {"p": {"3.12": "pass"}}}}',
            '{"format": 1, "metadata": {}, "sets": {"core": {"p": []}}}',
        ],
    )
    def test_a_record_it_cannot_read_is_refused_naming_the_file(
        self, script, tmp_path, text
    ):
        path = tmp_path / "record.json"
        path.write_text(text, encoding="utf-8")
        with pytest.raises(script.RecordError, match="record.json"):
            script.load_record(path)

    def test_a_missing_record_is_refused(self, script, tmp_path):
        with pytest.raises(script.RecordError, match="nothing.json"):
            script.load_record(tmp_path / "nothing.json")


@pytest.fixture
def project(tmp_path):
    (tmp_path / "pyproject.toml").write_text(PYPROJECT_TEXT, encoding="utf-8")
    (tmp_path / "uv.lock").write_text(LOCK_TEXT, encoding="utf-8")
    return tmp_path


def _argv(project, *modes, registry=REGISTRY_PATH):
    return [
        *modes,
        "--pyproject",
        str(project / "pyproject.toml"),
        "--lock",
        str(project / "uv.lock"),
        "--registry",
        str(registry),
        "--file",
        str(project / "platform_wheels.json"),
        "--uv",
        "uv",
    ]


def _rerecord_lines(out):
    """The lines of a check's output that hold the re-record command and nothing else.

    The summary is Markdown, so a line indented four spaces after a blank line is a
    code block, which a person copies whole.
    """
    return [line for line in out.splitlines() if line.strip() == RERECORD]


class TestTheCommandLine:
    def test_recording_writes_every_cell_and_says_how_it_was_measured(
        self, script, project, capsys
    ):
        fake = FakeUv(script)
        assert script.main(_argv(project, "--record"), runner=fake, now=NOW) == 0
        text = (project / "platform_wheels.json").read_text(encoding="utf-8")
        record = json.loads(text)
        assert text == script.render_record(record)
        assert record["format"] == 1
        metadata = record["metadata"]
        assert metadata["uv_version"] == "0.13.4"
        assert metadata["exclude_newer"] == CUTOFF
        assert metadata["measured_at"] == "2026-11-27T12:00:00Z"
        assert metadata["cooldown"] == "P7D"
        assert metadata["platforms"] == PLATFORM_TABLE
        assert metadata["pythons"] == ["3.11", "3.12", "3.13"]
        assert "--no-build" in metadata["command"]
        assert {"core", "core+cdk", "core+symbols"} <= set(record["sets"])
        for rows in record["sets"].values():
            assert set(rows) == set(PLATFORM_TABLE)
            for cells in rows.values():
                assert set(cells) == {"3.11", "3.12", "3.13"}
        assert "recorded" in capsys.readouterr().out

    def test_a_record_checks_clean_against_the_same_resolution(
        self, script, project, capsys
    ):
        assert (
            script.main(_argv(project, "--record"), runner=FakeUv(script), now=NOW) == 0
        )
        capsys.readouterr()
        assert (
            script.main(_argv(project, "--check"), runner=FakeUv(script), now=NOW) == 0
        )
        assert capsys.readouterr().out.startswith("## Platform wheels: ok")

    def test_a_cell_that_changed_fails_the_check_and_names_the_cell(
        self, script, project, capsys
    ):
        script.main(_argv(project, "--record"), runner=FakeUv(script), now=NOW)
        capsys.readouterr()
        drifted = FakeUv(script, broken={"requests": MUSL_TRIPLES})
        assert script.main(_argv(project, "--check"), runner=drifted, now=NOW) == 1
        out = capsys.readouterr().out
        assert out.startswith("## Platform wheels: FAILED")
        assert "core / linux-x86_64-musl / 3.12" in out
        assert "recorded ok, measured fail: requests" in out
        assert "--record" in out

    def test_a_cell_that_changed_names_the_re_record_command_to_run(
        self, script, project, capsys
    ):
        script.main(_argv(project, "--record"), runner=FakeUv(script), now=NOW)
        capsys.readouterr()
        drifted = FakeUv(script, broken={"requests": MUSL_TRIPLES})
        assert script.main(_argv(project, "--check"), runner=drifted, now=NOW) == 1
        out = capsys.readouterr().out
        assert "a re-record, not a defect" in out
        assert "network access" in out
        assert "scripts/platform_wheels.json" in out
        assert _rerecord_lines(out) == [f"    {RERECORD}"]

    def test_a_failed_check_leaves_the_record_alone_and_can_keep_what_it_saw(
        self, script, project
    ):
        script.main(_argv(project, "--record"), runner=FakeUv(script), now=NOW)
        record_path = project / "platform_wheels.json"
        before = record_path.read_bytes()
        measured_path = project / "measured.json"
        drifted = FakeUv(script, broken={"requests": MUSL_TRIPLES})
        argv = [*_argv(project, "--check"), "--measured-out", str(measured_path)]
        assert script.main(argv, runner=drifted, now=NOW) == 1
        assert record_path.read_bytes() == before
        measured = json.loads(measured_path.read_text(encoding="utf-8"))
        assert measured["sets"]["core"]["linux-x86_64-musl"]["3.12"] == "fail: requests"

    def test_a_member_with_no_recorded_row_fails_the_check(
        self, script, register, project, monkeypatch, capsys
    ):
        script.main(_argv(project, "--record"), runner=FakeUv(script), now=NOW)
        capsys.readouterr()
        blocks = _blocks(register, _pin(register, "zz-new", extra="alpha"))
        monkeypatch.setattr(script, "load_blocks", lambda path: blocks)
        assert (
            script.main(_argv(project, "--check"), runner=FakeUv(script), now=NOW) == 1
        )
        out = capsys.readouterr().out
        assert "core+alpha:zz-new" in out and "member-row" in out

    def test_a_member_with_no_recorded_row_names_the_re_record_command_to_run(
        self, script, register, project, monkeypatch, capsys
    ):
        script.main(_argv(project, "--record"), runner=FakeUv(script), now=NOW)
        capsys.readouterr()
        blocks = _blocks(register, _pin(register, "zz-new", extra="alpha"))
        monkeypatch.setattr(script, "load_blocks", lambda path: blocks)
        assert (
            script.main(_argv(project, "--check"), runner=FakeUv(script), now=NOW) == 1
        )
        out = capsys.readouterr().out
        assert "member-row: core+alpha:zz-new" in out
        assert "A row with no record yet is added the same way" in out
        assert "network access" in out
        assert _rerecord_lines(out) == [f"    {RERECORD}"]

    def test_a_row_that_is_not_recorded_is_a_note_and_a_failure_when_required(
        self, script, project, capsys
    ):
        script.main(_argv(project, "--record"), runner=FakeUv(script), now=NOW)
        record_path = project / "platform_wheels.json"
        record = json.loads(record_path.read_text(encoding="utf-8"))
        del record["sets"]["core+symbols"]
        record_path.write_text(script.render_record(record), encoding="utf-8")
        capsys.readouterr()
        assert (
            script.main(_argv(project, "--check"), runner=FakeUv(script), now=NOW) == 0
        )
        out = capsys.readouterr().out
        assert "core+symbols" in out and "no recorded row" in out
        strict = [*_argv(project, "--check"), "--require-complete"]
        assert script.main(strict, runner=FakeUv(script), now=NOW) == 1

    def test_a_required_row_with_no_record_names_the_re_record_command_to_run(
        self, script, project, capsys
    ):
        script.main(_argv(project, "--record"), runner=FakeUv(script), now=NOW)
        record_path = project / "platform_wheels.json"
        record = json.loads(record_path.read_text(encoding="utf-8"))
        del record["sets"]["core+symbols"]
        record_path.write_text(script.render_record(record), encoding="utf-8")
        capsys.readouterr()
        strict = [*_argv(project, "--check"), "--require-complete"]
        assert script.main(strict, runner=FakeUv(script), now=NOW) == 1
        out = capsys.readouterr().out
        assert "unrecorded-row: core+symbols: no recorded row" in out
        assert "not compared" not in out
        assert _rerecord_lines(out) == [f"    {RERECORD}"]

    def test_a_record_with_a_row_the_script_no_longer_has_fails(
        self, script, project, capsys
    ):
        script.main(_argv(project, "--record"), runner=FakeUv(script), now=NOW)
        record_path = project / "platform_wheels.json"
        record = json.loads(record_path.read_text(encoding="utf-8"))
        record["sets"]["core+gone"] = record["sets"]["core"]
        record_path.write_text(script.render_record(record), encoding="utf-8")
        capsys.readouterr()
        assert (
            script.main(_argv(project, "--check"), runner=FakeUv(script), now=NOW) == 1
        )
        assert "stale-row" in capsys.readouterr().out

    def test_a_candidate_that_moves_the_base_closure_fails_the_check(
        self, script, register, project, monkeypatch, capsys
    ):
        blocks = _blocks(register, _pin(register, "mover", reason="owner_hold"))
        monkeypatch.setattr(script, "load_blocks", lambda path: blocks)
        script.main(_argv(project, "--record"), runner=FakeUv(script), now=NOW)
        capsys.readouterr()
        mover = FakeUv(script, moves_anyio={"mover"})
        assert script.main(_argv(project, "--check"), runner=mover, now=NOW) == 1
        out = capsys.readouterr().out
        assert "anyio" in out and "4.16.0" in out and "4.15.0" in out

    def test_a_moved_base_version_is_not_cleared_by_a_re_record_and_does_not_say_so(
        self, script, register, project, monkeypatch, capsys
    ):
        blocks = _blocks(register, _pin(register, "mover", reason="owner_hold"))
        monkeypatch.setattr(script, "load_blocks", lambda path: blocks)
        script.main(_argv(project, "--record"), runner=FakeUv(script), now=NOW)
        capsys.readouterr()
        mover = FakeUv(script, moves_anyio={"mover"})
        assert script.main(_argv(project, "--check"), runner=mover, now=NOW) == 1
        out = capsys.readouterr().out
        assert "### Differences from the record" not in out  # only the closure failed
        assert "does not clear a base closure difference" in out
        assert "--record" not in out

    def test_a_cell_that_changed_and_a_moved_base_version_each_get_their_own_advice(
        self, script, register, project, monkeypatch, capsys
    ):
        blocks = _blocks(register, _pin(register, "mover", reason="owner_hold"))
        monkeypatch.setattr(script, "load_blocks", lambda path: blocks)
        script.main(_argv(project, "--record"), runner=FakeUv(script), now=NOW)
        capsys.readouterr()
        both = FakeUv(script, broken={"requests": MUSL_TRIPLES}, moves_anyio={"mover"})
        assert script.main(_argv(project, "--check"), runner=both, now=NOW) == 1
        out = capsys.readouterr().out
        assert "### Differences from the record" in out
        assert "4.15.0" in out
        assert _rerecord_lines(out) == [f"    {RERECORD}"]
        assert "does not clear a base closure difference" in out

    def test_a_check_that_passes_offers_no_re_record(self, script, project, capsys):
        script.main(_argv(project, "--record"), runner=FakeUv(script), now=NOW)
        capsys.readouterr()
        assert (
            script.main(_argv(project, "--check"), runner=FakeUv(script), now=NOW) == 0
        )
        out = capsys.readouterr().out
        assert "--record" not in out and "re-record" not in out

    def test_a_check_with_no_candidates_skips_the_closure_and_says_so(
        self, script, register, project, monkeypatch, capsys
    ):
        monkeypatch.setattr(script, "load_blocks", lambda path: _blocks(register))
        script.main(_argv(project, "--record"), runner=FakeUv(script), now=NOW)
        capsys.readouterr()
        assert (
            script.main(_argv(project, "--check"), runner=FakeUv(script), now=NOW) == 0
        )
        assert "no alpha candidate" in capsys.readouterr().out

    def _with_a_mover(self, script, register, monkeypatch):
        blocks = _blocks(register, _pin(register, "mover", reason="owner_hold"))
        monkeypatch.setattr(script, "load_blocks", lambda path: blocks)

    def _record_then_check(self, script, project, capsys, runner):
        assert script.main(_argv(project, "--record"), runner=runner, now=NOW) == 0
        capsys.readouterr()
        code = script.main(_argv(project, "--check"), runner=runner, now=NOW)
        return code, capsys.readouterr().out

    def test_a_fork_boundary_that_moves_between_two_platforms_fails_the_check(
        self, script, register, project, monkeypatch, capsys
    ):
        self._with_a_mover(script, register, monkeypatch)
        plain, moved = _swapped_between_platforms(
            "x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"
        )
        runner = ForkedUv(script, plain, moved)
        code, out = self._record_then_check(script, project, capsys, runner)
        assert code == 1, out
        lines = [line for line in out.splitlines() if line.startswith("- x: ")]
        assert len(lines) == 2, out
        first, second = lines
        assert "resolves 1.0.0; with the alpha requirements it resolves 2.0.0" in first
        assert "linux-x86_64-glibc" in first
        assert "resolves 2.0.0; with the alpha requirements it resolves 1.0.0" in second
        assert "linux-aarch64-glibc" in second

    def test_a_fork_boundary_that_moves_between_two_pythons_fails_the_check(
        self, script, register, project, monkeypatch, capsys
    ):
        self._with_a_mover(script, register, monkeypatch)
        runner = ForkedUv(
            script,
            _boundary_moved_between_pythons,
            _boundary_moved_between_pythons_with_mover,
        )
        code, out = self._record_then_check(script, project, capsys, runner)
        assert code == 1, out
        lines = [line for line in out.splitlines() if line.startswith("- x: ")]
        assert len(lines) == 1, out
        (line,) = lines
        assert "resolves 2.0.0; with the alpha requirements it resolves 1.0.0" in line
        assert "linux-x86_64-glibc / 3.12" in line
        assert "3.11" not in line and "3.13" not in line

    def test_the_same_pins_around_a_fork_the_alpha_requirements_leave_alone_pass(
        self, script, register, project, monkeypatch, capsys
    ):
        self._with_a_mover(script, register, monkeypatch)
        runner = ForkedUv(
            script,
            _boundary_moved_between_pythons,
            _boundary_moved_between_pythons,
        )
        code, out = self._record_then_check(script, project, capsys, runner)
        assert code == 0, out
        assert "### Base closure" in out and "- ok:" in out

    def test_every_resolution_is_for_one_platform_and_one_python(
        self, script, register, project, monkeypatch
    ):
        self._with_a_mover(script, register, monkeypatch)
        fake = FakeUv(script, broken={"scancode-toolkit": MUSL_TRIPLES})
        for mode in ("--record", "--check", "--controls"):
            assert script.main(_argv(project, mode), runner=fake, now=NOW) == 0
        compiles = fake.compiles()
        assert compiles
        for argv, _, _ in compiles:
            assert "--universal" not in argv, argv
            assert "--python-platform" in argv and "--python-version" in argv, argv

    def test_every_resolution_is_asked_for_the_index_the_record_names(
        self, script, project, monkeypatch
    ):
        mirror = "https://mirror.invalid/simple"
        monkeypatch.setattr(script, "INDEX", mirror)
        fake = FakeUv(script, broken={"scancode-toolkit": MUSL_TRIPLES})
        assert script.main(_argv(project, "--record"), runner=fake, now=NOW) == 0
        assert script.main(_argv(project, "--check"), runner=fake, now=NOW) == 0
        assert script.main(_argv(project, "--controls"), runner=fake, now=NOW) == 0
        compiles = fake.compiles()
        assert compiles
        for argv, _, _ in compiles:
            assert "--default-index" in argv, argv
            assert argv[argv.index("--default-index") + 1] == mirror, argv
        text = (project / "platform_wheels.json").read_text(encoding="utf-8")
        assert json.loads(text)["metadata"]["index"] == mirror

    def test_an_unreachable_index_records_nothing(self, script, project, capsys):
        fake = FakeUv(script, unreachable={"requests"})
        assert script.main(_argv(project, "--record"), runner=fake, now=NOW) == 2
        assert not (project / "platform_wheels.json").exists()
        assert "cannot measure" in capsys.readouterr().err

    def test_an_unreachable_index_leaves_an_existing_record_byte_for_byte(
        self, script, project
    ):
        script.main(_argv(project, "--record"), runner=FakeUv(script), now=NOW)
        record_path = project / "platform_wheels.json"
        before = record_path.read_bytes()
        fake = FakeUv(script, unreachable={"requests"})
        assert script.main(_argv(project, "--record"), runner=fake, now=NOW) == 2
        assert record_path.read_bytes() == before

    def test_an_unreachable_index_is_neither_drift_nor_a_pass(
        self, script, project, capsys
    ):
        script.main(_argv(project, "--record"), runner=FakeUv(script), now=NOW)
        capsys.readouterr()
        fake = FakeUv(script, unreachable={"requests"})
        assert script.main(_argv(project, "--check"), runner=fake, now=NOW) == 2
        captured = capsys.readouterr()
        assert "cannot measure" in captured.err
        assert "Platform wheels: ok" not in captured.out

    def test_a_record_that_is_missing_cannot_be_checked(self, script, project, capsys):
        assert (
            script.main(_argv(project, "--check"), runner=FakeUv(script), now=NOW) == 2
        )
        assert "platform_wheels.json" in capsys.readouterr().err

    def test_a_lock_with_no_cooldown_cannot_be_measured(self, script, project, capsys):
        (project / "uv.lock").write_text("version = 1\n", encoding="utf-8")
        assert (
            script.main(_argv(project, "--record"), runner=FakeUv(script), now=NOW) == 2
        )
        assert "exclude-newer" in capsys.readouterr().err

    def test_the_controls_pass_and_fail_through_the_command_line(
        self, script, project, capsys
    ):
        good = FakeUv(script, broken={"scancode-toolkit": MUSL_TRIPLES})
        assert script.main(_argv(project, "--controls"), runner=good, now=NOW) == 0
        assert "scancode-musl" in capsys.readouterr().out
        assert (
            script.main(_argv(project, "--controls"), runner=FakeUv(script), now=NOW)
            == 1
        )
        assert "FAILED" in capsys.readouterr().out

    def test_the_cooldown_report_fails_only_when_a_window_has_ended(
        self, script, register, project, monkeypatch, capsys
    ):
        blocks = _blocks(
            register, _pin(register, "newpkg", reason="cooldown", until="2026-12-01")
        )
        monkeypatch.setattr(script, "load_blocks", lambda path: blocks)
        argv = _argv(project, "--cooldown-report")
        early = datetime(2026, 11, 30, tzinfo=timezone.utc)
        assert script.main(argv, now=early) == 0
        assert "no cooldown" in capsys.readouterr().out
        late = datetime(2026, 12, 2, tzinfo=timezone.utc)
        assert script.main(argv, now=late) == 1
        assert "newpkg" in capsys.readouterr().out

    def test_the_cooldown_report_needs_no_uv(self, script, project):
        def refuse(argv, stdin, env):
            raise AssertionError("the cooldown report must not run uv")

        argv = _argv(project, "--cooldown-report")
        assert script.main(argv, runner=refuse, now=NOW) == 0

    def test_exactly_one_mode_is_required(self, script, project):
        for argv in ([], ["--check", "--record"]):
            with pytest.raises(SystemExit) as raised:
                script.main(argv, runner=FakeUv(script), now=NOW)
            assert raised.value.code == 2

    def test_recording_while_a_requirement_is_planted_is_not_offered(self, script):
        assert "--plant" not in script.build_parser().format_help()


class TestARegisterThatCannotBeRead:
    """The register is executed, so a broken one raises whatever Python raises. The run
    still ends the way the exit codes say: 2 and a "cannot measure" line, not a
    traceback with the code for a difference."""

    SHAPES = {
        "does not parse": "PROVISIONING = (\n",
        "has no PROVISIONING": "OTHER = {}\n",
        "fails an import": "import ash_no_such_module_for_platform_wheels\n",
        "raises when it runs": "raise RuntimeError('broken register')\n",
        "exits the interpreter": "raise SystemExit(0)\n",
    }

    @pytest.mark.parametrize("shape", sorted(SHAPES))
    def test_the_run_cannot_measure_and_names_the_register(
        self, script, project, capsys, shape
    ):
        register = project / "register.py"
        register.write_text(self.SHAPES[shape], encoding="utf-8")
        argv = _argv(project, "--cooldown-report", registry=register)
        assert script.main(argv, now=NOW) == 2
        captured = capsys.readouterr()
        assert "cannot measure" in captured.err and str(register) in captured.err
        assert captured.out == ""

    @pytest.mark.parametrize("shape", sorted(SHAPES))
    def test_nothing_is_recorded_and_uv_is_never_asked(self, script, project, shape):
        register = project / "register.py"
        register.write_text(self.SHAPES[shape], encoding="utf-8")

        def refuse(argv, stdin, env):
            raise AssertionError("uv must not run when the register cannot be read")

        argv = _argv(project, "--record", registry=register)
        assert script.main(argv, runner=refuse, now=NOW) == 2
        assert not (project / "platform_wheels.json").exists()

    @pytest.mark.parametrize("shape", sorted(SHAPES))
    def test_a_failed_load_is_a_value_error_and_leaves_no_module_behind(
        self, script, tmp_path, shape
    ):
        register = tmp_path / "register.py"
        register.write_text(self.SHAPES[shape], encoding="utf-8")
        with pytest.raises(ValueError, match="cannot read the plugin register"):
            script.load_blocks(register)
        assert "ash_plugin_provisioning_for_platform_wheels" not in sys.modules

    def test_a_keyboard_interrupt_is_passed_on_and_leaves_no_module_behind(
        self, script, tmp_path
    ):
        register = tmp_path / "register.py"
        register.write_text("raise KeyboardInterrupt\n", encoding="utf-8")
        with pytest.raises(KeyboardInterrupt):
            script.load_blocks(register)
        assert "ash_plugin_provisioning_for_platform_wheels" not in sys.modules

    def test_the_real_register_still_loads(self, script):
        assert script.load_blocks(REGISTRY_PATH)


class TestTheCommittedFiles:
    def test_the_script_uses_only_the_standard_library(self):
        tree = ast.parse(SCRIPT_PATH.read_text(encoding="utf-8"))
        roots = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                roots.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                roots.add(node.module.split(".")[0])
        assert roots, "the script imports nothing; this test would read nothing"
        assert roots <= set(sys.stdlib_module_names), sorted(
            roots - set(sys.stdlib_module_names)
        )

    def test_the_script_never_asks_a_shell_to_run_uv(self):
        tree = ast.parse(SCRIPT_PATH.read_text(encoding="utf-8"))
        shell_calls = [
            node.lineno
            for node in ast.walk(tree)
            if isinstance(node, ast.keyword)
            and node.arg == "shell"
            and isinstance(node.value, ast.Constant)
            and node.value.value
        ]
        assert shell_calls == []

    def test_the_committed_record_is_readable_and_in_the_json_hooks_format(
        self, script
    ):
        record = script.load_record(RECORD_PATH)
        text = RECORD_PATH.read_bytes().decode("utf-8")
        assert text == script.render_record(record)
        assert (
            text
            == json.dumps(json.loads(text), indent=2, sort_keys=True, ensure_ascii=True)
            + "\n"
        )

    def test_the_committed_record_covers_the_platforms_the_script_measures(
        self, script
    ):
        record = script.load_record(RECORD_PATH)
        metadata = record["metadata"]
        assert metadata["platforms"] == {p.key: p.triple for p in script.PLATFORMS}
        assert "core" in record["sets"]
        for name, rows in record["sets"].items():
            assert set(rows) == set(metadata["platforms"]), name
            for cells in rows.values():
                assert set(cells) == set(metadata["pythons"]), name

    def test_the_committed_record_says_how_and_when_it_was_measured(self, script):
        metadata = script.load_record(RECORD_PATH)["metadata"]
        measured_at = script.parse_timestamp(metadata["measured_at"])
        cutoff = script.parse_timestamp(metadata["exclude_newer"])
        assert measured_at - cutoff == script.parse_duration(metadata["cooldown"])
        assert re.fullmatch(r"\d+\.\d+\.\d+", metadata["uv_version"])
        assert "--no-build" in metadata["command"]
        assert metadata["index"] == "https://pypi.org/simple"
        assert metadata["origin"].strip()


def _workflow():
    return yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))


def _steps(job):
    return job.get("steps") or []


def _runs(workflow):
    return [
        (name, step["run"])
        for name, job in workflow["jobs"].items()
        for step in _steps(job)
        if "run" in step
    ]


def _script_commands(run):
    """The words of each command in a ``run`` block that starts the check script.

    A backslash at the end of a line joins it to the next, as the shell reads it, and
    a comment line is not a command. The words keep the shell's operators, so a flag is
    found by being a word, not by being a substring.
    """
    joined = re.sub(r"\\\n[ \t]*", " ", run)
    commands = []
    for line in joined.splitlines():
        line = line.strip()
        if not line.startswith("#") and "scripts/check_platform_wheels.py" in line:
            commands.append(shlex.split(line))
    return commands


def _inputs_step():
    """``(workflow, job, step)`` of the step that reads which files a change touched."""
    workflow = load_workflow(WORKFLOW_PATH)
    job = workflow.jobs["platform-wheels"]
    steps = [step for step in job.get("steps") or [] if step.get("id") == "inputs"]
    assert len(steps) == 1, (
        "no step of the platform-wheels job has the id 'inputs', so nothing reads "
        "which files a pull request or a queue entry changed"
    )
    return workflow, job, steps[0]


def _setup_uv_versions():
    return [
        step["with"]["version"]
        for job in _workflow()["jobs"].values()
        for step in _steps(job)
        if str(step.get("uses", "")).startswith("astral-sh/setup-uv@")
    ]


class TestTheWorkflow:
    def test_it_runs_on_every_pull_request_and_queue_entry_and_when_main_changes(self):
        workflow = _workflow()
        triggers = workflow.get("on", workflow.get(True))
        assert set(triggers) == {
            "pull_request",
            "merge_group",
            "push",
            "schedule",
            "workflow_dispatch",
        }
        # A pull request or a queue entry always starts the job, and a step inside it
        # reads which files the change touched. A check that a path filter keeps from
        # starting never reports, so it could not be made a required check, and a
        # required check has to report in the merge queue too.
        assert "paths" not in (triggers["pull_request"] or {})
        queue = triggers["merge_group"] or {}
        assert "paths" not in queue
        assert queue.get("types", ["checks_requested"]) == ["checks_requested"]
        push = triggers["push"]
        assert push["branches"] == ["main"]
        assert "tags" not in push
        assert set(push["paths"]) == INPUT_PATHS
        for path in INPUT_PATHS:
            assert (REPO_ROOT / path).exists(), path
        (entry,) = triggers["schedule"]
        fields = entry["cron"].split()
        assert len(fields) == 5
        assert fields[2:4] == ["*", "*"] and fields[4] != "*", entry["cron"]

    def test_the_job_reads_the_same_inputs_the_push_trigger_names(self):
        _, _, step = _inputs_step()
        assert set(step["env"]["INPUTS"].split()) == INPUT_PATHS

    def test_every_step_after_the_one_that_reads_the_change_follows_its_answer(self):
        _, job, step = _inputs_step()
        steps = job["steps"]
        position = steps.index(step)
        for earlier in steps[:position]:
            assert "if" not in earlier, earlier
        later = steps[position + 1 :]
        assert later, "nothing follows the step that reads the change"
        for step_after in later:
            condition = str(step_after.get("if"))
            assert "steps.inputs.outputs.measure == 'true'" in condition, step_after

    def test_every_script_command_sends_the_scripts_errors_to_its_report(self):
        commands = [
            words for _, run in _runs(_workflow()) for words in _script_commands(run)
        ]
        assert len(commands) == 3, commands
        for words in commands:
            assert ">" in words, words
            assert "2>&1" in words[words.index(">") :], (
                "a run that cannot measure prints to stderr, so a report that takes "
                f"stdout alone leaves the summary blank: {words}"
            )

    def test_the_uv_the_workflow_installs_is_the_one_the_record_was_measured_with(
        self, script
    ):
        recorded = script.load_record(RECORD_PATH)["metadata"]["uv_version"]
        pinned = _setup_uv_versions()
        assert pinned, "the workflow installs no uv"
        assert set(pinned) == {recorded}, (
            f"the workflow installs uv {sorted(set(pinned))} and the record says it "
            f"was measured with {recorded}; bump the pin and re-record together"
        )

    def test_it_reads_the_repository_and_nothing_else(self):
        workflow = _workflow()
        assert workflow["permissions"] == {"contents": "read"}
        for name, job in workflow["jobs"].items():
            assert job["permissions"] == {"contents": "read"}, name
            assert isinstance(job["timeout-minutes"], int), name
        text = WORKFLOW_PATH.read_text(encoding="utf-8")
        assert not re.search(r"\$\{\{\s*secrets\.", text)
        for name, run in _runs(workflow):
            assert "${{" not in run, f"{name}: an expression inside a script"

    def test_every_action_is_pinned_to_a_commit_with_its_release_beside_it(self):
        lines = [
            line
            for line in WORKFLOW_PATH.read_text(encoding="utf-8").splitlines()
            if re.match(r"\s*(-\s+)?uses:", line)
        ]
        assert lines
        for line in lines:
            assert re.search(r"@[0-9a-f]{40} # v\d", line), line

    def test_checkout_keeps_no_credentials(self):
        for name, job in _workflow()["jobs"].items():
            for step in _steps(job):
                if str(step.get("uses", "")).startswith("actions/checkout@"):
                    assert step["with"]["persist-credentials"] is False, name

    def test_uv_is_pinned_to_a_version(self):
        versions = _setup_uv_versions()
        assert versions
        for version in versions:
            assert re.fullmatch(r"\d+\.\d+\.\d+", version), version

    def test_checkout_fetches_the_history_a_change_is_read_against(self):
        # The changed-files step diffs the base against the head of a pull request or
        # of a queue entry from their common ancestor, and a one-commit checkout holds
        # neither the base nor the ancestor.
        (checkout,) = [
            step
            for step in _steps(_workflow()["jobs"]["platform-wheels"])
            if str(step.get("uses", "")).startswith("actions/checkout@")
        ]
        assert checkout["with"].get("fetch-depth") == 0, (
            "the checkout is shallow, so the base of a change is not in the clone"
        )

    def test_the_history_checkout_leaves_the_blobs_out(self):
        # The changed-files step lists names with `git diff --name-only --no-renames`,
        # which reads commits and trees and never a file's content, and the steps after
        # it read the working tree, whose files the checkout still fetches. So the
        # history is fetched without its blobs.
        (checkout,) = [
            step
            for step in _steps(_workflow()["jobs"]["platform-wheels"])
            if str(step.get("uses", "")).startswith("actions/checkout@")
        ]
        assert checkout["with"].get("filter") == "blob:none", (
            "the whole history is fetched with every blob in it, for a step that "
            "reads names only"
        )

    def test_pull_requests_check_and_plant_but_never_report_cooldowns(self):
        workflow = _workflow()
        measuring = [
            name
            for name, run in _runs(workflow)
            if "--check" in run or "--controls" in run
        ]
        assert measuring, "no job runs the check"
        for name in set(measuring):
            assert "if" not in workflow["jobs"][name], f"{name} skips pull requests"
        reporting = {
            name for name, run in _runs(workflow) if "--cooldown-report" in run
        }
        assert len(reporting) == 1
        (name,) = reporting
        condition = workflow["jobs"][name]["if"]
        assert "schedule" in condition and "pull_request" not in condition
        assert name not in set(measuring)

    def test_the_check_and_the_controls_both_run(self):
        runs = " ".join(run for _, run in _runs(_workflow()))
        assert "--check" in runs and "--controls" in runs

    def test_the_check_step_fails_on_a_measured_row_that_has_no_record(self):
        checks = [
            words
            for _, run in _runs(_workflow())
            for words in _script_commands(run)
            if "--check" in words
        ]
        assert len(checks) == 1, "one command runs the check"
        assert "--require-complete" in checks[0], (
            "without it a new extra or alpha candidate is a note, and the record "
            "falls behind the matrix"
        )

    def test_the_re_record_command_is_spelled_one_way_everywhere_it_is_named(
        self, script
    ):
        assert RERECORD in script.__doc__
        assert RERECORD in WORKFLOW_PATH.read_text(encoding="utf-8")

    def test_what_the_workflow_runs_exists_in_the_script(self, script):
        help_text = script.build_parser().format_help()
        for _, run in _runs(_workflow()):
            # The flags of the script's own commands only: a step that runs git has
            # flags of its own.
            for words in _script_commands(run):
                for flag in (word for word in words if word.startswith("--")):
                    assert flag in help_text, flag
            for path in re.findall(r"scripts/[\w.]+\.py", run):
                assert (REPO_ROOT / path).is_file(), path

    def test_the_measured_record_is_kept_whatever_the_outcome(self):
        uploads = [
            step
            for job in _workflow()["jobs"].values()
            for step in _steps(job)
            if str(step.get("uses", "")).startswith("actions/upload-artifact@")
        ]
        assert len(uploads) == 1
        (upload,) = uploads
        assert re.search(r"\b(always|cancelled|failure)\(", upload["if"])
        assert upload["with"]["if-no-files-found"] == "ignore"
        assert "platform_wheels" in upload["with"]["path"]


#: The files of the repository a change starts from: every input, one file that is
#: none of them, and files that only share a name with an input.
CHECKED_OUT_TREE = {
    "README.md": "readme\n",
    "pyproject.toml": "[project]\nname = 'demo'\n",
    "uv.lock": "version = 1\n",
    "automated_security_helper/base/plugin_provisioning.py": "REGISTER = 1\n",
    "scripts/check_platform_wheels.py": "print('check')\n",
    "scripts/platform_wheels.json": "{}\n",
    ".github/workflows/ash-platform-wheels.yml": "name: wheels\n",
    "docs/pyproject.toml": "[project]\n",
    "tests/data/uv.lock": "version = 1\n",
    "scripts/platform_wheels.json.orig": "{}\n",
}


def _git(cwd: Path, *args: str) -> str:
    """git for a fixture repository, reading none of the developer's own config."""
    env = {name: value for name, value in os.environ.items() if name[:4] != "GIT_"}
    env.update(
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_AUTHOR_NAME="Fixture",
        GIT_AUTHOR_EMAIL="fixture@example.com",
        GIT_COMMITTER_NAME="Fixture",
        GIT_COMMITTER_EMAIL="fixture@example.com",
    )
    done = subprocess.run(
        ["git", "-c", f"core.excludesFile={os.devnull}", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    return done.stdout.strip()


def _commit(repo: Path, files: dict[str, str | None], message: str) -> str:
    """Write *files* (``None`` deletes one), commit everything and name the commit."""
    for name, text in files.items():
        path = repo / name
        if text is None:
            path.unlink()
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "--allow-empty", "-m", message)
    return _git(repo, "rev-parse", "HEAD")


def _history(repo: Path, changes: dict[str, str | None], main_moves=None):
    """A main branch, a branch cut from it that applies *changes*, and ``(base, head)``.

    With *main_moves*, main gains one more commit after the branch was cut, and the
    base is that newer main, as it is when a pull request's base moves under it.
    """
    _git(repo, "init", "-q")
    _git(repo, "symbolic-ref", "HEAD", "refs/heads/main")
    base = _commit(repo, CHECKED_OUT_TREE, "the tree")
    _git(repo, "checkout", "-q", "-b", "topic")
    head = _commit(repo, changes, "the change")
    if main_moves:
        _git(repo, "checkout", "-q", "main")
        base = _commit(repo, main_moves, "main moves on")
        _git(repo, "checkout", "-q", "topic")
    return base, head


def _event(name: str, base: str = "", head: str = ""):
    """The context of an event, with the base and head it carries."""
    payload = {
        "pull_request": {
            "pull_request": {"base": {"sha": base}, "head": {"sha": head}}
        },
        "merge_group": {"merge_group": {"base_sha": base, "head_sha": head}},
    }
    return base_context(event_name=name, event=payload.get(name, {}))


def _run_the_inputs_step(sandbox: StepSandbox, context):
    """Run the step that reads what changed: ``(run, outputs, summary)``."""
    workflow, job, step = _inputs_step()
    run = run_step(sandbox, workflow, job, step, context)
    assert run.proc.returncode == 0, run.describe()
    summary = sandbox.runner_temp / "_runner_file_commands" / "summary"
    text = summary.read_text(encoding="utf-8") if summary.exists() else ""
    return run, read_github_output(sandbox), text


CHANGE_EVENTS = ["pull_request", "merge_group"]

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is required")


@needs_git
class TestTheStepThatReadsWhatChanged:
    """The first step after the checkout says whether the rest of the job measures.

    The job starts on every pull request and queue entry, so that its check always
    reports. Whether it measures anything depends on this step, which these tests run
    for real against a repository built in the sandbox's workspace.
    """

    def _measure(self, tmp_path, event, changes, main_moves=None):
        sandbox = StepSandbox(tmp_path)
        base, head = _history(sandbox.workspace, changes, main_moves)
        _, outputs, summary = _run_the_inputs_step(sandbox, _event(event, base, head))
        return outputs.get("measure"), summary

    @pytest.mark.parametrize("event", CHANGE_EVENTS)
    @pytest.mark.parametrize("path", sorted(INPUT_PATHS))
    def test_a_change_to_an_input_is_measured(self, tmp_path, event, path):
        measure, _ = self._measure(tmp_path, event, {path: "changed\n"})
        assert measure == "true"

    @pytest.mark.parametrize("event", CHANGE_EVENTS)
    def test_a_change_that_touches_an_input_among_others_is_measured(
        self, tmp_path, event
    ):
        changes = {
            "README.md": "changed\n",
            "uv.lock": "version = 2\n",
            "docs/x": "x\n",
        }
        assert self._measure(tmp_path, event, changes)[0] == "true"

    @pytest.mark.parametrize("event", CHANGE_EVENTS)
    def test_a_change_to_nothing_the_check_reads_is_not_measured_and_says_so(
        self, tmp_path, event
    ):
        measure, summary = self._measure(
            tmp_path, event, {"README.md": "changed\n", "docs/new.md": "new\n"}
        )
        assert measure == "false"
        assert "nothing was measured" in summary.lower(), summary

    @pytest.mark.parametrize(
        "name",
        [
            "docs/pyproject.toml",
            "tests/data/uv.lock",
            "scripts/platform_wheels.json.orig",
        ],
    )
    def test_a_file_that_only_shares_a_name_with_an_input_is_not_an_input(
        self, tmp_path, name
    ):
        assert CHECKED_OUT_TREE[name]
        measure, _ = self._measure(tmp_path, "pull_request", {name: "changed\n"})
        assert measure == "false"

    def test_what_main_gained_since_the_branch_was_cut_is_not_the_branchs_change(
        self, tmp_path
    ):
        measure, _ = self._measure(
            tmp_path,
            "pull_request",
            {"README.md": "changed\n"},
            main_moves={"uv.lock": "version = 2\n"},
        )
        assert measure == "false"

    @pytest.mark.parametrize("event", CHANGE_EVENTS)
    def test_a_deleted_input_is_a_change(self, tmp_path, event):
        assert self._measure(tmp_path, event, {"uv.lock": None})[0] == "true"

    def test_an_input_that_moved_away_is_a_change(self, tmp_path):
        moved = {"scripts/platform_wheels.json": None, "data/wheels.json": "{}\n"}
        assert self._measure(tmp_path, "pull_request", moved)[0] == "true"

    @pytest.mark.parametrize("event", ["schedule", "workflow_dispatch", "push"])
    def test_every_other_event_is_measured_without_reading_the_repository(
        self, tmp_path, event
    ):
        sandbox = StepSandbox(tmp_path)  # its workspace is no repository at all
        run, outputs, _ = _run_the_inputs_step(sandbox, _event(event))
        assert outputs["measure"] == "true"
        assert "::warning" not in run.proc.stdout, run.describe()

    @pytest.mark.parametrize("event", CHANGE_EVENTS)
    def test_a_change_whose_base_this_clone_lacks_is_measured_with_a_warning(
        self, tmp_path, event
    ):
        sandbox = StepSandbox(tmp_path)
        _, head = _history(sandbox.workspace, {"README.md": "changed\n"})
        run, outputs, _ = _run_the_inputs_step(sandbox, _event(event, "f" * 40, head))
        assert outputs["measure"] == "true"
        assert "::warning" in run.proc.stdout, run.describe()

    @pytest.mark.parametrize("event", CHANGE_EVENTS)
    def test_a_change_that_names_no_commits_is_measured_with_a_warning(
        self, tmp_path, event
    ):
        sandbox = StepSandbox(tmp_path)
        _history(sandbox.workspace, {"README.md": "changed\n"})
        run, outputs, _ = _run_the_inputs_step(sandbox, _event(event))
        assert outputs["measure"] == "true"
        assert "::warning" in run.proc.stdout, run.describe()


class TestReadingTheWorkflowsCommands:
    """The detector the workflow test relies on: what it flags, and what it must not."""

    BLOCK = (
        'report="${RUNNER_TEMP}/report.md"\n'
        "python scripts/check_platform_wheels.py --check \\\n"
        '  --measured-out "${RUNNER_TEMP}/measured.json" \\\n'
        "  --require-complete \\\n"
        '  > "$report" || status=$?\n'
        'cat "$report"\n'
    )

    def test_a_flag_on_a_continued_line_belongs_to_the_command(self):
        (words,) = _script_commands(self.BLOCK)
        assert {"--check", "--measured-out", "--require-complete"} <= set(words)

    def test_a_command_without_the_flag_does_not_carry_it(self):
        block = self.BLOCK.replace("  --require-complete \\\n", "")
        (words,) = _script_commands(block)
        assert "--check" in words and "--require-complete" not in words

    def test_a_flag_that_only_starts_with_the_name_is_not_the_flag(self):
        block = self.BLOCK.replace("--require-complete", "--require-complete-rows")
        (words,) = _script_commands(block)
        assert "--require-complete" not in words

    def test_a_comment_is_not_a_command(self):
        comment = "# python scripts/check_platform_wheels.py --check\n"
        assert _script_commands(comment) == []

    def test_a_block_that_never_starts_the_script_has_no_command(self):
        assert _script_commands('cat "$report" >> "$GITHUB_STEP_SUMMARY"\n') == []
