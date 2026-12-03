"""Container mode with buildah as the build engine, run through the harness.

``run_ash_container(build_engine=BuildEngine.BUILDAH)`` builds ASH's image with
buildah and runs the scan in podman. Here the two programs are doubles that read one
image store, as buildah and podman do when they share a ``storage.conf`` and a user:
what ``BuildahDouble`` builds is what the podman ``RuntimeDouble`` lists, answers
``image exists`` for, and runs. Each cell runs the real function against them and
reads back what it started, in order, with the harness's tokens for the paths. No
real process starts, and a flag either double does not know fails the cell.

The argv words of each build are pinned in ``tests/unit/interactions/test_buildah_engine.py``,
case by case. These cells pin what only the doubles can: the handoff through one store,
the same one for the custom image, the wrapper on every call, a podman with a store of
its own, and the refusals starting nothing.
"""

from __future__ import annotations

import platform
import sys
from typing import List, Set, Tuple

import pytest

from automated_security_helper.core.enums import BuildEngine
from automated_security_helper.interactions import container_leftovers
from automated_security_helper.interactions import run_ash_container as rac
from tests.unit.characterization._harness import Exit, LaunchRecord
from tests.unit.characterization._run_ash_container_double import (
    CUSTOM_CONTAINERFILE,
    FROZEN_NOW,
    HOST_GID,
    HOST_UID,
    BuildahDouble,
    RuntimeDouble,
    WrapperDouble,
    _checkout,
    _container,
    _FrozenDatetime,
    _Sys,
    _world_of,
)

pytestmark = pytest.mark.unit

#: The scanned source: enough of a file to be a tree to scan.
SOURCE_FILE = "def greet(name):\n    return 'hello ' + name\n"

#: The Dockerfile and the context a pinned revision builds, as the harness writes them.
DOCKERFILE = "<PKG>/assets/Dockerfile"
CONTEXT = "<PKG>/assets"

#: The images a default build and a build for a custom containerfile tag.
IMAGE = "automated-security-helper:non-root"
CI_IMAGE = "automated-security-helper:ci"
CUSTOM_IMAGE = "automated-security-helper:custom"

#: UTC midnight of the frozen day, the BUILD_DATE_EPOCH of every build here.
BUILD_DATE_EPOCH = int(FROZEN_NOW.timestamp()) // 86400 * 86400

#: Every program of this module's cells that builds an image or runs a container.
CONTAINER_TOOLS = ("buildah", "podman", "docker", "nerdctl", "finch")

#: The host every container record of these cells names, in the form ``host_key``
#: answers on Linux. The cells state it, so no platform reads it from the machine.
HOST_KEY = "linux:0f1e2d3c-4b5a-4968-8776-655443322110:pid:[4026531836]"


@pytest.fixture(autouse=True)
def _machine_inputs(monkeypatch):
    monkeypatch.setattr(rac, "datetime", _FrozenDatetime)
    monkeypatch.setattr(rac, "sys", _Sys(tty=False))
    monkeypatch.setattr(platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(container_leftovers, "host_key", lambda: HOST_KEY)


# ---------------------------------------------------------------------------
# The world a cell runs in, and what it reads back
# ---------------------------------------------------------------------------


def _host(char, doubles) -> None:
    """The working directory, the scanned source, and the tools on PATH.

    A tool not named is absent: a cell states which container tools its host has.
    """
    _checkout(char)
    char.write_source({"app.py": SOURCE_FILE})
    _world_of(char, doubles)


def _run(char, **kwargs):
    """``run_ash_container`` on the pinned revision, whose Dockerfile ASH ships."""
    return _container(char, ash_revision_to_install="v3.7.0", **kwargs)


def _container_launches(char) -> List[LaunchRecord]:
    """Each launch of a container tool, in order. Where a wrapper started it, the
    record names the tool it started."""
    return [
        launch
        for launch in char.launches
        if launch.dispatch is not None and launch.dispatch["tool"] in CONTAINER_TOOLS
    ]


def _launched(char) -> List[Tuple[str, List[str]]]:
    """Each container-tool launch: the tool's name and its argv, with path tokens."""
    return [
        (
            launch.dispatch["tool"],
            [char.normalizer.text(word) for word in launch.argv],
        )
        for launch in _container_launches(char)
    ]


def _verbs(char) -> List[Tuple[str, List[str]]]:
    """The tool and the first two words after it of each container-tool launch."""
    return [(tool, argv[1:3]) for tool, argv in _launched(char)]


def _build(*, tag: str = IMAGE, target: str = "non-root") -> List[str]:
    """The argv of buildah's build of ASH's Dockerfile, with path tokens."""
    return [
        "<BIN>/buildah",
        "build",
        "--layers",
        "--pull=missing",
        "--build-arg",
        f"UID={HOST_UID}",
        "--build-arg",
        f"GID={HOST_GID}",
        "--tag",
        tag,
        "--target",
        target,
        "--file",
        DOCKERFILE,
        "--build-arg",
        "INSTALL_ASH_REVISION=v3.7.0",
        "--build-arg",
        "OFFLINE=NO",
        "--build-arg",
        "OFFLINE_SEMGREP_RULESETS=p/ci",
        "--build-arg",
        f"BUILD_DATE_EPOCH={BUILD_DATE_EPOCH}",
        CONTEXT,
    ]


def _image_of_the_run(argv: List[str]) -> str:
    """The image a ``run`` command names: the word before the container's ``ash``."""
    return argv[argv.index("ash") - 1]


# ---------------------------------------------------------------------------
# buildah builds, podman holds the same image and runs it
# ---------------------------------------------------------------------------


def test_buildah_builds_and_podman_runs_the_image_from_one_store(char):
    store: Set[str] = set()
    _host(
        char,
        {
            "buildah": BuildahDouble(store=store),
            "podman": RuntimeDouble(store=store),
        },
    )

    outcome = _run(char, build=True, run=True, build_engine=BuildEngine.BUILDAH)

    assert outcome["returncode"] == 0, outcome["stderr"]
    assert outcome["container_was_started"] is True
    launched = _launched(char)
    assert _verbs(char) == [
        ("buildah", ["build", "--layers"]),
        ("podman", ["image", "exists"]),
        ("podman", ["run", "--rm"]),
    ]
    assert launched[0][1] == _build()
    assert launched[1][1] == ["<BIN>/podman", "image", "exists", IMAGE]
    assert _image_of_the_run(launched[2][1]) == IMAGE
    assert store == {IMAGE}


def test_the_image_the_build_tagged_is_the_image_podman_is_asked_for_and_runs(char):
    """One name, from the build to the run, when the environment names the image."""
    store: Set[str] = set()
    _host(
        char,
        {
            "buildah": BuildahDouble(store=store),
            "podman": RuntimeDouble(store=store),
        },
    )
    char.set_env(ASH_IMAGE_NAME="registry.example/ash:test")

    outcome = _run(char, build=True, run=True, build_engine=BuildEngine.BUILDAH)

    assert outcome["returncode"] == 0, outcome["stderr"]
    launched = _launched(char)
    assert launched[0][1][launched[0][1].index("--tag") + 1] == (
        "registry.example/ash:test"
    )
    assert launched[1][1][-1] == "registry.example/ash:test"
    assert _image_of_the_run(launched[2][1]) == "registry.example/ash:test"
    assert store == {"registry.example/ash:test"}


def test_a_podman_with_a_store_of_its_own_does_not_hold_the_image(char):
    """Another storage.conf, or another user: the run is not started."""
    buildah = BuildahDouble()
    podman = RuntimeDouble()
    _host(char, {"buildah": buildah, "podman": podman})

    outcome = _run(char, build=True, run=True, build_engine=BuildEngine.BUILDAH)

    assert outcome["returncode"] == 1
    assert outcome["container_was_started"] is False
    assert _verbs(char) == [
        ("buildah", ["build", "--layers"]),
        ("podman", ["image", "exists"]),
    ]
    assert buildah.images == {IMAGE}
    assert podman.images == set()
    for words in (IMAGE, "exited with status 1", "storage.conf"):
        assert words in outcome["stderr"]


def test_a_custom_containerfile_is_built_on_the_image_and_that_image_is_run(char):
    store: Set[str] = set()
    _host(
        char,
        {
            "buildah": BuildahDouble(store=store),
            "podman": RuntimeDouble(store=store),
        },
    )
    char.write_source({"Containerfile": CUSTOM_CONTAINERFILE}, root=char.tmp / "custom")

    outcome = _run(
        char,
        build=True,
        run=True,
        build_engine=BuildEngine.BUILDAH,
        custom_containerfile=str(char.tmp / "custom" / "Containerfile"),
    )

    assert outcome["returncode"] == 0, outcome["stderr"]
    launched = _launched(char)
    assert [tool for tool, _argv in launched] == [
        "buildah",
        "buildah",
        "podman",
        "podman",
    ]
    assert launched[0][1] == _build(tag=CI_IMAGE, target="ci")
    assert launched[1][1] == [
        "<BIN>/buildah",
        "build",
        "--layers",
        "--pull=missing",
        "--tag",
        CUSTOM_IMAGE,
        "--file",
        "<TMP>/custom/Containerfile",
        "--build-arg",
        f"ASH_BASE_IMAGE={CI_IMAGE}",
        "<TMP>/custom",
    ]
    assert launched[2][1] == ["<BIN>/podman", "image", "exists", CUSTOM_IMAGE]
    assert _image_of_the_run(launched[3][1]) == CUSTOM_IMAGE
    assert store == {CI_IMAGE, CUSTOM_IMAGE}


def test_the_wrapper_starts_every_buildah_and_podman_call(char):
    store: Set[str] = set()
    _host(
        char,
        {
            "buildah": BuildahDouble(store=store),
            "podman": RuntimeDouble(store=store),
            "sudo": WrapperDouble(),
        },
    )
    char.set_env(OCI_RUNNER_WRAPPER="sudo -E")

    outcome = _run(char, build=True, run=True, build_engine=BuildEngine.BUILDAH)

    assert outcome["returncode"] == 0, outcome["stderr"]
    launches = _container_launches(char)
    assert [
        (
            launch.dispatch["tool"],
            launch.dispatch["via"],
            [char.normalizer.text(word) for word in launch.argv[:2]],
        )
        for launch in launches
    ] == [
        ("buildah", ["sudo"], ["<BIN>/sudo", "-E"]),
        ("podman", ["sudo"], ["<BIN>/sudo", "-E"]),
        ("podman", ["sudo"], ["<BIN>/sudo", "-E"]),
    ]
    assert [launch.argv[3:5] for launch in launches] == [
        ["build", "--layers"],
        ["image", "exists"],
        ["run", "--rm"],
    ]


# ---------------------------------------------------------------------------
# What a call that takes no run, or no build, starts
# ---------------------------------------------------------------------------


def test_a_build_alone_starts_buildah_and_nothing_of_the_run_engines(char):
    """docker is named, and every condition for its buildx build is set: the build
    is buildah's, with no run, so docker is never looked at."""
    docker = RuntimeDouble()
    buildah = BuildahDouble()
    _host(char, {"buildah": buildah, "docker": docker})
    char.set_env(
        ACTIONS_RUNTIME_TOKEN="token",
        ACTIONS_RESULTS_URL="https://results.example/",
        ASH_BASE_OCI_LAYOUT=f"/layout@sha256:{'b' * 64}",
    )

    outcome = _run(
        char,
        build=True,
        run=False,
        oci_runner="docker",
        build_engine=BuildEngine.BUILDAH,
    )

    assert outcome["returncode"] == 0, outcome["stderr"]
    assert _launched(char) == [("buildah", _build())]
    assert buildah.images == {IMAGE}
    assert docker.images == set()


def test_a_build_engine_is_ignored_when_nothing_is_built(char):
    """The image is already there: docker runs it, and buildah is not looked for."""
    docker = RuntimeDouble(images=[IMAGE])
    _host(char, {"docker": docker})

    outcome = _run(char, build=False, run=True, build_engine=BuildEngine.BUILDAH)

    assert outcome["returncode"] == 0, outcome["stderr"]
    assert _verbs(char) == [("docker", ["run", "--rm"])]


def test_the_runner_engine_does_not_start_buildah_when_buildah_is_installed(char):
    """The control: the default engine builds and runs with the container runner."""
    docker = RuntimeDouble()
    _host(char, {"buildah": BuildahDouble(), "docker": docker})

    outcome = _run(char, build=True, run=True)

    assert outcome["returncode"] == 0, outcome["stderr"]
    assert _verbs(char) == [
        ("docker", ["build", "--build-arg"]),
        ("docker", ["run", "--rm"]),
    ]
    assert "--layers" not in _launched(char)[0][1]
    assert docker.images == {IMAGE}


# ---------------------------------------------------------------------------
# A build that fails
# ---------------------------------------------------------------------------


def test_a_failed_base_build_asks_podman_nothing(char):
    """A failed build starts nothing after it: podman is not asked whether it holds
    the image, and no container runs."""
    store: Set[str] = set()
    podman = RuntimeDouble(store=store)
    buildah = BuildahDouble(
        store=store,
        build=Exit(1, stderr="buildah: the base image could not be pulled\n"),
    )
    _host(char, {"buildah": buildah, "podman": podman})

    outcome = _run(char, build=True, run=True, build_engine=BuildEngine.BUILDAH)

    assert outcome["returncode"] != 0
    assert outcome["container_was_started"] is False
    assert [tool for tool, _argv in _launched(char)] == ["buildah"]
    assert store == set()
    assert podman.images == set()


def test_a_failed_custom_build_leaves_the_base_image_and_starts_nothing_else(char):
    """The custom file fails to build on a base image that was built: that image stays
    in the store, and neither ``image exists`` nor ``run`` starts."""
    store: Set[str] = set()
    buildah = BuildahDouble(
        store=store,
        custom_build=Exit(1, stderr="buildah: the custom file could not be built\n"),
    )
    _host(char, {"buildah": buildah, "podman": RuntimeDouble(store=store)})
    char.write_source({"Containerfile": CUSTOM_CONTAINERFILE}, root=char.tmp / "custom")

    outcome = _run(
        char,
        build=True,
        run=True,
        build_engine=BuildEngine.BUILDAH,
        custom_containerfile=str(char.tmp / "custom" / "Containerfile"),
    )

    assert outcome["returncode"] != 0
    assert outcome["container_was_started"] is False
    assert [tool for tool, _argv in _launched(char)] == ["buildah", "buildah"]
    assert store == {CI_IMAGE}


# ---------------------------------------------------------------------------
# The refusals start nothing
# ---------------------------------------------------------------------------


def test_a_host_with_no_buildah_stops_before_anything_starts(char):
    _host(char, {"podman": RuntimeDouble()})

    outcome = _run(char, build=True, run=True, build_engine=BuildEngine.BUILDAH)

    assert outcome["returncode"] == 1
    assert outcome["container_was_started"] is False
    assert "buildah" in outcome["stderr"]
    assert "PATH" in outcome["stderr"]
    assert _container_launches(char) == []


@pytest.mark.parametrize("runner", ["docker", "nerdctl", "finch"])
def test_a_named_run_engine_other_than_podman_is_refused_before_anything_starts(
    char, runner
):
    _host(
        char,
        {
            "buildah": BuildahDouble(),
            "podman": RuntimeDouble(),
            runner: RuntimeDouble(),
        },
    )

    outcome = _run(
        char,
        build=True,
        run=True,
        oci_runner=runner,
        build_engine=BuildEngine.BUILDAH,
    )

    assert outcome["returncode"] == 3, outcome["stderr"]
    assert outcome["container_was_started"] is False
    for words in (runner, "podman", "--no-run"):
        assert words in outcome["stderr"]
    assert _container_launches(char) == []


def test_a_run_engine_the_usual_order_finds_is_refused_before_anything_starts(char):
    """podman is not installed, so the usual order finds docker."""
    _host(char, {"buildah": BuildahDouble(), "docker": RuntimeDouble()})

    outcome = _run(char, build=True, run=True, build_engine=BuildEngine.BUILDAH)

    assert outcome["returncode"] == 3, outcome["stderr"]
    assert outcome["container_was_started"] is False
    for words in ("docker", "podman", "--no-run"):
        assert words in outcome["stderr"]
    assert _container_launches(char) == []


# ---------------------------------------------------------------------------
# A platform that names its host through a C library
# ---------------------------------------------------------------------------


def test_a_run_on_a_macos_platform_records_its_container_without_a_c_library(
    char, monkeypatch
):
    """The record of the container names a host the cell states, not one read from the
    machine: a platform that reads as macOS starts the run and loads no C library."""
    monkeypatch.setattr(sys, "platform", "darwin")
    store: Set[str] = set()
    _host(
        char,
        {
            "buildah": BuildahDouble(store=store),
            "podman": RuntimeDouble(store=store),
        },
    )

    outcome = _run(char, build=True, run=True, build_engine=BuildEngine.BUILDAH)

    assert outcome["returncode"] == 0, outcome["stderr"]
    assert outcome["container_was_started"] is True
    assert store == {IMAGE}
